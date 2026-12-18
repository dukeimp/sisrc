package server

import (
	"context"
	"crypto/cipher"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/n0madic/go-openvpn/pkg/ovpn"
	"github.com/dukeimp/sisrc/internal/proxyvpn"
)

const openVPNRequestLimit = 2 << 20

type openVPNStatusView struct {
	Configured      bool                 `json:"configured"`
	Available       bool                 `json:"available"`
	Active          bool                 `json:"active"`
	Running         bool                 `json:"running"`
	ListenURL       string               `json:"listen_url,omitempty"`
	LastError       string               `json:"last_error,omitempty"`
	UpdatedAt       int64                `json:"updated_at"`
	ActiveProfileID string               `json:"active_profile_id,omitempty"`
	ActiveAccountID string               `json:"active_account_id,omitempty"`
	Profiles        []openVPNProfileView `json:"profiles"`
}

type openVPNProfileView struct {
	ID                    string               `json:"id"`
	Name                  string               `json:"name"`
	Remote                string               `json:"remote"`
	AllowNoServerIdentity bool                 `json:"allow_no_server_identity"`
	LegacyNoTLSAuth       bool                 `json:"legacy_no_tls_auth"`
	LegacyCBC             bool                 `json:"legacy_cbc"`
	Accounts              []openVPNAccountView `json:"accounts"`
	CreatedAt             int64                `json:"created_at"`
	UpdatedAt             int64                `json:"updated_at"`
	Warning               string               `json:"warning,omitempty"`
}

type openVPNAccountView struct {
	ID          string `json:"id"`
	Username    string `json:"username"`
	HasPassword bool   `json:"has_password"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
}

type openVPNSession struct {
	mu        sync.RWMutex
	tunnel    *proxyvpn.OpenVPNTunnel
	profileID string
	accountID string
	stopping  bool
}

func (s *openVPNSession) current() (*proxyvpn.OpenVPNTunnel, string, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.tunnel, s.profileID, s.accountID
}

func (s *openVPNSession) set(tunnel *proxyvpn.OpenVPNTunnel, profileID, accountID string) {
	s.mu.Lock()
	s.tunnel, s.profileID, s.accountID = tunnel, profileID, accountID
	s.mu.Unlock()
}

var (
	openVPNControlMu sync.Mutex
	openVPNSessions  sync.Map // map[*Server]*openVPNSession
)

func (s *Server) openVPNSession() *openVPNSession {
	actual, _ := openVPNSessions.LoadOrStore(s, &openVPNSession{})
	return actual.(*openVPNSession)
}

func openVPNViewFor(s *Server, state proxyvpn.State) openVPNStatusView {
	view := openVPNStatusView{Available: true, Profiles: []openVPNProfileView{}}
	if state.OpenVPN == nil {
		return view
	}
	current := state.OpenVPN
	view.UpdatedAt = current.UpdatedAt
	view.LastError = current.LastError
	view.ActiveProfileID = current.ActiveProfileID
	view.ActiveAccountID = current.ActiveAccountID
	view.ListenURL = current.ListenURL
	view.Active = current.ActiveProfileID != "" && current.ActiveAccountID != ""
	for _, profile := range current.Profiles {
		item := openVPNProfileView{
			ID: profile.ID, Name: profile.Name, Remote: profile.Remote,
			AllowNoServerIdentity: profile.AllowNoServerIdentity,
			LegacyNoTLSAuth:       profile.LegacyNoTLSAuth,
			LegacyCBC:             profile.LegacyCBC,
			Accounts:              make([]openVPNAccountView, 0, len(profile.Accounts)),
			CreatedAt:             profile.CreatedAt, UpdatedAt: profile.UpdatedAt,
		}
		warnings := make([]string, 0, 3)
		if profile.LegacyNoTLSAuth {
			warnings = append(warnings, "该配置未使用 tls-auth/tls-crypt，控制通道仅由内层 TLS 保护。")
		}
		if profile.LegacyCBC {
			warnings = append(warnings, "该配置使用旧式 AES-CBC 数据加密，仅用于兼容旧服务器。")
		}
		if profile.AllowNoServerIdentity {
			warnings = append(warnings, "该配置仅校验 CA 证书链，不匹配服务器证书名称；仅在明确信任此 CA 时使用。")
		}
		item.Warning = strings.Join(warnings, " ")
		for _, account := range profile.Accounts {
			item.Accounts = append(item.Accounts, openVPNAccountView{
				ID: account.ID, Username: account.Username,
				HasPassword: account.EncryptedPassword != "",
				CreatedAt:   account.CreatedAt, UpdatedAt: account.UpdatedAt,
			})
		}
		view.Profiles = append(view.Profiles, item)
	}
	view.Configured = len(view.Profiles) > 0
	session := s.openVPNSession()
	if tunnel, _, _ := session.current(); tunnel != nil {
		select {
		case <-tunnel.Done():
		default:
			view.Running = true
		}
	}
	if view.Running {
		view.Active = true
	}
	return view
}

func (s *Server) initOpenVPN() {
	state, err := s.proxyVPNStoreSnapshot()
	if err != nil || state.OpenVPN == nil {
		return
	}
	profileID := state.OpenVPN.ActiveProfileID
	accountID := state.OpenVPN.ActiveAccountID
	if profileID == "" || accountID == "" {
		return
	}
	if err := s.startOpenVPNAccount(profileID, accountID); err != nil {
		log.Printf("[openvpn] 恢复专线失败: %v", err)
	}
}

func (s *Server) proxyVPNStoreSnapshot() (proxyvpn.State, error) {
	store, err := s.proxyVPNStore()
	if err != nil {
		return proxyvpn.State{}, err
	}
	return store.Snapshot()
}

func openVPNProfileScope(profileID string) string {
	if profileID == "legacy-openvpn" {
		return "openvpn/profile"
	}
	return "openvpn/profile/" + profileID
}

func openVPNPasswordScope(accountID string) string {
	if accountID == "legacy-account" {
		return "openvpn/password"
	}
	return "openvpn/password/" + accountID
}

func (s *Server) openVPNAEAD(create bool) (cipher.AEAD, error) {
	if s.cyberspace == nil || s.cyberspace.keyPath == "" {
		return nil, errors.New("凭据密钥存储不可用")
	}
	aead, err := loadCyberspaceCipher(s.cyberspace.keyPath, create)
	if err != nil {
		return nil, fmt.Errorf("读取专线凭据密钥失败: %w", err)
	}
	return aead, nil
}

func (s *Server) decryptOpenVPNProfile(aead cipher.AEAD, profile *proxyvpn.OpenVPNProfile) (string, error) {
	value, err := openCyberspaceValue(aead, openVPNProfileScope(profile.ID), profile.EncryptedProfile)
	if err != nil {
		return "", errors.New("解密 OpenVPN 配置失败")
	}
	return value, nil
}

func (s *Server) decryptOpenVPNAccount(aead cipher.AEAD, account *proxyvpn.OpenVPNAccount) (string, error) {
	if account.EncryptedPassword == "" {
		return "", nil
	}
	value, err := openCyberspaceValue(aead, openVPNPasswordScope(account.ID), account.EncryptedPassword)
	if err != nil {
		return "", errors.New("解密 OpenVPN 密码失败")
	}
	return value, nil
}

func isCBCProfile(parsed *ovpn.Parsed) bool {
	for _, cipherName := range parsed.Config.Ciphers {
		if strings.HasSuffix(strings.ToUpper(cipherName), "-CBC") {
			return true
		}
	}
	return false
}

type openVPNProfileInput struct {
	Name                  string `json:"name"`
	Content               string `json:"content"`
	AllowNoServerIdentity bool   `json:"allow_no_server_identity"`
}

func (s *Server) postOpenVPNProfile(w http.ResponseWriter, r *http.Request) {
	var input openVPNProfileInput
	if err := decodeOptionalProxyVPNBody(w, r, openVPNRequestLimit, &input); err != nil {
		writeErr(w, http.StatusBadRequest, "OpenVPN 配置请求无效或超过大小限制: "+err.Error())
		return
	}
	openVPNControlMu.Lock()
	defer openVPNControlMu.Unlock()
	content := input.Content
	if strings.TrimSpace(content) == "" {
		writeErr(w, http.StatusBadRequest, "请上传 .ovpn 配置文件")
		return
	}
	// Validate structure without requiring credentials: accounts are saved later.
	parsed, err := proxyvpn.ParseOpenVPNProfile(content, "validation-user", "validation-password", input.AllowNoServerIdentity)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ovpn.ErrNoServerIdentity) {
			status = http.StatusPreconditionFailed
		}
		writeErr(w, status, err.Error())
		return
	}
	aead, err := s.openVPNAEAD(true)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = "OpenVPN 专线"
	}
	if len(name) > 80 {
		writeErr(w, http.StatusBadRequest, "专线名称不能超过 80 个字符")
		return
	}
	store, err := s.proxyVPNStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	profileID := uuid.NewString()
	profile := proxyvpn.OpenVPNProfile{
		ID:                    profileID,
		Name:                  name,
		Remote:                parsed.Config.RemoteAddr,
		EncryptedProfile:      sealCyberspaceValue(aead, openVPNProfileScope(profileID), content),
		AllowNoServerIdentity: input.AllowNoServerIdentity,
		LegacyNoTLSAuth:       len(parsed.Config.TLSAuth) == 0 && len(parsed.Config.TLSCryptV1) == 0 && len(parsed.Config.TLSCryptV2) == 0,
		LegacyCBC:             isCBCProfile(parsed),
	}
	if err := store.SaveOpenVPNProfile(profile); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.writeProxyVPNPayload(w, "专线配置已保存；请添加账号并启用")
}

func (s *Server) deleteOpenVPNProfile(w http.ResponseWriter, r *http.Request) {
	profileID := r.PathValue("profileId")
	openVPNControlMu.Lock()
	defer openVPNControlMu.Unlock()
	state, err := s.proxyVPNStoreSnapshot()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if state.OpenVPN == nil {
		writeErr(w, http.StatusNotFound, "OpenVPN 专线配置不存在")
		return
	}
	if _, profile := state.OpenVPN.Profile(profileID); profile == nil {
		writeErr(w, http.StatusNotFound, "OpenVPN 专线配置不存在")
		return
	}
	if state.OpenVPN.ActiveProfileID == profileID {
		if err := s.stopOpenVPNLocked(); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	store, err := s.proxyVPNStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := store.DeleteOpenVPNProfile(profileID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.writeProxyVPNPayload(w, "专线配置已删除")
}

type openVPNAccountInput struct {
	AccountID     string  `json:"account_id"`
	Username      string  `json:"username"`
	Password      *string `json:"password"`
	ClearPassword bool    `json:"clear_password"`
}

func (s *Server) putOpenVPNAccount(w http.ResponseWriter, r *http.Request) {
	profileID := r.PathValue("profileId")
	var input openVPNAccountInput
	if err := decodeOptionalProxyVPNBody(w, r, openVPNRequestLimit, &input); err != nil {
		writeErr(w, http.StatusBadRequest, "OpenVPN 账号请求无效: "+err.Error())
		return
	}
	openVPNControlMu.Lock()
	defer openVPNControlMu.Unlock()
	state, err := s.proxyVPNStoreSnapshot()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if state.OpenVPN == nil {
		writeErr(w, http.StatusNotFound, "OpenVPN 专线配置不存在")
		return
	}
	_, profile := state.OpenVPN.Profile(profileID)
	if profile == nil {
		writeErr(w, http.StatusNotFound, "OpenVPN 专线配置不存在")
		return
	}
	aead, err := s.openVPNAEAD(true)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	content, err := s.decryptOpenVPNProfile(aead, profile)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	accountID := strings.TrimSpace(input.AccountID)
	username := strings.TrimSpace(input.Username)
	var existing *proxyvpn.OpenVPNAccount
	if accountID != "" {
		_, existing = profile.Account(accountID)
	}
	if existing != nil {
		if username == "" {
			username = existing.Username
		}
	}
	if username == "" {
		writeErr(w, http.StatusBadRequest, "请填写用户名")
		return
	}
	if len(username) > 512 {
		writeErr(w, http.StatusBadRequest, "用户名不能超过 512 个字符")
		return
	}
	if input.ClearPassword && input.Password != nil {
		writeErr(w, http.StatusBadRequest, "不能同时设置密码和清除密码")
		return
	}
	var password string
	if existing != nil {
		password, err = s.decryptOpenVPNAccount(aead, existing)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if input.ClearPassword {
		password = ""
	} else if input.Password != nil && *input.Password != "" {
		password = *input.Password
	}
	if len(password) > 4096 {
		writeErr(w, http.StatusBadRequest, "密码超过长度限制")
		return
	}
	if _, err := proxyvpn.ParseOpenVPNProfile(content, username, password, profile.AllowNoServerIdentity); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	account := proxyvpn.OpenVPNAccount{Username: username}
	if existing != nil {
		account.ID = existing.ID
		account.CreatedAt = existing.CreatedAt
	} else {
		account.ID = uuid.NewString()
		account.CreatedAt = time.Now().Unix()
	}
	if password != "" {
		account.EncryptedPassword = sealCyberspaceValue(aead, openVPNPasswordScope(account.ID), password)
	}
	store, err := s.proxyVPNStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := store.SaveOpenVPNAccount(profileID, account); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.writeProxyVPNPayload(w, "账号已保存；点击启用后平台流量将走该账号对应的专线")
}

func (s *Server) deleteOpenVPNAccount(w http.ResponseWriter, r *http.Request) {
	profileID := r.PathValue("profileId")
	accountID := r.PathValue("accountId")
	openVPNControlMu.Lock()
	defer openVPNControlMu.Unlock()
	state, err := s.proxyVPNStoreSnapshot()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if state.OpenVPN == nil {
		writeErr(w, http.StatusNotFound, "OpenVPN 账号不存在")
		return
	}
	_, profile := state.OpenVPN.Profile(profileID)
	if profile == nil {
		writeErr(w, http.StatusNotFound, "OpenVPN 专线配置不存在")
		return
	}
	if _, account := profile.Account(accountID); account == nil {
		writeErr(w, http.StatusNotFound, "OpenVPN 账号不存在")
		return
	}
	if state.OpenVPN.ActiveProfileID == profileID && state.OpenVPN.ActiveAccountID == accountID {
		if err := s.stopOpenVPNLocked(); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	store, err := s.proxyVPNStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := store.DeleteOpenVPNAccount(profileID, accountID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.writeProxyVPNPayload(w, "账号已删除")
}

func (s *Server) postOpenVPNStart(w http.ResponseWriter, r *http.Request) {
	profileID := r.PathValue("profileId")
	accountID := r.PathValue("accountId")
	if err := s.startOpenVPNAccount(profileID, accountID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.writeProxyVPNPayload(w, "OpenVPN 专线已启用，平台全局流量已切换到该账号")
}

func (s *Server) postOpenVPNStop(w http.ResponseWriter, _ *http.Request) {
	if err := s.stopOpenVPN(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.writeProxyVPNPayload(w, "OpenVPN 专线已停用，已恢复此前的平台出口")
}

func (s *Server) startOpenVPNAccount(profileID, accountID string) error {
	openVPNControlMu.Lock()
	defer openVPNControlMu.Unlock()
	session := s.openVPNSession()
	if tunnel, currentProfile, currentAccount := session.current(); tunnel != nil && currentProfile == profileID && currentAccount == accountID {
		return nil
	}
	store, err := s.proxyVPNStore()
	if err != nil {
		return err
	}
	state, err := store.Snapshot()
	if err != nil {
		return err
	}
	if state.OpenVPN == nil {
		return errors.New("请先上传 OpenVPN 专线配置")
	}
	_, profile := state.OpenVPN.Profile(profileID)
	if profile == nil {
		return errors.New("OpenVPN 专线配置不存在")
	}
	_, account := profile.Account(accountID)
	if account == nil {
		return errors.New("OpenVPN 账号不存在")
	}
	aead, err := s.openVPNAEAD(false)
	if err != nil {
		return err
	}
	content, err := s.decryptOpenVPNProfile(aead, profile)
	if err != nil {
		return err
	}
	password, err := s.decryptOpenVPNAccount(aead, account)
	if err != nil {
		return err
	}
	if _, err := proxyvpn.ParseOpenVPNProfile(content, account.Username, password, profile.AllowNoServerIdentity); err != nil {
		return err
	}

	switching := false
	previousProxy := ""
	previousSelected := ""
	if tunnel, _, _ := session.current(); tunnel != nil {
		switching = true
		previousProxy = state.OpenVPN.PreviousGlobalProxy
		previousSelected = state.OpenVPN.PreviousSelectedNode
		session.stopping = true
		_ = tunnel.Close()
		session.set(nil, "", "")
		session.stopping = false
	} else {
		if err := s.disableProxyVPNEntry(); err != nil {
			return err
		}
		previousProxy = strings.TrimSpace(s.m.GlobalProxy())
		previousSelected = state.SelectedNodeID
	}
	if !switching && state.OpenVPN.ActiveProfileID != "" {
		// A stale persisted active marker without a live tunnel: keep the
		// recorded pre-VPN egress rather than the local listener URL.
		previousProxy = state.OpenVPN.PreviousGlobalProxy
		previousSelected = state.OpenVPN.PreviousSelectedNode
	}

	parent := s.ctx
	if parent == nil {
		parent = context.Background()
	}
	tunnel, err := proxyvpn.ConnectOpenVPN(parent, proxyvpn.OpenVPNConnectConfig{
		Profile: content, Username: account.Username, Password: password,
		AllowNoServerIdentity: profile.AllowNoServerIdentity,
	})
	if err != nil {
		return s.openVPNStartFailure(store, previousProxy, previousSelected, err)
	}
	if _, err := store.UpdateOpenVPN(func(current *proxyvpn.OpenVPNState) error {
		current.ActiveProfileID = profileID
		current.ActiveAccountID = accountID
		current.ListenURL = tunnel.ListenURL()
		current.PreviousGlobalProxy = previousProxy
		current.PreviousSelectedNode = previousSelected
		current.LastError = ""
		return nil
	}); err != nil {
		_ = tunnel.Close()
		return err
	}
	if err := s.applyProxyVPN(tunnel.ListenURL(), previousSelected); err != nil {
		_ = tunnel.Close()
		_ = s.applyProxyVPN(previousProxy, previousSelected)
		_, _ = store.UpdateOpenVPN(func(current *proxyvpn.OpenVPNState) error {
			current.ActiveProfileID = ""
			current.ActiveAccountID = ""
			current.ListenURL = ""
			current.LastError = openVPNErrorMessage(err)
			return nil
		})
		return err
	}
	session.set(tunnel, profileID, accountID)
	session.stopping = false
	if !s.goBackground(func() { s.watchOpenVPN(session, tunnel, profileID, accountID) }) {
		session.set(nil, "", "")
		_ = tunnel.Close()
		return errors.New("服务正在关闭")
	}
	return nil
}

func (s *Server) openVPNStartFailure(store *proxyvpn.Store, previousProxy, previousSelected string, startErr error) error {
	restoreErr := s.applyProxyVPN(previousProxy, previousSelected)
	_, updateErr := store.UpdateOpenVPN(func(current *proxyvpn.OpenVPNState) error {
		current.ActiveProfileID = ""
		current.ActiveAccountID = ""
		current.ListenURL = ""
		current.PreviousGlobalProxy = ""
		current.PreviousSelectedNode = ""
		current.LastError = openVPNErrorMessage(startErr)
		return nil
	})
	return errors.Join(startErr, restoreErr, updateErr)
}

func (s *Server) stopOpenVPN() error {
	openVPNControlMu.Lock()
	defer openVPNControlMu.Unlock()
	return s.stopOpenVPNLocked()
}

func (s *Server) stopOpenVPNLocked() error {
	session := s.openVPNSession()
	tunnel, _, _ := session.current()
	session.stopping = true
	session.set(nil, "", "")
	var closeErr error
	if tunnel != nil {
		closeErr = tunnel.Close()
	}
	store, err := s.proxyVPNStore()
	if err != nil {
		session.stopping = false
		return errors.Join(closeErr, err)
	}
	state, err := store.Snapshot()
	if err != nil {
		session.stopping = false
		return errors.Join(closeErr, err)
	}
	var restoreErr error
	if state.OpenVPN != nil && state.OpenVPN.ActiveProfileID != "" {
		restoreErr = s.applyProxyVPN(state.OpenVPN.PreviousGlobalProxy, state.OpenVPN.PreviousSelectedNode)
	}
	_, updateErr := store.UpdateOpenVPN(func(current *proxyvpn.OpenVPNState) error {
		current.ActiveProfileID = ""
		current.ActiveAccountID = ""
		current.ListenURL = ""
		current.PreviousGlobalProxy = ""
		current.PreviousSelectedNode = ""
		return nil
	})
	session.stopping = false
	return errors.Join(closeErr, restoreErr, updateErr)
}

func (s *Server) watchOpenVPN(session *openVPNSession, tunnel *proxyvpn.OpenVPNTunnel, profileID, accountID string) {
	<-tunnel.Done()
	openVPNControlMu.Lock()
	defer openVPNControlMu.Unlock()
	currentTunnel, currentProfile, currentAccount := session.current()
	if currentTunnel != tunnel || currentProfile != profileID || currentAccount != accountID || session.stopping {
		return
	}
	session.set(nil, "", "")
	_ = tunnel.Close()
	store, err := s.proxyVPNStore()
	if err != nil {
		return
	}
	state, err := store.Snapshot()
	if err != nil || state.OpenVPN == nil {
		return
	}
	tunnelErr := tunnel.Err()
	if tunnelErr == nil {
		tunnelErr = errors.New("OpenVPN 连接已中断")
	}
	restoreErr := s.applyProxyVPN(state.OpenVPN.PreviousGlobalProxy, state.OpenVPN.PreviousSelectedNode)
	_, _ = store.UpdateOpenVPN(func(current *proxyvpn.OpenVPNState) error {
		current.ActiveProfileID = ""
		current.ActiveAccountID = ""
		current.ListenURL = ""
		current.PreviousGlobalProxy = ""
		current.PreviousSelectedNode = ""
		current.LastError = openVPNErrorMessage(errors.Join(tunnelErr, restoreErr))
		return nil
	})
}

// shutdownOpenVPN only releases in-memory network resources. It deliberately
// does not change persisted egress state during database shutdown.
func (s *Server) shutdownOpenVPN() {
	openVPNControlMu.Lock()
	defer openVPNControlMu.Unlock()
	session := s.openVPNSession()
	session.stopping = true
	tunnel, _, _ := session.current()
	session.set(nil, "", "")
	if tunnel != nil {
		_ = tunnel.Close()
	}
	openVPNSessions.Delete(s)
}

func openVPNErrorMessage(err error) string {
	if err == nil {
		return ""
	}
	message := strings.TrimSpace(err.Error())
	if len(message) > 2000 {
		message = message[:2000]
	}
	return message
}
