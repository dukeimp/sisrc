package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dukeimp/sisrc/internal/proxyvpn"
	"github.com/dukeimp/sisrc/internal/systemstatus"
	"github.com/dukeimp/sisrc/internal/traffic"
)

const (
	proxyVPNBodyLimit       = 4 << 20
	proxyVPNFetchTimeout    = 15 * time.Second
	proxyVPNTestTimeout     = 8 * time.Second
	maxProxyVPNResponseSize = 4 << 20
)

// registerProxyVPNRoutes is intentionally a single-line integration point for
// Handler. All routes inherit the same JWT middleware as the existing /api API.
func (s *Server) registerProxyVPNRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/proxyvpn", s.getProxyVPN)
	mux.HandleFunc("PUT /api/proxyvpn", s.putProxyVPN)
	mux.HandleFunc("POST /api/proxyvpn/test", s.testProxyVPN)
	mux.HandleFunc("POST /api/proxyvpn/subscriptions", s.createProxyVPNSubscription)
	mux.HandleFunc("POST /api/proxyvpn/subscriptions/{id}/refresh", s.refreshProxyVPNSubscription)
	mux.HandleFunc("DELETE /api/proxyvpn/subscriptions/{id}", s.deleteProxyVPNSubscription)
	mux.HandleFunc("POST /api/proxyvpn/nodes/{id}/select", s.selectProxyVPVNode)
	mux.HandleFunc("POST /api/proxyvpn/nodes/{id}/test", s.testProxyVPVNode)

	// Rotation / automatic exit-IP switching.
	mux.HandleFunc("PUT /api/proxyvpn/rotation", s.putProxyVPNRotation)
	mux.HandleFunc("POST /api/proxyvpn/rotation/entry", s.postProxyVPNEntry)
	mux.HandleFunc("POST /api/proxyvpn/rotation/llm", s.postProxyVPNLLMRoute)
	mux.HandleFunc("POST /api/proxyvpn/rotation/switch", s.postProxyVPNSwitchNext)
	mux.HandleFunc("GET /api/proxyvpn/nodes/probe", s.getProxyVPNProbe)
	mux.HandleFunc("POST /api/proxyvpn/nodes/probe", s.startProxyVPNProbe)
	mux.HandleFunc("POST /api/proxyvpn/nodes/probe/cancel", s.cancelProxyVPNProbe)
	mux.HandleFunc("POST /api/proxyvpn/nodes/delete", s.deleteProxyVPNNodes)
	mux.HandleFunc("POST /api/proxyvpn/nodes/{id}/toggle", s.toggleProxyVPNNode)
	mux.HandleFunc("POST /api/proxyvpn/subscriptions/{id}/toggle", s.toggleProxyVPNSubscription)
	mux.HandleFunc("PUT /api/proxyvpn/subscriptions/{id}", s.updateProxyVPNSubscription)
	mux.HandleFunc("POST /api/proxyvpn/switches/clear", s.clearProxyVPNSwitches)
	mux.HandleFunc("POST /api/proxyvpn/switches/delete", s.deleteProxyVPNSwitches)

	// In-process OpenVPN dedicated lines (multiple profiles, multiple accounts).
	mux.HandleFunc("POST /api/proxyvpn/openvpn/profiles", s.postOpenVPNProfile)
	mux.HandleFunc("DELETE /api/proxyvpn/openvpn/profiles/{profileId}", s.deleteOpenVPNProfile)
	mux.HandleFunc("PUT /api/proxyvpn/openvpn/profiles/{profileId}/accounts", s.putOpenVPNAccount)
	mux.HandleFunc("DELETE /api/proxyvpn/openvpn/profiles/{profileId}/accounts/{accountId}", s.deleteOpenVPNAccount)
	mux.HandleFunc("POST /api/proxyvpn/openvpn/profiles/{profileId}/accounts/{accountId}/start", s.postOpenVPNStart)
	mux.HandleFunc("POST /api/proxyvpn/openvpn/stop", s.postOpenVPNStop)
}

var proxyVPNStores sync.Map // map[*db.DB]*proxyvpn.Store; avoids changing shared Server

func (s *Server) proxyVPNStore() (*proxyvpn.Store, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, errors.New("PostgreSQL settings 不可用")
	}
	if existing, ok := proxyVPNStores.Load(s.m.pg); ok {
		return existing.(*proxyvpn.Store), nil
	}
	store := proxyvpn.NewStore(s.m.pg)
	actual, _ := proxyVPNStores.LoadOrStore(s.m.pg, store)
	return actual.(*proxyvpn.Store), nil
}

type proxyVPNInput struct {
	Mode          string  `json:"mode"`
	Protocol      string  `json:"protocol"`
	Host          string  `json:"host"`
	Port          int     `json:"port"`
	Username      string  `json:"username"`
	Password      *string `json:"password"`
	ClearPassword bool    `json:"clear_password"`
}

type proxyVPNConfigView struct {
	Mode        string `json:"mode"`
	Protocol    string `json:"protocol"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	HasPassword bool   `json:"has_password"`
}

type proxyVPNSubscriptionView struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	URL         string `json:"url"`
	NodeCount   int    `json:"node_count"`
	Enabled     bool   `json:"enabled"`
	RefreshSec  int    `json:"refresh_sec,omitempty"`
	LastFetchAt int64  `json:"last_fetch_at,omitempty"`
	LastError   string `json:"last_error,omitempty"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
}

type proxyVPVNodeView struct {
	ID             string                    `json:"id"`
	SubscriptionID string                    `json:"subscription_id"`
	Name           string                    `json:"name"`
	Protocol       string                    `json:"protocol"`
	Host           string                    `json:"host"`
	Port           int                       `json:"port"`
	Username       string                    `json:"username,omitempty"`
	HasPassword    bool                      `json:"has_password"`
	Enabled        bool                      `json:"enabled"`
	Active         bool                      `json:"active"`
	Probe          *proxyvpn.NodeProbeResult `json:"probe,omitempty"`
}

type proxyVPNPayload struct {
	Config        proxyVPNConfigView                  `json:"config"`
	Subscriptions []proxyVPNSubscriptionView          `json:"subscriptions"`
	Nodes         []proxyVPVNodeView                  `json:"nodes"`
	SelectedNode  string                              `json:"selected_node_id,omitempty"`
	Capabilities  proxyVPNCapabilities                `json:"capabilities"`
	Subscription  string                              `json:"subscription_id,omitempty"`
	Message       string                              `json:"message,omitempty"`
	Rotation      proxyvpn.RotationStatus             `json:"rotation"`
	Probe         proxyvpn.ProbeStatus                `json:"probe"`
	Switches      []proxyvpn.SwitchEvent              `json:"switches"`
	Probes        map[string]proxyvpn.NodeProbeResult `json:"probes"`
	OpenVPN       openVPNStatusView                   `json:"openvpn"`
}

type proxyVPNCapabilities struct {
	Protocols         []string `json:"protocols"`
	Subscription      bool     `json:"subscription"`
	NodeSelection     bool     `json:"node_selection"`
	SupportedVPNTypes []string `json:"supported_vpn_types"`
	Note              string   `json:"note"`
}

func (s *Server) proxyVPNPayload() (proxyVPNPayload, error) {
	rotator, _, err := s.proxyVPNRotator()
	if err != nil {
		return proxyVPNPayload{}, err
	}
	status, probe, switches, state, err := rotator.Status()
	if err != nil {
		return proxyVPNPayload{}, err
	}
	// While the rotation entry owns settings.global_proxy (the local listener),
	// the editable form shows the pre-entry egress that will be restored when the
	// entry is switched off again.
	displayProxy := s.m.GlobalProxy()
	if state.Rotation.EntryActive {
		displayProxy = state.Rotation.PreviousGlobalProxy
	}
	if state.OpenVPN != nil && state.OpenVPN.ActiveProfileID != "" {
		displayProxy = state.OpenVPN.PreviousGlobalProxy
	}
	current, err := proxyvpn.ParseEndpoint(displayProxy)
	if err != nil {
		return proxyVPNPayload{}, fmt.Errorf("已保存的全局代理无效: %w", err)
	}
	displayURL := ""
	if displayProxy != "" {
		displayURL, _ = current.URL()
	}
	config := proxyVPNConfigView{Mode: "direct", Protocol: "http", Port: 8080}
	if displayProxy != "" {
		config = proxyVPNConfigView{Mode: "proxy", Protocol: current.Protocol, Host: current.Address, Port: current.Port, Username: current.Username, HasPassword: current.Password != ""}
	}
	payload := proxyVPNPayload{
		Config:        config,
		Subscriptions: make([]proxyVPNSubscriptionView, 0, len(state.Subscriptions)),
		Nodes:         make([]proxyVPVNodeView, 0, len(state.Nodes)),
		Rotation:      status,
		Probe:         probe,
		Switches:      switches,
		Probes:        state.Probes,
		OpenVPN:       openVPNViewFor(s, state),
		Capabilities: proxyVPNCapabilities{
			Protocols:         []string{"direct", "http", "https", "socks4", "socks5", "vless", "vmess", "trojan", "shadowsocks", "hysteria2"},
			Subscription:      true,
			NodeSelection:     true,
			SupportedVPNTypes: []string{"openvpn", "vless", "vmess", "trojan", "shadowsocks", "hysteria2"},
			Note:              "支持进程内 OpenVPN 专线（.ovpn 上传、账号密码、回环 SOCKS5），VLESS（TCP/WS，TLS/REALITY，xtls-rprx-vision）、VMess（TCP/WS，alterId=0）、Trojan（TCP/WS，TLS）、Shadowsocks（AEAD/传统/2022）、Hysteria2（QUIC，salamander 混淆/端口跳跃），以及 HTTP/HTTPS/SOCKS4/SOCKS5 明文代理；SSR、Hysteria v1、TUIC、WireGuard 等仍不支持。",
		},
	}
	if payload.Switches == nil {
		payload.Switches = []proxyvpn.SwitchEvent{}
	}
	if payload.Probes == nil {
		payload.Probes = map[string]proxyvpn.NodeProbeResult{}
	}
	if payload.Probe.Results == nil {
		payload.Probe.Results = []proxyvpn.NodeProbeResult{}
	}
	selected := ""
	for _, node := range state.Nodes {
		nodeURL, urlErr := node.Endpoint.URL()
		active := false
		if status.Running {
			// The local listener is always running; its current node is the
			// active node regardless of whether either traffic switch is on.
			active = node.ID == status.CurrentNodeID
		} else {
			active = urlErr == nil && displayURL != "" && nodeURL == displayURL && node.ID == state.SelectedNodeID
		}
		if active {
			selected = node.ID
		}
		view := proxyVPVNodeView{
			ID: node.ID, SubscriptionID: node.SubscriptionID, Name: node.Name,
			Protocol: node.Endpoint.Protocol, Host: node.Endpoint.Address, Port: node.Endpoint.Port,
			Username: node.Endpoint.Username, HasPassword: node.Endpoint.HasCredential(),
			Enabled: node.Enabled, Active: active,
		}
		if result, ok := state.Probes[node.ID]; ok {
			copyResult := result
			view.Probe = &copyResult
		}
		payload.Nodes = append(payload.Nodes, view)
	}
	payload.SelectedNode = selected
	for _, subscription := range state.Subscriptions {
		count := 0
		for _, node := range state.Nodes {
			if node.SubscriptionID == subscription.ID {
				count++
			}
		}
		payload.Subscriptions = append(payload.Subscriptions, proxyVPNSubscriptionView{
			ID: subscription.ID, Name: subscription.Name, URL: redactSubscriptionURL(subscription.URL), NodeCount: count,
			Enabled: subscription.Enabled, RefreshSec: subscription.RefreshSec,
			LastFetchAt: subscription.LastFetchAt, LastError: subscription.LastError,
			CreatedAt: subscription.CreatedAt, UpdatedAt: subscription.UpdatedAt,
		})
	}
	return payload, nil
}

// proxyVPNUserProxy returns the egress the user configured, independent of
// whether the local rotation listener currently owns settings.global_proxy.
func (s *Server) proxyVPNUserProxy() string {
	if s == nil || s.m == nil {
		return ""
	}
	if s.m.pg != nil {
		if store, err := s.proxyVPNStore(); err == nil {
			if state, err := store.Snapshot(); err == nil {
				if state.OpenVPN != nil && state.OpenVPN.ActiveProfileID != "" {
					return state.OpenVPN.PreviousGlobalProxy
				}
				if state.Rotation.EntryActive {
					return state.Rotation.PreviousGlobalProxy
				}
			}
		}
	}
	return s.m.GlobalProxy()
}

func redactSubscriptionURL(raw string) string {
	if !strings.HasPrefix(strings.ToLower(raw), "http://") && !strings.HasPrefix(strings.ToLower(raw), "https://") {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "（地址已隐藏）"
	}
	u.User = nil
	return u.String()
}

func (s *Server) getProxyVPN(w http.ResponseWriter, _ *http.Request) {
	payload, err := s.proxyVPNPayload()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

func decodeProxyVPNInput(w http.ResponseWriter, r *http.Request) (proxyVPNInput, error) {
	var input proxyVPNInput
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	if err := decoder.Decode(&input); err != nil {
		return input, err
	}
	input.Mode = strings.ToLower(strings.TrimSpace(input.Mode))
	input.Protocol = strings.ToLower(strings.TrimSpace(input.Protocol))
	input.Host = strings.TrimSpace(input.Host)
	input.Username = strings.TrimSpace(input.Username)
	return input, nil
}

func (s *Server) proxyVPNInputURL(input proxyVPNInput) (string, error) {
	if input.Mode == "direct" {
		return "", nil
	}
	if input.Mode != "proxy" && input.Mode != "http" && input.Mode != "https" && input.Mode != "socks5" {
		return "", errors.New("mode 必须是 direct 或 proxy")
	}
	if input.Mode != "proxy" {
		input.Protocol = input.Mode
	}
	password := ""
	if input.Password != nil {
		password = *input.Password
	}
	endpoint := proxyvpn.Endpoint{Protocol: input.Protocol, Address: input.Host, Port: input.Port, Username: input.Username, Password: password}
	// A blank omitted password retains the saved credential only when the rest of
	// the endpoint is unchanged. Explicit clear_password always removes it.
	if input.Password == nil && !input.ClearPassword {
		current, err := proxyvpn.ParseEndpoint(s.proxyVPNUserProxy())
		if err == nil && current.Protocol == endpoint.Protocol && current.Address == endpoint.Address && current.Port == endpoint.Port && current.Username == endpoint.Username {
			endpoint.Password = current.Password
		}
	}
	raw, err := endpoint.URL()
	if err != nil {
		return "", err
	}
	if _, err := traffic.ValidateProxyURL(raw); err != nil {
		return "", err
	}
	return raw, nil
}

func (s *Server) putProxyVPN(w http.ResponseWriter, r *http.Request) {
	input, err := decodeProxyVPNInput(w, r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// A manual save of the global egress replaces an active OpenVPN line or
	// automatic rotation entry. Restore the previous egress first so the new
	// value is applied on top of the same state the form displayed.
	if err := s.stopOpenVPN(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.disableProxyVPNEntry(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	raw, err := s.proxyVPNInputURL(input)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.applyProxyVPN(raw, ""); err != nil {
		writeErr(w, proxyVPNErrorStatus(err), err.Error())
		return
	}
	payload, err := s.proxyVPNPayload()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if raw == "" {
		payload.Message = "已切换为直连"
	} else {
		payload.Message = "代理已保存并应用到 Worker、Chat、Enrich 与流量上游"
	}
	writeJSON(w, http.StatusOK, payload)
}

// applyProxyVPN uses Manager.SetGlobalProxy, which persists settings.global_proxy,
// hot-swaps traffic.SetUpstreamProxy and synchronizes browser MCP. Rebuilding the
// runtime agents updates capture-off Worker/Chat/WebFetch environments; Enrich's
// existing proxy resolver reads Manager.ProxyAddr on every request.
func (s *Server) applyProxyVPN(raw, selectedNodeID string) error {
	if err := s.m.SetGlobalProxy(raw); err != nil {
		return err
	}
	store, err := s.proxyVPNStore()
	if err != nil {
		return err
	}
	if _, err := store.SetSelected(selectedNodeID); err != nil {
		return err
	}
	s.invalidateSystemStatus()
	s.invalidateProfileAgents()
	s.cfgMu.Lock()
	cfg, on := s.llmCfg, s.llmOn
	s.cfgMu.Unlock()
	if on {
		if err := s.applyLLM(cfg); err != nil {
			return fmt.Errorf("代理已持久化并更新流量上游，但重建 Agent 失败: %w", err)
		}
	}
	return nil
}

func proxyVPNErrorStatus(err error) int {
	if err == nil {
		return http.StatusOK
	}
	text := err.Error()
	if strings.Contains(text, "代理") && !strings.Contains(text, "重建 Agent") && !strings.Contains(text, "settings") {
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

func (s *Server) testProxyVPN(w http.ResponseWriter, r *http.Request) {
	input, err := decodeProxyVPNInput(w, r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	raw, err := s.proxyVPNInputURL(input)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), proxyVPNTestTimeout)
	defer cancel()
	result := systemstatus.Probe(ctx, raw)
	writeJSON(w, http.StatusOK, result)
}

type proxyVPNSubscriptionInput struct {
	Name       string `json:"name"`
	URL        string `json:"url"`
	Content    string `json:"content"`
	RefreshSec int    `json:"refresh_sec"`
}

func (s *Server) createProxyVPNSubscription(w http.ResponseWriter, r *http.Request) {
	var input proxyVPNSubscriptionInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, proxyVPNBodyLimit)).Decode(&input); err != nil {
		writeErr(w, http.StatusBadRequest, "订阅请求无效或内容超过 4 MiB: "+err.Error())
		return
	}
	store, err := s.proxyVPNStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	subscription, _, err := store.CreateSubscriptionEx(input.Name, input.URL, input.Content, input.RefreshSec)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	message := "订阅已保存"
	if input.Content != "" {
		result := proxyvpn.Parse(input.Content)
		fetchError := parseProxyVPNError(result)
		_, err = store.ReplaceNodes(subscription.ID, result.Nodes, fetchError)
		if fetchError == "" {
			message = fmt.Sprintf("已导入 %d 个可用代理节点", len(result.Nodes))
			if result.Unsupported > 0 {
				message += fmt.Sprintf("，忽略 %d 个不支持的节点", result.Unsupported)
			}
		}
	} else {
		result, _, fetchErr := s.fetchProxyVPNSubscription(r.Context(), subscription.URL)
		if fetchErr == nil {
			if parseError := parseProxyVPNError(result); parseError != "" {
				fetchErr = errors.New(parseError)
			}
		}
		errorText := ""
		if fetchErr != nil {
			errorText = fetchErr.Error()
		}
		_, err = store.ReplaceNodes(subscription.ID, result.Nodes, errorText)
		if fetchErr == nil {
			message = fmt.Sprintf("订阅已更新，导入 %d 个节点", len(result.Nodes))
		} else {
			message = "订阅已保存，但本次更新失败：" + errorText
		}
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.syncProxyVPNRotationAfterChange()
	payload, err := s.proxyVPNPayload()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	payload.Subscription = subscription.ID
	payload.Message = message
	writeJSON(w, http.StatusOK, payload)
}

func parseProxyVPNError(result proxyvpn.ParseResult) string {
	if len(result.Nodes) > 0 {
		return ""
	}
	if result.Unsupported > 0 {
		return "内容仅包含不支持的节点协议；当前支持 VLESS、VMess、Trojan、Shadowsocks、Hysteria2、HTTP、HTTPS、SOCKS5、SOCKS4"
	}
	return "没有识别到可用代理节点（支持 VLESS/VMess/Trojan/SS/Hysteria2 链接、JSON 列表、Base64/逐行代理 URL、host:port）"
}

func (s *Server) refreshProxyVPNSubscription(w http.ResponseWriter, r *http.Request) {
	store, err := s.proxyVPNStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	id := r.PathValue("id")
	subscription, found, err := store.Subscription(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "订阅不存在")
		return
	}
	var result proxyvpn.ParseResult
	var fetchErr error
	if strings.HasPrefix(subscription.URL, "paste://") {
		var input struct {
			Content *string `json:"content"`
		}
		if r.Body != nil {
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, proxyVPNBodyLimit)).Decode(&input); err != nil && err != io.EOF {
				writeErr(w, http.StatusBadRequest, "粘贴内容无效或超过 4 MiB")
				return
			}
		}
		if input.Content != nil {
			if _, err := store.UpdateSubscriptionContent(id, *input.Content); err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			subscription.Content = *input.Content
		}
		result = proxyvpn.Parse(subscription.Content)
		if parseError := parseProxyVPNError(result); parseError != "" {
			fetchErr = errors.New(parseError)
		}
	} else {
		result, _, fetchErr = s.fetchProxyVPNSubscription(r.Context(), subscription.URL)
		if fetchErr == nil {
			if parseError := parseProxyVPNError(result); parseError != "" {
				fetchErr = errors.New(parseError)
			}
		}
	}
	errorText := ""
	if fetchErr != nil {
		errorText = fetchErr.Error()
	}
	if _, err := store.ReplaceNodes(id, result.Nodes, errorText); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.syncProxyVPNRotationAfterChange()
	payload, err := s.proxyVPNPayload()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if fetchErr != nil {
		payload.Message = "更新失败，已保留旧节点：" + errorText
	} else {
		payload.Message = fmt.Sprintf("已更新 %d 个节点", len(result.Nodes))
		if result.Unsupported > 0 {
			payload.Message += fmt.Sprintf("，忽略 %d 个不支持的节点", result.Unsupported)
		}
		if result.Truncated {
			payload.Message += fmt.Sprintf("，仅保留前 %d 个", proxyvpn.MaxNodesPerSubscription)
		}
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) fetchProxyVPNSubscription(parent context.Context, rawURL string) (proxyvpn.ParseResult, string, error) {
	source := proxyvpn.NormalizeSourceURL(rawURL)
	u, err := url.Parse(source)
	if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
		return proxyvpn.ParseResult{}, "", errors.New("订阅地址必须是有效的 HTTP(S) URL")
	}
	transport := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: 8 * time.Second,
		DisableKeepAlives:   true,
		Proxy:               nil,
	}
	if rawProxy := s.m.GlobalProxy(); rawProxy != "" {
		endpoint, err := proxyvpn.ParseEndpoint(rawProxy)
		if err != nil {
			return proxyvpn.ParseResult{}, "", errors.New("当前全局代理无效")
		}
		canonical, _ := endpoint.URL()
		proxyURL, _ := url.Parse(canonical)
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	ctx, cancel := context.WithTimeout(parent, proxyVPNFetchTimeout)
	defer cancel()
	candidates := append([]string{source}, proxyvpn.SourceFallbacks(source)...)
	var content string
	var primaryErr error
	var fallbackErr error
	for index, candidate := range candidates {
		attemptCtx := ctx
		var attemptCancel context.CancelFunc
		if index == 0 && len(candidates) > 1 {
			// Leave part of the overall 15s budget for mirror attempts when the
			// direct GitHub raw endpoint is blackholed rather than reset.
			attemptCtx, attemptCancel = context.WithTimeout(ctx, 8*time.Second)
		}
		body, fetchErr := fetchProxyVPNBody(attemptCtx, transport, candidate)
		if attemptCancel != nil {
			attemptCancel()
		}
		if fetchErr == nil {
			content = string(body)
			break
		}
		if index == 0 {
			primaryErr = fetchErr
		} else {
			fallbackErr = fetchErr
		}
		if ctx.Err() != nil {
			break
		}
	}
	if content == "" {
		if primaryErr != nil && fallbackErr != nil {
			return proxyvpn.ParseResult{}, "", fmt.Errorf("订阅拉取失败（直连与备用线路均不可用）：%v；备用线路：%v", primaryErr, fallbackErr)
		}
		if fallbackErr != nil {
			return proxyvpn.ParseResult{}, "", fallbackErr
		}
		if primaryErr != nil {
			return proxyvpn.ParseResult{}, "", primaryErr
		}
		return proxyvpn.ParseResult{}, "", errors.New("订阅拉取失败")
	}
	return proxyvpn.Parse(content), content, nil
}

func fetchProxyVPNBody(ctx context.Context, transport *http.Transport, target string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "SISRC-Proxy-Subscription/1.0")
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("订阅服务返回 HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxProxyVPNResponseSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxProxyVPNResponseSize {
		return nil, errors.New("订阅内容超过 4 MiB")
	}
	if proxyvpn.LooksLikeHTML(string(body)) {
		return nil, errors.New("订阅地址返回了 HTML 网页；请使用原始文本/Raw 地址")
	}
	return body, nil
}

func (s *Server) deleteProxyVPNSubscription(w http.ResponseWriter, r *http.Request) {
	store, err := s.proxyVPNStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if _, err := store.DeleteSubscription(r.PathValue("id")); err != nil {
		status := http.StatusInternalServerError
		if strings.Contains(err.Error(), "不存在") {
			status = http.StatusNotFound
		} else if strings.Contains(err.Error(), "当前选中") {
			status = http.StatusConflict
		}
		writeErr(w, status, err.Error())
		return
	}
	s.syncProxyVPNRotationAfterChange()
	payload, err := s.proxyVPNPayload()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	payload.Message = "订阅及其节点已删除"
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) selectProxyVPVNode(w http.ResponseWriter, r *http.Request) {
	store, err := s.proxyVPNStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	node, found, err := store.Node(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "代理节点不存在")
		return
	}
	if err := node.Endpoint.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rotator, _, rotatorErr := s.proxyVPNRotator()
	if rotatorErr == nil && rotator.Running() {
		// The local listener is always running; node selection only changes the
		// listener's current upstream. The proxy switch alone decides whether
		// global traffic is routed to it.
		result := rotator.SelectNode(r.Context(), node.ID)
		if !result.OK {
			writeErr(w, http.StatusBadRequest, result.Error)
			return
		}
		s.invalidateSystemStatus()
		payload, err := s.proxyVPNPayload()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		payload.Message = "已切换当前节点"
		writeJSON(w, http.StatusOK, payload)
		return
	}
	if !node.Endpoint.IsPlainProxy() {
		writeErr(w, http.StatusBadRequest, "本地轮换监听未运行，无法使用隧道节点")
		return
	}
	raw, err := node.Endpoint.URL()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := traffic.ValidateProxyURL(raw); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.stopOpenVPN(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.applyProxyVPN(raw, node.ID); err != nil {
		writeErr(w, proxyVPNErrorStatus(err), err.Error())
		return
	}
	if rotatorErr == nil {
		if _, err := store.UpdateRotation(func(cfg *proxyvpn.RotationConfig) error {
			cfg.CurrentNodeID = node.ID
			cfg.LastError = ""
			return nil
		}); err == nil {
			_ = rotator.Reload()
		}
	}
	payload, err := s.proxyVPNPayload()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	payload.Message = "已选中节点并应用到现有全局出口链路"
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) testProxyVPVNode(w http.ResponseWriter, r *http.Request) {
	store, err := s.proxyVPNStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	node, found, err := store.Node(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "代理节点不存在")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), proxyVPNTestTimeout)
	defer cancel()
	probe := proxyvpn.ProbeNode(ctx, node, "")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": probe.OK, "ip": probe.ExitIP, "mode": "proxy",
		"latency_ms": probe.LatencyMS, "error": probe.Reason,
	})
}
