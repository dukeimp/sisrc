package proxyvpn

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// OpenVPNState holds all uploaded .ovpn profiles and their saved accounts.
// Profile contents and account passwords are AES-GCM wrapped by the server;
// API views never serialize either field.
type OpenVPNState struct {
	Profiles             []OpenVPNProfile `json:"profiles"`
	ActiveProfileID      string           `json:"active_profile_id,omitempty"`
	ActiveAccountID      string           `json:"active_account_id,omitempty"`
	ListenURL            string           `json:"listen_url,omitempty"`
	PreviousGlobalProxy  string           `json:"previous_global_proxy,omitempty"`
	PreviousSelectedNode string           `json:"previous_selected_node_id,omitempty"`
	LastError            string           `json:"last_error,omitempty"`
	UpdatedAt            int64            `json:"updated_at"`
}

type OpenVPNProfile struct {
	ID                    string           `json:"id"`
	Name                  string           `json:"name"`
	Remote                string           `json:"remote"`
	EncryptedProfile      string           `json:"encrypted_profile"`
	AllowNoServerIdentity bool             `json:"allow_no_server_identity,omitempty"`
	LegacyNoTLSAuth       bool             `json:"legacy_no_tls_auth,omitempty"`
	LegacyCBC             bool             `json:"legacy_cbc,omitempty"`
	Accounts              []OpenVPNAccount `json:"accounts"`
	CreatedAt             int64            `json:"created_at"`
	UpdatedAt             int64            `json:"updated_at"`
}

type OpenVPNAccount struct {
	ID                string `json:"id"`
	Username          string `json:"username"`
	EncryptedPassword string `json:"encrypted_password,omitempty"`
	CreatedAt         int64  `json:"created_at"`
	UpdatedAt         int64  `json:"updated_at"`
}

// legacyOpenVPNConfig is the previous single-profile persisted shape. It is
// only used to migrate existing installations to OpenVPNState on load.
type legacyOpenVPNConfig struct {
	Name                  string `json:"name"`
	Remote                string `json:"remote"`
	Username              string `json:"username,omitempty"`
	EncryptedProfile      string `json:"encrypted_profile"`
	EncryptedPassword     string `json:"encrypted_password,omitempty"`
	AllowNoServerIdentity bool   `json:"allow_no_server_identity,omitempty"`
	LegacyNoTLSAuth       bool   `json:"legacy_no_tls_auth,omitempty"`
	Active                bool   `json:"active,omitempty"`
	ListenURL             string `json:"listen_url,omitempty"`
	PreviousGlobalProxy   string `json:"previous_global_proxy,omitempty"`
	PreviousSelectedNode  string `json:"previous_selected_node_id,omitempty"`
	LastError             string `json:"last_error,omitempty"`
	UpdatedAt             int64  `json:"updated_at"`
}

// UnmarshalJSON accepts both the current multi-profile shape and the previous
// single-profile shape, converting the latter in place.
func (s *OpenVPNState) UnmarshalJSON(data []byte) error {
	type plain OpenVPNState
	var probe struct {
		Profiles json.RawMessage `json:"profiles"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return err
	}
	profilesJSON := strings.TrimSpace(string(probe.Profiles))
	if len(probe.Profiles) == 0 || profilesJSON == "[]" || profilesJSON == "null" {
		var legacy legacyOpenVPNConfig
		if err := json.Unmarshal(data, &legacy); err == nil && legacy.EncryptedProfile != "" {
			now := legacy.UpdatedAt
			if now == 0 {
				now = time.Now().Unix()
			}
			accountID := "legacy-account"
			profileID := "legacy-openvpn"
			s.Profiles = []OpenVPNProfile{{
				ID: profileID, Name: legacy.Name, Remote: legacy.Remote,
				EncryptedProfile:      legacy.EncryptedProfile,
				AllowNoServerIdentity: legacy.AllowNoServerIdentity,
				LegacyNoTLSAuth:       legacy.LegacyNoTLSAuth,
				Accounts: []OpenVPNAccount{{
					ID: accountID, Username: legacy.Username,
					EncryptedPassword: legacy.EncryptedPassword,
					CreatedAt:         now, UpdatedAt: now,
				}},
				CreatedAt: now, UpdatedAt: now,
			}}
			if legacy.Active {
				s.ActiveProfileID = profileID
				s.ActiveAccountID = accountID
			}
			s.ListenURL = legacy.ListenURL
			s.PreviousGlobalProxy = legacy.PreviousGlobalProxy
			s.PreviousSelectedNode = legacy.PreviousSelectedNode
			s.LastError = legacy.LastError
			s.UpdatedAt = now
			return nil
		}
	}
	if err := json.Unmarshal(data, (*plain)(s)); err != nil {
		return err
	}
	if s.Profiles == nil {
		s.Profiles = []OpenVPNProfile{}
	}
	for i := range s.Profiles {
		if s.Profiles[i].Accounts == nil {
			s.Profiles[i].Accounts = []OpenVPNAccount{}
		}
	}
	return nil
}

// normalize ensures slices are non-nil after load/save.
func (s *OpenVPNState) normalize() {
	if s.Profiles == nil {
		s.Profiles = []OpenVPNProfile{}
	}
	for i := range s.Profiles {
		if s.Profiles[i].Accounts == nil {
			s.Profiles[i].Accounts = []OpenVPNAccount{}
		}
	}
}

func (s *OpenVPNState) Profile(id string) (int, *OpenVPNProfile) {
	for i := range s.Profiles {
		if s.Profiles[i].ID == id {
			return i, &s.Profiles[i]
		}
	}
	return -1, nil
}

func (p *OpenVPNProfile) Account(id string) (int, *OpenVPNAccount) {
	for i := range p.Accounts {
		if p.Accounts[i].ID == id {
			return i, &p.Accounts[i]
		}
	}
	return -1, nil
}

func (s *Store) UpdateOpenVPN(action func(*OpenVPNState) error) (OpenVPNState, error) {
	state, err := s.update(func(state *State) error {
		if state.OpenVPN == nil {
			state.OpenVPN = &OpenVPNState{Profiles: []OpenVPNProfile{}}
		}
		state.OpenVPN.normalize()
		if err := action(state.OpenVPN); err != nil {
			return err
		}
		state.OpenVPN.UpdatedAt = time.Now().Unix()
		return nil
	})
	if state.OpenVPN == nil {
		return OpenVPNState{}, err
	}
	return *state.OpenVPN, err
}

// SaveOpenVPNProfile inserts or replaces one profile.
func (s *Store) SaveOpenVPNProfile(profile OpenVPNProfile) error {
	if profile.ID == "" {
		profile.ID = newID()
	}
	now := time.Now().Unix()
	if profile.CreatedAt == 0 {
		profile.CreatedAt = now
	}
	profile.UpdatedAt = now
	profile.normalizeAccounts()
	_, err := s.UpdateOpenVPN(func(current *OpenVPNState) error {
		if index, existing := current.Profile(profile.ID); existing != nil {
			// Preserve account list when replacing profile metadata/content.
			profile.Accounts = existing.Accounts
			profile.CreatedAt = existing.CreatedAt
			current.Profiles[index] = profile
			return nil
		}
		current.Profiles = append(current.Profiles, profile)
		return nil
	})
	return err
}

func (p *OpenVPNProfile) normalizeAccounts() {
	if p.Accounts == nil {
		p.Accounts = []OpenVPNAccount{}
	}
}

// DeleteOpenVPNProfile removes a profile and all its accounts.
func (s *Store) DeleteOpenVPNProfile(id string) error {
	_, err := s.UpdateOpenVPN(func(current *OpenVPNState) error {
		index, existing := current.Profile(id)
		if existing == nil {
			return errors.New("OpenVPN 专线配置不存在")
		}
		current.Profiles = append(current.Profiles[:index], current.Profiles[index+1:]...)
		if current.ActiveProfileID == id {
			current.ActiveProfileID = ""
			current.ActiveAccountID = ""
		}
		return nil
	})
	return err
}

// SaveOpenVPNAccount inserts or updates one account inside a profile.
func (s *Store) SaveOpenVPNAccount(profileID string, account OpenVPNAccount) error {
	if account.ID == "" {
		account.ID = newID()
	}
	now := time.Now().Unix()
	if account.CreatedAt == 0 {
		account.CreatedAt = now
	}
	account.UpdatedAt = now
	_, err := s.UpdateOpenVPN(func(current *OpenVPNState) error {
		_, profile := current.Profile(profileID)
		if profile == nil {
			return errors.New("OpenVPN 专线配置不存在")
		}
		if index, existing := profile.Account(account.ID); existing != nil {
			account.CreatedAt = existing.CreatedAt
			profile.Accounts[index] = account
			profile.UpdatedAt = now
			return nil
		}
		profile.Accounts = append(profile.Accounts, account)
		profile.UpdatedAt = now
		return nil
	})
	return err
}

// DeleteOpenVPNAccount removes one account; other accounts stay intact.
func (s *Store) DeleteOpenVPNAccount(profileID, accountID string) error {
	_, err := s.UpdateOpenVPN(func(current *OpenVPNState) error {
		_, profile := current.Profile(profileID)
		if profile == nil {
			return errors.New("OpenVPN 专线配置不存在")
		}
		index, existing := profile.Account(accountID)
		if existing == nil {
			return errors.New("OpenVPN 账号不存在")
		}
		profile.Accounts = append(profile.Accounts[:index], profile.Accounts[index+1:]...)
		profile.UpdatedAt = time.Now().Unix()
		if current.ActiveAccountID == accountID {
			current.ActiveAccountID = ""
			current.ActiveProfileID = ""
		}
		return nil
	})
	return err
}
