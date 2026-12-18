package proxyvpn

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const SettingsKey = "proxyvpn_state_v1"

// Subscription auto-refresh bounds. 0 disables the timer; a positive value is
// the interval in seconds between automatic link refreshes.
const (
	MinRefreshSec = 300
	MaxRefreshSec = 7 * 86400
)

// SettingsStore is implemented by *db.DB. Keeping this narrow interface makes
// parser/state tests independent of a running PostgreSQL instance.
type SettingsStore interface {
	GetSetting(key string) (value string, ok bool, err error)
	SetSetting(key, value string) error
}

type Subscription struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	URL         string `json:"url"`
	Content     string `json:"content,omitempty"`
	Enabled     bool   `json:"enabled"`
	RefreshSec  int    `json:"refresh_sec,omitempty"`
	LastFetchAt int64  `json:"last_fetch_at,omitempty"`
	LastError   string `json:"last_error,omitempty"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
}

// UnmarshalJSON keeps subscriptions created before the enabled flag was added
// enabled by default. An explicit false is preserved.
func (s *Subscription) UnmarshalJSON(data []byte) error {
	type plain Subscription
	s.Enabled = true
	return json.Unmarshal(data, (*plain)(s))
}

type Node struct {
	ID             string   `json:"id"`
	SubscriptionID string   `json:"subscription_id"`
	Name           string   `json:"name"`
	Endpoint       Endpoint `json:"endpoint"`
	Enabled        bool     `json:"enabled"`
	CreatedAt      int64    `json:"created_at"`
}

func (n *Node) UnmarshalJSON(data []byte) error {
	type plain Node
	n.Enabled = true
	return json.Unmarshal(data, (*plain)(n))
}

type State struct {
	Version        int                        `json:"version"`
	SelectedNodeID string                     `json:"selected_node_id,omitempty"`
	Subscriptions  []Subscription             `json:"subscriptions"`
	Nodes          []Node                     `json:"nodes"`
	Rotation       RotationConfig             `json:"rotation"`
	Probes         map[string]NodeProbeResult `json:"probes"`
	Probe          ProbeStatus                `json:"probe"`
	Switches       []SwitchEvent              `json:"switches"`
	OpenVPN        *OpenVPNState              `json:"openvpn,omitempty"`
}

type Store struct {
	settings SettingsStore
	mu       sync.Mutex
}

func NewStore(settings SettingsStore) *Store { return &Store{settings: settings} }

func emptyState() State {
	return State{
		Version: 1, Subscriptions: []Subscription{}, Nodes: []Node{},
		Rotation: DefaultRotationConfig(), Probes: map[string]NodeProbeResult{},
		Probe: ProbeStatus{Results: []NodeProbeResult{}}, Switches: []SwitchEvent{},
	}
}

func (s *Store) Snapshot() (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

func (s *Store) load() (State, error) {
	if s == nil || s.settings == nil {
		return State{}, errors.New("PostgreSQL settings 不可用")
	}
	raw, ok, err := s.settings.GetSetting(SettingsKey)
	if err != nil {
		return State{}, err
	}
	if !ok || strings.TrimSpace(raw) == "" {
		return emptyState(), nil
	}
	state := emptyState()
	if err := json.Unmarshal([]byte(raw), &state); err != nil {
		return State{}, fmt.Errorf("解析 %s: %w", SettingsKey, err)
	}
	if state.Subscriptions == nil {
		state.Subscriptions = []Subscription{}
	}
	if state.Nodes == nil {
		state.Nodes = []Node{}
	}
	state.Rotation = normalizeRotationConfig(state.Rotation)
	if state.Probes == nil {
		state.Probes = map[string]NodeProbeResult{}
	}
	if state.Probe.Results == nil {
		state.Probe.Results = []NodeProbeResult{}
	}
	// A process cannot resume its old in-flight probe goroutines after restart.
	state.Probe.Running = false
	if state.Switches == nil {
		state.Switches = []SwitchEvent{}
	}
	if state.OpenVPN != nil {
		state.OpenVPN.normalize()
	}
	state.Version = 1
	return state, nil
}

func (s *Store) save(state *State) error {
	state.Version = 1
	if state.Subscriptions == nil {
		state.Subscriptions = []Subscription{}
	}
	if state.Nodes == nil {
		state.Nodes = []Node{}
	}
	if state.Probes == nil {
		state.Probes = map[string]NodeProbeResult{}
	}
	if state.Probe.Results == nil {
		state.Probe.Results = []NodeProbeResult{}
	}
	if state.Switches == nil {
		state.Switches = []SwitchEvent{}
	}
	if state.OpenVPN != nil {
		state.OpenVPN.normalize()
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return s.settings.SetSetting(SettingsKey, string(raw))
}

func (s *Store) update(action func(*State) error) (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.load()
	if err != nil {
		return State{}, err
	}
	if err := action(&state); err != nil {
		return State{}, err
	}
	if err := s.save(&state); err != nil {
		return State{}, err
	}
	return state, nil
}

func (s *Store) CreateSubscription(name, rawURL, content string) (Subscription, State, error) {
	return s.CreateSubscriptionEx(name, rawURL, content, 0)
}

// CreateSubscriptionEx adds a subscription with an optional automatic refresh
// interval. Only link subscriptions can be refreshed; a pasted (paste://manual)
// subscription always carries refresh_sec=0.
func (s *Store) CreateSubscriptionEx(name, rawURL, content string, refreshSec int) (Subscription, State, error) {
	name = strings.TrimSpace(name)
	rawURL = strings.TrimSpace(rawURL)
	if content != "" {
		rawURL = "paste://manual"
	}
	if rawURL == "" {
		return Subscription{}, State{}, errors.New("订阅地址或粘贴内容不能为空")
	}
	if rawURL != "paste://manual" && !strings.HasPrefix(strings.ToLower(rawURL), "http://") && !strings.HasPrefix(strings.ToLower(rawURL), "https://") {
		return Subscription{}, State{}, errors.New("订阅地址必须是 http:// 或 https:// 链接")
	}
	if rawURL == "paste://manual" {
		refreshSec = 0
	}
	if refreshSec != 0 && (refreshSec < MinRefreshSec || refreshSec > MaxRefreshSec) {
		return Subscription{}, State{}, fmt.Errorf("定时更新间隔必须在 %d 到 %d 秒之间（0 表示关闭）", MinRefreshSec, MaxRefreshSec)
	}
	if name == "" {
		name = rawURL
		if len(name) > 80 {
			name = name[:80]
		}
	}
	now := time.Now().Unix()
	subscription := Subscription{ID: newID(), Name: name, URL: rawURL, Content: content, Enabled: true, RefreshSec: refreshSec, CreatedAt: now, UpdatedAt: now}
	state, err := s.update(func(state *State) error {
		state.Subscriptions = append(state.Subscriptions, subscription)
		return nil
	})
	return subscription, state, err
}

// UpdateSubscription edits a subscription's display fields. URL edits keep the
// existing node list until the next refresh; pasted subscriptions keep their
// paste://manual source and cannot be converted into link subscriptions.
type SubscriptionUpdate struct {
	Name       *string
	URL        *string
	RefreshSec *int
}

func (s *Store) UpdateSubscription(id string, update SubscriptionUpdate) (State, error) {
	return s.update(func(state *State) error {
		for i := range state.Subscriptions {
			subscription := &state.Subscriptions[i]
			if subscription.ID != id {
				continue
			}
			if update.Name != nil {
				name := strings.TrimSpace(*update.Name)
				if name == "" {
					name = subscription.URL
				}
				if len(name) > 80 {
					name = name[:80]
				}
				subscription.Name = name
			}
			if update.URL != nil {
				rawURL := strings.TrimSpace(*update.URL)
				if rawURL != "" {
					if !strings.HasPrefix(strings.ToLower(rawURL), "http://") && !strings.HasPrefix(strings.ToLower(rawURL), "https://") {
						return errors.New("订阅地址必须是 http:// 或 https:// 链接")
					}
					if subscription.URL == "paste://manual" {
						return errors.New("粘贴型订阅不能改为链接订阅，请重新添加链接订阅")
					}
					subscription.URL = rawURL
				}
			}
			if update.RefreshSec != nil {
				value := *update.RefreshSec
				if subscription.URL == "paste://manual" {
					if value != 0 {
						return errors.New("粘贴型订阅没有可拉取的源，不能开启定时更新")
					}
				} else if value != 0 && (value < MinRefreshSec || value > MaxRefreshSec) {
					return fmt.Errorf("定时更新间隔必须在 %d 到 %d 秒之间（0 表示关闭）", MinRefreshSec, MaxRefreshSec)
				}
				subscription.RefreshSec = value
			}
			subscription.UpdatedAt = time.Now().Unix()
			return nil
		}
		return errors.New("订阅不存在")
	})
}

func (s *Store) Subscription(id string) (Subscription, bool, error) {
	state, err := s.Snapshot()
	if err != nil {
		return Subscription{}, false, err
	}
	for _, subscription := range state.Subscriptions {
		if subscription.ID == id {
			return subscription, true, nil
		}
	}
	return Subscription{}, false, nil
}

func (s *Store) Node(id string) (Node, bool, error) {
	state, err := s.Snapshot()
	if err != nil {
		return Node{}, false, err
	}
	for _, node := range state.Nodes {
		if node.ID == id {
			return node, true, nil
		}
	}
	return Node{}, false, nil
}

// ReplaceNodes atomically replaces one subscription's node list in the settings
// JSON. Selection follows an unchanged endpoint across a refresh; if it vanished,
// selection is cleared without silently changing the active global proxy.
func (s *Store) ReplaceNodes(subscriptionID string, parsed []ParsedNode, fetchError string) (State, error) {
	return s.update(func(state *State) error {
		found := false
		for i := range state.Subscriptions {
			if state.Subscriptions[i].ID != subscriptionID {
				continue
			}
			found = true
			now := time.Now().Unix()
			state.Subscriptions[i].LastFetchAt = now
			state.Subscriptions[i].LastError = strings.TrimSpace(fetchError)
			state.Subscriptions[i].UpdatedAt = now
			break
		}
		if !found {
			return errors.New("订阅不存在")
		}
		if fetchError != "" {
			return nil
		}
		oldSelected := state.SelectedNodeID
		oldNodes := make([]Node, 0)
		kept := state.Nodes[:0]
		for _, node := range state.Nodes {
			if node.SubscriptionID == subscriptionID {
				oldNodes = append(oldNodes, node)
			} else {
				kept = append(kept, node)
			}
		}
		selectedInSub := false
		for _, old := range oldNodes {
			if old.ID == oldSelected {
				selectedInSub = true
				break
			}
		}
		matchedSelected := false
		state.Nodes = kept
		now := time.Now().Unix()
		for _, item := range parsed {
			node := Node{ID: newID(), SubscriptionID: subscriptionID, Name: item.Name, Endpoint: item.Endpoint, Enabled: true, CreatedAt: now}
			for _, old := range oldNodes {
				if parsedNodeKey(old) == nodeKey(item) {
					node.ID = old.ID
					node.CreatedAt = old.CreatedAt
					node.Enabled = old.Enabled
					if old.ID == oldSelected {
						matchedSelected = true
						if state.SelectedNodeID == oldSelected {
							state.SelectedNodeID = node.ID
						}
						if state.Rotation.CurrentNodeID == oldSelected {
							state.Rotation.CurrentNodeID = node.ID
						}
					}
					break
				}
			}
			state.Nodes = append(state.Nodes, node)
		}
		// A refresh only rewrites the nodes of THIS subscription. Selection on a
		// node from another subscription survives untouched; inside this one a
		// vanished selected endpoint clears selection without redirecting traffic.
		if selectedInSub && !matchedSelected {
			if state.SelectedNodeID == oldSelected {
				state.SelectedNodeID = ""
			}
			if state.Rotation.CurrentNodeID == oldSelected {
				state.Rotation.CurrentNodeID = ""
			}
		}
		if len(state.Probes) > 0 {
			alive := make(map[string]bool, len(state.Nodes))
			for _, node := range state.Nodes {
				alive[node.ID] = true
			}
			for id := range state.Probes {
				if !alive[id] {
					delete(state.Probes, id)
				}
			}
		}
		return nil
	})
}

// SetNodeEnabled toggles one node's participation in rotation without deleting
// it. The caller re-syncs the running rotator when the current node is disabled.
func (s *Store) SetNodeEnabled(id string, enabled bool) error {
	_, err := s.update(func(state *State) error {
		for i := range state.Nodes {
			if state.Nodes[i].ID == id {
				state.Nodes[i].Enabled = enabled
				return nil
			}
		}
		return errors.New("代理节点不存在")
	})
	return err
}

// DeleteNodes removes the given nodes, their last probe results, and any
// selection pointing at one of them. Actual deletion from the DB happens later.
func (s *Store) DeleteNodes(ids []string) (State, error) {
	set := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" {
			set[id] = true
		}
	}
	if len(set) == 0 {
		return State{}, errors.New("没有指定要删除的节点")
	}
	return s.update(func(state *State) error {
		kept := state.Nodes[:0]
		removed := 0
		for _, node := range state.Nodes {
			if set[node.ID] {
				removed++
				continue
			}
			kept = append(kept, node)
		}
		if removed == 0 {
			return errors.New("要删除的节点不存在")
		}
		state.Nodes = kept
		for id := range set {
			delete(state.Probes, id)
		}
		if set[state.SelectedNodeID] {
			state.SelectedNodeID = ""
		}
		if set[state.Rotation.CurrentNodeID] {
			state.Rotation.CurrentNodeID = ""
		}
		return nil
	})
}

// DeleteSwitches removes specific switch-record entries by ID.
func (s *Store) DeleteSwitches(ids []string) error {
	set := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" {
			set[id] = true
		}
	}
	if len(set) == 0 {
		return nil
	}
	_, err := s.update(func(state *State) error {
		kept := state.Switches[:0]
		for _, event := range state.Switches {
			if !set[event.ID] {
				kept = append(kept, event)
			}
		}
		state.Switches = kept
		return nil
	})
	return err
}

func parsedNodeKey(node Node) string {
	return nodeKey(ParsedNode{Name: node.Name, Endpoint: node.Endpoint})
}

func (s *Store) UpdateSubscriptionContent(id, content string) (State, error) {
	return s.update(func(state *State) error {
		for i := range state.Subscriptions {
			if state.Subscriptions[i].ID == id {
				state.Subscriptions[i].Content = content
				state.Subscriptions[i].URL = "paste://manual"
				state.Subscriptions[i].UpdatedAt = time.Now().Unix()
				return nil
			}
		}
		return errors.New("订阅不存在")
	})
}

func (s *Store) DeleteSubscription(id string) (State, error) {
	return s.update(func(state *State) error {
		found := false
		subscriptions := state.Subscriptions[:0]
		for _, subscription := range state.Subscriptions {
			if subscription.ID == id {
				found = true
				continue
			}
			subscriptions = append(subscriptions, subscription)
		}
		if !found {
			return errors.New("订阅不存在")
		}
		state.Subscriptions = subscriptions
		removed := make(map[string]bool)
		nodes := state.Nodes[:0]
		for _, node := range state.Nodes {
			if node.SubscriptionID != id {
				nodes = append(nodes, node)
				continue
			}
			removed[node.ID] = true
		}
		state.Nodes = nodes
		for nodeID := range removed {
			delete(state.Probes, nodeID)
			if state.SelectedNodeID == nodeID {
				state.SelectedNodeID = ""
			}
			if state.Rotation.CurrentNodeID == nodeID {
				state.Rotation.CurrentNodeID = ""
			}
		}
		return nil
	})
}

func (s *Store) SetSelected(id string) (State, error) {
	return s.update(func(state *State) error {
		if id != "" {
			found := false
			for _, node := range state.Nodes {
				if node.ID == id {
					found = true
					break
				}
			}
			if !found {
				return errors.New("代理节点不存在")
			}
		}
		state.SelectedNodeID = id
		return nil
	})
}

func newID() string {
	var value [16]byte
	if _, err := rand.Read(value[:]); err == nil {
		return hex.EncodeToString(value[:])
	}
	// crypto/rand failure is exceptionally unusual; a timestamp still avoids an
	// empty database key and the next operation can replace this transient ID.
	return fmt.Sprintf("node-%d", time.Now().UnixNano())
}
