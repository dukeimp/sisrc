package server

import (
	"net/http"
	"sync"

	"github.com/dukeimp/sisrc/internal/systemstatus"
)

// egressKindOpenVPN marks the global egress as an active OpenVPN dedicated
// tunnel, so the UI can label it "专线" instead of the generic "代理".
const egressKindOpenVPN = "openvpn"

var systemStatusMonitors sync.Map // map[*Server]*systemstatus.Monitor; shared Server stays untouched

// registerSystemStatusRoutes is the single-line Handler integration point. The
// enclosing /api handler supplies JWT authentication and CORS.
func (s *Server) registerSystemStatusRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/system/status", s.getSystemStatus)
}

func (s *Server) systemStatusMonitor() *systemstatus.Monitor {
	if existing, ok := systemStatusMonitors.Load(s); ok {
		return existing.(*systemstatus.Monitor)
	}
	dataDir := ""
	if s != nil && s.m != nil {
		dataDir = s.m.dir
	}
	monitor := systemstatus.NewMonitor(dataDir)
	actual, _ := systemStatusMonitors.LoadOrStore(s, monitor)
	return actual.(*systemstatus.Monitor)
}

func (s *Server) invalidateSystemStatus() {
	if monitor, ok := systemStatusMonitors.Load(s); ok {
		monitor.(*systemstatus.Monitor).Invalidate()
	}
}

func (s *Server) getSystemStatus(w http.ResponseWriter, _ *http.Request) {
	rawProxy := ""
	if s != nil && s.m != nil {
		rawProxy = s.m.GlobalProxy()
	}
	// Egress lookup is asynchronous/cached. Only local resource sampling runs in
	// this request (CPU uses a 200 ms interval), so an unreachable IP echo service
	// cannot stall the sidebar or turn a poll into an HTTP error.
	status := s.systemStatusMonitor().Resources(rawProxy)
	// When an OpenVPN dedicated tunnel owns the global egress, tag the egress so
	// the UI shows "专线" and the profile name instead of the generic "代理".
	if kind, label, ok := s.openVPNegressLabel(); ok {
		status.Egress.Kind = kind
		status.Egress.Label = label
	}
	writeJSON(w, http.StatusOK, status)
}

// openVPNegressLabel reports whether an OpenVPN dedicated tunnel currently owns
// the global egress. It mirrors openVPNViewFor's active/running determination
// and uses the same store snapshot, so the label tracks what the proxyvpn page
// shows. The egress IP itself is unchanged: the probe already follows
// Manager.GlobalProxy(), which the tunnel sets to its own loopback URL.
func (s *Server) openVPNegressLabel() (string, string, bool) {
	if s == nil || s.m == nil {
		return "", "", false
	}
	state, err := s.proxyVPNStoreSnapshot()
	if err != nil || state.OpenVPN == nil {
		return "", "", false
	}
	active := state.OpenVPN.ActiveProfileID != "" && state.OpenVPN.ActiveAccountID != ""
	if session := s.openVPNSession(); session != nil {
		if tunnel, _, _ := session.current(); tunnel != nil {
			select {
			case <-tunnel.Done():
			default:
				active = true
			}
		}
	}
	if !active {
		return "", "", false
	}
	label := "OpenVPN 专线"
	for _, profile := range state.OpenVPN.Profiles {
		if profile.ID == state.OpenVPN.ActiveProfileID && profile.Name != "" {
			label = profile.Name
			break
		}
	}
	return egressKindOpenVPN, label, true
}
