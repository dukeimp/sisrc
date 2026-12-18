package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dukeimp/sisrc/internal/systemstatus"
)

func TestSystemStatusRouteReturnsPartialDataOnEgressFailure(t *testing.T) {
	// An invalid saved proxy makes the background egress probe fail locally; this
	// test never needs an external IP echo service or PostgreSQL.
	server := &Server{m: &Manager{dir: t.TempDir(), globalProxy: "not-a-proxy"}}
	mux := http.NewServeMux()
	server.registerSystemStatusRoutes(mux)
	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/system/status", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var payload systemstatus.Status
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if !payload.Available || payload.CPU == nil || payload.Memory == nil || payload.Disk == nil {
		t.Fatalf("expected real host resources: %+v", payload)
	}
	if payload.Egress.IP != "" {
		t.Fatalf("invalid proxy must not produce an egress IP: %+v", payload.Egress)
	}
}
