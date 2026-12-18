package systemstatus

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProbeEndpointDirect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ip":"203.0.113.8"}`))
	}))
	defer server.Close()
	result := ProbeEndpoint(t.Context(), "", server.URL)
	if !result.OK || result.IP != "203.0.113.8" || result.Mode != "direct" {
		t.Fatalf("direct probe: %+v", result)
	}
}

func TestProbeEndpointHTTPProxyAuthentication(t *testing.T) {
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:password"))
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !r.URL.IsAbs() {
			t.Error("forward proxy request must use an absolute URI")
		}
		if got := r.Header.Get("Proxy-Authorization"); got != wantAuth {
			t.Errorf("Proxy-Authorization=%q, want %q", got, wantAuth)
		}
		_, _ = w.Write([]byte("198.51.100.12"))
	}))
	defer proxy.Close()
	raw := "http://user:password@" + proxy.Listener.Addr().String()
	result := ProbeEndpoint(t.Context(), raw, "http://ip.echo.invalid/")
	if !result.OK || result.IP != "198.51.100.12" || result.Mode != "proxy" {
		t.Fatalf("proxy probe: %+v", result)
	}
	if result.Proxy == raw || result.Proxy == "" {
		t.Fatalf("proxy result must be redacted: raw=%q result=%q", raw, result.Proxy)
	}
}

func TestProbeEndpointRejectsInvalidIP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not an IP"))
	}))
	defer server.Close()
	result := ProbeEndpoint(t.Context(), "", server.URL)
	if result.OK || result.Error == "" {
		t.Fatalf("invalid IP must fail: %+v", result)
	}
}
