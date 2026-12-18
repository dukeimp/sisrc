package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRegisterHoneypotRoutes(t *testing.T) {
	mux := http.NewServeMux()
	(&Server{}).registerHoneypotRoutes(mux)
	for _, tc := range []struct{ method, target, pattern string }{
		{http.MethodGet, "/api/honeypot/signals", "GET /api/honeypot/signals"},
		{http.MethodGet, "/api/honeypot/signals/12", "GET /api/honeypot/signals/{id}"},
		{http.MethodPatch, "/api/honeypot/signals/12", "PATCH /api/honeypot/signals/{id}"},
		{http.MethodGet, "/api/honeypot/stats", "GET /api/honeypot/stats"},
		{http.MethodGet, "/api/honeypot/assets", "GET /api/honeypot/assets"},
		{http.MethodPut, "/api/honeypot/decoys", "PUT /api/honeypot/decoys"},
	} {
		_, pattern := mux.Handler(httptest.NewRequest(tc.method, tc.target, nil))
		if pattern != tc.pattern {
			t.Errorf("%s %s registered as %q, want %q", tc.method, tc.target, pattern, tc.pattern)
		}
	}
}

func TestHoneypotReviewStatus(t *testing.T) {
	for _, status := range []string{"observing", "pending", "confirmed", "dismissed"} {
		if !validHoneypotReviewStatus(status) {
			t.Errorf("valid status rejected: %s", status)
		}
	}
	for _, status := range []string{"", "blocked", "CONFIRMED"} {
		if validHoneypotReviewStatus(status) {
			t.Errorf("invalid status accepted: %q", status)
		}
	}
}
