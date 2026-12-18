package proxyvpn

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

var wafHeaderSignatures = []string{"x-waf", "aliyundun", "x-denied-reason", "x-blocked", "waf"}

// DetectWAFSignal deliberately ignores status codes and bodies. Header names are
// matched exactly (rather than searching unrelated values such as Set-Cookie).
func DetectWAFSignal(headers http.Header) string {
	if len(headers) == 0 {
		return ""
	}
	for name := range headers {
		if strings.EqualFold(strings.TrimSpace(name), "cf-mitigated") {
			return "challenge"
		}
	}
	for _, signature := range wafHeaderSignatures {
		for name := range headers {
			if strings.EqualFold(strings.TrimSpace(name), signature) {
				return "waf_header"
			}
		}
	}
	return ""
}

type observationState struct {
	mu       sync.Mutex
	wafHits  map[string][]time.Time
	failures map[string]int
	lastFail map[string]time.Time
}

func newObservationState() *observationState {
	return &observationState{wafHits: map[string][]time.Time{}, failures: map[string]int{}, lastFail: map[string]time.Time{}}
}

func normalizedObservationHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return strings.Trim(host, "[]")
}

func (s *observationState) resetFailure(host string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.failures, host)
	delete(s.lastFail, host)
}

func (s *observationState) failure(host string, now time.Time, threshold int, window time.Duration) bool {
	if host == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if previous := s.lastFail[host]; !previous.IsZero() && now.Sub(previous) > window {
		s.failures[host] = 0
	}
	s.failures[host]++
	s.lastFail[host] = now
	if threshold < 1 {
		threshold = 1
	}
	if s.failures[host] < threshold {
		return false
	}
	s.failures[host] = 0
	return true
}

func (s *observationState) waf(host, signal string, now time.Time, threshold int, window time.Duration) bool {
	if host == "" || signal == "" {
		return false
	}
	if signal == "challenge" {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	hits := s.wafHits[host][:0]
	for _, hit := range s.wafHits[host] {
		if now.Sub(hit) <= window {
			hits = append(hits, hit)
		}
	}
	hits = append(hits, now)
	if len(hits) > 200 {
		hits = hits[len(hits)-200:]
	}
	s.wafHits[host] = hits
	if threshold < 1 {
		threshold = 1
	}
	return len(hits) >= threshold
}

func (s *observationState) switched(host string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.wafHits, host)
	delete(s.failures, host)
	delete(s.lastFail, host)
}

// isInternalEgressRequest reports whether a request passing through the local
// rotation listener is SISRC's own egress-IP / subscription probe. Those must
// not advance the request-count rotation or count as target traffic.
func isInternalEgressRequest(header http.Header) bool {
	if header == nil {
		return false
	}
	ua := header.Get("User-Agent")
	switch {
	case strings.HasPrefix(ua, "SISRC-System-Status/"),
		strings.HasPrefix(ua, "SISRC-Proxy-Subscription/"),
		strings.HasPrefix(ua, "SISRC-ProxyVPN-Probe/"):
		return true
	}
	return false
}
