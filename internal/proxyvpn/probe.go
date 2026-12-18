package proxyvpn

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

type ProbeFunc func(ctx context.Context, node Node, probeURL string) NodeProbeResult

var fallbackProbeURLs = []string{
	DefaultProbeURL,
	"https://icanhazip.com/",
	"https://ifconfig.me/ip",
}

// Plain HTTP echo endpoints are appended after the configured/HTTPS probe URLs.
// Some otherwise working proxies reject or rewrite TLS (certificate errors) or
// refuse CONNECT to port 443 while still forwarding plain HTTP, so without this
// fallback those nodes would be misclassified as unusable.
var httpFallbackProbeURLs = []string{
	"http://icanhazip.com/",
	"http://ifconfig.me/ip",
	"http://api.ipify.org/",
}

// ProbeNode performs a real HTTP(S) request through the candidate itself. It
// never changes the active local listener or global proxy. When probeURL is
// empty it tries the same small set of public IP echo services used by the
// system status probe, so a blocked first service does not mask a working node.
func ProbeNode(ctx context.Context, node Node, probeURL string) NodeProbeResult {
	started := time.Now()
	var candidates []string
	if trimmed := strings.TrimSpace(probeURL); trimmed != "" {
		candidates = append(candidates, trimmed)
		candidates = appendUniqueProbeURLs(candidates, httpFallbackProbeURLs...)
		candidates = appendUniqueProbeURLs(candidates, fallbackProbeURLs...)
	} else {
		candidates = appendUniqueProbeURLs(candidates, fallbackProbeURLs...)
		candidates = appendUniqueProbeURLs(candidates, httpFallbackProbeURLs...)
	}
	var last NodeProbeResult
	for _, candidate := range candidates {
		if ctx.Err() != nil {
			break
		}
		attemptCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		last = probeNodeURL(attemptCtx, node, candidate, false)
		cancel()
		if last.OK {
			last.CheckedAt = started.Unix()
			last.LatencyMS = time.Since(started).Milliseconds()
			return last
		}
		if isCertificateProbeError(last.Reason) && ctx.Err() == nil {
			// Some working proxies intercept or re-sign TLS. The probe only
			// verifies that the proxy can tunnel traffic and return the exit IP,
			// so retry this candidate without certificate validation before
			// falling back to plain HTTP targets.
			retryCtx, retryCancel := context.WithTimeout(ctx, 3*time.Second)
			retry := probeNodeURL(retryCtx, node, candidate, true)
			retryCancel()
			if retry.OK {
				retry.CheckedAt = started.Unix()
				retry.LatencyMS = time.Since(started).Milliseconds()
				return retry
			}
			last = retry
		}
		// A full timeout means the proxy is dead or unreachable; other echo
		// services and plain HTTP targets will not wake it up, and retrying them
		// would only multiply batch-probe time. Immediate failures (TLS cert
		// interception, CONNECT refused, handshake resets) are worth another
		// target, such as a plain-HTTP echo endpoint.
		if !retryableProbeFailure(last.Reason) {
			break
		}
	}
	if last.Status == "" {
		last = NodeProbeResult{NodeID: node.ID, Status: "fail", CheckedAt: started.Unix()}
	}
	last.CheckedAt = started.Unix()
	last.LatencyMS = time.Since(started).Milliseconds()
	if last.Reason == "" {
		last.Reason = "探测未完成"
	}
	return last
}

func isCertificateProbeError(reason string) bool {
	lower := strings.ToLower(reason)
	return strings.Contains(lower, "x509") ||
		strings.Contains(lower, "certificate") ||
		strings.Contains(lower, "证书")
}

func retryableProbeFailure(reason string) bool {
	if isCertificateProbeError(reason) {
		return true
	}
	lower := strings.ToLower(reason)
	for _, marker := range []string{
		"tls:", "connect 被拒绝", "socks5 握手失败",
		"eof", "连接被拒绝", "返回 http", "版本不符",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func appendUniqueProbeURLs(candidates []string, extra ...string) []string {
	for _, url := range extra {
		found := false
		for _, existing := range candidates {
			if existing == url {
				found = true
				break
			}
		}
		if !found {
			candidates = append(candidates, url)
		}
	}
	return candidates
}

func probeNodeURL(ctx context.Context, node Node, probeURL string, insecureTLS bool) NodeProbeResult {
	result := NodeProbeResult{NodeID: node.ID, Status: "fail"}
	var tlsConfig *tls.Config
	if insecureTLS {
		tlsConfig = &tls.Config{InsecureSkipVerify: true} // probe-only connectivity check
	}
	transport := &http.Transport{
		Proxy: nil, DialContext: node.Endpoint.DialContext,
		DisableKeepAlives: true, TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig: tlsConfig, ForceAttemptHTTP2: false,
	}
	client := &http.Client{Transport: transport}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		result.Reason = "探测 URL 无效: " + err.Error()
		return result
	}
	req.Header.Set("User-Agent", "SISRC-ProxyVPN-Probe/1.0")
	req.Header.Set("Accept", "application/json, text/plain")
	resp, err := client.Do(req)
	if err != nil {
		result.Reason = conciseProbeError(err)
		return result
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if readErr != nil {
		result.Reason = conciseProbeError(readErr)
		return result
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		result.Reason = fmt.Sprintf("探测服务返回 HTTP %d", resp.StatusCode)
		return result
	}
	if len(body) > 4096 {
		result.Reason = "探测响应超过 4 KiB"
		return result
	}
	text := strings.TrimSpace(string(body))
	var payload struct {
		IP string `json:"ip"`
	}
	if strings.HasPrefix(text, "{") && json.Unmarshal(body, &payload) == nil {
		text = strings.TrimSpace(payload.IP)
	}
	ip := net.ParseIP(text)
	if ip == nil {
		result.Reason = "探测服务未返回有效出口 IP"
		return result
	}
	result.OK = true
	result.Status = "ok"
	result.ExitIP = ip.String()
	result.Reason = "真实出口探测成功"
	return result
}

func conciseProbeError(err error) string {
	if err == nil {
		return ""
	}
	text := err.Error()
	if len(text) > 300 {
		return text[:300] + "…"
	}
	return text
}
