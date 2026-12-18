package systemstatus

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dukeimp/sisrc/internal/proxyvpn"
)

const maxEgressResponse = 4096

var egressEndpoints = []string{
	"https://api.ipify.org?format=json",
	"https://icanhazip.com/",
	"https://ifconfig.me/ip",
}

type ProbeResult struct {
	OK        bool   `json:"ok"`
	IP        string `json:"ip,omitempty"`
	Mode      string `json:"mode"`
	Proxy     string `json:"proxy,omitempty"`
	LatencyMS int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

// Probe checks the real egress with a caller-provided deadline. It tries a small
// set of IP echo services and validates the returned address instead of treating
// an HTTP 200 error page as a successful probe.
func Probe(ctx context.Context, rawProxy string) ProbeResult {
	var result ProbeResult
	for _, endpoint := range egressEndpoints {
		if ctx.Err() != nil {
			break
		}
		result = ProbeEndpoint(ctx, rawProxy, endpoint)
		if result.OK {
			return result
		}
	}
	if result.Error == "" {
		result.Error = "出口 IP 检测未完成"
	}
	result.Mode = proxyMode(rawProxy)
	result.Proxy = proxyvpn.RedactedURL(rawProxy)
	return result
}

// ProbeEndpoint is exported for focused local HTTP tests and for future
// configurable IP echo services. Production callers normally use Probe.
func ProbeEndpoint(ctx context.Context, rawProxy, endpoint string) ProbeResult {
	started := time.Now()
	result := ProbeResult{Mode: proxyMode(rawProxy), Proxy: proxyvpn.RedactedURL(rawProxy)}
	transport := &http.Transport{
		Proxy:               nil, // direct means direct; never inherit ambient proxy env
		DialContext:         (&net.Dialer{Timeout: 6 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: 6 * time.Second,
		DisableKeepAlives:   true,
	}
	if strings.TrimSpace(rawProxy) != "" {
		parsed, err := proxyvpn.ParseEndpoint(rawProxy)
		if err != nil {
			result.Error = err.Error()
			result.LatencyMS = time.Since(started).Milliseconds()
			return result
		}
		canonical, err := parsed.URL()
		if err != nil {
			result.Error = err.Error()
			return result
		}
		proxyURL, _ := url.Parse(canonical)
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	client := &http.Client{Transport: transport}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		result.Error = "创建出口检测请求失败"
		return result
	}
	request.Header.Set("User-Agent", "SISRC-System-Status/1.0")
	request.Header.Set("Accept", "application/json, text/plain")
	response, err := client.Do(request)
	if err != nil {
		result.Error = conciseError(err)
		result.LatencyMS = time.Since(started).Milliseconds()
		return result
	}
	defer response.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(response.Body, maxEgressResponse+1))
	if readErr != nil {
		result.Error = conciseError(readErr)
		return result
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		result.Error = fmt.Sprintf("出口检测服务返回 HTTP %d", response.StatusCode)
		return result
	}
	if len(body) > maxEgressResponse {
		result.Error = "出口检测响应过大"
		return result
	}
	text := strings.TrimSpace(string(body))
	var payload struct {
		IP string `json:"ip"`
	}
	if strings.HasPrefix(text, "{") && json.Unmarshal(body, &payload) == nil {
		text = strings.TrimSpace(payload.IP)
	}
	if net.ParseIP(text) == nil {
		result.Error = "出口检测服务未返回有效 IP"
		return result
	}
	result.OK = true
	result.IP = text
	result.LatencyMS = time.Since(started).Milliseconds()
	return result
}

func proxyMode(rawProxy string) string {
	if strings.TrimSpace(rawProxy) == "" {
		return "direct"
	}
	return "proxy"
}

func conciseError(err error) string {
	if err == nil {
		return ""
	}
	text := strings.TrimSpace(err.Error())
	if len(text) > 300 {
		return text[:300] + "…"
	}
	return text
}
