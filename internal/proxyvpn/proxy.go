// Package proxyvpn implements the portable proxy-subscription feature ported
// from SISRC. It supports HTTP/HTTPS/SOCKS4/SOCKS5 plain proxies and the
// in-process VLESS, VMess, Trojan, Shadowsocks and Hysteria2 dialers.
package proxyvpn

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Endpoint describes one subscription node or a plain global proxy. Password,
// UUID and other credentials are persisted by Store but must never be
// serialized by an API response.
type Endpoint struct {
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`

	UUID         string `json:"uuid,omitempty"`
	Flow         string `json:"flow,omitempty"`
	Security     string `json:"security,omitempty"`
	Transport    string `json:"transport,omitempty"`
	Path         string `json:"path,omitempty"`
	Host         string `json:"host,omitempty"`
	SNI          string `json:"sni,omitempty"`
	ALPN         string `json:"alpn,omitempty"`
	FP           string `json:"fp,omitempty"`
	PBK          string `json:"pbk,omitempty"`
	SID          string `json:"sid,omitempty"`
	Insecure     bool   `json:"insecure,omitempty"`
	PinSHA256    string `json:"pin_sha256,omitempty"`
	MPort        string `json:"mport,omitempty"`
	Obfs         string `json:"obfs,omitempty"`
	ObfsPassword string `json:"obfs_password,omitempty"`
	Method       string `json:"method,omitempty"`
	Cipher       string `json:"cipher,omitempty"`
	AlterID      int    `json:"alter_id,omitempty"`
}

func NormalizeProtocol(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "http", "http-connect", "httpconnect":
		return "http", true
	case "https", "ssl", "tls":
		return "https", true
	case "socks", "socks5", "socks5h":
		return "socks5", true
	case "socks4", "socks4a":
		return "socks4", true
	case "vless":
		return "vless", true
	case "vmess":
		return "vmess", true
	case "trojan":
		return "trojan", true
	case "ss", "shadowsocks":
		return "shadowsocks", true
	case "hysteria2", "hy2":
		return "hysteria2", true
	default:
		return "", false
	}
}

// IsPlainProtocol reports whether the canonical protocol is a plain
// HTTP/SOCKS proxy that can be represented by a standard proxy URL.
func IsPlainProtocol(protocol string) bool {
	switch protocol {
	case "http", "https", "socks5", "socks4":
		return true
	}
	return false
}

// IsTunnelProtocol reports whether the canonical protocol is a tunnel
// protocol dialled in-process (VLESS/VMess/Trojan/SS/Hysteria2).
func IsTunnelProtocol(protocol string) bool {
	switch protocol {
	case "vless", "vmess", "trojan", "shadowsocks", "hysteria2":
		return true
	}
	return false
}

// IsPlainProxy reports whether this endpoint is a plain proxy.
func (e Endpoint) IsPlainProxy() bool {
	protocol, ok := NormalizeProtocol(e.Protocol)
	return ok && IsPlainProtocol(protocol)
}

// HasCredential reports whether the endpoint carries a password/UUID/method
// credential field (used for API display only).
func (e Endpoint) HasCredential() bool {
	return e.Password != "" || e.UUID != "" || e.Method != "" || e.PinSHA256 != ""
}

// URL builds a canonical plain-proxy URL, including optional URL-encoded
// credentials. Tunnel nodes cannot be represented as a plain proxy URL and
// are always reached through the local rotation listener.
func (e Endpoint) URL() (string, error) {
	protocol, ok := NormalizeProtocol(e.Protocol)
	if !ok {
		return "", fmt.Errorf("不支持的代理协议 %q（支持 http、https、socks4、socks5、vless、vmess、trojan、shadowsocks、hysteria2）", e.Protocol)
	}
	if !IsPlainProtocol(protocol) {
		return "", fmt.Errorf("%s 是隧道节点协议，不能直接作为普通代理 URL 使用，请通过本地轮换入口出网", protocol)
	}
	return e.plainURL(protocol)
}

func (e Endpoint) plainURL(protocol string) (string, error) {
	host := strings.TrimSpace(strings.Trim(e.Address, "[]"))
	if host == "" {
		return "", fmt.Errorf("代理主机不能为空")
	}
	if strings.ContainsAny(host, "/?#@") {
		return "", fmt.Errorf("代理主机包含非法字符")
	}
	if e.Port < 1 || e.Port > 65535 {
		return "", fmt.Errorf("代理端口必须在 1 到 65535 之间")
	}
	u := &url.URL{Scheme: protocol, Host: net.JoinHostPort(host, strconv.Itoa(e.Port))}
	if e.Username != "" || e.Password != "" {
		u.User = url.UserPassword(e.Username, e.Password)
	}
	return u.String(), nil
}

// Validate checks that the endpoint can be dialled by the in-process engine.
func (e Endpoint) Validate() error {
	protocol, ok := NormalizeProtocol(e.Protocol)
	if !ok {
		return fmt.Errorf("不支持的代理协议 %q", e.Protocol)
	}
	if IsPlainProtocol(protocol) {
		_, err := e.plainURL(protocol)
		return err
	}
	_, err := e.newTunnelDialer("")
	return err
}

// wireEndpoint converts the persisted endpoint into the dialer parameters used
// by the ported SISRC egress engine.
func (e Endpoint) wireEndpoint(name string) wireEndpoint {
	protocol, _ := NormalizeProtocol(e.Protocol)
	host := e.Host
	if strings.Contains(host, "/") {
		host = ""
	}
	return wireEndpoint{
		Name:      name,
		Protocol:  protocol,
		Address:   strings.TrimSpace(strings.Trim(e.Address, "[]")),
		Port:      e.Port,
		UUID:      e.UUID,
		Password:  firstNonEmptyStr(e.Password, e.UUID),
		Username:  e.Username,
		Flow:      e.Flow,
		Security:  e.Security,
		Transport: e.Transport,
		Path:      e.Path,
		Host:      host,
		SNI:       e.SNI,
		ALPN:      e.ALPN,
		FP:        e.FP,
		PBK:       e.PBK,
		SID:       e.SID,
		Insecure:  e.Insecure,
		PinSHA256: e.PinSHA256,
		MPort:     e.MPort,
		Obfs:      e.Obfs,
		ObfsPwd:   e.ObfsPassword,
		Method:    e.Method,
		Cipher:    e.Cipher,
		AlterID:   e.AlterID,
	}
}

func (e Endpoint) newTunnelDialer(name string) (wireDialer, error) {
	return newWireDialer(e.wireEndpoint(name))
}

// ParseEndpoint parses a plain proxy URL (http/https/socks4/socks5). Tunnel
// nodes come from subscription parsing instead of this URL form.
func ParseEndpoint(raw string) (Endpoint, error) {
	var endpoint Endpoint
	text := strings.TrimSpace(raw)
	if text == "" {
		return endpoint, nil
	}
	u, err := url.Parse(text)
	if err != nil {
		return endpoint, fmt.Errorf("代理地址无效: %w", err)
	}
	protocol, ok := NormalizeProtocol(u.Scheme)
	if !ok || u.Host == "" || !IsPlainProtocol(protocol) {
		return endpoint, fmt.Errorf("代理地址必须是有效的 http、https、socks4 或 socks5 URL")
	}
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return endpoint, fmt.Errorf("代理地址不能包含路径、查询参数或片段")
	}
	port := 0
	if value := u.Port(); value != "" {
		port, err = strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 {
			return Endpoint{}, fmt.Errorf("代理端口无效")
		}
	} else {
		switch protocol {
		case "http":
			port = 80
		case "https":
			port = 443
		case "socks5", "socks4":
			port = 1080
		}
	}
	endpoint = Endpoint{Protocol: protocol, Address: u.Hostname(), Port: port}
	if u.User != nil {
		endpoint.Username = u.User.Username()
		endpoint.Password, _ = u.User.Password()
	}
	if endpoint.Address == "" {
		return Endpoint{}, fmt.Errorf("代理主机不能为空")
	}
	return endpoint, nil
}

// RedactedURL removes credentials before an endpoint is logged or returned as
// display metadata. Invalid input is not echoed because it may contain secrets.
func RedactedURL(raw string) string {
	endpoint, err := ParseEndpoint(raw)
	if err != nil || endpoint.Protocol == "" {
		return ""
	}
	endpoint.Username = ""
	endpoint.Password = ""
	value, err := endpoint.URL()
	if err != nil {
		return ""
	}
	return value
}
