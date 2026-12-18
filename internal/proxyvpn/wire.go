package proxyvpn

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
	utls "github.com/refraction-networking/utls"
)

// 本文件是内置出站引擎的公共部分：节点参数、TLS 握手、WebSocket 升级。
//
// 以前这块由外挂内核进程承担：平台写一份 JSON、起进程、靠重启进程换节点。
// 现在改成进程内的拨号器——换节点只是原子替换一个指针，不再重启、不会再出现
// 「换节点瞬间在途请求成片断开」这种自伤。

// wireEndpoint 是一条出口节点的连接参数，字段与订阅解析结果一一对应。
type wireEndpoint struct {
	ID        int
	Name      string
	Protocol  string
	Address   string
	Port      int
	UUID      string
	Password  string
	Username  string // HTTP / SOCKS 代理认证用户名
	Flow      string
	Security  string
	Transport string
	Path      string
	Host      string
	SNI       string
	ALPN      string
	FP        string
	PBK       string // REALITY 服务端公钥
	SID       string // REALITY shortId
	Insecure  bool
	PinSHA256 string // Hysteria2 证书指纹
	MPort     string // Hysteria2 端口跳跃范围
	Obfs      string // Hysteria2 混淆（salamander）
	ObfsPwd   string // Hysteria2 混淆密码
	Method    string // Shadowsocks 加密方法
	Cipher    string // VMess 安全类型（auto/aes-128-gcm/chacha20-poly1305/none）
	AlterID   int    // VMess alterId（0 表示 AEAD）
}

// wireDialer 与 net.Dialer 同形：本地代理把目标地址交给它，它负责打通到出口节点。
type wireDialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	Close() error
	Label() string
}

// wireUnsupported 表示该节点用了内置引擎还没实现的协议组合。
// 上层拿到它只跳过这个节点，不会让整个代理起不来。
type wireUnsupported struct {
	Node   string
	Detail string
}

func (e *wireUnsupported) Error() string {
	who := strings.TrimSpace(e.Node)
	if who == "" {
		who = "节点"
	}
	if e.Detail == "" {
		return who + " 的协议组合暂不支持"
	}
	return who + "：" + e.Detail
}

// newWireDialer 按节点参数构造拨号器。
func newWireDialer(e wireEndpoint) (wireDialer, error) {
	e.Protocol = strings.ToLower(strings.TrimSpace(e.Protocol))
	e.Security = strings.ToLower(strings.TrimSpace(e.Security))
	e.Transport = normalizeWireTransport(e.Transport)
	if strings.TrimSpace(e.Address) == "" || e.Port < 1 || e.Port > 65535 {
		return nil, &wireUnsupported{Node: e.Name, Detail: "地址/端口缺失"}
	}
	switch e.Security {
	case "", "none", "tls", "reality":
	default:
		return nil, &wireUnsupported{Node: e.Name, Detail: "不支持的加密方式 " + e.Security}
	}
	// REALITY 必须搭配 VLESS + xtls-rprx-vision，且需要 pbk。
	if e.Security == "reality" {
		if strings.TrimSpace(e.PBK) == "" {
			return nil, &wireUnsupported{Node: e.Name, Detail: "REALITY 缺少 pbk（服务端公钥）"}
		}
		if e.Protocol != "vless" {
			return nil, &wireUnsupported{Node: e.Name, Detail: "REALITY 目前仅支持 VLESS"}
		}
	}
	base := wireStream{ep: e}
	switch e.Protocol {
	case "vless":
		if e.Transport != "tcp" && e.Transport != "ws" {
			return nil, &wireUnsupported{Node: e.Name, Detail: "不支持的传输 " + e.Transport}
		}
		id, err := parseVLESSUUID(e.UUID)
		if err != nil {
			return nil, &wireUnsupported{Node: e.Name, Detail: "UUID 非法：" + err.Error()}
		}
		flow := strings.ToLower(strings.TrimSpace(e.Flow))
		if flow != "" && flow != "xtls-rprx-vision" {
			return nil, &wireUnsupported{Node: e.Name, Detail: "不支持的 flow " + e.Flow}
		}
		if flow == "xtls-rprx-vision" {
			if e.Transport != "tcp" {
				return nil, &wireUnsupported{Node: e.Name, Detail: "xtls-rprx-vision 只支持 TCP 传输"}
			}
			if e.Security != "tls" && e.Security != "reality" {
				return nil, &wireUnsupported{Node: e.Name, Detail: "xtls-rprx-vision 需要 TLS 或 REALITY"}
			}
			return &vlessVisionDialer{wireStream: base, uuid: id}, nil
		}
		return &vlessDialer{wireStream: base, uuid: id}, nil
	case "trojan":
		if strings.TrimSpace(e.Password) == "" {
			return nil, &wireUnsupported{Node: e.Name, Detail: "密码缺失"}
		}
		if e.Transport != "tcp" && e.Transport != "ws" {
			return nil, &wireUnsupported{Node: e.Name, Detail: "不支持的传输 " + e.Transport}
		}
		return &trojanDialer{wireStream: base}, nil
	case "hysteria2":
		if strings.TrimSpace(e.Password) == "" {
			return nil, &wireUnsupported{Node: e.Name, Detail: "密码缺失"}
		}
		switch strings.ToLower(strings.TrimSpace(e.Obfs)) {
		case "", "none", "salamander":
		default:
			return nil, &wireUnsupported{Node: e.Name, Detail: "暂不支持混淆 " + e.Obfs}
		}
		if strings.EqualFold(strings.TrimSpace(e.Obfs), "salamander") && strings.TrimSpace(e.ObfsPwd) == "" {
			return nil, &wireUnsupported{Node: e.Name, Detail: "salamander 混淆缺少 obfs-password"}
		}
		if _, err := pickHysteria2Port(e.Port, e.MPort); err != nil {
			return nil, &wireUnsupported{Node: e.Name, Detail: err.Error()}
		}
		return &hysteria2Dialer{wireStream: base}, nil
	case "shadowsocks":
		if strings.TrimSpace(e.Password) == "" {
			return nil, &wireUnsupported{Node: e.Name, Detail: "密码缺失"}
		}
		if _, ok := ssCipherInfo(e.Method); !ok {
			return nil, &wireUnsupported{Node: e.Name, Detail: "不支持的加密方式 " + e.Method}
		}
		return &shadowsocksDialer{wireStream: base, method: e.Method, pass: e.Password}, nil
	case "vmess":
		id, err := parseVLESSUUID(e.UUID)
		if err != nil {
			return nil, &wireUnsupported{Node: e.Name, Detail: "UUID 非法：" + err.Error()}
		}
		if e.Transport != "tcp" && e.Transport != "ws" {
			return nil, &wireUnsupported{Node: e.Name, Detail: "不支持的传输 " + e.Transport}
		}
		if e.AlterID > 0 {
			return nil, &wireUnsupported{Node: e.Name, Detail: "暂不支持 alterId>0（需 legacy 加密）"}
		}
		return &vmessDialer{wireStream: base, uuid: id}, nil
	case "socks", "socks5", "socks5h", "socks4", "socks4a", "http", "https":
		kind := "http"
		switch e.Protocol {
		case "socks", "socks5", "socks5h":
			kind = "socks5"
		case "socks4", "socks4a":
			kind = "socks4"
		}
		// 明文代理不走 TLS/WS 传输层，Security 只可能是 none；https 表示「连代理口
		// 本身要 TLS」，由拨号器自己套，不在这里挑 TLS 传输。
		return &proxyDialer{wireStream: base, kind: kind}, nil
	}
	return nil, &wireUnsupported{Node: e.Name, Detail: "未知协议 " + e.Protocol}
}

func normalizeWireTransport(tp string) string {
	switch strings.ToLower(strings.TrimSpace(tp)) {
	case "", "tcp", "raw":
		return "tcp"
	case "ws", "websocket":
		return "ws"
	case "httpupgrade":
		return "httpupgrade"
	case "grpc":
		return "grpc"
	case "http", "h2":
		return "h2"
	}
	return strings.ToLower(strings.TrimSpace(tp))
}

// wireStream 建立「到节点服务器的字节流」：TLS 握手 + WS 升级。
type wireStream struct {
	ep wireEndpoint
}

func (d *wireStream) Label() string {
	if strings.TrimSpace(d.ep.Name) != "" {
		return d.ep.Name
	}
	return d.ep.Address
}

func (d *wireStream) Close() error { return nil }

func (d *wireStream) dial(ctx context.Context) (net.Conn, error) {
	switch d.ep.Transport {
	case "ws":
		return d.dialWS(ctx)
	case "tcp":
		if d.ep.Security == "reality" {
			raw, err := d.dialTCP(ctx)
			if err != nil {
				return nil, err
			}
			rc, err := dialREALITY(ctx, raw, d.ep)
			if err != nil {
				_ = raw.Close()
				return nil, err
			}
			return rc, nil
		}
		if d.ep.Security == "tls" {
			raw, err := d.dialTCP(ctx)
			if err != nil {
				return nil, err
			}
			conn, err := dialWireTLS(ctx, raw, d.serverName(), d.alpnFor(false), d.ep.FP, d.ep.Insecure)
			if err != nil {
				_ = raw.Close()
				return nil, err
			}
			return conn, nil
		}
		return d.dialTCP(ctx)
	}
	return nil, &wireUnsupported{Node: d.ep.Name, Detail: "不支持的传输 " + d.ep.Transport}
}

func (d *wireStream) serverAddr() string {
	return net.JoinHostPort(d.ep.Address, strconv.Itoa(d.ep.Port))
}

func (d *wireStream) dialTCP(ctx context.Context) (net.Conn, error) {
	nd := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	conn, err := nd.DialContext(ctx, "tcp", d.serverAddr())
	if err != nil {
		return nil, fmt.Errorf("连接 %s 失败：%w", d.serverAddr(), err)
	}
	return conn, nil
}

func (d *wireStream) serverName() string {
	return firstNonEmptyStr(d.ep.SNI, hostOnlyStr(d.ep.Host), d.ep.Address)
}

func (d *wireStream) alpnFor(forWS bool) []string {
	if forWS {
		// WS 靠 HTTP/1.1 升级；ALPN 若协商成 h2，Upgrade 一定失败。
		return []string{"http/1.1"}
	}
	if v := strings.TrimSpace(d.ep.ALPN); v != "" {
		out := make([]string, 0, 2)
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

// dialWS 通过 WebSocket 隧道建立到节点的字节流。
//
// 关键点：URL 里的 host 用「WS Host 头」（通常是 CDN 域名），而真正拨号的目标
// 由 DialTLSContext 决定（节点地址，可能是 IP）。这样 TLS 校验用域名证书，
// 连接却可以落在任一 IP 上——这是 vless-ws 的标准做法。
func (d *wireStream) dialWS(ctx context.Context) (net.Conn, error) {
	wsHost := firstNonEmptyStr(d.ep.Host, d.ep.Address)
	hostname := hostOnlyStr(wsHost)
	if hostname == "" {
		hostname = d.ep.Address
	}
	path, query := splitPathQuery(d.ep.Path)
	scheme := "ws"
	if d.ep.Security == "tls" {
		scheme = "wss"
	}
	u := url.URL{
		Scheme:   scheme,
		Host:     net.JoinHostPort(hostname, strconv.Itoa(d.ep.Port)),
		Path:     path,
		RawQuery: query,
	}
	tr := &http.Transport{}
	tr.Proxy = nil // 绝不能走 HTTP_PROXY：那正是本进程自己的监听端口，会自环
	tr.DisableKeepAlives = true
	tr.ForceAttemptHTTP2 = false
	if scheme == "wss" {
		tr.DialTLSContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			raw, err := d.dialTCP(ctx)
			if err != nil {
				return nil, err
			}
			conn, err := dialWireTLS(ctx, raw, d.serverName(), d.alpnFor(true), d.ep.FP, d.ep.Insecure)
			if err != nil {
				_ = raw.Close()
				return nil, err
			}
			return conn, nil
		}
	} else {
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.dialTCP(ctx)
		}
	}
	client := &http.Client{Transport: tr}

	dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	ws, resp, err := websocket.Dial(dialCtx, u.String(), &websocket.DialOptions{
		HTTPClient: client,
		Host:       firstNonEmptyStr(d.ep.Host, hostname),
	})
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, fmt.Errorf("WS 握手失败（%s%s）：%w", u.Host, u.RequestURI(), err)
	}
	return websocket.NetConn(context.Background(), ws, websocket.MessageBinary), nil
}

func splitPathQuery(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "/", ""
	}
	if u, err := url.Parse(raw); err == nil {
		p := u.Path
		if p == "" {
			p = "/"
		}
		return p, u.RawQuery
	}
	if i := strings.Index(raw, "?"); i >= 0 {
		p := raw[:i]
		if p == "" {
			p = "/"
		}
		return p, raw[i+1:]
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	return raw, ""
}

// dialWireTLS 做 TLS 握手。有指纹要求时用 uTLS 复刻浏览器 ClientHello，
// 没有指纹时用标准库，避免无谓地引入指纹栈。
func dialWireTLS(ctx context.Context, raw net.Conn, sni string, alpn []string, fp string, insecure bool) (net.Conn, error) {
	hsCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	fp = strings.ToLower(strings.TrimSpace(fp))
	if fp == "" {
		cfg := &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: insecure,
			NextProtos:         alpn,
			MinVersion:         tls.VersionTLS12,
		}
		conn := tls.Client(raw, cfg)
		if err := conn.HandshakeContext(hsCtx); err != nil {
			return nil, fmt.Errorf("TLS 握手失败：%w", err)
		}
		return conn, nil
	}

	ucfg := &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: insecure,
		NextProtos:         alpn,
		MinVersion:         utls.VersionTLS12,
	}
	id := utlsFingerprint(fp)
	conn := utls.UClient(raw, ucfg, id)
	// Chrome 等预设指纹里自带 ALPN(h2,http/1.1)，不会读 config.NextProtos。
	// 走 WebSocket 时必须把 ALPN 收窄成 http/1.1：CDN 一旦选中 h2，
	// 后面的 HTTP/1.1 Upgrade 就会拿到一串二进制帧（实测就是这个错）。
	if len(alpn) > 0 {
		if spec, err := utls.UTLSIdToSpec(id); err == nil {
			found := false
			for _, ext := range spec.Extensions {
				if a, ok := ext.(*utls.ALPNExtension); ok {
					a.AlpnProtocols = alpn
					found = true
				}
			}
			if !found {
				spec.Extensions = append(spec.Extensions, &utls.ALPNExtension{AlpnProtocols: alpn})
			}
			conn = utls.UClient(raw, ucfg, utls.HelloCustom)
			if err := conn.ApplyPreset(&spec); err != nil {
				return nil, fmt.Errorf("构造 TLS 指纹失败：%w", err)
			}
		}
	}
	if err := conn.HandshakeContext(hsCtx); err != nil {
		return nil, fmt.Errorf("TLS 握手失败（指纹 %s）：%w", fp, err)
	}
	return conn, nil
}

func utlsFingerprint(fp string) utls.ClientHelloID {
	switch fp {
	case "chrome":
		return utls.HelloChrome_Auto
	case "firefox":
		return utls.HelloFirefox_Auto
	case "safari":
		return utls.HelloSafari_Auto
	case "ios":
		return utls.HelloIOS_Auto
	case "android":
		return utls.HelloAndroid_11_OkHttp
	case "edge":
		return utls.HelloEdge_Auto
	case "360":
		return utls.Hello360_Auto
	case "qq":
		return utls.HelloQQ_Auto
	case "random":
		return utls.HelloRandomizedALPN
	}
	return utls.HelloChrome_Auto
}

// parseVLESSUUID 兼容带/不带连字符的 32 位十六进制写法。
func parseVLESSUUID(s string) ([16]byte, error) {
	var out [16]byte
	t := strings.TrimSpace(s)
	t = strings.ReplaceAll(t, "-", "")
	if len(t) != 32 {
		return out, errors.New("长度应为 32 位十六进制")
	}
	raw, err := hex.DecodeString(t)
	if err != nil {
		return out, errors.New("含非十六进制字符")
	}
	copy(out[:], raw)
	return out, nil
}

// trojanPasswordHash 是 trojan 协议要求的凭据：sha224(password) 的十六进制。
func trojanPasswordHash(pwd string) string {
	sum := sha256.Sum224([]byte(pwd))
	return hex.EncodeToString(sum[:])
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func hostOnlyStr(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return ""
	}
	if strings.HasPrefix(h, "[") {
		if host, _, err := net.SplitHostPort(h); err == nil {
			return host
		}
		return strings.Trim(h, "[]")
	}
	if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[i+1:], ":") {
		if _, err := strconv.Atoi(h[i+1:]); err == nil {
			return h[:i]
		}
	}
	return h
}

// buildTargetAddr 把「host:port」拆开，供协议头使用。
func buildTargetAddr(addr string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("端口非法：%s", portStr)
	}
	return strings.Trim(host, "[]"), port, nil
}

// writeAll 处理部分写入。
func writeAll(w io.Writer, buf []byte) error {
	for len(buf) > 0 {
		n, err := w.Write(buf)
		if err != nil {
			return err
		}
		buf = buf[n:]
	}
	return nil
}
