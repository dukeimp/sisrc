package proxyvpn

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// DialContext connects addr through one immutable upstream endpoint. Switching
// nodes replaces the pointer used by the local listener; established streams are
// left untouched.
func (e Endpoint) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "" && !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("仅支持 TCP，收到 %s", network)
	}
	protocol, ok := NormalizeProtocol(e.Protocol)
	if !ok {
		return nil, fmt.Errorf("不支持的代理协议 %q", e.Protocol)
	}
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("目标地址必须是 host:port: %w", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("目标端口无效")
	}
	switch protocol {
	case "socks5":
		conn, err := e.dialSOCKS5(ctx, host, port)
		if err != nil {
			return nil, err
		}
		detachDialContext(conn)
		return conn, nil
	case "http", "https":
		conn, err := e.dialHTTPConnect(ctx, host, port)
		if err != nil {
			return nil, err
		}
		detachDialContext(conn)
		return conn, nil
	case "socks4":
		conn, err := e.dialSOCKS4(ctx, host, port)
		if err != nil {
			return nil, err
		}
		detachDialContext(conn)
		return conn, nil
	default:
		// VLESS / VMess / Trojan / Shadowsocks / Hysteria2: dial through the
		// in-process engine ported from SISRC.
		dialer, err := e.newTunnelDialer("")
		if err != nil {
			return nil, err
		}
		conn, err := dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		detachDialContext(conn)
		return conn, nil
	}
}

// dialContextDetacher detaches a completed proxy handshake from the dial
// context. Once the CONNECT/SOCKS5 handshake succeeds, the returned connection
// is a long-lived tunnel; callers such as the local rotation listener dial with
// a short handshake context and cancel it when DialContext returns. Without
// detaching, that deferred cancel would immediately close the new tunnel.
type dialContextDetacher interface {
	detachDialContext()
}

func detachDialContext(conn net.Conn) {
	if detacher, ok := conn.(dialContextDetacher); ok {
		detacher.detachDialContext()
	}
}

func (e Endpoint) dialProxy(ctx context.Context) (net.Conn, error) {
	d := net.Dialer{Timeout: 12 * time.Second, KeepAlive: 30 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(e.Address, strconv.Itoa(e.Port)))
	if err != nil {
		return nil, err
	}
	// A canceled handshake must not leave a socket blocked forever.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	protocol, _ := NormalizeProtocol(e.Protocol)
	if protocol == "https" {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: e.Address, MinVersion: tls.VersionTLS12})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			stop()
			return nil, fmt.Errorf("HTTPS 代理 TLS 握手失败: %w", err)
		}
		conn = tlsConn
	}
	return &cancelConn{Conn: conn, stop: stop}, nil
}

type cancelConn struct {
	net.Conn
	stop func() bool
}

func (c *cancelConn) Close() error {
	if c.stop != nil {
		c.stop()
		c.stop = nil
	}
	return c.Conn.Close()
}

func (c *cancelConn) detachDialContext() {
	if c.stop != nil {
		c.stop()
		c.stop = nil
	}
}

func (e Endpoint) dialHTTPConnect(ctx context.Context, host string, port int) (net.Conn, error) {
	conn, err := e.dialProxy(ctx)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (net.Conn, error) { _ = conn.Close(); return nil, err }
	target := net.JoinHostPort(host, strconv.Itoa(port))
	var b strings.Builder
	b.WriteString("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nProxy-Connection: Keep-Alive\r\n")
	if e.Username != "" || e.Password != "" {
		token := base64.StdEncoding.EncodeToString([]byte(e.Username + ":" + e.Password))
		b.WriteString("Proxy-Authorization: Basic " + token + "\r\n")
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return fail(fmt.Errorf("写 CONNECT 失败: %w", err))
	}
	br := bufio.NewReader(conn)
	response, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return fail(fmt.Errorf("读取代理 CONNECT 响应失败: %w", err))
	}
	if response.StatusCode != http.StatusOK {
		if response.Body != nil {
			_ = response.Body.Close()
		}
		return fail(fmt.Errorf("代理拒绝 CONNECT: HTTP %d", response.StatusCode))
	}
	return &bufferedConn{Conn: conn, reader: br}, nil
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func (c *bufferedConn) detachDialContext() { detachDialContext(c.Conn) }

func (e Endpoint) dialSOCKS5(ctx context.Context, host string, port int) (net.Conn, error) {
	if len(e.Username) > 255 || len(e.Password) > 255 {
		return nil, errors.New("SOCKS5 用户名或密码超过 255 字节")
	}
	conn, err := e.dialProxy(ctx)
	if err != nil {
		return nil, err
	}
	fail := func(text string, cause error) (net.Conn, error) {
		_ = conn.Close()
		if cause != nil {
			return nil, fmt.Errorf("%s: %w", text, cause)
		}
		return nil, errors.New(text)
	}
	methods := []byte{0}
	if e.Username != "" || e.Password != "" {
		methods = append(methods, 2)
	}
	greeting := append([]byte{5, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return fail("SOCKS5 握手失败", err)
	}
	var answer [2]byte
	if _, err := io.ReadFull(conn, answer[:]); err != nil {
		return fail("SOCKS5 握手失败", err)
	}
	if answer[0] != 5 {
		return fail("SOCKS5 版本不符", nil)
	}
	switch answer[1] {
	case 0:
	case 2:
		if e.Username == "" && e.Password == "" {
			return fail("SOCKS5 代理要求认证", nil)
		}
		auth := []byte{1, byte(len(e.Username))}
		auth = append(auth, e.Username...)
		auth = append(auth, byte(len(e.Password)))
		auth = append(auth, e.Password...)
		if _, err := conn.Write(auth); err != nil {
			return fail("SOCKS5 认证失败", err)
		}
		if _, err := io.ReadFull(conn, answer[:]); err != nil {
			return fail("SOCKS5 认证失败", err)
		}
		if answer[1] != 0 {
			return fail("SOCKS5 用户名或密码被拒绝", nil)
		}
	case 255:
		return fail("SOCKS5 代理不接受认证方式", nil)
	default:
		return fail("SOCKS5 代理选择了不支持的认证方式", nil)
	}
	request := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			request = append(request, 1)
			request = append(request, v4...)
		} else {
			request = append(request, 4)
			request = append(request, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return fail("SOCKS5 目标域名长度无效", nil)
		}
		request = append(request, 3, byte(len(host)))
		request = append(request, host...)
	}
	request = append(request, byte(port>>8), byte(port))
	if _, err := conn.Write(request); err != nil {
		return fail("SOCKS5 CONNECT 写入失败", err)
	}
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return fail("SOCKS5 CONNECT 响应失败", err)
	}
	if head[0] != 5 || head[1] != 0 {
		return fail(fmt.Sprintf("SOCKS5 CONNECT 被拒绝（错误码 %d）", head[1]), nil)
	}
	var discard int
	switch head[3] {
	case 1:
		discard = 4 + 2
	case 4:
		discard = 16 + 2
	case 3:
		var size [1]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return fail("SOCKS5 绑定地址读取失败", err)
		}
		discard = int(size[0]) + 2
	default:
		return fail("SOCKS5 绑定地址类型无效", nil)
	}
	if _, err := io.CopyN(io.Discard, conn, int64(discard)); err != nil {
		return fail("SOCKS5 绑定地址读取失败", err)
	}
	return conn, nil
}

func (e Endpoint) dialSOCKS4(ctx context.Context, host string, port int) (net.Conn, error) {
	conn, err := e.dialProxy(ctx)
	if err != nil {
		return nil, err
	}
	fail := func(text string, cause error) (net.Conn, error) {
		_ = conn.Close()
		if cause != nil {
			return nil, fmt.Errorf("%s: %w", text, cause)
		}
		return nil, errors.New(text)
	}
	user := e.Username
	if user == "" {
		user = e.Password // some lists put the SOCKS4 userid in the password slot
	}
	req := []byte{4, 1, byte(port >> 8), byte(port)}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		v4 := ip.To4()
		if v4 == nil {
			return fail("SOCKS4 不支持 IPv6 目标", nil)
		}
		req = append(req, v4...)
		req = append(req, []byte(user)...)
		req = append(req, 0)
	} else {
		// 0.0.0.x signals a SOCKS4a request with the domain following the userid.
		req = append(req, 0, 0, 0, 1)
		req = append(req, []byte(user)...)
		req = append(req, 0)
		req = append(req, []byte(host)...)
		req = append(req, 0)
	}
	if _, err := conn.Write(req); err != nil {
		return fail("SOCKS4 请求发送失败", err)
	}
	var resp [8]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fail("SOCKS4 应答读取失败", err)
	}
	if resp[0] != 0 {
		return fail("SOCKS4 应答版本异常", nil)
	}
	if resp[1] != 0x5A {
		return fail(fmt.Sprintf("SOCKS4 连接目标失败（错误码 0x%02x）", resp[1]), nil)
	}
	return conn, nil
}
