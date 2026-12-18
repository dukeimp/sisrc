package proxyvpn

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

// 本文件实现「明文代理」出口：HTTP CONNECT 与 SOCKS5 / SOCKS4。
//
// 这类节点在公开代理列表里就是一行 ip:port + 协议名，没有协商密钥、没有加密层，
// 代理服务器负责替你连目标。延迟比隧道协议低，但全程明文（HTTPS 目标仍是
// 端到端加密），只适合当备用出口，不要用来承载敏感凭据。
type proxyDialer struct {
	wireStream
	kind string // http / socks5 / socks4
}

func (d *proxyDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "" && !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("只支持 TCP 目标，收到 %s", network)
	}
	host, port, err := buildTargetAddr(addr)
	if err != nil {
		return nil, err
	}
	switch d.kind {
	case "socks5":
		return d.dialSOCKS5(ctx, host, port)
	case "socks4":
		return d.dialSOCKS4(ctx, host, port)
	}
	return d.dialHTTP(ctx, host, port)
}

// dialProxyRaw 连上代理服务器本身；https 代理先套一层 TLS（代理常只认 TLS 端口）。
func (d *proxyDialer) dialProxyRaw(ctx context.Context) (net.Conn, error) {
	conn, err := d.wireStream.dialTCP(ctx)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(d.ep.Protocol, "https") {
		return conn, nil
	}
	// 公开代理的证书几乎不可能与 IP 匹配，这里不做主机名校验：TLS 的作用只是
	// 让代理口说得上话，凭据之外的流量本来就是明文的。
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: d.ep.Address})
	if err := tc.HandshakeContext(ctx); err == nil {
		return tc, nil
	}
	// 列表里标成 https 的端点相当一部分其实是明文 CONNECT（标注来自探测器的
	// 猜测），TLS 被拒就换一条连接退回明文，别因为一个错误标签把可用节点丢掉。
	_ = conn.Close()
	plain, derr := d.wireStream.dialTCP(ctx)
	if derr != nil {
		return nil, fmt.Errorf("代理 TLS 握手失败，退回明文也失败：%w", derr)
	}
	return plain, nil
}

func (d *proxyDialer) dialHTTP(ctx context.Context, host string, port int) (net.Conn, error) {
	conn, err := d.dialProxyRaw(ctx)
	if err != nil {
		return nil, err
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	var b strings.Builder
	b.WriteString("CONNECT " + target + " HTTP/1.1\r\n")
	b.WriteString("Host: " + target + "\r\n")
	b.WriteString("Proxy-Connection: Keep-Alive\r\n")
	if d.ep.Username != "" {
		token := base64.StdEncoding.EncodeToString(
			[]byte(d.ep.Username + ":" + d.ep.Password))
		b.WriteString("Proxy-Authorization: Basic " + token + "\r\n")
	}
	b.WriteString("\r\n")
	if err := writeAll(conn, []byte(b.String())); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("写 CONNECT 请求失败：%w", err)
	}
	br := bufio.NewReader(conn)
	// 响应头可能有多行（含 Proxy-Agent 之类），一直读到空行。
	statusLine := ""
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("读代理响应失败：%w", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if statusLine == "" {
			statusLine = line
			if !httpConnectOK(line) {
				_ = conn.Close()
				return nil, fmt.Errorf("代理拒绝 CONNECT：%s", truncateStr(line, 80))
			}
		}
		if line == "" {
			break
		}
	}
	// 响应头之后可能已经跟着目标的少量数据，必须透过 bufio 读，不能丢。
	return &bufConn{Conn: conn, r: br}, nil
}

func httpConnectOK(statusLine string) bool {
	f := strings.Fields(statusLine)
	if len(f) < 2 || !strings.HasPrefix(strings.ToUpper(f[0]), "HTTP/") {
		return false
	}
	return f[1] == "200"
}

func (d *proxyDialer) dialSOCKS5(ctx context.Context, host string, port int) (net.Conn, error) {
	conn, err := d.dialProxyRaw(ctx)
	if err != nil {
		return nil, err
	}
	fail := func(msg string, e error) (net.Conn, error) {
		_ = conn.Close()
		if e == nil {
			return nil, fmt.Errorf("%s", msg)
		}
		return nil, fmt.Errorf("%s：%w", msg, e)
	}
	methods := []byte{0x00}
	useAuth := d.ep.Username != ""
	if useAuth {
		methods = append(methods, 0x02)
	}
	greet := append([]byte{0x05, byte(len(methods))}, methods...)
	if err := writeAll(conn, greet); err != nil {
		return fail("SOCKS5 握手失败", err)
	}
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return fail("SOCKS5 握手失败", err)
	}
	if head[0] != 0x05 {
		return fail(fmt.Sprintf("SOCKS5 版本不符（0x%02x）", head[0]), nil)
	}
	switch head[1] {
	case 0x00:
	case 0x02:
		if !useAuth {
			return fail("代理要求用户名密码，但节点没配", nil)
		}
		u, p := d.ep.Username, d.ep.Password
		buf := []byte{0x01, byte(len(u))}
		buf = append(buf, u...)
		buf = append(buf, byte(len(p)))
		buf = append(buf, p...)
		if err := writeAll(conn, buf); err != nil {
			return fail("SOCKS5 认证失败", err)
		}
		ar := make([]byte, 2)
		if _, err := io.ReadFull(conn, ar); err != nil {
			return fail("SOCKS5 认证失败", err)
		}
		if ar[1] != 0x00 {
			return fail("SOCKS5 用户名密码被拒绝", nil)
		}
	case 0xFF:
		return fail("代理不接受任何认证方式", nil)
	default:
		return fail(fmt.Sprintf("代理选择了不支持的认证方式 0x%02x", head[1]), nil)
	}

	// CONNECT 请求：域名交给代理去解析（这批代理基本都是这样用的）。
	var req []byte
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append([]byte{0x05, 0x01, 0x00, 0x01}, v4...)
		} else {
			req = append([]byte{0x05, 0x01, 0x00, 0x04}, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return fail("目标域名过长", nil)
		}
		req = append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if err := writeAll(conn, req); err != nil {
		return fail("SOCKS5 请求发送失败", err)
	}
	rep := make([]byte, 4)
	if _, err := io.ReadFull(conn, rep); err != nil {
		return fail("SOCKS5 应答读取失败", err)
	}
	if rep[1] != 0x00 {
		return fail("SOCKS5 连接目标失败（"+socks5ErrText(rep[1])+"）", nil)
	}
	// 丢弃绑定地址与端口。
	switch rep[3] {
	case 0x01:
		if _, err := io.CopyN(io.Discard, conn, 4+2); err != nil {
			return fail("SOCKS5 应答读取失败", err)
		}
	case 0x04:
		if _, err := io.CopyN(io.Discard, conn, 16+2); err != nil {
			return fail("SOCKS5 应答读取失败", err)
		}
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return fail("SOCKS5 应答读取失败", err)
		}
		if _, err := io.CopyN(io.Discard, conn, int64(l[0])+2); err != nil {
			return fail("SOCKS5 应答读取失败", err)
		}
	default:
		return fail("SOCKS5 应答地址类型异常", nil)
	}
	return conn, nil
}

func (d *proxyDialer) dialSOCKS4(ctx context.Context, host string, port int) (net.Conn, error) {
	conn, err := d.dialProxyRaw(ctx)
	if err != nil {
		return nil, err
	}
	fail := func(msg string, e error) (net.Conn, error) {
		_ = conn.Close()
		if e == nil {
			return nil, fmt.Errorf("%s", msg)
		}
		return nil, fmt.Errorf("%s：%w", msg, e)
	}
	user := d.ep.Username
	if user == "" {
		user = d.ep.Password // 有些列表把 userid 写在 password 位
	}
	req := []byte{0x04, 0x01, byte(port >> 8), byte(port)}
	if ip := net.ParseIP(host); ip != nil {
		v4 := ip.To4()
		if v4 == nil {
			return fail("SOCKS4 不支持 IPv6 目标", nil)
		}
		req = append(req, v4...)
		req = append(req, []byte(user)...)
		req = append(req, 0x00)
	} else {
		// 0.0.0.x 表示「域名在后面」，即 SOCKS4a。
		req = append(req, 0x00, 0x00, 0x00, 0x01)
		req = append(req, []byte(user)...)
		req = append(req, 0x00)
		req = append(req, []byte(host)...)
		req = append(req, 0x00)
	}
	if err := writeAll(conn, req); err != nil {
		return fail("SOCKS4 请求发送失败", err)
	}
	resp := make([]byte, 8)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fail("SOCKS4 应答读取失败", err)
	}
	if resp[0] != 0x00 {
		return fail("SOCKS4 应答版本异常", nil)
	}
	if resp[1] != 0x5A {
		return fail("SOCKS4 连接目标失败（"+socks4ErrText(resp[1])+"）", nil)
	}
	return conn, nil
}

func socks5ErrText(code byte) string {
	switch code {
	case 0x01:
		return "代理内部故障"
	case 0x02:
		return "规则不允许"
	case 0x03:
		return "网络不可达"
	case 0x04:
		return "主机不可达"
	case 0x05:
		return "目标拒绝连接"
	case 0x06:
		return "TTL 过期"
	case 0x07:
		return "不支持的命令"
	case 0x08:
		return "不支持的地址类型"
	}
	return fmt.Sprintf("错误码 0x%02x", code)
}

func socks4ErrText(code byte) string {
	switch code {
	case 0x5B:
		return "请求被拒绝或失败"
	case 0x5C:
		return "代理无法连到 identd"
	case 0x5D:
		return "identd 用户 ID 不匹配"
	}
	return fmt.Sprintf("错误码 0x%02x", code)
}

// bufConn 让响应头之后的已缓冲字节仍然可读。
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
