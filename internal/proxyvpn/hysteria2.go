package proxyvpn

// Hysteria2 出站客户端。协议流程（hysteria.network/docs/developers/Protocol）：
//   1. QUIC + TLS 1.3（ALPN 默认 h3）
//   2. HTTP/3 POST /auth，带 Hysteria-Auth 凭据；服务端回 233 表示认证通过
//   3. 每条 TCP 连接开一条双向 QUIC 流，先发 TCPRequest（varint 帧），
//      收到 TCPResponse(status=0) 后这条流就是「客户端 ↔ 目标」的裸管道
//
// QUIC 使用项目已有的 golang.org/x/net/quic，HTTP/3 认证层见 h3.go。

import (
	"bufio"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/net/quic"
)

const (
	hy2TCPRequestID = 0x401
	hy2MaxFrameLen  = 1 << 20
)

type hysteria2Dialer struct {
	wireStream
}

func (d *hysteria2Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "" && !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("只支持 TCP 目标，收到 %s", network)
	}
	host, port, err := buildTargetAddr(addr)
	if err != nil {
		return nil, err
	}
	ep := d.ep
	nodePort, err := pickHysteria2Port(ep.Port, ep.MPort)
	if err != nil {
		return nil, &wireUnsupported{Node: ep.Name, Detail: err.Error()}
	}
	remote := net.JoinHostPort(ep.Address, strconv.Itoa(nodePort))

	dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	udpConn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, fmt.Errorf("创建 UDP 连接失败：%w", err)
	}
	var packetConn net.PacketConn = udpConn
	switch strings.ToLower(strings.TrimSpace(ep.Obfs)) {
	case "", "none":
	case "salamander":
		if strings.TrimSpace(ep.ObfsPwd) == "" {
			_ = udpConn.Close()
			return nil, &wireUnsupported{Node: ep.Name, Detail: "salamander 混淆缺少 obfs-password"}
		}
		packetConn = &salamanderPacketConn{PacketConn: udpConn, key: []byte(ep.ObfsPwd)}
	default:
		_ = udpConn.Close()
		return nil, &wireUnsupported{Node: ep.Name, Detail: "暂不支持混淆 " + ep.Obfs}
	}

	endpoint, err := quic.NewEndpoint(packetConn, nil)
	if err != nil {
		_ = packetConn.Close()
		return nil, fmt.Errorf("创建 QUIC 端点失败：%w", err)
	}
	fail := func(err error) (net.Conn, error) {
		_ = endpoint.Close(context.Background())
		return nil, err
	}

	// pinSHA256 模式下必须关闭标准 CA 链校验：hysteria2 节点常用伪装证书
	// （如 *.apple.com、*.biliimg.com），Go 的 x509 会因“not standards compliant”
	// 直接拒绝，根本走不到我们的指纹比对。改由 VerifyPeerCertificate 校验指纹。
	pin := strings.TrimSpace(ep.PinSHA256)
	tlsCfg := &tls.Config{
		ServerName:            firstNonEmptyStr(ep.SNI, hostOnlyStr(ep.Address), ep.Address),
		InsecureSkipVerify:    ep.Insecure || pin != "",
		NextProtos:            []string{firstNonEmptyStr(ep.ALPN, "h3")},
		MinVersion:            tls.VersionTLS13,
		VerifyPeerCertificate: hy2CertVerifier(pin),
	}
	qconn, err := endpoint.Dial(dialCtx, "udp", remote, &quic.Config{
		TLSConfig:        tlsCfg,
		HandshakeTimeout: 12 * time.Second,
		MaxIdleTimeout:   5 * time.Minute,
	})
	if err != nil {
		return fail(fmt.Errorf("QUIC 握手失败（%s）：%w", remote, err))
	}
	if err := hy2Authenticate(dialCtx, qconn, ep.Password); err != nil {
		return fail(err)
	}

	stream, err := qconn.NewStream(dialCtx)
	if err != nil {
		return fail(fmt.Errorf("打开 Hysteria2 流失败：%w", err))
	}
	stream.SetWriteContext(dialCtx)
	stream.SetReadContext(dialCtx)
	if err := writeHysteria2TCPRequest(stream, host, port); err != nil {
		return fail(fmt.Errorf("写 Hysteria2 请求失败：%w", err))
	}
	if err := stream.Flush(); err != nil {
		return fail(fmt.Errorf("发送 Hysteria2 请求失败：%w", err))
	}
	status, msg, err := readHysteria2TCPResponse(bufio.NewReader(stream))
	if err != nil {
		return fail(fmt.Errorf("读 Hysteria2 响应失败：%w", err))
	}
	if status != 0 {
		return fail(fmt.Errorf("Hysteria2 连接目标 %s 失败：%s", addr, msg))
	}
	// 握手完成后把流的上下文交还给连接自身的生命周期。
	stream.SetWriteContext(context.Background())
	stream.SetReadContext(context.Background())
	return newHysteria2Conn(stream, qconn, endpoint), nil
}

// hy2Authenticate 完成 HTTP/3 认证。HTTP/3 要求先开控制流和 QPACK 流，
// 之后再在双向流上发 HEADERS 帧。
func hy2Authenticate(ctx context.Context, conn *quic.Conn, password string) error {
	for _, streamType := range []uint64{h3StreamTypeControl, h3StreamTypeQPACKEncoder, h3StreamTypeQPACKDecoder} {
		s, err := conn.NewSendOnlyStream(ctx)
		if err != nil {
			return fmt.Errorf("打开 HTTP/3 流失败：%w", err)
		}
		if err := writeH3StreamType(s, streamType); err != nil {
			return err
		}
		if streamType == h3StreamTypeControl {
			if err := writeH3Frame(s, h3FrameSettings, nil); err != nil {
				return err
			}
		}
		if err := s.Flush(); err != nil {
			return err
		}
	}
	req, err := conn.NewStream(ctx)
	if err != nil {
		return fmt.Errorf("打开 HTTP/3 请求流失败：%w", err)
	}
	req.SetWriteContext(ctx)
	req.SetReadContext(ctx)
	padding := make([]byte, 16)
	_, _ = cryptorand.Read(padding)
	fields := [][2]string{
		{":method", "POST"},
		{":scheme", "https"},
		{":authority", "hysteria"},
		{":path", "/auth"},
		{"hysteria-auth", password},
		{"hysteria-cc-rx", "0"},
		{"hysteria-padding", hex.EncodeToString(padding)},
	}
	if err := writeH3Frame(req, h3FrameHeaders, encodeQPACKFields(fields)); err != nil {
		return fmt.Errorf("写 Hysteria2 认证请求失败：%w", err)
	}
	if err := req.Flush(); err != nil {
		return err
	}
	br := bufio.NewReader(req)
	for {
		typ, payload, err := readH3Frame(br)
		if err != nil {
			return fmt.Errorf("读 Hysteria2 认证响应失败：%w", err)
		}
		if typ != h3FrameHeaders {
			continue // DATA / 其它帧忽略
		}
		got, err := decodeQPACKFields(payload)
		if err != nil {
			return fmt.Errorf("解析 Hysteria2 认证响应失败：%w", err)
		}
		status := statusFromH3Fields(got)
		if status != "233" {
			return fmt.Errorf("Hysteria2 认证失败（HTTP 状态 %s，请检查密码/TLS 参数）", status)
		}
		return nil
	}
}

// buildHysteria2TCPRequest 输出 TCPRequest：
// [varint 0x401] [varint 地址长度] [host:port] [varint 填充长度 0]
func buildHysteria2TCPRequest(host string, port int) []byte {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	buf := appendQUICVarint(nil, hy2TCPRequestID)
	buf = appendQUICVarint(buf, uint64(len(addr)))
	buf = append(buf, addr...)
	return appendQUICVarint(buf, 0)
}

func writeHysteria2TCPRequest(w io.Writer, host string, port int) error {
	return writeAll(w, buildHysteria2TCPRequest(host, port))
}

// readHysteria2TCPResponse 读 TCPResponse：
// [uint8 status] [varint 消息长度] [消息] [varint 填充长度] [填充]
func readHysteria2TCPResponse(r *bufio.Reader) (byte, string, error) {
	status, err := r.ReadByte()
	if err != nil {
		return 0, "", err
	}
	n, err := readQUICVarint(r)
	if err != nil {
		return 0, "", err
	}
	if n > hy2MaxFrameLen {
		return 0, "", fmt.Errorf("Hysteria2 响应消息过长：%d", n)
	}
	msg := make([]byte, int(n))
	if _, err := io.ReadFull(r, msg); err != nil {
		return 0, "", err
	}
	pad, err := readQUICVarint(r)
	if err != nil {
		return 0, "", err
	}
	if pad > hy2MaxFrameLen {
		return 0, "", fmt.Errorf("Hysteria2 响应填充过长：%d", pad)
	}
	if _, err := io.CopyN(io.Discard, r, int64(pad)); err != nil {
		return 0, "", err
	}
	return status, string(msg), nil
}

// hy2CertVerifier 支持 Hysteria2 官方的 hex(DER SHA-256) 指纹，也兼容
// V2Ray 常用的 base64(DER SHA-256) 与 base64(SPKI SHA-256)。
func hy2CertVerifier(pin string) func([][]byte, [][]*x509.Certificate) error {
	pin = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(pin, ":", "")))
	pin = strings.TrimPrefix(pin, "sha256:")
	if pin == "" {
		return nil
	}
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		for _, raw := range rawCerts {
			sum := sha256.Sum256(raw)
			if hex.EncodeToString(sum[:]) == pin || base64.StdEncoding.EncodeToString(sum[:]) == pin {
				return nil
			}
			cert, err := x509.ParseCertificate(raw)
			if err != nil {
				continue
			}
			spki := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
			if hex.EncodeToString(spki[:]) == pin || base64.StdEncoding.EncodeToString(spki[:]) == pin {
				return nil
			}
		}
		return fmt.Errorf("证书指纹不匹配 pinSHA256=%s", pin)
	}
}

// pickHysteria2Port 支持 mport 的端口跳跃：每次拨号从候选端口里选一个。
func pickHysteria2Port(base int, mport string) (int, error) {
	text := strings.TrimSpace(mport)
	if text == "" {
		return base, nil
	}
	var ports []int
	for _, part := range strings.Split(text, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, ok := strings.Cut(part, "-")
		if !ok {
			p, err := strconv.Atoi(part)
			if err != nil || p < 1 || p > 65535 {
				return 0, fmt.Errorf("mport 端口非法：%s", part)
			}
			ports = append(ports, p)
			continue
		}
		l, err1 := strconv.Atoi(strings.TrimSpace(lo))
		h, err2 := strconv.Atoi(strings.TrimSpace(hi))
		if err1 != nil || err2 != nil || l < 1 || h > 65535 || l > h {
			return 0, fmt.Errorf("mport 端口范围非法：%s", part)
		}
		ports = append(ports, l+mathrand.IntN(h-l+1))
	}
	if len(ports) == 0 {
		return 0, errors.New("mport 没有有效端口")
	}
	return ports[mathrand.IntN(len(ports))], nil
}

// salamanderPacketConn 实现 Hysteria2 的 Salamander 混淆：
// 每个 UDP 包前加 8 字节盐，用 BLAKE2b-256(key+salt) 对载荷做 XOR。
type salamanderPacketConn struct {
	net.PacketConn
	key []byte
}

func (c *salamanderPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	salt := make([]byte, 8)
	if _, err := cryptorand.Read(salt); err != nil {
		return 0, err
	}
	mask := blake2b.Sum256(append(append([]byte(nil), c.key...), salt...))
	out := make([]byte, 8+len(b))
	copy(out, salt)
	for i := range b {
		out[8+i] = b[i] ^ mask[i%len(mask)]
	}
	if _, err := c.PacketConn.WriteTo(out, addr); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *salamanderPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(b)
	if err != nil {
		return 0, addr, err
	}
	if n <= 8 {
		return 0, addr, errors.New("Salamander 混淆包过短")
	}
	mask := blake2b.Sum256(append(append([]byte(nil), c.key...), b[:8]...))
	for i := 8; i < n; i++ {
		b[i] ^= mask[(i-8)%len(mask)]
	}
	copy(b, b[8:n])
	return n - 8, addr, nil
}

// hysteria2Conn 把 QUIC Stream 适配成 net.Conn，供本地代理透明转发。
type hysteria2Conn struct {
	stream   *quic.Stream
	conn     *quic.Conn
	endpoint *quic.Endpoint
	local    net.Addr
	remote   net.Addr

	readMu, writeMu sync.Mutex
	cancelRead      context.CancelFunc
	cancelWrite     context.CancelFunc
	closeOnce       sync.Once
}

func newHysteria2Conn(stream *quic.Stream, conn *quic.Conn, endpoint *quic.Endpoint) *hysteria2Conn {
	local := net.UDPAddrFromAddrPort(conn.LocalAddr())
	remote := net.UDPAddrFromAddrPort(conn.RemoteAddr())
	return &hysteria2Conn{
		stream: stream, conn: conn, endpoint: endpoint,
		local: local, remote: remote,
	}
}

func (c *hysteria2Conn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.stream.Read(p)
}

func (c *hysteria2Conn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	n, err := c.stream.Write(p)
	if err != nil {
		return n, err
	}
	// x/net/quic 的 Write 默认先缓存在流里；代理转发必须立刻发出去，
	// 否则对端等响应、这边等更多数据，会形成死锁。
	if err := c.stream.Flush(); err != nil {
		return n, err
	}
	return n, nil
}

func (c *hysteria2Conn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.stream.CloseWrite()
}

func (c *hysteria2Conn) Close() error {
	c.closeOnce.Do(func() {
		c.readMu.Lock()
		if c.cancelRead != nil {
			c.cancelRead()
		}
		c.readMu.Unlock()
		_ = c.stream.CloseRead()
		c.writeMu.Lock()
		if c.cancelWrite != nil {
			c.cancelWrite()
		}
		_ = c.stream.CloseWrite()
		c.writeMu.Unlock()
		c.conn.Abort(nil)
		_ = c.endpoint.Close(context.Background())
	})
	return nil
}

func (c *hysteria2Conn) LocalAddr() net.Addr  { return c.local }
func (c *hysteria2Conn) RemoteAddr() net.Addr { return c.remote }

func (c *hysteria2Conn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *hysteria2Conn) SetReadDeadline(t time.Time) error {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.cancelRead != nil {
		c.cancelRead()
		c.cancelRead = nil
	}
	ctx := context.Background()
	if !t.IsZero() {
		ctx, c.cancelRead = context.WithDeadline(ctx, t)
	}
	c.stream.SetReadContext(ctx)
	return nil
}

func (c *hysteria2Conn) SetWriteDeadline(t time.Time) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.cancelWrite != nil {
		c.cancelWrite()
		c.cancelWrite = nil
	}
	ctx := context.Background()
	if !t.IsZero() {
		ctx, c.cancelWrite = context.WithDeadline(ctx, t)
	}
	c.stream.SetWriteContext(ctx)
	return nil
}

var _ net.Conn = (*hysteria2Conn)(nil)

// 保证 netip 包被使用：LocalAddr/RemoteAddr 返回的是标准 net.Addr。
