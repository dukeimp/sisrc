package proxyvpn

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	openvpn "github.com/n0madic/go-openvpn"
	"github.com/n0madic/go-openvpn/pkg/netstack"
	"github.com/n0madic/go-openvpn/pkg/ovpn"
)

const (
	openVPNProfileLimit   = 1 << 20
	openVPNHandshakeTime  = 45 * time.Second
	openVPNDialTime       = 30 * time.Second
	openVPNHandshakeLimit = 30 * time.Second
)

var legacyTLSExporterMu sync.Mutex

// ensureOpenVPNLegacyTLSExporter allows RFC 5705 key export on legacy
// OpenVPN servers that negotiate TLS 1.2 without Extended Master Secret.
// OpenVPN derives its data-channel keys via TLS-EKM; Go disables that export
// by default for non-EMS TLS 1.2 connections. GODEBUG is watched dynamically
// by the runtime, so os.Setenv takes effect before the handshake.
func ensureOpenVPNLegacyTLSExporter() {
	legacyTLSExporterMu.Lock()
	defer legacyTLSExporterMu.Unlock()
	current := os.Getenv("GODEBUG")
	for _, item := range strings.Split(current, ",") {
		if strings.TrimSpace(item) == "tlsunsafeekm=1" {
			return
		}
	}
	next := "tlsunsafeekm=1"
	if strings.TrimSpace(current) != "" {
		next = current + ",tlsunsafeekm=1"
	}
	_ = os.Setenv("GODEBUG", next)
}

// OpenVPNConnectConfig contains secrets only in memory. The server decrypts the
// persisted profile and password immediately before calling ConnectOpenVPN.
type OpenVPNConnectConfig struct {
	Profile               string
	Username              string
	Password              string
	AllowNoServerIdentity bool
}

// ParseOpenVPNProfile validates an untrusted profile without reading external
// files. Inline certificates and caller-supplied credentials remain supported.
func ParseOpenVPNProfile(profile, username, password string, allowNoServerIdentity bool) (*ovpn.Parsed, error) {
	if strings.TrimSpace(profile) == "" {
		return nil, errors.New("请上传 .ovpn 配置")
	}
	if len(profile) > openVPNProfileLimit {
		return nil, errors.New(".ovpn 配置不能超过 1 MiB")
	}
	parsed, err := ovpn.Parse(strings.NewReader(profile), &ovpn.ParseOptions{
		InlineOnly:                      true,
		Username:                        username,
		Password:                        password,
		AllowNoServerIdentity:           allowNoServerIdentity,
		AllowNoControlChannelProtection: true,
	})
	if err != nil {
		return nil, fmt.Errorf("解析 .ovpn 失败: %w", err)
	}
	if parsed.AuthUserPass && (username == "" || password == "") {
		return nil, errors.New("该配置需要 auth-user-pass，请填写账号和密码")
	}
	return parsed, nil
}

// OpenVPNTunnel owns one in-process OpenVPN session and its loopback SOCKS5
// listener. No TUN device, host route, external executable or system DNS is used.
type OpenVPNTunnel struct {
	client    *openvpn.Client
	stack     *netstack.Net
	listener  net.Listener
	listenURL string
	cancel    context.CancelFunc
	done      chan struct{}

	closeOnce sync.Once
	closeErr  error
	errMu     sync.RWMutex
	serveErr  error
}

// ConnectOpenVPN dials the profile and starts a SOCKS5 listener on an
// OS-assigned loopback port. The returned tunnel is closed by parent context
// cancellation, an unrecoverable VPN error, or Close.
func ConnectOpenVPN(parent context.Context, input OpenVPNConnectConfig) (*OpenVPNTunnel, error) {
	parsed, err := ParseOpenVPNProfile(input.Profile, input.Username, input.Password, input.AllowNoServerIdentity)
	if err != nil {
		return nil, err
	}
	ensureOpenVPNLegacyTLSExporter()
	cfg := parsed.Config
	cfg.HandshakeTimeout = openVPNHandshakeTime
	cfg.AutoReconnect = true
	cfg.MaxConsecutiveStalls = 3
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	dialCtx, dialCancel := context.WithTimeout(parent, openVPNHandshakeTime+10*time.Second)
	defer dialCancel()
	client, err := openvpn.Dial(dialCtx, cfg)
	if err != nil {
		return nil, fmt.Errorf("OpenVPN 拨号失败: %w", err)
	}
	stack, err := netstack.New(client)
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("初始化用户态网络栈失败: %w", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = stack.Close()
		_ = client.Close()
		return nil, fmt.Errorf("创建本地 SOCKS5 监听失败: %w", err)
	}
	ctx, cancel := context.WithCancel(parent)
	tunnel := &OpenVPNTunnel{
		client: client, stack: stack, listener: listener,
		listenURL: "socks5://" + listener.Addr().String(), cancel: cancel,
		done: make(chan struct{}),
	}
	go tunnel.serve(ctx)
	go func() {
		select {
		case <-ctx.Done():
			_ = tunnel.Close()
		case <-client.Unrecoverable():
			_ = tunnel.Close()
		case <-tunnel.done:
		}
	}()
	return tunnel, nil
}

func (t *OpenVPNTunnel) ListenURL() string     { return t.listenURL }
func (t *OpenVPNTunnel) Done() <-chan struct{} { return t.done }
func (t *OpenVPNTunnel) Err() error {
	t.errMu.RLock()
	defer t.errMu.RUnlock()
	return t.serveErr
}

func (t *OpenVPNTunnel) Close() error {
	t.closeOnce.Do(func() {
		t.cancel()
		_ = t.listener.Close()
		_ = t.stack.Close()
		_ = t.client.Close()
		select {
		case <-t.done:
		case <-time.After(15 * time.Second):
			t.closeErr = errors.New("关闭 OpenVPN 隧道超时")
		}
	})
	return t.closeErr
}

func (t *OpenVPNTunnel) serve(ctx context.Context) {
	var connections sync.WaitGroup
	defer func() {
		connections.Wait()
		_ = t.listener.Close()
		close(t.done)
	}()
	for {
		conn, err := t.listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			t.errMu.Lock()
			t.serveErr = fmt.Errorf("SOCKS5 监听退出: %w", err)
			t.errMu.Unlock()
			return
		}
		connections.Add(1)
		go func() {
			defer connections.Done()
			t.handleConn(ctx, conn)
		}()
	}
}

func (t *OpenVPNTunnel) handleConn(ctx context.Context, client net.Conn) {
	defer func() { _ = client.Close() }()
	watchDone := make(chan struct{})
	defer close(watchDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = client.Close()
		case <-watchDone:
		}
	}()
	_ = client.SetDeadline(time.Now().Add(openVPNHandshakeLimit))
	reader := bufio.NewReader(client)
	if err := socksGreet(reader, client); err != nil {
		return
	}
	host, port, err := readSocksConnect(reader)
	if err != nil {
		_ = writeSocksReply(client, 0x07)
		return
	}
	_ = client.SetDeadline(time.Time{})
	dialCtx, dialCancel := context.WithTimeout(ctx, openVPNDialTime)
	defer dialCancel()
	ips, err := t.lookupIP(dialCtx, host)
	if err != nil || len(ips) == 0 {
		_ = writeSocksReply(client, 0x04)
		return
	}
	remote, err := t.stack.DialContext(dialCtx, "tcp", net.JoinHostPort(ips[0].String(), strconv.Itoa(port)))
	if err != nil {
		_ = writeSocksReply(client, 0x04)
		return
	}
	defer func() { _ = remote.Close() }()
	if err := writeSocksReply(client, 0x00); err != nil {
		return
	}
	relaySocks(ctx, client, reader, remote)
}

func socksGreet(reader *bufio.Reader, writer io.Writer) error {
	var header [2]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return err
	}
	if header[0] != 0x05 || header[1] == 0 {
		return errors.New("SOCKS5 协商无效")
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(reader, methods); err != nil {
		return err
	}
	for _, method := range methods {
		if method == 0x00 {
			_, err := writer.Write([]byte{0x05, 0x00})
			return err
		}
	}
	_, _ = writer.Write([]byte{0x05, 0xff})
	return errors.New("SOCKS5 客户端不支持免认证回环连接")
}

func readSocksConnect(reader *bufio.Reader) (string, int, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return "", 0, err
	}
	if header[0] != 0x05 || header[1] != 0x01 || header[2] != 0x00 {
		return "", 0, errors.New("仅支持 SOCKS5 CONNECT")
	}
	var host string
	switch header[3] {
	case 0x01:
		var raw [4]byte
		if _, err := io.ReadFull(reader, raw[:]); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom4(raw).String()
	case 0x04:
		var raw [16]byte
		if _, err := io.ReadFull(reader, raw[:]); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom16(raw).String()
	case 0x03:
		length, err := reader.ReadByte()
		if err != nil || length == 0 {
			return "", 0, errors.New("SOCKS5 域名为空")
		}
		raw := make([]byte, int(length))
		if _, err := io.ReadFull(reader, raw); err != nil {
			return "", 0, err
		}
		host = string(raw)
	default:
		return "", 0, errors.New("SOCKS5 地址类型无效")
	}
	var rawPort [2]byte
	if _, err := io.ReadFull(reader, rawPort[:]); err != nil {
		return "", 0, err
	}
	port := int(binary.BigEndian.Uint16(rawPort[:]))
	if host == "" || port == 0 {
		return "", 0, errors.New("SOCKS5 目标无效")
	}
	return host, port, nil
}

func writeSocksReply(writer io.Writer, reply byte) error {
	_, err := writer.Write([]byte{0x05, reply, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	return err
}

func relaySocks(ctx context.Context, client net.Conn, reader *bufio.Reader, remote net.Conn) {
	if buffered := reader.Buffered(); buffered > 0 {
		data, _ := reader.Peek(buffered)
		_, _ = remote.Write(data)
		_, _ = reader.Discard(buffered)
	}
	var copies sync.WaitGroup
	copies.Add(2)
	go func() {
		defer copies.Done()
		_, _ = io.Copy(remote, reader)
		if closer, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = closer.CloseWrite()
		} else {
			_ = remote.Close()
		}
	}()
	go func() {
		defer copies.Done()
		_, _ = io.Copy(client, remote)
		if closer, ok := client.(interface{ CloseWrite() error }); ok {
			_ = closer.CloseWrite()
		} else {
			_ = client.Close()
		}
	}()
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = client.Close()
			_ = remote.Close()
		case <-done:
		}
	}()
	copies.Wait()
	close(done)
}

func (t *OpenVPNTunnel) lookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	if literal, err := netip.ParseAddr(host); err == nil {
		if !usableTunnelIP(literal, t.stack.HasIPv4(), t.stack.HasIPv6()) {
			return nil, errors.New("目标地址类型不受隧道支持")
		}
		return []netip.Addr{literal}, nil
	}
	servers := t.client.PushedOptions().DNS
	if len(servers) == 0 {
		servers = []netip.Addr{netip.AddrFrom4([4]byte{1, 1, 1, 1})}
	}
	var lastErr error
	for _, server := range servers {
		ips, err := t.queryDNS(ctx, server, host)
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("隧道 DNS 没有返回可用地址")
	}
	return nil, lastErr
}

func (t *OpenVPNTunnel) queryDNS(ctx context.Context, server netip.Addr, host string) ([]netip.Addr, error) {
	types := []uint16{dns.TypeA}
	if t.stack.HasIPv6() {
		types = append(types, dns.TypeAAAA)
	}
	ips := make([]netip.Addr, 0, 2)
	var lastErr error
	for _, queryType := range types {
		resolved, err := t.queryDNSOne(ctx, server, host, queryType)
		if err != nil {
			lastErr = err
			continue
		}
		for _, ip := range resolved {
			if usableTunnelIP(ip, t.stack.HasIPv4(), t.stack.HasIPv6()) {
				ips = append(ips, ip)
			}
		}
	}
	if len(ips) > 0 {
		return ips, nil
	}
	return nil, lastErr
}

func (t *OpenVPNTunnel) queryDNSOne(ctx context.Context, server netip.Addr, host string, queryType uint16) ([]netip.Addr, error) {
	request := new(dns.Msg)
	request.SetQuestion(dns.Fqdn(host), queryType)
	wire, err := request.Pack()
	if err != nil {
		return nil, err
	}
	conn, err := t.stack.DialContext(ctx, "udp", net.JoinHostPort(server.String(), "53"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	deadline := time.Now().Add(4 * time.Second)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(wire); err != nil {
		return nil, err
	}
	buffer := make([]byte, 65535)
	n, err := conn.Read(buffer)
	if err != nil {
		return nil, err
	}
	response := new(dns.Msg)
	if err := response.Unpack(buffer[:n]); err != nil {
		return nil, err
	}
	if response.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("DNS 响应码 %s", dns.RcodeToString[response.Rcode])
	}
	ips := make([]netip.Addr, 0, len(response.Answer))
	for _, answer := range response.Answer {
		switch record := answer.(type) {
		case *dns.A:
			if raw := record.A.To4(); raw != nil {
				if ip, ok := netip.AddrFromSlice(raw); ok {
					ips = append(ips, ip)
				}
			}
		case *dns.AAAA:
			if raw := record.AAAA.To16(); raw != nil {
				if ip, ok := netip.AddrFromSlice(raw); ok {
					ips = append(ips, ip)
				}
			}
		}
	}
	return ips, nil
}

func usableTunnelIP(ip netip.Addr, haveV4, haveV6 bool) bool {
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return false
	}
	return ip.Is4() && haveV4 || ip.Is6() && haveV6
}
