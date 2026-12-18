package proxyvpn

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/quic"
)

func TestHysteria2TCPRequestShape(t *testing.T) {
	req := buildHysteria2TCPRequest("example.com", 443)
	br := bufio.NewReader(bytes.NewReader(req))
	id, err := readQUICVarint(br)
	if err != nil || id != hy2TCPRequestID {
		t.Fatalf("TCPRequest ID 应为 0x401，实际 %d（%v）", id, err)
	}
	n, err := readQUICVarint(br)
	if err != nil || n != uint64(len("example.com:443")) {
		t.Fatalf("地址长度不对：%d（%v）", n, err)
	}
	addr := make([]byte, int(n))
	if _, err := io.ReadFull(br, addr); err != nil || string(addr) != "example.com:443" {
		t.Fatalf("地址不对：%q（%v）", addr, err)
	}
	pad, err := readQUICVarint(br)
	if err != nil || pad != 0 {
		t.Fatalf("填充长度应为 0，实际 %d（%v）", pad, err)
	}
}

func TestHysteria2TCPResponse(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteByte(0)
	buf.Write(appendQUICVarint(nil, 3))
	buf.WriteString("bad")
	buf.Write(appendQUICVarint(nil, 0))
	status, msg, err := readHysteria2TCPResponse(bufio.NewReader(&buf))
	if err != nil || status != 0 || msg != "bad" {
		t.Fatalf("响应解析错误：status=%d msg=%q err=%v", status, msg, err)
	}
}

func TestQPACKFieldsRoundTrip(t *testing.T) {
	fields := [][2]string{
		{":method", "POST"},
		{":path", "/auth"},
		{"hysteria-auth", "secret"},
		{"hysteria-cc-rx", "0"},
	}
	encoded := encodeQPACKFields(fields)
	// HEADERS payload 必须以 QPACK field-section 前缀开头：RIC=0、Base=0。
	// 漏掉这两个 varint 会让标准 HTTP/3 服务端报 “Error parsing headers”。
	if len(encoded) < 2 || encoded[0] != 0 || encoded[1] != 0 {
		t.Fatalf("QPACK 缺少 RIC/Base 前缀：%x", encoded[:min(2, len(encoded))])
	}
	got, err := decodeQPACKFields(encoded)
	if err != nil {
		t.Fatalf("QPACK 解析失败：%v", err)
	}
	for _, f := range fields {
		if got[f[0]] != f[1] {
			t.Errorf("字段 %s：want=%q got=%q", f[0], f[1], got[f[0]])
		}
	}
}

func TestHysteria2PortHopping(t *testing.T) {
	p, err := pickHysteria2Port(443, "")
	if err != nil || p != 443 {
		t.Fatalf("无 mport 应使用默认端口：%d %v", p, err)
	}
	for _, m := range []string{"5000-5003", "5000", "5000-5003,6000"} {
		for i := 0; i < 20; i++ {
			p, err := pickHysteria2Port(443, m)
			if err != nil {
				t.Fatalf("mport=%s 解析失败：%v", m, err)
			}
			if p == 443 {
				t.Fatalf("mport=%s 不应回落到默认端口", m)
			}
		}
	}
	if _, err := pickHysteria2Port(443, "abc"); err == nil {
		t.Fatal("非法 mport 应报错")
	}
}

func TestSalamanderPacketRoundTrip(t *testing.T) {
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	go func() {
		obfs := &salamanderPacketConn{PacketConn: server, key: []byte("key")}
		buf := make([]byte, 1500)
		for {
			n, addr, err := obfs.ReadFrom(buf)
			if err != nil {
				return
			}
			out := append([]byte(nil), buf[:n]...)
			if _, err := obfs.WriteTo(out, addr); err != nil {
				return
			}
		}
	}()

	obfs := &salamanderPacketConn{PacketConn: client, key: []byte("key")}
	_ = obfs.SetReadDeadline(time.Now().Add(5 * time.Second))
	want := []byte("hello hysteria2")
	if _, err := obfs.WriteTo(want, server.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1500)
	n, _, err := obfs.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("混淆往返内容不一致：%q", buf[:n])
	}
	// 错误密码应解不出原文。
	wrong := &salamanderPacketConn{PacketConn: client, key: []byte("bad")}
	_ = wrong.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = wrong.WriteTo(want, server.LocalAddr())
	n, _, err = wrong.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(buf[:n], want) {
		t.Fatal("错误混淆密码不应解出原文")
	}
}

func TestWireAcceptsHysteria2(t *testing.T) {
	d, err := newWireDialer(wireEndpoint{
		Name: "hy2", Protocol: "hysteria2", Address: "example.com", Port: 443,
		Password: "secret", SNI: "example.com", Insecure: true,
	})
	if err != nil {
		t.Fatalf("hysteria2 应被内置引擎支持：%v", err)
	}
	if _, ok := d.(*hysteria2Dialer); !ok {
		t.Fatalf("应返回 hysteria2Dialer，实际 %T", d)
	}
	for _, ep := range []wireEndpoint{
		{Name: "no pwd", Protocol: "hysteria2", Address: "a.b", Port: 443},
		{Name: "gecko", Protocol: "hysteria2", Address: "a.b", Port: 443, Password: "p", Obfs: "gecko"},
		{Name: "salamander no pwd", Protocol: "hysteria2", Address: "a.b", Port: 443, Password: "p", Obfs: "salamander"},
		{Name: "bad mport", Protocol: "hysteria2", Address: "a.b", Port: 443, Password: "p", MPort: "abc"},
	} {
		if _, err := newWireDialer(ep); err == nil {
			t.Errorf("%s 应被拒绝", ep.Name)
		}
	}
}

// hy2TestServer 是一个最小 Hysteria2 mock：QUIC + HTTP/3 认证 + TCP 回显。
func hy2TestServer(t *testing.T) (port int, closeFn func()) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := quic.NewEndpoint(pc, &quic.Config{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13},
	})
	if err != nil {
		_ = pc.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for {
			conn, err := endpoint.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				defer conn.Abort(nil)
				// 客户端会先开 3 条 HTTP/3 单向流，跳过它们。
				var auth *quic.Stream
				for i := 0; i < 8; i++ {
					s, err := conn.AcceptStream(ctx)
					if err != nil {
						return
					}
					if s.IsReadOnly() {
						continue
					}
					auth = s
					break
				}
				if auth == nil {
					return
				}
				br := bufio.NewReader(auth)
				typ, payload, err := readH3Frame(br)
				if err != nil || typ != h3FrameHeaders {
					return
				}
				fields, err := decodeQPACKFields(payload)
				if err != nil || fields[":path"] != "/auth" || fields["hysteria-auth"] != "secret" {
					return
				}
				if err := writeH3Frame(auth, h3FrameHeaders, encodeQPACKFields([][2]string{{":status", "233"}})); err != nil {
					return
				}
				_ = auth.Flush()
				_ = auth.CloseWrite()

				stream, err := conn.AcceptStream(ctx)
				if err != nil {
					return
				}
				sbr := bufio.NewReader(stream)
				id, _ := readQUICVarint(sbr)
				n, _ := readQUICVarint(sbr)
				addr := make([]byte, int(n))
				_, _ = io.ReadFull(sbr, addr)
				_, _ = readQUICVarint(sbr)
				if id != hy2TCPRequestID || !strings.HasSuffix(string(addr), ":80") {
					return
				}
				resp := append([]byte{0}, appendQUICVarint(nil, 0)...)
				resp = append(resp, appendQUICVarint(nil, 0)...)
				if err := writeAll(stream, resp); err != nil {
					return
				}
				if err := stream.Flush(); err != nil {
					return
				}
				buf := make([]byte, 4096)
				for {
					n, err := sbr.Read(buf)
					if n > 0 {
						_, _ = stream.Write(buf[:n])
						_ = stream.Flush()
					}
					if err != nil {
						break
					}
				}
				_ = stream.CloseWrite()
			}()
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port, func() {
		cancel()
		_ = endpoint.Close(context.Background())
	}
}

func TestHysteria2EndToEnd(t *testing.T) {
	port, closeFn := hy2TestServer(t)
	defer closeFn()

	d, err := newWireDialer(wireEndpoint{
		Name: "local-hy2", Protocol: "hysteria2", Address: "127.0.0.1", Port: port,
		Password: "secret", SNI: "localhost", Insecure: true,
	})
	if err != nil {
		t.Fatalf("构造拨号器失败：%v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "example.com:"+strconv.Itoa(80))
	if err != nil {
		t.Fatalf("Hysteria2 拨号失败：%v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	want := "hello hysteria2"
	if _, err := io.WriteString(conn, want); err != nil {
		t.Fatalf("写数据失败：%v", err)
	}
	got, err := io.ReadAll(io.LimitReader(conn, int64(len(want))))
	if err != nil {
		t.Fatalf("读数据失败：%v", err)
	}
	if string(got) != want {
		t.Fatalf("回显内容不对：want=%q got=%q", want, got)
	}
}
