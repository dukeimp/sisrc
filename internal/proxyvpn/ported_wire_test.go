package proxyvpn

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestVLESSHeaderShape(t *testing.T) {
	id, err := parseVLESSUUID("a7ebb2ac-90cc-4e9e-bf1c-91f0750f27f6")
	if err != nil {
		t.Fatalf("UUID 解析失败：%v", err)
	}
	hdr := buildVLESSHeader(id, "example.com", 443, nil)
	// 1 version + 16 uuid + 1 addon + 1 cmd + 2 port + 1 atyp + 1 len + 11 host
	if len(hdr) != 34 {
		t.Fatalf("VLESS 头长度应为 34，实际 %d", len(hdr))
	}
	if hdr[0] != 0 || hdr[17] != 0 || hdr[18] != 1 {
		t.Fatalf("版本/addon/命令字段不对：%v", hdr[:19])
	}
	if binary.BigEndian.Uint16(hdr[19:21]) != 443 {
		t.Fatalf("端口编码不对：%v", hdr[19:21])
	}
	if hdr[21] != 2 || hdr[22] != byte(len("example.com")) || string(hdr[23:]) != "example.com" {
		t.Fatalf("域名编码不对：%v", hdr[21:])
	}
}

func TestVLESSHeaderIPv4(t *testing.T) {
	id, _ := parseVLESSUUID("00000000000000000000000000000001")
	hdr := buildVLESSHeader(id, "203.0.113.7", 80, nil)
	if hdr[21] != 1 {
		t.Fatalf("IPv4 目标应以类型 1 发送，实际 %d", hdr[21])
	}
	if net.IP(hdr[22:26]).String() != "203.0.113.7" {
		t.Fatalf("IPv4 编码不对：%v", hdr[22:26])
	}
}

func TestTrojanHeaderShape(t *testing.T) {
	hdr := buildTrojanHeader("secret", "example.com", 443)
	hashLen := 56 // sha224 十六进制
	if string(hdr[:hashLen]) != trojanPasswordHash("secret") {
		t.Fatal("凭据前缀应为 sha224(password)")
	}
	if string(hdr[hashLen:hashLen+2]) != "\r\n" || hdr[hashLen+2] != 1 {
		t.Fatal("凭据后应跟 CRLF + CONNECT")
	}
	if !strings.HasSuffix(string(hdr), string([]byte{0x01, 0xBB, '\r', '\n'})) {
		t.Fatalf("尾部应是端口 443 + CRLF：%v", hdr[len(hdr)-4:])
	}
}

func TestWireRejectsUnsupported(t *testing.T) {
	cases := []wireEndpoint{
		{Name: "reality node", Protocol: "vless", Address: "a.b", Port: 443, UUID: "a7ebb2ac-90cc-4e9e-bf1c-91f0750f27f6", Security: "reality"},
		{Name: "vision node", Protocol: "vless", Address: "a.b", Port: 443, UUID: "a7ebb2ac-90cc-4e9e-bf1c-91f0750f27f6", Security: "tls", Transport: "ws", Flow: "xtls-rprx-vision"},
		{Name: "h2 node", Protocol: "vless", Address: "a.b", Port: 443, UUID: "a7ebb2ac-90cc-4e9e-bf1c-91f0750f27f6", Security: "tls", Transport: "h2"},
	}
	for _, c := range cases {
		if _, err := newWireDialer(c); err == nil {
			t.Fatalf("%s 应被拒绝", c.Name)
		}
	}
}

// 端到端：本地跑一个「VLESS over WebSocket」服务端，
// 用我们的客户端拨号，验证协议头、响应头、以及双向字节流都对。
func TestVLESSOverWebSocketEndToEnd(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tunnel-ok")
	}))
	defer backend.Close()
	backendAddr := strings.TrimPrefix(backend.URL, "http://")

	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		nc := websocket.NetConn(context.Background(), c, websocket.MessageBinary)
		defer nc.Close()

		head := make([]byte, 18) // version + uuid + addon 长度
		if _, err := io.ReadFull(nc, head); err != nil {
			t.Errorf("读 VLESS 头失败：%v", err)
			return
		}
		if head[0] != 0 || head[17] != 0 {
			t.Errorf("头字段异常：%v", head)
			return
		}
		cmd := make([]byte, 3) // cmd + port
		if _, err := io.ReadFull(nc, cmd); err != nil {
			t.Errorf("读命令/端口失败：%v", err)
			return
		}
		port := binary.BigEndian.Uint16(cmd[1:])
		atyp := make([]byte, 1)
		if _, err := io.ReadFull(nc, atyp); err != nil {
			return
		}
		var host string
		switch atyp[0] {
		case 1:
			b := make([]byte, 4)
			_, _ = io.ReadFull(nc, b)
			host = net.IP(b).String()
		case 2:
			lb := make([]byte, 1)
			_, _ = io.ReadFull(nc, lb)
			b := make([]byte, int(lb[0]))
			_, _ = io.ReadFull(nc, b)
			host = string(b)
		default:
			t.Errorf("未知地址类型 %d", atyp[0])
			return
		}
		up, err := net.Dial("tcp", net.JoinHostPort(host, fmt.Sprint(port)))
		if err != nil {
			return
		}
		defer up.Close()
		// 成功的响应头：版本 0 + addon 长度 0
		if _, err := nc.Write([]byte{0, 0}); err != nil {
			return
		}
		go func() { _, _ = io.Copy(up, nc) }()
		_, _ = io.Copy(nc, up)
	}))
	defer wsSrv.Close()
	_, wsPortStr, _ := net.SplitHostPort(strings.TrimPrefix(wsSrv.URL, "http://"))
	var wsPort int
	_, _ = fmt.Sscan(wsPortStr, &wsPort)

	d, err := newWireDialer(wireEndpoint{
		Name: "local-test", Protocol: "vless", Address: "127.0.0.1", Port: wsPort,
		UUID:     "a7ebb2ac-90cc-4e9e-bf1c-91f0750f27f6",
		Security: "none", Transport: "ws", Path: "/vl/test?ed=2048",
	})
	if err != nil {
		t.Fatalf("构造拨号器失败：%v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", backendAddr)
	if err != nil {
		t.Fatalf("拨号失败：%v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+backendAddr+"\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("写请求失败：%v", err)
	}
	raw, err := io.ReadAll(conn)
	if err != nil && len(raw) == 0 {
		t.Fatalf("读响应失败：%v", err)
	}
	if !strings.Contains(string(raw), "tunnel-ok") {
		t.Fatalf("隧道回传内容不对：%q", raw)
	}
}
