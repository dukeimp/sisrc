package proxyvpn

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// mockProxyServer 起一个本地假代理：HTTP CONNECT 或 SOCKS5，握手成功后直接把
// 收到的字节回显给客户端，用来验证拨号器的握手与数据通路。
func mockProxyServer(t *testing.T, kind string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败：%v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if !mockHandshake(c, kind) {
					return
				}
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func mockHandshake(c net.Conn, kind string) bool {
	if kind == "socks5" {
		head := make([]byte, 2)
		if _, err := io.ReadFull(c, head); err != nil {
			return false
		}
		if _, err := io.ReadFull(c, make([]byte, int(head[1]))); err != nil {
			return false
		}
		if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
			return false
		}
		req := make([]byte, 4)
		if _, err := io.ReadFull(c, req); err != nil {
			return false
		}
		switch req[3] {
		case 0x01:
			if _, err := io.ReadFull(c, make([]byte, 4+2)); err != nil {
				return false
			}
		case 0x03:
			l := make([]byte, 1)
			if _, err := io.ReadFull(c, l); err != nil {
				return false
			}
			if _, err := io.ReadFull(c, make([]byte, int(l[0])+2)); err != nil {
				return false
			}
		default:
			return false
		}
		_, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return err == nil
	}
	// HTTP CONNECT：读到空行结束的请求头，回 200 后进入隧道。
	buf := make([]byte, 0, 256)
	one := make([]byte, 1)
	for {
		if _, err := io.ReadFull(c, one); err != nil {
			return false
		}
		buf = append(buf, one[0])
		if strings.HasSuffix(string(buf), "\r\n\r\n") {
			break
		}
		if len(buf) > 4096 {
			return false
		}
	}
	if !strings.HasPrefix(string(buf), "CONNECT ") {
		return false
	}
	_, err := c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	return err == nil
}

func echoThroughProxy(t *testing.T, proto, proxyAddr string) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(proxyAddr)
	if err != nil {
		t.Fatalf("解析代理地址失败：%v", err)
	}
	port := 0
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}
	d, err := newWireDialer(wireEndpoint{Name: "mock-" + proto, Protocol: proto,
		Address: host, Port: port})
	if err != nil {
		t.Fatalf("构造拨号器失败：%v", err)
	}
	defer d.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "example.test:8080")
	if err != nil {
		t.Fatalf("%s 握手失败：%v", proto, err)
	}
	defer conn.Close()

	msg := []byte("ping-through-" + proto)
	if err := writeAll(conn, msg); err != nil {
		t.Fatalf("写入失败：%v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("读回显失败：%v", err)
	}
	if string(got) != string(msg) {
		t.Fatalf("回显不一致：got %q want %q", got, msg)
	}
}

func TestHTTPConnectDialer(t *testing.T) {
	addr := mockProxyServer(t, "http")
	echoThroughProxy(t, "http", addr)
}

func TestSOCKS5Dialer(t *testing.T) {
	addr := mockProxyServer(t, "socks5")
	echoThroughProxy(t, "socks5", addr)
}

// 代理拒绝 CONNECT 时必须报错，而不是把 403 页面当隧道交给上层。
func TestHTTPConnectRejected(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败：%v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 0, 256)
		one := make([]byte, 1)
		for {
			if _, err := io.ReadFull(c, one); err != nil {
				return
			}
			buf = append(buf, one[0])
			if strings.HasSuffix(string(buf), "\r\n\r\n") {
				break
			}
		}
		_, _ = c.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"))
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := 0
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}
	d, err := newWireDialer(wireEndpoint{Name: "mock", Protocol: "http", Address: host, Port: port})
	if err != nil {
		t.Fatalf("构造拨号器失败：%v", err)
	}
	defer d.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := d.DialContext(ctx, "tcp", "example.com:443"); err == nil {
		t.Fatal("代理返回 407 时应当报错")
	}
}
