package proxyvpn

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// VLESS 客户端：在已建立的字节流（TLS/TCP/WS）上写一个请求头，
// 之后这条连接就是「客户端 ↔ 目标」的裸管道。
//
// 请求头（无 addon）：
//
//	[1]  version = 0
//	[16] uuid
//	[1]  addon 长度 = 0
//	[1]  命令 = 1 (TCP)
//	[2]  目标端口（大端）
//	[1]  地址类型 1=IPv4 2=域名 3=IPv6
//	[n]  地址
//
// 服务端回 [1] version + [1] addon 长度 + [n] addon，然后开始转发。
//
// 注意：不是所有服务端都会「先回响应头再转发」——实测 Cloudflare Pages 上那套
// worker 要等目标有数据回传时，才把响应头和首包一起发出来。所以不能在拨号阶段
// 阻塞等响应头，否则隧道永远建不起来；改成「首次读时再校验响应头」。
type vlessDialer struct {
	wireStream
	uuid [16]byte
}

func (d *vlessDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "" && !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("只支持 TCP 目标，收到 %s", network)
	}
	host, port, err := buildTargetAddr(addr)
	if err != nil {
		return nil, err
	}
	conn, err := d.wireStream.dial(ctx)
	if err != nil {
		return nil, err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := writeAll(conn, buildVLESSHeader(d.uuid, host, port, nil)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("写 VLESS 头失败：%w", err)
	}
	_ = conn.SetWriteDeadline(time.Time{})
	return &vlessConn{Conn: conn}, nil
}

// vlessVisionDialer 是 VLESS + REALITY + xtls-rprx-vision 的组合拨号器。
// 连接建立后不直接返回 REALITY conn，而是先带 flow addon 写 VLESS 头，
// 再把整条连接包进 Vision 流控层。
type vlessVisionDialer struct {
	wireStream
	uuid [16]byte
}

func (d *vlessVisionDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "" && !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("只支持 TCP 目标，收到 %s", network)
	}
	host, port, err := buildTargetAddr(addr)
	if err != nil {
		return nil, err
	}
	conn, err := d.wireStream.dial(ctx)
	if err != nil {
		return nil, err
	}
	// 取底层 TCP：REALITY conn 的 NetConn() 就是它；后续 direct copy 要用。
	raw := conn
	if rc, ok := conn.(interface{ NetConn() net.Conn }); ok {
		raw = rc.NetConn()
	}
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	// flow addon 是 protobuf: {1: "xtls-rprx-vision"} = 0a 10 <16字节ASCII>
	addon := append([]byte{0x0a, 0x10}, []byte("xtls-rprx-vision")...)
	if err := writeAll(conn, buildVLESSHeader(d.uuid, host, port, addon)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("写 VLESS 头失败：%w", err)
	}
	// VLESS 响应头在 Vision 帧之前，必须先从外层连接读掉，再套 Vision 层。
	// 服务端回的 addon 长度是 0，所以正常只有 2 字节。
	respHead := make([]byte, 2)
	if _, err := io.ReadFull(conn, respHead); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("读 VLESS 响应头失败：%w", err)
	}
	if respHead[0] != 0 {
		_ = conn.Close()
		return nil, fmt.Errorf("不支持的 VLESS 响应版本 %d", respHead[0])
	}
	if n := int(respHead[1]); n > 0 {
		_, _ = io.CopyN(io.Discard, conn, int64(n))
	}
	_ = conn.SetWriteDeadline(time.Time{})
	return newVisionConn(conn, raw, d.uuid[:]), nil
}

// vlessConn 把「读响应头」推迟到首次读，避免和服务端的惰性回包互相等待。
type vlessConn struct {
	net.Conn

	mu    sync.Mutex
	buf   []byte
	addon int
	done  bool
}

func (c *vlessConn) Read(p []byte) (int, error) {
	if err := c.ensureHeader(); err != nil {
		return 0, err
	}
	return c.Conn.Read(p)
}

func (c *vlessConn) ensureHeader() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return nil
	}
	for {
		if len(c.buf) >= 2 && c.addon == 0 {
			c.addon = int(c.buf[1])
		}
		if len(c.buf) >= 2+c.addon {
			if c.buf[0] != 0 {
				return fmt.Errorf("不支持的 VLESS 响应版本 %d", c.buf[0])
			}
			c.done = true
			return nil
		}
		need := 2 + c.addon - len(c.buf)
		if need <= 0 {
			need = 1
		}
		tmp := make([]byte, need)
		_ = c.Conn.SetReadDeadline(time.Now().Add(20 * time.Second))
		n, err := c.Conn.Read(tmp)
		if n > 0 {
			c.buf = append(c.buf, tmp[:n]...)
		}
		if err != nil {
			_ = c.Conn.SetReadDeadline(time.Time{})
			if n > 0 {
				// 已经读到一部分响应头，留给下一次继续拼。
				continue
			}
			if isTimeoutErr(err) {
				return fmt.Errorf("等 VLESS 响应头超时（节点可能不接受该 UUID/参数）")
			}
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return fmt.Errorf("出口节点未返回 VLESS 响应（uuid 或节点参数可能不对）")
			}
			return err
		}
	}
}

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "timeout") || strings.Contains(s, "deadline exceeded")
}

func buildVLESSHeader(id [16]byte, host string, port int, addon []byte) []byte {
	buf := make([]byte, 0, 32+len(host)+len(addon))
	buf = append(buf, 0)        // version
	buf = append(buf, id[:]...) // uuid
	buf = append(buf, byte(len(addon)))
	buf = append(buf, addon...)
	buf = append(buf, 1) // 命令：TCP
	buf = append(buf, byte(port>>8), byte(port))
	buf = append(buf, encodeTargetAddress(host)...)
	return buf
}

// encodeTargetAddress 输出「地址类型 + 地址」。
// 域名必须按域名发（不能自己先解析成 IP）：出口节点那边的分流靠它。
func encodeTargetAddress(host string) []byte {
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out := make([]byte, 0, 5)
			out = append(out, 1)
			return append(out, v4...)
		}
		if v6 := ip.To16(); v6 != nil {
			out := make([]byte, 0, 17)
			out = append(out, 3)
			return append(out, v6...)
		}
	}
	out := make([]byte, 0, 2+len(host))
	out = append(out, 2)
	if len(host) > 255 {
		host = host[:255]
	}
	out = append(out, byte(len(host)))
	return append(out, host...)
}
