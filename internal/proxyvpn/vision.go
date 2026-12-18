package proxyvpn

// XTLS-RPRX-Vision 流控：按 XTLS 公开协议规范自行实现。
//
// 它的作用不是加密，而是打散「内层 TLS 握手」的长度特征：
//   - 握手阶段：把浏览器发来的内层 TLS 记录包进带随机 padding 的 Vision 帧；
//   - 识别出内层是 TLS 1.3 后：服务端和客户端各自发一个 CommandPaddingDirect
//     帧，之后不再走外层 TLS 加解密，内层 TLS 字节直接裸过 TCP（direct copy）。
//
// 本文件只实现 net.Conn 层：Read 解帧/切换裸连接，Write 加帧/切换裸连接。

import (
	"bytes"
	"crypto/rand"
	"io"
	"math/big"
	"net"
	"time"
)

const (
	visionCmdContinue = 0x00
	visionCmdEnd      = 0x01
	visionCmdDirect   = 0x02

	visionFrameMax = 8192 - 21 // Xray buf.Size(8192) 预留 21 字节帧头
)

var (
	visionTLS13Versions = []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04}
	visionAppStart      = []byte{0x17, 0x03, 0x03}
)

var visionTLS13Ciphers = map[uint16]bool{
	0x1301: true, 0x1302: true, 0x1303: true, 0x1304: true, 0x1305: false,
}

// visionState 是上下行共享的 TLS 识别状态。
type visionState struct {
	userUUID             []byte
	packetsToFilter      int
	enableXtls           bool
	isTLS                bool
	isTLS12orAbove       bool
	cipher               uint16
	remainingServerHello int
}

func newVisionState(uuid []byte) *visionState {
	return &visionState{
		userUUID: append([]byte(nil), uuid...), packetsToFilter: 8, remainingServerHello: -1,
	}
}

// filterTLS 从一段明文里识别内层 TLS 握手，决定是否进入 direct copy。
func (s *visionState) filterTLS(data []byte) {
	if s.packetsToFilter <= 0 || len(data) < 6 {
		return
	}
	s.packetsToFilter--
	if data[0] == 0x16 && data[1] == 0x03 && data[5] == 0x01 {
		s.isTLS = true // ClientHello
	} else if data[0] == 0x16 && data[1] == 0x03 && data[2] == 0x03 && data[5] == 0x02 {
		// ServerHello
		s.isTLS, s.isTLS12orAbove = true, true
		s.remainingServerHello = int(data[3])<<8 | int(data[4])
		s.remainingServerHello += 5
		if len(data) >= 79 && s.remainingServerHello >= 79 && 43+sidLenAt(data)+3 <= len(data) {
			s.cipher = uint16(data[43+sidLenAt(data)+1])<<8 | uint16(data[43+sidLenAt(data)+2])
		}
	}
	if s.remainingServerHello > 0 {
		end := s.remainingServerHello
		if end > len(data) {
			end = len(data)
		}
		s.remainingServerHello -= len(data)
		if bytes.Contains(data[:end], visionTLS13Versions) {
			if ok, known := visionTLS13Ciphers[s.cipher]; known && ok {
				s.enableXtls = true
			}
			s.packetsToFilter = 0
			return
		}
		if s.remainingServerHello <= 0 {
			s.packetsToFilter = 0
		}
	}
}

func sidLenAt(data []byte) int { return int(data[43]) }

// visionConn 把一条已经完成 VLESS 握手的连接包装成 Vision 流。
type visionConn struct {
	outer net.Conn // REALITY / TLS 连接（加密层）
	raw   net.Conn // 底层 TCP，direct copy 时用
	state *visionState

	// 写方向
	writeUUIDSent bool
	writePadding  bool
	writeDirect   bool

	// 读方向：0=解帧 1=外层透传 2=裸连接
	readMode    int
	needUUID    bool
	rbuf        []byte
	outbuf      []byte
	readErr     error
	readEOFSeen bool
}

func newVisionConn(outer, raw net.Conn, uuid []byte) *visionConn {
	return &visionConn{
		outer: outer, raw: raw, state: newVisionState(uuid),
		writePadding: true, readMode: 0, needUUID: true,
	}
}

func (c *visionConn) Close() error         { return c.outer.Close() }
func (c *visionConn) LocalAddr() net.Addr  { return c.outer.LocalAddr() }
func (c *visionConn) RemoteAddr() net.Addr { return c.outer.RemoteAddr() }
func (c *visionConn) SetDeadline(t time.Time) error {
	_ = c.outer.SetDeadline(t)
	return c.raw.SetDeadline(t)
}
func (c *visionConn) SetReadDeadline(t time.Time) error  { return c.outer.SetReadDeadline(t) }
func (c *visionConn) SetWriteDeadline(t time.Time) error { return c.outer.SetWriteDeadline(t) }

func (c *visionConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > visionFrameMax {
			chunk = chunk[:visionFrameMax]
		}
		c.state.filterTLS(chunk)
		if c.writeDirect {
			n, err := c.raw.Write(chunk)
			total += n
			if err != nil {
				return total, err
			}
			p = p[n:]
			continue
		}
		cmd := byte(visionCmdContinue)
		longPadding := c.state.isTLS
		if c.state.enableXtls {
			cmd = visionCmdDirect
			longPadding = true
		}
		frame := buildVisionFrame(chunk, cmd, c.state.userUUID, &c.writeUUIDSent, longPadding)
		if err := writeAll(c.outer, frame); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
		if cmd == visionCmdDirect {
			c.writeDirect = true
			c.writePadding = false
		}
	}
	return total, nil
}

func buildVisionFrame(content []byte, cmd byte, uuid []byte, uuidSent *bool, long bool) []byte {
	contentLen, paddingLen := len(content), 0
	if long && contentLen < 900 {
		// 长 padding：content+padding 落在 [900,1400)，打散内层握手长度。
		n, err := rand.Int(rand.Reader, big.NewInt(500))
		if err == nil {
			paddingLen = int(n.Int64()) + 900 - contentLen
		}
	} else {
		n, err := rand.Int(rand.Reader, big.NewInt(256))
		if err == nil {
			paddingLen = int(n.Int64())
		}
	}
	if paddingLen < 0 {
		paddingLen = 0
	}
	if paddingLen > visionFrameMax-contentLen {
		paddingLen = visionFrameMax - contentLen
	}
	out := make([]byte, 0, 21+contentLen+paddingLen)
	if !*uuidSent && len(uuid) > 0 {
		out = append(out, uuid...)
		*uuidSent = true
	}
	out = append(out, cmd, byte(contentLen>>8), byte(contentLen), byte(paddingLen>>8), byte(paddingLen))
	out = append(out, content...)
	out = append(out, make([]byte, paddingLen)...)
	return out
}

func (c *visionConn) Read(p []byte) (int, error) {
	for len(c.outbuf) == 0 {
		if c.readMode == 2 {
			if len(c.rbuf) > 0 {
				c.outbuf = append(c.outbuf, c.rbuf...)
				c.rbuf = nil
				break
			}
			return c.raw.Read(p)
		}
		if c.readMode == 1 && len(c.rbuf) > 0 {
			c.outbuf = append(c.outbuf, c.rbuf...)
			c.rbuf = nil
			break
		}
		if c.readMode == 0 {
			out, ok, needMore := c.tryFrame()
			if ok {
				c.state.filterTLS(out)
				c.outbuf = append(c.outbuf, out...)
				continue
			}
			_ = needMore
		}
		if c.readErr != nil {
			return 0, c.readErr
		}
		c.readMore()
	}
	n := copy(p, c.outbuf)
	c.outbuf = c.outbuf[n:]
	return n, nil
}

// tryFrame 尝试从 rbuf 里解出一个完整 Vision 帧。
func (c *visionConn) tryFrame() (out []byte, ok bool, needMore bool) {
	prefix := 0
	if c.needUUID {
		prefix = 16
	}
	if len(c.rbuf) < prefix+5 {
		return nil, false, true
	}
	if prefix == 16 {
		if !bytes.Equal(c.rbuf[:16], c.state.userUUID) {
			// 老版本兼容：没有 UUID 前缀就是裸数据。
			out = append(out, c.rbuf...)
			c.rbuf = nil
			c.readMode = 1
			return out, true, false
		}
	}
	hdr := c.rbuf[prefix : prefix+5]
	cmd := hdr[0]
	contentLen := int(hdr[1])<<8 | int(hdr[2])
	paddingLen := int(hdr[3])<<8 | int(hdr[4])
	total := prefix + 5 + contentLen + paddingLen
	if len(c.rbuf) < total {
		return nil, false, true
	}
	out = append(out, c.rbuf[prefix+5:prefix+5+contentLen]...)
	c.rbuf = c.rbuf[total:]
	c.needUUID = false
	switch cmd {
	case visionCmdContinue:
	case visionCmdEnd:
		c.readMode = 1
	case visionCmdDirect:
		c.readMode = 2
	default:
		c.readMode = 1
	}
	return out, true, false
}

func (c *visionConn) readMore() {
	buf := make([]byte, 8192)
	n, err := c.outer.Read(buf)
	if n > 0 {
		c.rbuf = append(c.rbuf, buf[:n]...)
	}
	if err != nil {
		if err == io.EOF {
			c.readEOFSeen = true
		}
		c.readErr = err
	}
}
