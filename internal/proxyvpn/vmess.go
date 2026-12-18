package proxyvpn

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"hash/crc32"
	"hash/fnv"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/sha3"
)

// 本文件实现 VMess 出站拨号，针对 alterId=0 的 AEAD 模式（当前节点全部如此）。
// 协议参考 v2fly/v2ray-core v5 的 proxy/vmess/encoding 与 common/crypto。
// 传输支持 tcp（明文/TLS）与 ws（由 wireStream.dial 提供）。

const (
	vmessCmdTCP          = 1
	vmessSecAES128GCM    = 3 // SecurityType_AES128_GCM
	vmessOptChunkStream  = 0x01
	vmessOptChunkMasking = 0x04
	// VMess CmdKey 魔数，来自 v2fly common/protocol/id.go NewID。
	vmessCmdKeySalt = "c48619fe-8f02-49e0-b9e9-edf763e17e21"
)

type vmessDialer struct {
	wireStream
	uuid [16]byte
}

func (d *vmessDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := buildTargetAddr(addr)
	if err != nil {
		return nil, err
	}
	raw, err := d.dial(ctx)
	if err != nil {
		return nil, err
	}
	fail := func(e error) (net.Conn, error) { _ = raw.Close(); return nil, e }

	s := newVMessSession(d.uuid)
	cmdKey := vmessCmdKey(d.uuid)
	// 请求头（明文）：ver + bodyIV + bodyKey + respHeader + opt + sec/padding + cmd + addr + fnv。
	header := s.buildRequestHeader(host, port)
	sealed, err := sealVMessAEADHeader(cmdKey, header)
	if err != nil {
		return fail(fmt.Errorf("VMess 封装请求头失败：%w", err))
	}
	if err := writeAll(raw, sealed); err != nil {
		return fail(fmt.Errorf("写 VMess 请求头失败：%w", err))
	}
	// 读并校验响应头。
	if err := s.readResponseHeader(raw); err != nil {
		return fail(err)
	}
	return s.wrapConn(raw), nil
}

// ---- 会话状态 ----

type vmessSession struct {
	uuid           [16]byte
	reqBodyKey     [16]byte
	reqBodyIV      [16]byte
	respBodyKey    [16]byte
	respBodyIV     [16]byte
	respHeaderByte byte
}

func newVMessSession(id [16]byte) *vmessSession {
	s := &vmessSession{uuid: id}
	buf := make([]byte, 33) // 16 key + 16 iv + 1 respHeader
	if _, err := rand.Read(buf); err != nil {
		// crypto/rand 在正常运行环境不会失败；退化到确定性填充以维持结构。
		for i := range buf {
			buf[i] = byte(i * 7)
		}
	}
	copy(s.reqBodyKey[:], buf[:16])
	copy(s.reqBodyIV[:], buf[16:32])
	s.respHeaderByte = buf[32]
	// AEAD 模式：respKey = sha256(reqKey)[:16], respIV = sha256(reqIV)[:16]。
	a := sha256.Sum256(s.reqBodyKey[:])
	copy(s.respBodyKey[:], a[:16])
	b := sha256.Sum256(s.reqBodyIV[:])
	copy(s.respBodyIV[:], b[:16])
	return s
}

func vmessCmdKey(id [16]byte) [16]byte {
	h := md5.New()
	_, _ = h.Write(id[:])
	_, _ = h.Write([]byte(vmessCmdKeySalt))
	var out [16]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (s *vmessSession) buildRequestHeader(host string, port int) []byte {
	var b bytes.Buffer
	b.WriteByte(1) // Version
	b.Write(s.reqBodyIV[:])
	b.Write(s.reqBodyKey[:])
	b.WriteByte(s.respHeaderByte)
	b.WriteByte(vmessOptChunkStream | vmessOptChunkMasking) // Option
	b.WriteByte(vmessSecAES128GCM)                          // Security
	b.WriteByte(0)                                          // 保留
	b.WriteByte(vmessCmdTCP)
	b.Write(vmessAddress(host, port))
	// 无 padding（paddingLen=0）
	// FNV1a 32 校验和
	sum := fnv.New32a()
	_, _ = sum.Write(b.Bytes())
	var chk [4]byte
	binary.BigEndian.PutUint32(chk[:], sum.Sum32())
	b.Write(chk[:])
	return b.Bytes()
}

// vmessAddress 生成 VMess 地址：ATYP(1)+addr+port(2)。
func vmessAddress(host string, port int) []byte {
	var out []byte
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out = make([]byte, 1+4+2)
			out[0] = 1
			copy(out[1:], v4)
			binary.BigEndian.PutUint16(out[5:], uint16(port))
			return out
		}
		out = make([]byte, 1+16+2)
		out[0] = 4
		copy(out[1:], ip.To16())
		binary.BigEndian.PutUint16(out[17:], uint16(port))
		return out
	}
	if len(host) > 255 {
		host = host[:255]
	}
	out = make([]byte, 1+1+len(host)+2)
	out[0] = 2
	out[1] = byte(len(host))
	copy(out[2:], host)
	binary.BigEndian.PutUint16(out[2+len(host):], uint16(port))
	return out
}

// ---- AEAD 请求头封装（SealVMessAEADHeader）----

func sealVMessAEADHeader(cmdKey [16]byte, data []byte) ([]byte, error) {
	authID, err := vmessCreateAuthID(cmdKey, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	connNonce := make([]byte, 8)
	if _, err := rand.Read(connNonce); err != nil {
		return nil, err
	}

	lenBlock := make([]byte, 2)
	binary.BigEndian.PutUint16(lenBlock, uint16(len(data)))

	lenKey := vmessKDF(cmdKey[:], "VMess Header AEAD Key_Length", string(authID[:]), string(connNonce))[:16]
	lenIV := vmessKDF(cmdKey[:], "VMess Header AEAD Nonce_Length", string(authID[:]), string(connNonce))[:12]
	lenAEAD, err := vmessAESGCM(lenKey)
	if err != nil {
		return nil, err
	}
	encLen := lenAEAD.Seal(nil, lenIV, lenBlock, authID[:]) // 2+16

	payloadKey := vmessKDF(cmdKey[:], "VMess Header AEAD Key", string(authID[:]), string(connNonce))[:16]
	payloadIV := vmessKDF(cmdKey[:], "VMess Header AEAD Nonce", string(authID[:]), string(connNonce))[:12]
	payloadAEAD, err := vmessAESGCM(payloadKey)
	if err != nil {
		return nil, err
	}
	encPayload := payloadAEAD.Seal(nil, payloadIV, data, authID[:])

	out := make([]byte, 0, 16+len(encLen)+8+len(encPayload))
	out = append(out, authID[:]...)
	out = append(out, encLen...)
	out = append(out, connNonce...)
	out = append(out, encPayload...)
	return out, nil
}

func vmessCreateAuthID(cmdKey [16]byte, ts int64) ([16]byte, error) {
	var buf [16]byte
	binary.BigEndian.PutUint64(buf[:8], uint64(ts))
	if _, err := rand.Read(buf[8:12]); err != nil {
		return [16]byte{}, err
	}
	binary.BigEndian.PutUint32(buf[12:], crc32.ChecksumIEEE(buf[:12]))
	block, err := aes.NewCipher(vmessKDF16(cmdKey[:], "AES Auth ID Encryption"))
	if err != nil {
		return [16]byte{}, err
	}
	var out [16]byte
	block.Encrypt(out[:], buf[:])
	return out, nil
}

func vmessAESGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// vmessKDF 是 v2fly 的嵌套 HMAC KDF：每层 HMAC 的 hash 构造函数是上一层 HMAC，
// 根层固定用 "VMess AEAD KDF" 作为 key。必须逐字复刻，否则服务端认证失败。
type vmessHMacCreator struct {
	parent *vmessHMacCreator
	value  []byte
}

func (h *vmessHMacCreator) Create() hash.Hash {
	if h.parent == nil {
		return hmac.New(sha256.New, h.value)
	}
	return hmac.New(h.parent.Create, h.value)
}

func vmessKDF(key []byte, path ...string) []byte {
	creator := &vmessHMacCreator{value: []byte("VMess AEAD KDF")}
	for _, p := range path {
		creator = &vmessHMacCreator{value: []byte(p), parent: creator}
	}
	mac := creator.Create()
	_, _ = mac.Write(key)
	return mac.Sum(nil)
}

func vmessKDF16(key []byte, path ...string) []byte {
	return vmessKDF(key, path...)[:16]
}

// ---- 响应头解密 ----

func (s *vmessSession) readResponseHeader(raw net.Conn) error {
	lenKey := vmessKDF16(s.respBodyKey[:], "AEAD Resp Header Len Key")
	lenIV := vmessKDF(s.respBodyIV[:], "AEAD Resp Header Len IV")[:12]
	lenAEAD, err := vmessAESGCM(lenKey)
	if err != nil {
		return err
	}
	encLen := make([]byte, 18) // 2+16
	if _, err := io.ReadFull(raw, encLen); err != nil {
		return fmt.Errorf("读 VMess 响应头长度失败：%w", err)
	}
	plainLen, err := lenAEAD.Open(nil, lenIV, encLen, nil)
	if err != nil {
		return fmt.Errorf("VMess 响应头长度解密失败：%w", err)
	}
	if len(plainLen) < 2 {
		return fmt.Errorf("VMess 响应头长度异常")
	}
	headerLen := int(binary.BigEndian.Uint16(plainLen[:2]))

	payloadKey := vmessKDF16(s.respBodyKey[:], "AEAD Resp Header Key")
	payloadIV := vmessKDF(s.respBodyIV[:], "AEAD Resp Header IV")[:12]
	payloadAEAD, err := vmessAESGCM(payloadKey)
	if err != nil {
		return err
	}
	encHeader := make([]byte, headerLen+16)
	if _, err := io.ReadFull(raw, encHeader); err != nil {
		return fmt.Errorf("读 VMess 响应头失败：%w", err)
	}
	header, err := payloadAEAD.Open(nil, payloadIV, encHeader, nil)
	if err != nil {
		return fmt.Errorf("VMess 响应头解密失败：%w", err)
	}
	if len(header) < 4 || header[0] != s.respHeaderByte {
		return fmt.Errorf("VMess 响应头校验失败：期望 %d 得到 %d", s.respHeaderByte, header[0])
	}
	return nil
}

// ---- body 流加解密（AEAD chunk + SHAKE128 长度掩码）----

type vmessConn struct {
	net.Conn
	s         *vmessSession
	writeAEAD cipher.AEAD
	readAEAD  cipher.AEAD
	shakeW    sha3.ShakeHash
	shakeR    sha3.ShakeHash
	wbuf      [2]byte
	rbuf      [2]byte
	leftover  []byte
	wNonce    uint16
	rNonce    uint16
}

func (s *vmessSession) wrapConn(raw net.Conn) net.Conn {
	w, _ := vmessAESGCM(s.reqBodyKey[:])
	r, _ := vmessAESGCM(s.respBodyKey[:])
	sw := sha3.NewShake128()
	_, _ = sw.Write(s.reqBodyIV[:])
	sr := sha3.NewShake128()
	_, _ = sr.Write(s.respBodyIV[:])
	return &vmessConn{Conn: raw, s: s, writeAEAD: w, readAEAD: r, shakeW: sw, shakeR: sr}
}

func vmessNonce(counter uint16) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint16(n, counter)
	return n
}

func (c *vmessConn) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > 16*1024 {
			n = 16 * 1024
		}
		nonce := vmessNonce(c.wNonce)
		c.wNonce++
		sealed := c.writeAEAD.Seal(nil, nonce, p[:n], nil)
		// 长度 = len(sealed)，用 SHAKE128(reqIV) 的 2 字节掩码异或。
		_, _ = io.ReadFull(c.shakeW, c.wbuf[:])
		encLen := make([]byte, 2)
		binary.BigEndian.PutUint16(encLen, uint16(len(sealed))^binary.BigEndian.Uint16(c.wbuf[:]))
		if err := writeAll(c.Conn, encLen); err != nil {
			return written, err
		}
		if err := writeAll(c.Conn, sealed); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (c *vmessConn) Read(p []byte) (int, error) {
	if len(c.leftover) > 0 {
		n := copy(p, c.leftover)
		c.leftover = c.leftover[n:]
		return n, nil
	}
	encLen := make([]byte, 2)
	if _, err := io.ReadFull(c.Conn, encLen); err != nil {
		return 0, err
	}
	_, _ = io.ReadFull(c.shakeR, c.rbuf[:])
	size := int(binary.BigEndian.Uint16(encLen) ^ binary.BigEndian.Uint16(c.rbuf[:]))
	if size == 0 || size > 64*1024 {
		return 0, fmt.Errorf("VMess chunk 长度非法：%d", size)
	}
	sealed := make([]byte, size)
	if _, err := io.ReadFull(c.Conn, sealed); err != nil {
		return 0, err
	}
	nonce := vmessNonce(c.rNonce)
	c.rNonce++
	plain, err := c.readAEAD.Open(nil, nonce, sealed, nil)
	if err != nil {
		return 0, fmt.Errorf("VMess chunk 解密失败：%w", err)
	}
	if len(plain) == 0 {
		return 0, nil
	}
	n := copy(p, plain)
	c.leftover = plain[n:]
	return n, nil
}

// 确保 strings 被使用（编译期检查，避免误删）。
var _ = strings.TrimSpace
