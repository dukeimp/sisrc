package proxyvpn

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// 本文件实现 Shadowsocks 出站拨号。协议参考 shadowsocks/go-shadowsocks2
// （AEAD）与 shadowsocks/shadowsocks-go（传统 stream cipher），不引入新依赖。

// ssKind 区分加密算法族，避免靠 method 字符串猜测。
type ssKind int

const (
	ssKindNone ssKind = iota
	ssKindAESGCM
	ssKindChaChaPoly
	ssKindStream
)

// ssCipherType 描述一种 SS 加密方式。
type ssCipherType struct {
	keyLen    int
	saltLen   int
	kind      ssKind
	blake3    bool // SS2022 系列
	newStream func(key, iv []byte, encrypt bool) (cipher.Stream, error)
}

func ssCipherInfo(method string) (ssCipherType, bool) {
	m := strings.ToLower(strings.TrimSpace(method))
	switch m {
	case "", "none", "dummy":
		return ssCipherType{kind: ssKindNone}, true
	case "aes-128-gcm":
		return ssCipherType{keyLen: 16, saltLen: 16, kind: ssKindAESGCM}, true
	case "aes-192-gcm":
		return ssCipherType{keyLen: 24, saltLen: 24, kind: ssKindAESGCM}, true
	case "aes-256-gcm":
		return ssCipherType{keyLen: 32, saltLen: 32, kind: ssKindAESGCM}, true
	case "chacha20-ietf-poly1305", "chacha20-poly1305":
		return ssCipherType{keyLen: 32, saltLen: 32, kind: ssKindChaChaPoly}, true
	case "2022-blake3-aes-128-gcm":
		return ssCipherType{keyLen: 16, saltLen: 16, kind: ssKindAESGCM, blake3: true}, true
	case "2022-blake3-aes-256-gcm":
		return ssCipherType{keyLen: 32, saltLen: 32, kind: ssKindAESGCM, blake3: true}, true
	case "2022-blake3-chacha20-poly1305":
		return ssCipherType{keyLen: 32, saltLen: 32, kind: ssKindChaChaPoly, blake3: true}, true
	case "aes-128-cfb", "aes-192-cfb", "aes-256-cfb":
		kl := map[string]int{"aes-128-cfb": 16, "aes-192-cfb": 24, "aes-256-cfb": 32}[m]
		return ssCipherType{keyLen: kl, saltLen: 16, kind: ssKindStream, newStream: ssAESCFB}, true
	case "aes-128-ctr", "aes-192-ctr", "aes-256-ctr":
		kl := map[string]int{"aes-128-ctr": 16, "aes-192-ctr": 24, "aes-256-ctr": 32}[m]
		return ssCipherType{keyLen: kl, saltLen: 16, kind: ssKindStream, newStream: ssAESCTR}, true
	case "rc4-md5":
		return ssCipherType{keyLen: 16, saltLen: 16, kind: ssKindStream, newStream: ssRC4MD5}, true
	case "chacha20-ietf":
		return ssCipherType{keyLen: 32, saltLen: 12, kind: ssKindStream, newStream: ssChaCha20IETF}, true
	case "chacha20":
		return ssCipherType{keyLen: 32, saltLen: 8, kind: ssKindStream, newStream: ssChaCha20}, true
	}
	return ssCipherType{}, false
}

type shadowsocksDialer struct {
	wireStream
	method string
	pass   string
}

func (d *shadowsocksDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	info, ok := ssCipherInfo(d.method)
	if !ok {
		return nil, fmt.Errorf("不支持的 Shadowsocks 加密方式 %s", d.method)
	}
	host, port, err := buildTargetAddr(addr)
	if err != nil {
		return nil, err
	}
	raw, err := d.dial(ctx)
	if err != nil {
		return nil, err
	}
	fail := func(e error) (net.Conn, error) { _ = raw.Close(); return nil, e }

	var conn net.Conn
	switch info.kind {
	case ssKindNone:
		conn = raw
	case ssKindAESGCM, ssKindChaChaPoly:
		conn, err = newSSAeadConn(raw, d.pass, info)
	case ssKindStream:
		conn, err = newSSStreamConn(raw, d.pass, info)
	}
	if err != nil {
		return fail(err)
	}
	if err := writeAll(conn, ssTargetAddr(host, port)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("写 Shadowsocks 目标地址失败：%w", err)
	}
	return conn, nil
}

// ssTargetAddr 生成 SOCKS5 风格地址：ATYP(1) + addr + port(2,big-endian)。
func ssTargetAddr(host string, port int) []byte {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out := make([]byte, 1+4+2)
			out[0] = 1
			copy(out[1:], v4)
			binary.BigEndian.PutUint16(out[5:], uint16(port))
			return out
		}
		out := make([]byte, 1+16+2)
		out[0] = 4
		copy(out[1:], ip.To16())
		binary.BigEndian.PutUint16(out[17:], uint16(port))
		return out
	}
	if len(host) > 255 {
		host = host[:255]
	}
	out := make([]byte, 1+1+len(host)+2)
	out[0] = 3
	out[1] = byte(len(host))
	copy(out[2:], host)
	binary.BigEndian.PutUint16(out[2+len(host):], uint16(port))
	return out
}

// ---- 主密钥派生 ----

func ssMasterKey(password string, info ssCipherType) ([]byte, error) {
	if !info.blake3 {
		return ssKDF(password, info.keyLen), nil
	}
	// SS2022：密码是 base64url 编码的 16/32 字节主密钥，master key = blake3(raw)。
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(password, "="))
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(password)
		if err != nil {
			return nil, fmt.Errorf("SS2022 密码不是合法 base64：%w", err)
		}
	}
	if len(raw) != info.keyLen {
		return nil, fmt.Errorf("SS2022 密码长度应为 %d 字节，实际 %d", info.keyLen, len(raw))
	}
	h := blake3Sum(raw)
	return h[:info.keyLen], nil
}

// ssSubkey 派生每个方向的子密钥。SS2022 用 blake3(key||salt)，
// 传统 AEAD 用 HKDF-SHA1(secret=key, salt=salt, info="ss-subkey")。
func ssSubkey(master, salt []byte, info ssCipherType) []byte {
	if info.blake3 {
		buf := make([]byte, 0, len(master)+len(salt))
		buf = append(buf, master...)
		buf = append(buf, salt...)
		h := blake3Sum(buf)
		return h[:info.keyLen]
	}
	out := make([]byte, info.keyLen)
	r := hkdf.New(sha1.New, master, salt, []byte("ss-subkey"))
	_, _ = io.ReadFull(r, out)
	return out
}

func ssMakeAEAD(subkey []byte, info ssCipherType) (cipher.AEAD, error) {
	if info.kind == ssKindChaChaPoly {
		return chacha20poly1305.New(subkey)
	}
	blk, err := aes.NewCipher(subkey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// ---- AEAD 模式 ----
// 连接建立：客户端先写自己的 salt，再读服务端 salt。每个 chunk =
// [2字节长度+tag][payload+tag]，nonce 从 0 开始逐 chunk 自增。

type ssAeadConn struct {
	net.Conn
	waead, raead   cipher.AEAD
	wnonce, rnonce [12]byte
	leftover       []byte
	master         []byte
	info           ssCipherType
}

// ensureReader 延迟初始化读方向：首读时读服务端 salt 并派生 AEAD。
func (c *ssAeadConn) ensureReader() error {
	if c.raead != nil {
		return nil
	}
	rsalt := make([]byte, c.info.saltLen)
	if _, err := io.ReadFull(c.Conn, rsalt); err != nil {
		return fmt.Errorf("读 Shadowsocks salt 失败：%w", err)
	}
	aead, err := ssMakeAEAD(ssSubkey(c.master, rsalt, c.info), c.info)
	if err != nil {
		return err
	}
	c.raead = aead
	return nil
}

func newSSAeadConn(raw net.Conn, password string, info ssCipherType) (net.Conn, error) {
	master, err := ssMasterKey(password, info)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, info.saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := raw.Write(salt); err != nil {
		return nil, err
	}
	waead, err := ssMakeAEAD(ssSubkey(master, salt, info), info)
	if err != nil {
		return nil, err
	}
	// 读方向 salt 在首次 Read 时才读（服务端可能先等客户端发完请求），
	// 否则这里阻塞会造成握手死锁。
	return &ssAeadConn{Conn: raw, waead: waead, master: master, info: info}, nil
}

func (c *ssAeadConn) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > 0x3FFF {
			n = 0x3FFF
		}
		ln := make([]byte, 2)
		binary.BigEndian.PutUint16(ln, uint16(n))
		buf := make([]byte, 2+c.waead.Overhead()+n+c.waead.Overhead())
		c.waead.Seal(buf[:0], c.wnonce[:], ln, nil)
		incrementSSNonce(c.wnonce[:])
		c.waead.Seal(buf[2+c.waead.Overhead():2+c.waead.Overhead()], c.wnonce[:], p[:n], nil)
		incrementSSNonce(c.wnonce[:])
		if err := writeAll(c.Conn, buf); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (c *ssAeadConn) Read(p []byte) (int, error) {
	if err := c.ensureReader(); err != nil {
		return 0, err
	}
	if len(c.leftover) > 0 {
		n := copy(p, c.leftover)
		c.leftover = c.leftover[n:]
		return n, nil
	}
	ln := make([]byte, 2+c.raead.Overhead())
	if _, err := io.ReadFull(c.Conn, ln); err != nil {
		return 0, err
	}
	plain, err := c.raead.Open(nil, c.rnonce[:], ln, nil)
	if err != nil {
		return 0, fmt.Errorf("SS 长度解密失败：%w", err)
	}
	incrementSSNonce(c.rnonce[:])
	size := int(binary.BigEndian.Uint16(plain)) & 0x3FFF
	enc := make([]byte, size+c.raead.Overhead())
	if _, err := io.ReadFull(c.Conn, enc); err != nil {
		return 0, err
	}
	payload, err := c.raead.Open(nil, c.rnonce[:], enc, nil)
	if err != nil {
		return 0, fmt.Errorf("SS 数据解密失败：%w", err)
	}
	incrementSSNonce(c.rnonce[:])
	n := copy(p, payload)
	if n < len(payload) {
		c.leftover = payload[n:]
	}
	return n, nil
}

func incrementSSNonce(b []byte) {
	for i := range b {
		b[i]++
		if b[i] != 0 {
			return
		}
	}
}

// ---- 传统 stream cipher 模式 ----
// 连接建立：客户端写 [IV][加密的目标地址]，之后所有数据连续 XOR 流加密。

type ssStreamConn struct {
	net.Conn
	enc, dec cipher.Stream
}

func newSSStreamConn(raw net.Conn, password string, info ssCipherType) (net.Conn, error) {
	key := ssKDF(password, info.keyLen)
	iv := make([]byte, info.saltLen)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	enc, err := info.newStream(key, iv, true)
	if err != nil {
		return nil, err
	}
	if _, err := raw.Write(iv); err != nil {
		return nil, err
	}
	riv := make([]byte, info.saltLen)
	if _, err := io.ReadFull(raw, riv); err != nil {
		return nil, fmt.Errorf("读 Shadowsocks IV 失败：%w", err)
	}
	// CFB 模式加密/解密必须用不同的构造器（Go crypto/cipher 的
	// NewCFBEncrypter 与 NewCFBDecrypter 在尾部不足一块时不等价）。
	dec, err := info.newStream(key, riv, false)
	if err != nil {
		return nil, err
	}
	return &ssStreamConn{Conn: raw, enc: enc, dec: dec}, nil
}

func (c *ssStreamConn) Write(p []byte) (int, error) {
	out := make([]byte, len(p))
	c.enc.XORKeyStream(out, p)
	return c.Conn.Write(out)
}

func (c *ssStreamConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.dec.XORKeyStream(p[:n], p[:n])
	}
	return n, err
}

// ssKDF 是原始 Shadowsocks 的 EVP_BytesToKey(MD5) 密钥派生。
func ssKDF(password string, keyLen int) []byte {
	const md5Len = 16
	cnt := (keyLen-1)/md5Len + 1
	m := make([]byte, cnt*md5Len)
	h := md5.New()
	_, _ = h.Write([]byte(password))
	b := h.Sum(m[:0])
	prev := b[len(b)-md5Len:]
	h.Reset()
	for i := 1; i < cnt; i++ {
		_, _ = h.Write(prev)
		_, _ = h.Write([]byte(password))
		start := i * md5Len
		b = h.Sum(b[:start])
		prev = b[start : start+md5Len]
		h.Reset()
	}
	return b[:keyLen]
}

func ssAESCFB(key, iv []byte, encrypt bool) (cipher.Stream, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if encrypt {
		return cipher.NewCFBEncrypter(blk, iv), nil
	}
	return cipher.NewCFBDecrypter(blk, iv), nil
}

func ssAESCTR(key, iv []byte, encrypt bool) (cipher.Stream, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewCTR(blk, iv), nil
}

func ssRC4MD5(key, iv []byte, encrypt bool) (cipher.Stream, error) {
	h := md5.New()
	_, _ = h.Write(key)
	_, _ = h.Write(iv)
	return rc4.NewCipher(h.Sum(nil))
}

func ssChaCha20IETF(key, iv []byte, encrypt bool) (cipher.Stream, error) {
	return chacha20.NewUnauthenticatedCipher(key, iv)
}

func ssChaCha20(key, iv []byte, encrypt bool) (cipher.Stream, error) {
	nonce := make([]byte, 12)
	copy(nonce[4:], iv)
	return chacha20.NewUnauthenticatedCipher(key, nonce)
}
