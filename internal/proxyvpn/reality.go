package proxyvpn

// REALITY 客户端握手：按 XTLS/REALITY 公开协议自行实现。
//
// 思路（和 Xray 客户端一致，但代码是自己写的）：
//  1. 用 uTLS 造一个和浏览器一致的 ClientHello（含 X25519 key_share）；
//  2. 用服务端预置公钥 pbk 和本次临时私钥做 X25519，得到 authKey 的种子；
//  3. HKDF-SHA256(seed, salt=ClientHello.Random[:20], info="REALITY") 得到 32 字节 authKey；
//  4. 把版本/时间戳/shortId 拼成 16 字节，用 AES-GCM(authKey) 密封成 32 字节，
//     填进 ClientHello 的 SessionId（固定偏移 39）；
//  5. 握手时校验服务端证书里的 Ed25519 临时公钥是否由 authKey HMAC-SHA512 签名，
//     以此区分「真·REALLY 服务端」和「回落到的真实网站 / 中间人」。

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

// REALITY 客户端版本标识；和服务端 minClientVer/maxClientVer 校验有关。
// 用 Xray 当前公布的版本号，避免被老服务端判成过旧客户端。
const (
	realityVersionX = 26
	realityVersionY = 11
	realityVersionZ = 9
)

type realityConn struct {
	*utls.UConn
	authKey  []byte
	verified bool
	server   string
}

// verifyPeerCertificate 是 utls.Config.VerifyPeerCertificate 的回调。
// InsecureSkipVerify=true 时常规校验被跳过，全部由这里决定信任：
// 真服务端的临时证书用 Ed25519 公钥 + HMAC(authKey, pub) 当签名；
// 回落站点的真证书走常规 x509 校验——但那意味着我们被重定向了，拒绝。
func (c *realityConn) verifyPeerCertificate(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	if len(rawCerts) == 0 {
		return fmt.Errorf("REALITY: 服务端未返回证书")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return fmt.Errorf("REALITY: 解析证书失败：%w", err)
	}
	if pub, ok := cert.PublicKey.(ed25519.PublicKey); ok && len(cert.Signature) == 64 {
		mac := hmac.New(sha512.New, c.authKey)
		_, _ = mac.Write(pub)
		if hmac.Equal(mac.Sum(nil), cert.Signature) {
			c.verified = true
			return nil
		}
	}
	// iptic从严：真证书说明我们连到了回落网站或中间人，直接断开，不进爬虫模式。
	return fmt.Errorf("REALITY: 证书校验失败（可能是回落站点或中间人）")
}

// dialREALITY 在已建立的 TCP 连接上完成 REALITY 握手，返回一个带认证状态的 uTLS conn。
func dialREALITY(ctx context.Context, raw net.Conn, ep wireEndpoint) (*realityConn, error) {
	pub, err := decodeRealityPublicKey(ep.PBK)
	if err != nil {
		return nil, err
	}
	serverName := firstNonEmptyStr(ep.SNI, ep.Host, ep.Address)
	fp := strings.ToLower(strings.TrimSpace(ep.FP))
	if fp == "" {
		fp = "chrome"
	}
	id := utlsFingerprint(fp)
	rc := &realityConn{server: serverName}
	cfg := &utls.Config{
		ServerName:             serverName,
		InsecureSkipVerify:     true, // 信任判定全在 verifyPeerCertificate
		SessionTicketsDisabled: true,
		VerifyPeerCertificate:  rc.verifyPeerCertificate,
		MinVersion:             utls.VersionTLS13, // REALITY 仅支持 TLS 1.3
	}
	conn := utls.UClient(raw, cfg, id)
	rc.UConn = conn

	if err := conn.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("REALITY: 构造 ClientHello 失败：%w", err)
	}
	hello := conn.HandshakeState.Hello
	if hello == nil || len(hello.Random) < 32 || len(hello.Raw) < 39+32 {
		return nil, fmt.Errorf("REALITY: ClientHello 结构异常，无法嵌入认证数据")
	}

	// SessionId 布局（共 32 字节）：
	//   [0..2] 版本 x/y/z, [3] 保留 0
	//   [4..7] Unix 时间戳（大端）
	//   [8..23] shortId（不足补 0）
	//   [16..31] 前 16 字节经 AES-GCM 密封后的密文+tag（覆盖上面的 [0..15]）
	// 关键顺序（与 REALITY 协议一致）：
	// 1) 先把「全零」SessionId 写回 ClientHello.Raw —— 这是 AEAD 的 associated data；
	// 2) 再往 SessionId 里填版本/时间戳/shortId（此时 Raw 里仍是零，不跟着变）；
	// 3) 密封前 16 字节，把 32 字节密文同时写回 SessionId 和 Raw。
	// 服务端会把收到的 ClientHello 的 SessionId 清零后作为 AAD 校验。
	session := make([]byte, 32)
	hello.SessionId = session
	copy(hello.Raw[39:], session)
	session[0], session[1], session[2], session[3] = realityVersionX, realityVersionY, realityVersionZ, 0
	binary.BigEndian.PutUint32(session[4:8], uint32(time.Now().Unix()))
	sid, err := hexDecodeShortID(ep.SID)
	if err != nil {
		return nil, err
	}
	copy(session[8:], sid)

	// 取 uTLS 生成的临时 X25519 私钥，与服务端公钥做 ECDH。
	ks := conn.HandshakeState.State13.KeyShareKeys
	ecdhe := ks.Ecdhe
	if ecdhe == nil {
		ecdhe = ks.MlkemEcdhe
	}
	if ecdhe == nil {
		return nil, fmt.Errorf("REALITY: 所选指纹 %s 不含 X25519 key_share", fp)
	}
	shared, err := ecdhe.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("REALITY: X25519 密钥交换失败：%w", err)
	}
	authKey, err := hkdf.Key(sha256.New, shared, hello.Random[:20], "REALITY", 32)
	if err != nil {
		return nil, fmt.Errorf("REALITY: 派生 authKey 失败：%w", err)
	}
	rc.authKey = authKey

	block, err := aes.NewCipher(authKey)
	if err != nil {
		return nil, fmt.Errorf("REALITY: AES 初始化失败：%w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("REALITY: GCM 初始化失败：%w", err)
	}
	// nonce=Random[20:32]，明文=session[:16]，AAD=整个 ClientHello.Raw。
	// Seal 会把 16 字节明文 + 16 字节 tag 写回 session[:32]。
	aead.Seal(session[:0], hello.Random[20:32], session[:16], hello.Raw)
	hello.SessionId = session
	copy(hello.Raw[39:], session) // Session ID 在 ClientHello 原始字节里的固定位置

	hsCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := conn.HandshakeContext(hsCtx); err != nil {
		return nil, fmt.Errorf("REALITY 握手失败（%s）：%w", serverName, err)
	}
	if !rc.verified {
		return nil, fmt.Errorf("REALITY: 未通过临时证书签名校验，拒绝连接")
	}
	return rc, nil
}

func decodeRealityPublicKey(raw string) (*ecdh.PublicKey, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("REALITY: 缺少 pbk（服务端公钥）")
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		// 有些订阅给的是带 padding 的标准 base64，兜底试一次。
		b, err = base64.URLEncoding.DecodeString(s)
	}
	if err != nil {
		return nil, fmt.Errorf("REALITY: pbk 不是合法 base64：%w", err)
	}
	pub, err := ecdh.X25519().NewPublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("REALITY: pbk 不是合法 X25519 公钥：%w", err)
	}
	return pub, nil
}

func hexDecodeShortID(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if len(s)%2 != 0 || len(s) > 16 {
		return nil, fmt.Errorf("REALITY: shortId 应为偶数位十六进制且不超过 16 字节，收到 %q", s)
	}
	const digits = "0123456789abcdef"
	low := strings.ToLower(s)
	out := make([]byte, len(low)/2)
	for i := 0; i < len(out); i++ {
		hi := strings.IndexByte(digits, low[i*2])
		lo := strings.IndexByte(digits, low[i*2+1])
		if hi < 0 || lo < 0 {
			return nil, fmt.Errorf("REALITY: shortId 含非十六进制字符：%q", s)
		}
		out[i] = byte(hi<<4 | lo)
	}
	return out, nil
}
