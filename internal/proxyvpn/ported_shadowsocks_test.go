package proxyvpn

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"crypto/sha1"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// BLAKE3 官方测试向量（空串 / abc / 0..31），来自 BLAKE3 reference_impl。
func TestBlake3Vectors(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"},
		{"abc", "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"},
		{"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
			"e528e95798037df410543d9f31e396ecdd458d71b157d6014398bae32fb56c65"},
	}
	for _, c := range cases {
		in, _ := hex.DecodeString(c.in)
		if c.in == "abc" {
			in = []byte("abc")
		}
		got := blake3Sum(in)
		if hex.EncodeToString(got[:]) != c.want {
			t.Errorf("blake3(%q): got %x want %s", c.in, got, c.want)
		}
	}
}

// ssKDF 必须与 go-shadowsocks2 的 EVP_BytesToKey(MD5) 一致。
func TestSSKDFVector(t *testing.T) {
	want := "380e5dc89564f30713ad54bf06aacea83c9628ba7c67ab0e9ac498be42c79195"
	if got := hex.EncodeToString(ssKDF("test-pass", 32)); got != want {
		t.Errorf("ssKDF: got %s want %s", got, want)
	}
}

// 传统 CFB 必须用 Encrypter 写、Decrypter 读（Go crypto/cipher 尾部不等价）。
func TestSSStreamCipherRoundTrip(t *testing.T) {
	for _, method := range []string{"aes-256-cfb", "rc4-md5", "aes-128-ctr"} {
		t.Run(method, func(t *testing.T) {
			info, ok := ssCipherInfo(method)
			if !ok {
				t.Fatal("未知方法")
			}
			msg := []byte("hello-stream-cipher")
			key := ssKDF("test-pass", info.keyLen)
			iv := make([]byte, info.saltLen)
			for i := range iv {
				iv[i] = byte(i)
			}
			enc, _ := info.newStream(key, iv, true)
			dec, _ := info.newStream(key, iv, false)
			sealed := make([]byte, len(msg))
			enc.XORKeyStream(sealed, msg)
			plain := make([]byte, len(msg))
			dec.XORKeyStream(plain, sealed)
			if !bytes.Equal(plain, msg) {
				t.Errorf("回环失败: %q", plain)
			}
		})
	}
}

// 本地 SS AEAD 服务端（按 go-shadowsocks2 协议），验证握手+地址+回显全链路。
func TestSSAeadEndToEnd(t *testing.T) {
	for _, method := range []string{"aes-256-gcm", "chacha20-ietf-poly1305"} {
		t.Run(method, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			_, portStr, _ := net.SplitHostPort(ln.Addr().String())
			var port int
			fmt.Sscanf(portStr, "%d", &port)
			password := "test-pass-123"
			srvErr := make(chan error, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					srvErr <- err
					return
				}
				defer conn.Close()
				info, _ := ssCipherInfo(method)
				master := ssKDF(password, info.keyLen)
				salt := make([]byte, info.saltLen)
				if _, err := io.ReadFull(conn, salt); err != nil {
					srvErr <- err
					return
				}
				sub := make([]byte, info.keyLen)
				if _, err := hkdf.New(sha1.New, master, salt, []byte("ss-subkey")).Read(sub); err != nil {
					srvErr <- err
					return
				}
				aead, err := ssMakeAEAD(sub, info)
				if err != nil {
					srvErr <- err
					return
				}
				nonce := make([]byte, 12)
				readChunk := func() ([]byte, error) {
					lnb := make([]byte, 2+aead.Overhead())
					if _, err := io.ReadFull(conn, lnb); err != nil {
						return nil, err
					}
					plain, err := aead.Open(nil, nonce, lnb, nil)
					if err != nil {
						return nil, err
					}
					incrementSSNonce(nonce)
					sz := int(binary.BigEndian.Uint16(plain)) & 0x3FFF
					enc := make([]byte, sz+aead.Overhead())
					if _, err := io.ReadFull(conn, enc); err != nil {
						return nil, err
					}
					data, err := aead.Open(nil, nonce, enc, nil)
					if err != nil {
						return nil, err
					}
					incrementSSNonce(nonce)
					return data, nil
				}
				addrChunk, err := readChunk()
				if err != nil {
					srvErr <- err
					return
				}
				if len(addrChunk) < 4 || addrChunk[0] != 3 {
					srvErr <- fmt.Errorf("地址头错误 %x", addrChunk)
					return
				}
				data, err := readChunk()
				if err != nil {
					srvErr <- err
					return
				}
				// 回显：写服务端 salt + 加密 chunk
				rsalt := make([]byte, info.saltLen)
				if _, err := io.ReadFull(bytes.NewReader(make([]byte, info.saltLen)), rsalt); err != nil {
					srvErr <- err
					return
				}
				if _, err := conn.Write(rsalt); err != nil {
					srvErr <- err
					return
				}
				rsub := make([]byte, info.keyLen)
				hkdf.New(sha1.New, master, rsalt, []byte("ss-subkey")).Read(rsub)
				raead, _ := ssMakeAEAD(rsub, info)
				rnonce := make([]byte, 12)
				lenBuf := make([]byte, 2)
				binary.BigEndian.PutUint16(lenBuf, uint16(len(data)))
				out := make([]byte, 2+raead.Overhead()+len(data)+raead.Overhead())
				raead.Seal(out[:0], rnonce, lenBuf, nil)
				incrementSSNonce(rnonce)
				raead.Seal(out[2+raead.Overhead():2+raead.Overhead()], rnonce, data, nil)
				_, err = conn.Write(out)
				srvErr <- err
			}()
			ep := wireEndpoint{Protocol: "shadowsocks", Address: "127.0.0.1", Port: port,
				Method: method, Password: password}
			d, err := newWireDialer(ep)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := d.DialContext(ctx, "tcp", "example.com:80")
			if err != nil {
				t.Fatalf("拨号失败: %v", err)
			}
			defer conn.Close()
			msg := []byte("hello-shadowsocks")
			if _, err := conn.Write(msg); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("回显失败: %v", err)
			}
			if !bytes.Equal(got, msg) {
				t.Errorf("回显不匹配: %q", got)
			}
			if err := <-srvErr; err != nil {
				t.Errorf("服务端错误: %v", err)
			}
		})
	}
}

// 确保算法族引用不被优化掉。
var _ = aes.BlockSize
var _ = cipher.NewGCM
var _ = chacha20poly1305.KeySize
