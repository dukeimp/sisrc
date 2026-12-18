package proxyvpn

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"hash/fnv"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/sha3"
)

// VMess KDF 必须与 v2fly 官方输出一致（用 v2fly aead.KDF 交叉验证过的值）。
func TestVMessKDFVectors(t *testing.T) {
	cmdKey := [16]byte{0x8f, 0x58, 0x01, 0xd9, 0xc3, 0x6b, 0x57, 0x51, 0x8b, 0x8e, 0x87, 0x4b, 0x42, 0xdc, 0x77, 0x3e}
	cases := []struct {
		path []string
		want string
	}{
		{[]string{"AES Auth ID Encryption"}, "b38122ed00f8e61b2b2eab83e01f5abb150103acee23cfce3273253dd29762f4"},
	}
	for _, c := range cases {
		got := hex.EncodeToString(vmessKDF(cmdKey[:], c.path...))
		if got != c.want {
			t.Errorf("vmessKDF(%v): got %s want %s", c.path, got, c.want)
		}
	}
}

// authID 结构校验：解密后时间戳、CRC32 必须自洽。
func TestVMessAuthID(t *testing.T) {
	cmdKey := [16]byte{0x8f, 0x58, 0x01, 0xd9, 0xc3, 0x6b, 0x57, 0x51, 0x8b, 0x8e, 0x87, 0x4b, 0x42, 0xdc, 0x77, 0x3e}
	const ts = 1796544000
	auth, err := vmessCreateAuthID(cmdKey, ts)
	if err != nil {
		t.Fatal(err)
	}
	// 用相同 cmdKey 的 AES 块反向解密，验证明文格式。
	block, _ := aes.NewCipher(vmessKDF16(cmdKey[:], "AES Auth ID Encryption"))
	var plain [16]byte
	block.Decrypt(plain[:], auth[:])
	if got := int64(binary.BigEndian.Uint64(plain[:8])); got != ts {
		t.Errorf("时间戳: got %d want %d", got, ts)
	}
	crc := crc32.ChecksumIEEE(plain[:12])
	if binary.BigEndian.Uint32(plain[12:]) != crc {
		t.Errorf("CRC32 不匹配")
	}
}

// 本地 VMess 服务端（按 v2fly 逻辑），验证 AEAD 头+响应头+body 全链路。
func TestVMessEndToEnd(t *testing.T) {
	id := [16]byte{0xf8, 0xc8, 0xdc, 0x3d, 0x0d, 0x37, 0x46, 0xb0, 0x8b, 0x34, 0xa7, 0x23, 0x28, 0x82, 0xfc, 0xfe}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	srvErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			srvErr <- err
			return
		}
		defer conn.Close()
		cmdKey := vmessCmdKey(id)
		var authid [16]byte
		var encLen [18]byte
		var nonce8 [8]byte
		if _, err := io.ReadFull(conn, authid[:]); err != nil {
			srvErr <- err
			return
		}
		if _, err := io.ReadFull(conn, encLen[:]); err != nil {
			srvErr <- err
			return
		}
		if _, err := io.ReadFull(conn, nonce8[:]); err != nil {
			srvErr <- err
			return
		}
		lk := vmessKDF(cmdKey[:], "VMess Header AEAD Key_Length", string(authid[:]), string(nonce8[:]))[:16]
		li := vmessKDF(cmdKey[:], "VMess Header AEAD Nonce_Length", string(authid[:]), string(nonce8[:]))[:12]
		la, _ := vmessAESGCM(lk)
		plen, err := la.Open(nil, li, encLen[:], authid[:])
		if err != nil {
			srvErr <- fmt.Errorf("len: %w", err)
			return
		}
		hlen := int(binary.BigEndian.Uint16(plen))
		encH := make([]byte, hlen+16)
		if _, err := io.ReadFull(conn, encH); err != nil {
			srvErr <- err
			return
		}
		pk := vmessKDF(cmdKey[:], "VMess Header AEAD Key", string(authid[:]), string(nonce8[:]))[:16]
		pi := vmessKDF(cmdKey[:], "VMess Header AEAD Nonce", string(authid[:]), string(nonce8[:]))[:12]
		pa, _ := vmessAESGCM(pk)
		header, err := pa.Open(nil, pi, encH, authid[:])
		if err != nil {
			srvErr <- fmt.Errorf("hdr: %w", err)
			return
		}
		if len(header) < 41 || header[0] != 1 {
			srvErr <- fmt.Errorf("bad header %x", header)
			return
		}
		reqIV := header[1:17]
		reqKey := header[17:33]
		respH := header[33]
		sum := fnv.New32a()
		sum.Write(header[:len(header)-4])
		if binary.BigEndian.Uint32(header[len(header)-4:]) != sum.Sum32() {
			srvErr <- fmt.Errorf("bad fnv")
			return
		}
		// 响应头
		rkFull := sha256.Sum256(reqKey)
		var rk [16]byte
		copy(rk[:], rkFull[:16])
		ivFull := sha256.Sum256(reqIV)
		var riv [16]byte
		copy(riv[:], ivFull[:16])
		respHeader := []byte{respH, 0, 0, 0}
		rlk := vmessKDF16(rk[:], "AEAD Resp Header Len Key")
		rli := vmessKDF(riv[:], "AEAD Resp Header Len IV")[:12]
		rla, _ := vmessAESGCM(rlk)
		rb := make([]byte, 2)
		binary.BigEndian.PutUint16(rb, uint16(len(respHeader)))
		conn.Write(rla.Seal(nil, rli, rb, nil))
		rpk := vmessKDF16(rk[:], "AEAD Resp Header Key")
		rpi := vmessKDF(riv[:], "AEAD Resp Header IV")[:12]
		rpa, _ := vmessAESGCM(rpk)
		conn.Write(rpa.Seal(nil, rpi, respHeader, nil))
		// body chunk（请求）
		wa, _ := vmessAESGCM(reqKey)
		shake := sha3.NewShake128()
		shake.Write(reqIV)
		var mask [2]byte
		io.ReadFull(shake, mask[:])
		encL := make([]byte, 2)
		io.ReadFull(conn, encL)
		size := int(binary.BigEndian.Uint16(encL) ^ binary.BigEndian.Uint16(mask[:]))
		sealed := make([]byte, size)
		io.ReadFull(conn, sealed)
		plain, err := wa.Open(nil, vmessNonce(0), sealed, nil)
		if err != nil {
			srvErr <- fmt.Errorf("body: %w", err)
			return
		}
		// body chunk（回显）
		ra, _ := vmessAESGCM(rk[:])
		rshake := sha3.NewShake128()
		rshake.Write(riv[:])
		var rmask [2]byte
		io.ReadFull(rshake, rmask[:])
		out := ra.Seal(nil, vmessNonce(0), plain, nil)
		l := make([]byte, 2)
		binary.BigEndian.PutUint16(l, uint16(len(out))^binary.BigEndian.Uint16(rmask[:]))
		conn.Write(l)
		conn.Write(out)
		srvErr <- nil
	}()

	ep := wireEndpoint{Protocol: "vmess", Address: "127.0.0.1", Port: port, UUID: fmt.Sprintf("%x", id)}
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
	msg := []byte("hello-vmess")
	conn.Write(msg)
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
}
