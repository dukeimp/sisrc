package proxyvpn

import (
	"bytes"
	"testing"
)

func TestRealityShortID(t *testing.T) {
	cases := []struct {
		in   string
		want []byte
		ok   bool
	}{
		{"", nil, true},
		{"0123456789abcdef", []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}, true},
		{"00", []byte{0x00}, true},
		{"xyz", nil, false},
		{"123", nil, false},
	}
	for _, c := range cases {
		got, err := hexDecodeShortID(c.in)
		if c.ok && err != nil {
			t.Errorf("%q: unexpected error %v", c.in, err)
		}
		if !c.ok && err == nil {
			t.Errorf("%q: expected error, got %v", c.in, got)
		}
		if c.ok && !bytes.Equal(got, c.want) {
			t.Errorf("%q: got %x want %x", c.in, got, c.want)
		}
	}
}

func TestRealityPublicKey(t *testing.T) {
	// 32 字节 X25519 公钥的 base64url 编码。
	if _, err := decodeRealityPublicKey("TF960L2RQcljFhnd6GKHRO82TGpefFLT25BY-KSuwxA"); err != nil {
		t.Errorf("valid pbk rejected: %v", err)
	}
	if _, err := decodeRealityPublicKey(""); err == nil {
		t.Error("empty pbk should fail")
	}
	if _, err := decodeRealityPublicKey("not-base64!!"); err == nil {
		t.Error("invalid pbk should fail")
	}
}

func TestVisionFrameRoundtrip(t *testing.T) {
	uuid := []byte("0123456789abcdef")
	sent := false
	payload := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	frame := buildVisionFrame(payload, visionCmdContinue, uuid, &sent, false)
	if !sent {
		t.Fatal("UUID must be written on first frame")
	}
	if len(frame) < 21+len(payload) {
		t.Fatalf("frame too short: %d", len(frame))
	}
	if !bytes.Equal(frame[:16], uuid) {
		t.Fatalf("UUID mismatch: %x", frame[:16])
	}
	if frame[16] != visionCmdContinue {
		t.Fatalf("command byte mismatch: %d", frame[16])
	}
	gotLen := int(frame[17])<<8 | int(frame[18])
	padLen := int(frame[19])<<8 | int(frame[20])
	if gotLen != len(payload) {
		t.Fatalf("content length mismatch: %d != %d", gotLen, len(payload))
	}
	if !bytes.Equal(frame[21:21+gotLen], payload) {
		t.Fatal("payload mismatch")
	}
	if len(frame) != 21+gotLen+padLen {
		t.Fatalf("frame length mismatch: %d != %d", len(frame), 21+gotLen+padLen)
	}
	// 第二帧不再带 UUID。
	frame2 := buildVisionFrame([]byte("x"), visionCmdDirect, uuid, &sent, false)
	if bytes.Equal(frame2[:16], uuid) && len(frame2) >= 16 {
		t.Log("second frame happens to start with UUID bytes; check length prefix instead")
	}
	// 第二帧的头部从第 0 字节开始（没有 UUID）。
	if frame2[0] != visionCmdDirect {
		t.Fatalf("second frame should start with command byte, got %d", frame2[0])
	}
}

func TestVisionFilterTLS(t *testing.T) {
	s := newVisionState(make([]byte, 16))
	// 伪造一个 TLS 1.3 ServerHello 前 79 字节，只需包含 supported_versions 特征。
	sh := make([]byte, 200)
	sh[0], sh[1], sh[2], sh[5] = 0x16, 0x03, 0x03, 0x02
	sh[3], sh[4] = 0, 150
	sh[43] = 32 // sessionIdLen
	// Xray 口径：cipher 位于 43 + sessionIdLen + 1 = 76。
	sh[76], sh[77] = 0x13, 0x01 // TLS_AES_128_GCM_SHA256
	// supported_versions 标志落在 ServerHello 长度范围内。
	copy(sh[60:], visionTLS13Versions)
	s.filterTLS(sh)
	if !s.isTLS || !s.isTLS12orAbove {
		t.Errorf("ServerHello not recognized: isTLS=%v isTLS12=%v", s.isTLS, s.isTLS12orAbove)
	}
	if !s.enableXtls {
		t.Errorf("TLS 1.3 not detected, cipher=%x", s.cipher)
	}
}
