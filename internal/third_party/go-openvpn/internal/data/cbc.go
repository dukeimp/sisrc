// SPDX-License-Identifier: MPL-2.0
// SISRC compatibility addition, 2026-12-17: legacy OpenVPN CBC data channel.
// Wire format: [opcode/kid [peer-id]] [HMAC] [random IV] [CBC(pid || payload)].
// HMAC covers IV || ciphertext and is verified before decryption.

package data

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"strings"

	"github.com/n0madic/go-openvpn/internal/proto"
)

// CBCSlotConfig configures one legacy CBC data-channel slot.
type CBCSlotConfig struct {
	KeyID       uint8
	PeerID      uint32
	DataV1      bool
	Cipher      string
	Auth        string
	SendKey     []byte
	SendHMACKey []byte
	RecvKey     []byte
	RecvHMACKey []byte
	ReplaySize  uint
}

type cbcState struct {
	sendBlock   cipher.Block
	recvBlock   cipher.Block
	blockSize   int
	sendHMACKey []byte
	recvHMACKey []byte
	newHMAC     func() hash.Hash
	hmacLen     int
}

func cbcAuth(auth string) (func() hash.Hash, int, error) {
	switch strings.ToUpper(strings.TrimSpace(auth)) {
	case "", "SHA1":
		return sha1.New, sha1.Size, nil
	case "MD5":
		return md5.New, md5.Size, nil
	case "SHA256":
		return sha256.New, sha256.Size, nil
	case "SHA384":
		return sha512.New384, sha512.Size384, nil
	case "SHA512":
		return sha512.New, sha512.Size, nil
	default:
		return nil, 0, fmt.Errorf("data: unsupported CBC auth digest %q", auth)
	}
}

func cbcKeyLen(cipherName string) (int, error) {
	switch strings.ToUpper(cipherName) {
	case "AES-128-CBC":
		return 16, nil
	case "AES-192-CBC":
		return 24, nil
	case "AES-256-CBC":
		return 32, nil
	default:
		return 0, fmt.Errorf("data: unsupported CBC cipher %q", cipherName)
	}
}

// NewCBCSlot constructs a Slot using the legacy CBC data-channel format.
func NewCBCSlot(cfg CBCSlotConfig) (*Slot, error) {
	if cfg.PeerID&^0x00FFFFFF != 0 {
		return nil, fmt.Errorf("data: peer-id 0x%x exceeds 24 bits", cfg.PeerID)
	}
	keyLen, err := cbcKeyLen(cfg.Cipher)
	if err != nil {
		return nil, err
	}
	if len(cfg.SendKey) < keyLen || len(cfg.RecvKey) < keyLen {
		return nil, fmt.Errorf("data: CBC %s needs %d-byte keys", cfg.Cipher, keyLen)
	}
	newHMAC, hmacLen, err := cbcAuth(cfg.Auth)
	if err != nil {
		return nil, err
	}
	if len(cfg.SendHMACKey) < hmacLen || len(cfg.RecvHMACKey) < hmacLen {
		return nil, fmt.Errorf("data: CBC auth needs %d-byte HMAC keys", hmacLen)
	}
	sendBlock, err := aes.NewCipher(cfg.SendKey[:keyLen])
	if err != nil {
		return nil, fmt.Errorf("data: CBC send cipher: %w", err)
	}
	recvBlock, err := aes.NewCipher(cfg.RecvKey[:keyLen])
	if err != nil {
		return nil, fmt.Errorf("data: CBC recv cipher: %w", err)
	}
	return &Slot{
		KeyID:   cfg.KeyID,
		PeerID:  cfg.PeerID,
		dataV1:  cfg.DataV1,
		recvWin: NewReplayWindow(cfg.ReplaySize),
		cbc: &cbcState{
			sendBlock:   sendBlock,
			recvBlock:   recvBlock,
			blockSize:   sendBlock.BlockSize(),
			sendHMACKey: append([]byte(nil), cfg.SendHMACKey[:hmacLen]...),
			recvHMACKey: append([]byte(nil), cfg.RecvHMACKey[:hmacLen]...),
			newHMAC:     newHMAC,
			hmacLen:     hmacLen,
		},
	}, nil
}

func (s *Slot) cbcSeal(plaintext []byte) ([]byte, error) {
	pid := s.sendPID.Add(1)
	if pid >= PacketIDRekeyThreshold {
		return nil, ErrPacketIDExhausted
	}
	c := s.cbc
	plainLen := 4 + len(plaintext)
	padLen := c.blockSize - plainLen%c.blockSize
	if padLen == 0 {
		padLen = c.blockSize
	}
	padded := make([]byte, plainLen+padLen)
	binary.BigEndian.PutUint32(padded[:4], pid)
	copy(padded[4:], plaintext)
	for i := plainLen; i < len(padded); i++ {
		padded[i] = byte(padLen)
	}
	iv := make([]byte, c.blockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, fmt.Errorf("data: CBC IV: %w", err)
	}
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(c.sendBlock, iv).CryptBlocks(ciphertext, padded)

	mac := hmac.New(c.newHMAC, c.sendHMACKey)
	mac.Write(iv)
	mac.Write(ciphertext)
	tag := mac.Sum(nil)

	hdrLen := 1
	if !s.dataV1 {
		hdrLen = 4
	}
	out := make([]byte, hdrLen+len(tag)+len(iv)+len(ciphertext))
	out[0] = proto.PackOpcodeKID(proto.PDataV1, s.KeyID)
	if !s.dataV1 {
		out[0] = proto.PackOpcodeKID(proto.PDataV2, s.KeyID)
		out[1] = byte(s.PeerID >> 16)
		out[2] = byte(s.PeerID >> 8)
		out[3] = byte(s.PeerID)
	}
	off := hdrLen
	copy(out[off:], tag)
	off += len(tag)
	copy(out[off:], iv)
	off += len(iv)
	copy(out[off:], ciphertext)
	return out, nil
}

func (s *Slot) cbcOpenInto(dst, packet []byte) ([]byte, error) {
	if len(packet) < 1 {
		return nil, proto.ErrShortPacket
	}
	op, kid := proto.UnpackOpcodeKID(packet[0])
	if kid != s.KeyID {
		return nil, fmt.Errorf("data: packet key-id %d does not match slot %d", kid, s.KeyID)
	}
	body := packet[1:]
	switch op {
	case proto.PDataV2:
		if len(packet) < 4 {
			return nil, proto.ErrShortPacket
		}
		peerID := uint32(packet[1])<<16 | uint32(packet[2])<<8 | uint32(packet[3])
		if peerID != s.PeerID {
			return nil, fmt.Errorf("data: packet peer-id %d does not match slot %d", peerID, s.PeerID)
		}
		body = packet[4:]
	case proto.PDataV1:
	default:
		return nil, fmt.Errorf("data: not a data packet (opcode=%s)", op)
	}
	c := s.cbc
	if len(body) < c.hmacLen+c.blockSize+c.blockSize {
		return nil, fmt.Errorf("data: CBC packet too short: %d", len(body))
	}
	tag := body[:c.hmacLen]
	iv := body[c.hmacLen : c.hmacLen+c.blockSize]
	ciphertext := body[c.hmacLen+c.blockSize:]
	if len(ciphertext)%c.blockSize != 0 {
		return nil, fmt.Errorf("data: CBC ciphertext length %d is not a block multiple", len(ciphertext))
	}
	mac := hmac.New(c.newHMAC, c.recvHMACKey)
	mac.Write(iv)
	mac.Write(ciphertext)
	if !hmac.Equal(tag, mac.Sum(nil)) {
		return nil, errors.New("data: CBC HMAC verification failed")
	}
	plain := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(c.recvBlock, iv).CryptBlocks(plain, ciphertext)
	padLen := int(plain[len(plain)-1])
	if padLen == 0 || padLen > c.blockSize || padLen > len(plain) {
		return nil, errors.New("data: invalid CBC padding")
	}
	for _, b := range plain[len(plain)-padLen:] {
		if int(b) != padLen {
			return nil, errors.New("data: invalid CBC padding")
		}
	}
	plain = plain[:len(plain)-padLen]
	if len(plain) < 4 {
		return nil, proto.ErrShortPacket
	}
	pid := binary.BigEndian.Uint32(plain[:4])
	if !s.recvWin.Test(pid) {
		return nil, fmt.Errorf("data: replay or out-of-window pid %d", pid)
	}
	if !s.recvWin.Accept(pid) {
		return nil, fmt.Errorf("data: replay or out-of-window pid %d", pid)
	}
	return append(dst, plain[4:]...), nil
}
