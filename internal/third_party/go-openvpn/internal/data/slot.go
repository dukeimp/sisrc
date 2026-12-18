// SPDX-License-Identifier: MPL-2.0

package data

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/n0madic/go-openvpn/internal/proto"
)

// sealBufSize is the working size for outbound packet buffers used by
// Slot.Seal: one MTU-class IP packet (1500) plus OpenVPN data-channel
// overhead (8B header + 16B tag + 16B scratch for in-place AEAD seal).
// Anything larger falls back to a per-call allocation; in practice IP
// packets are bounded by the tunnel MTU and stay well under this.
const sealBufSize = 1500 + proto.DataV2HeaderLen + 2*TagLen

// sealBufPool recycles outbound Seal buffers across calls. The caller
// of Seal owns the returned slice and is responsible for handing it
// back via ReleaseSealedBuf once the on-wire packet has been written
// (or dropped). Skipping the release just sends the slice to GC —
// correct, just less efficient. Concurrent-safe — multiple
// Session.WriteCtx goroutines (one per gVisor TCP/UDP endpoint
// writing through Tunnel.Write) all Get/Put independently.
var sealBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, sealBufSize)
		return &b
	},
}

// ReleaseSealedBuf returns a buffer produced by Slot.Seal to the pool.
// The slice must be one that Seal returned (or a sub-slice of the
// original backing array). Buffers larger than sealBufSize are
// dropped — they were allocated per-call, never from the pool. Safe
// to call with nil. Idempotent in practice: returning the same buf
// twice means the second consumer might see the wrong data, but
// nothing crashes.
func ReleaseSealedBuf(b []byte) {
	if cap(b) != sealBufSize {
		return
	}
	full := b[:sealBufSize]
	sealBufPool.Put(&full)
}

// openBufSize is the working size for inbound plaintext buffers used by
// Slot.OpenInto. Sized to 1500 — one MTU-class IP packet, which is
// strictly larger than every plaintext the AEAD layer can produce given
// the tunnel's clamped inner MTU (1400 in netstack mode). Oversize
// inbound packets fall back to a per-call allocation, same model as
// sealBufSize.
const openBufSize = 1500

// openBufPool recycles inbound plaintext buffers across calls to
// Slot.OpenInto. Without it the AEAD's Open path allocates the plaintext
// fresh on every inbound packet — at sustained bulk-download rates this
// is the dominant garbage source in the entire client, observed to cost
// 15-30% CPU in mallocgc + GC scan on a single hot readLoop goroutine.
//
// Released via GetOpenBuf / PutOpenBuf below; the session ingress path
// gets a pool buffer just before Open and returns it after the consumer
// has finished with the plaintext (handler path returns synchronously;
// channel path copies out and releases immediately).
var openBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, openBufSize)
		return &b
	},
}

// GetOpenBuf returns a zero-length slice with cap=openBufSize from the
// inbound buffer pool. Caller must hand it back via PutOpenBuf after the
// plaintext has been consumed (synchronously delivered to a handler, or
// copied out for the channel path).
func GetOpenBuf() []byte {
	bp := openBufPool.Get().(*[]byte)
	return (*bp)[:0]
}

// PutOpenBuf returns a buffer obtained via GetOpenBuf (or returned by
// OpenInto) to the pool. Buffers whose cap is not the pool's working
// size are dropped — they were one-off oversize allocations. Safe to
// call with nil.
func PutOpenBuf(b []byte) {
	if cap(b) != openBufSize {
		return
	}
	full := b[:0]
	openBufPool.Put(&full)
}

// ErrPacketIDExhausted is returned when the outbound packet-id has crossed
// the soft-rekey threshold; the session should perform a soft reset before
// the counter saturates at 2^32 (which would risk nonce reuse).
var ErrPacketIDExhausted = errors.New("data: outbound packet-id exhausted, rekey required")

// PacketIDRekeyThreshold is the outbound counter value at which we signal
// the rekey logic to start a soft reset. ~2^31 leaves a generous safety
// margin before nonce reuse would actually occur at 2^32.
const PacketIDRekeyThreshold uint32 = 1 << 31

// Slot is a per-direction-pair AEAD state: one key-id worth of inbound and
// outbound state. The session may hold up to two Slots simultaneously during
// rekey transition.
type Slot struct {
	KeyID  uint8
	PeerID uint32
	// dataV1 selects P_DATA_V1 framing (no peer-id). False keeps P_DATA_V2,
	// the historical default for AEAD callers.
	dataV1 bool
	// cbc is non-nil for legacy AES-CBC slots (SISRC compatibility patch).
	cbc *cbcState

	sendAEAD *AEAD
	sendIV   [ImplicitIVLen]byte
	sendPID  atomic.Uint32

	recvAEAD *AEAD
	recvIV   [ImplicitIVLen]byte
	recvWin  *ReplayWindow
}

// SlotConfig configures a Slot.
type SlotConfig struct {
	KeyID      uint8
	PeerID     uint32 // 24-bit; the upper 8 bits must be zero
	Cipher     string // e.g. "AES-256-GCM"
	SendKey    []byte
	SendIV     [ImplicitIVLen]byte
	RecvKey    []byte
	RecvIV     [ImplicitIVLen]byte
	ReplaySize uint // 0 ⇒ default 64
	// DataV1 selects P_DATA_V1 framing (legacy servers without peer-id).
	DataV1 bool
}

// NewSlot constructs a Slot for one key-id.
func NewSlot(cfg SlotConfig) (*Slot, error) {
	if cfg.PeerID&^0x00FFFFFF != 0 {
		return nil, fmt.Errorf("data: peer-id 0x%x exceeds 24 bits", cfg.PeerID)
	}
	sa, err := NewAEAD(cfg.Cipher, cfg.SendKey)
	if err != nil {
		return nil, fmt.Errorf("data: send AEAD: %w", err)
	}
	ra, err := NewAEAD(cfg.Cipher, cfg.RecvKey)
	if err != nil {
		return nil, fmt.Errorf("data: recv AEAD: %w", err)
	}
	return &Slot{
		KeyID:    cfg.KeyID,
		PeerID:   cfg.PeerID,
		dataV1:   cfg.DataV1,
		sendAEAD: sa,
		sendIV:   cfg.SendIV,
		recvAEAD: ra,
		recvIV:   cfg.RecvIV,
		recvWin:  NewReplayWindow(cfg.ReplaySize),
	}, nil
}

func makeAADV1(opcodeKID byte, packetID uint32) [5]byte {
	var aad [5]byte
	aad[0] = opcodeKID
	binary.BigEndian.PutUint32(aad[1:], packetID)
	return aad
}

// Seal encrypts plaintext (one IP packet) and returns the on-wire packet.
// AEAD uses P_DATA_V2 (or V1 when dataV1 is set); legacy CBC slots use
// cbcSeal.
func (s *Slot) Seal(plaintext []byte) ([]byte, error) {
	if s.cbc != nil {
		return s.cbcSeal(plaintext)
	}
	pid := s.sendPID.Add(1)
	if pid >= PacketIDRekeyThreshold {
		return nil, ErrPacketIDExhausted
	}
	opcode := proto.PDataV2
	hdrLen := 4 // opcode + peer-id
	if s.dataV1 {
		opcode = proto.PDataV1
		hdrLen = 1
	}
	opcodeKID := proto.PackOpcodeKID(opcode, s.KeyID)
	nonce := makeNonce(pid, s.sendIV)
	var aad []byte
	if s.dataV1 {
		v1 := makeAADV1(opcodeKID, pid)
		aad = v1[:]
	} else {
		v2 := makeAAD(opcodeKID, s.PeerID, pid)
		aad = v2[:]
	}

	headerLen := hdrLen + 4
	pktLen := headerLen + TagLen + len(plaintext)
	want := pktLen + TagLen
	var buf []byte
	if want <= sealBufSize {
		bufPtr := sealBufPool.Get().(*[]byte)
		buf = (*bufPtr)[:want]
	} else {
		buf = make([]byte, want)
	}
	buf[0] = opcodeKID
	if !s.dataV1 {
		buf[1] = byte(s.PeerID >> 16)
		buf[2] = byte(s.PeerID >> 8)
		buf[3] = byte(s.PeerID)
	}
	binary.BigEndian.PutUint32(buf[hdrLen:hdrLen+4], pid)

	dstStart := headerLen + TagLen
	sealed := s.sendAEAD.aead.Seal(buf[dstStart:dstStart], nonce[:], plaintext, aad)
	if len(sealed) != len(plaintext)+TagLen {
		return nil, fmt.Errorf("data: unexpected Seal output length %d", len(sealed))
	}
	tagSrc := dstStart + len(plaintext)
	copy(buf[headerLen:headerLen+TagLen], buf[tagSrc:tagSrc+TagLen])
	return buf[:pktLen], nil
}

// parseAEADHeader parses either P_DATA_V2 (with peer-id) or P_DATA_V1.
func (s *Slot) parseAEADHeader(packet []byte) (hdr proto.DataV2Header, body []byte, aad [8]byte, aadLen int, err error) {
	if len(packet) < 1 {
		return hdr, nil, aad, 0, proto.ErrShortPacket
	}
	op, kid := proto.UnpackOpcodeKID(packet[0])
	if kid != s.KeyID {
		return hdr, nil, aad, 0, fmt.Errorf("data: packet key-id %d does not match slot %d", kid, s.KeyID)
	}
	switch op {
	case proto.PDataV2:
		parsed, rest, parseErr := proto.ParseDataV2Header(packet)
		if parseErr != nil {
			return hdr, nil, aad, 0, parseErr
		}
		if parsed.PeerID != s.PeerID {
			return hdr, nil, aad, 0, fmt.Errorf("data: packet peer-id %d does not match slot %d", parsed.PeerID, s.PeerID)
		}
		aad = makeAAD(packet[0], parsed.PeerID, parsed.PacketID)
		return parsed, rest, aad, 8, nil
	case proto.PDataV1:
		if len(packet) < 5 {
			return hdr, nil, aad, 0, proto.ErrShortPacket
		}
		pid := binary.BigEndian.Uint32(packet[1:5])
		hdr = proto.DataV2Header{KeyID: kid, PacketID: pid}
		v1 := makeAADV1(packet[0], pid)
		copy(aad[:], v1[:])
		return hdr, packet[5:], aad, 5, nil
	default:
		return hdr, nil, aad, 0, fmt.Errorf("data: not a data packet (opcode=%s)", op)
	}
}

// Open decrypts an on-wire P_DATA_V1/V2 packet using OpenVPN's tag-before-CT
// layout, or the legacy CBC layout when the slot is a CBC slot.
func (s *Slot) Open(packet []byte) ([]byte, error) {
	if s.cbc != nil {
		return s.cbcOpenInto(nil, packet)
	}
	hdr, body, aad, aadLen, err := s.parseAEADHeader(packet)
	if err != nil {
		return nil, err
	}
	if len(body) < TagLen {
		return nil, fmt.Errorf("data: packet too short for AEAD tag: %d", len(body))
	}
	if !s.recvWin.Test(hdr.PacketID) {
		return nil, fmt.Errorf("data: replay or out-of-window pid %d", hdr.PacketID)
	}
	var tagBuf [TagLen]byte
	copy(tagBuf[:], body[:TagLen])
	copy(body[:len(body)-TagLen], body[TagLen:])
	copy(body[len(body)-TagLen:], tagBuf[:])

	nonce := makeNonce(hdr.PacketID, s.recvIV)
	plaintext, err := s.recvAEAD.open(nonce[:], body, aad[:aadLen])
	if err != nil {
		return nil, fmt.Errorf("data: AEAD open: %w", err)
	}
	if !s.recvWin.Accept(hdr.PacketID) {
		return nil, fmt.Errorf("data: replay or out-of-window pid %d", hdr.PacketID)
	}
	return plaintext, nil
}

// OpenInto is like Open but appends the plaintext to dst.
func (s *Slot) OpenInto(dst, packet []byte) ([]byte, error) {
	if s.cbc != nil {
		return s.cbcOpenInto(dst, packet)
	}
	hdr, body, aad, aadLen, err := s.parseAEADHeader(packet)
	if err != nil {
		return nil, err
	}
	if len(body) < TagLen {
		return nil, fmt.Errorf("data: packet too short for AEAD tag: %d", len(body))
	}
	if !s.recvWin.Test(hdr.PacketID) {
		return nil, fmt.Errorf("data: replay or out-of-window pid %d", hdr.PacketID)
	}
	var tagBuf [TagLen]byte
	copy(tagBuf[:], body[:TagLen])
	copy(body[:len(body)-TagLen], body[TagLen:])
	copy(body[len(body)-TagLen:], tagBuf[:])

	nonce := makeNonce(hdr.PacketID, s.recvIV)
	plaintext, err := s.recvAEAD.openInto(dst, nonce[:], body, aad[:aadLen])
	if err != nil {
		return nil, fmt.Errorf("data: AEAD open: %w", err)
	}
	if !s.recvWin.Accept(hdr.PacketID) {
		return nil, fmt.Errorf("data: replay or out-of-window pid %d", hdr.PacketID)
	}
	return plaintext, nil
}

// SendPID returns the current outbound packet-id (for diagnostics and rekey
// trigger).
func (s *Slot) SendPID() uint32 { return s.sendPID.Load() }
