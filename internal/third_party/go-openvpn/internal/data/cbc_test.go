// SPDX-License-Identifier: MPL-2.0

package data

import (
	"bytes"
	"testing"

	"github.com/n0madic/go-openvpn/internal/proto"
)

func TestCBCSlotRoundTripV1AndV2(t *testing.T) {
	for _, dataV1 := range []bool{true, false} {
		sendKey := bytes.Repeat([]byte{0x11}, 16)
		recvKey := bytes.Repeat([]byte{0x22}, 16)
		sendHMAC := bytes.Repeat([]byte{0x33}, 20)
		recvHMAC := bytes.Repeat([]byte{0x44}, 20)
		client, err := NewCBCSlot(CBCSlotConfig{
			KeyID: 0, PeerID: 7, DataV1: dataV1, Cipher: "AES-128-CBC", Auth: "SHA1",
			SendKey: sendKey, SendHMACKey: sendHMAC, RecvKey: recvKey, RecvHMACKey: recvHMAC,
		})
		if err != nil {
			t.Fatal(err)
		}
		server, err := NewCBCSlot(CBCSlotConfig{
			KeyID: 0, PeerID: 7, DataV1: dataV1, Cipher: "AES-128-CBC", Auth: "SHA1",
			SendKey: recvKey, SendHMACKey: recvHMAC, RecvKey: sendKey, RecvHMACKey: sendHMAC,
		})
		if err != nil {
			t.Fatal(err)
		}
		payload := []byte("cbc-payload")
		wire, err := client.Seal(payload)
		if err != nil {
			t.Fatal(err)
		}
		wantOpcode := proto.PDataV2
		if dataV1 {
			wantOpcode = proto.PDataV1
		}
		op, _ := proto.UnpackOpcodeKID(wire[0])
		if op != wantOpcode {
			t.Fatalf("dataV1=%v opcode=%s, want %s", dataV1, op, wantOpcode)
		}
		got, err := server.OpenInto(nil, append([]byte(nil), wire...))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("dataV1=%v got %q, want %q", dataV1, got, payload)
		}
		if _, err := server.OpenInto(nil, append([]byte(nil), wire...)); err == nil {
			t.Fatal("replayed packet was accepted")
		}
		tampered := append([]byte(nil), wire...)
		tampered[len(tampered)-1] ^= 0x80
		if _, err := server.OpenInto(nil, tampered); err == nil {
			t.Fatal("tampered packet was accepted")
		}
	}
}
