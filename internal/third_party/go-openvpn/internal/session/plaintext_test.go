// SPDX-License-Identifier: MPL-2.0

package session

import (
	"bytes"
	"testing"
)

func TestPlainControlWrapperRoundTrip(t *testing.T) {
	wrapper := plainControlWrapper{}
	packet := wrapper.Wrap(0x38, 0x0102030405060708, []byte{0xaa, 0xbb})
	want := []byte{0x38, 1, 2, 3, 4, 5, 6, 7, 8, 0xaa, 0xbb}
	if !bytes.Equal(packet, want) {
		t.Fatalf("packet = %x, want %x", packet, want)
	}
	opcode, sessionID, packetID, plaintext, err := wrapper.Unwrap(packet)
	if err != nil {
		t.Fatal(err)
	}
	if opcode != 0x38 || sessionID != 0x0102030405060708 || packetID != 0 || !bytes.Equal(plaintext, []byte{0xaa, 0xbb}) {
		t.Fatalf("unexpected decode: opcode=%x session=%x packet=%d payload=%x", opcode, sessionID, packetID, plaintext)
	}
}
