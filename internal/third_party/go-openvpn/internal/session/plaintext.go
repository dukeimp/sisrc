// SPDX-License-Identifier: MPL-2.0
// SISRC compatibility addition, 2026-12-17: standard OpenVPN control packets
// without tls-auth/tls-crypt. The nested TLS session remains mandatory.

package session

import (
	"encoding/binary"
	"errors"
)

// plainControlWrapper implements the wire format used when neither tls-auth nor
// tls-crypt is configured: opcode/key-id, 64-bit session ID, then the control
// payload. packetID is unused by the session on receive and is therefore zero.
type plainControlWrapper struct{}

func (plainControlWrapper) Wrap(opcodeKID byte, sessionID uint64, plaintext []byte) []byte {
	packet := make([]byte, 9+len(plaintext))
	packet[0] = opcodeKID
	binary.BigEndian.PutUint64(packet[1:9], sessionID)
	copy(packet[9:], plaintext)
	return packet
}

func (plainControlWrapper) Unwrap(packet []byte) (opcodeKID byte, sessionID uint64, packetID uint32, plaintext []byte, err error) {
	if len(packet) < 9 {
		return 0, 0, 0, nil, errors.New("session: short unprotected control packet")
	}
	return packet[0], binary.BigEndian.Uint64(packet[1:9]), 0, packet[9:], nil
}
