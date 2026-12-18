# SISRC compatibility patch

Upstream: `github.com/n0madic/go-openvpn`

Pinned upstream commit: `3c1e5a762a40418ccdd4b9ed0afa49cb42bab850`

License: Mozilla Public License 2.0; see `LICENSE`. The complete corresponding source, including these modifications, is retained in this directory.

SISRC changes dated 2026-12-17:

- Added the explicit `AllowNoControlChannelProtection` option for legacy OpenVPN profiles that contain neither `tls-auth` nor `tls-crypt`.
- Added `internal/session/plaintext.go`, implementing the standard unprotected outer control-packet format. The nested TLS session, including CA and server-identity policy, remains mandatory.
- Updated `openvpn.go`, `pkg/ovpn/parse.go`, and `internal/session/session.go` to propagate and enforce that opt-in.
- Added focused wire-format and profile compatibility tests.
- Added legacy AES-CBC data-channel support (`internal/data/cbc.go`) for `AES-128-CBC`, `AES-192-CBC`, and `AES-256-CBC` with OpenVPN's encrypt-then-MAC wire format (`[HMAC][random IV][CBC(pid || payload)]`) and `auth` digest selection (SHA1 default, MD5/SHA256/SHA384/SHA512).
- Added `P_DATA_V1` (opcode 6) handling alongside `P_DATA_V2`, and `PushReply.HasPeerID` so profiles from servers that do not push a peer-id use V1 framing.
- Added CBC-aware key lengths, handshake/options fallback cipher and auth handling, rekey slot construction, and CBC peer-info signaling (`IV_NCP=0`, no `IV_CIPHERS`).
- Parser now accepts the AES-CBC ciphers; the `auth` directive supplies the data-channel HMAC digest.

The no-control-channel-protection option has no effect when a control-channel key is present. Existing callers that do not set it retain the upstream behavior. CBC support is opt-in by profile cipher; AEAD profiles retain the upstream defaults.
