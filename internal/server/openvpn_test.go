package server

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dukeimp/sisrc/internal/proxyvpn"
)

func TestOpenVPNSecretsRoundTrip(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "credentials.key")
	aead, err := loadCyberspaceCipher(keyPath, true)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{cyberspace: &cyberspaceSearch{keyPath: keyPath}}
	profile := &proxyvpn.OpenVPNProfile{
		ID:               "profile-1",
		EncryptedProfile: sealCyberspaceValue(aead, openVPNProfileScope("profile-1"), "client\nremote 192.0.2.10 1194\n"),
	}
	account := &proxyvpn.OpenVPNAccount{
		ID:                "account-1",
		EncryptedPassword: sealCyberspaceValue(aead, openVPNPasswordScope("account-1"), "secret-password"),
	}
	loadedAEAD, err := server.openVPNAEAD(false)
	if err != nil {
		t.Fatal(err)
	}
	content, err := server.decryptOpenVPNProfile(loadedAEAD, profile)
	if err != nil {
		t.Fatal(err)
	}
	password, err := server.decryptOpenVPNAccount(loadedAEAD, account)
	if err != nil {
		t.Fatal(err)
	}
	if content != "client\nremote 192.0.2.10 1194\n" || password != "secret-password" {
		t.Fatal("OpenVPN secrets did not round-trip")
	}
	if profile.EncryptedProfile == content || account.EncryptedPassword == password {
		t.Fatal("OpenVPN secrets were stored in plaintext")
	}
	// A ciphertext bound to one profile/account must not open under another ID.
	other := &proxyvpn.OpenVPNProfile{ID: "profile-2", EncryptedProfile: profile.EncryptedProfile}
	if _, err := server.decryptOpenVPNProfile(loadedAEAD, other); err == nil {
		t.Fatal("profile ciphertext opened under a different profile ID")
	}
}

func TestOpenVPNViewDoesNotExposeSecrets(t *testing.T) {
	server := &Server{}
	state := proxyvpn.State{OpenVPN: &proxyvpn.OpenVPNState{Profiles: []proxyvpn.OpenVPNProfile{{
		ID: "profile-1", Name: "line", Remote: "192.0.2.10:1194",
		EncryptedProfile: "wrapped-profile",
		Accounts: []proxyvpn.OpenVPNAccount{{
			ID: "account-1", Username: "user", EncryptedPassword: "wrapped-password",
		}},
	}}}}
	view := openVPNViewFor(server, state)
	if !view.Configured || !view.Available || len(view.Profiles) != 1 {
		t.Fatalf("view = %+v", view)
	}
	profile := view.Profiles[0]
	if profile.Remote != "192.0.2.10:1194" || len(profile.Accounts) != 1 || !profile.Accounts[0].HasPassword {
		t.Fatalf("profile view = %+v", profile)
	}
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "wrapped-profile") || strings.Contains(string(raw), "wrapped-password") {
		t.Fatal("OpenVPN view exposed encrypted secrets")
	}
}
