package proxyvpn

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/n0madic/go-openvpn/pkg/ovpn"
)

func testOpenVPNProfile(t *testing.T) string {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-openvpn-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, privateKey.Public(), privateKey)
	if err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return "client\ndev tun\nproto udp\nremote 192.0.2.10 1194\nauth-user-pass\n<ca>\n" + string(ca) + "</ca>\n"
}

func TestParseOpenVPNProfileInlineCredentialsAndIdentity(t *testing.T) {
	profile := testOpenVPNProfile(t)
	if _, err := ParseOpenVPNProfile(profile, "user", "pass", false); !errors.Is(err, ovpn.ErrNoServerIdentity) {
		t.Fatalf("missing identity error = %v", err)
	}
	if _, err := ParseOpenVPNProfile(profile, "", "", true); err == nil || !strings.Contains(err.Error(), "账号和密码") {
		t.Fatalf("missing credentials error = %v", err)
	}
	parsed, err := ParseOpenVPNProfile(profile, "user", "pass", true)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Config.RemoteAddr != "192.0.2.10:1194" {
		t.Fatalf("remote = %q", parsed.Config.RemoteAddr)
	}
	if parsed.Config.Username != "user" || parsed.Config.Password != "pass" {
		t.Fatal("credentials were not applied in memory")
	}
}

func TestParseOpenVPNProfileRejectsExternalFiles(t *testing.T) {
	profile := testOpenVPNProfile(t)
	externalCA := strings.Replace(profile, "<ca>\n", "ca C:\\private\\ca.pem\n<ca>\n", 1)
	if _, err := ParseOpenVPNProfile(externalCA, "user", "pass", true); err == nil || !strings.Contains(err.Error(), "external") {
		t.Fatalf("external ca error = %v", err)
	}
	externalCredentials := strings.Replace(profile, "auth-user-pass\n", "auth-user-pass C:\\private\\login.txt\n", 1)
	if _, err := ParseOpenVPNProfile(externalCredentials, "user", "pass", true); err == nil {
		t.Fatal("external credential file was accepted")
	}
}

func TestParseOpenVPNProfileSizeLimit(t *testing.T) {
	_, err := ParseOpenVPNProfile(strings.Repeat("x", openVPNProfileLimit+1), "", "", true)
	if err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Fatalf("size error = %v", err)
	}
}

func TestSOCKS5GreetingAndConnectRequest(t *testing.T) {
	input := []byte{0x05, 0x02, 0x00, 0x02}
	reader := bufio.NewReader(bytes.NewReader(input))
	var output bytes.Buffer
	if err := socksGreet(reader, &output); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(output.Bytes(), []byte{0x05, 0x00}) {
		t.Fatalf("greeting = %v", output.Bytes())
	}
	request := []byte{0x05, 0x01, 0x00, 0x03, 0x0b}
	request = append(request, []byte("example.com")...)
	request = append(request, 0x01, 0xbb)
	reader = bufio.NewReader(bytes.NewReader(request))
	host, port, err := readSocksConnect(reader)
	if err != nil {
		t.Fatal(err)
	}
	if host != "example.com" || port != 443 {
		t.Fatalf("target = %s:%d", host, port)
	}
}

func TestEnsureOpenVPNLegacyTLSExporter(t *testing.T) {
	t.Setenv("GODEBUG", "")
	ensureOpenVPNLegacyTLSExporter()
	if got := os.Getenv("GODEBUG"); got != "tlsunsafeekm=1" {
		t.Fatalf("GODEBUG = %q, want tlsunsafeekm=1", got)
	}

	t.Setenv("GODEBUG", "http2client=0")
	ensureOpenVPNLegacyTLSExporter()
	got := os.Getenv("GODEBUG")
	if !strings.Contains(got, "http2client=0") || !strings.Contains(got, "tlsunsafeekm=1") {
		t.Fatalf("GODEBUG = %q, want existing settings preserved", got)
	}
	ensureOpenVPNLegacyTLSExporter()
	if count := strings.Count(os.Getenv("GODEBUG"), "tlsunsafeekm=1"); count != 1 {
		t.Fatalf("tlsunsafeekm appears %d times in %q", count, os.Getenv("GODEBUG"))
	}
}

func TestOpenVPNStoreMultiProfileAndAccounts(t *testing.T) {
	settings := &memorySettings{values: map[string]string{}}
	store := NewStore(settings)
	first := OpenVPNProfile{
		Name: "dedicated-a", Remote: "192.0.2.10:1194", EncryptedProfile: "wrapped-profile-a",
	}
	second := OpenVPNProfile{
		Name: "dedicated-b", Remote: "192.0.2.20:1192", EncryptedProfile: "wrapped-profile-b",
	}
	if err := store.SaveOpenVPNProfile(first); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveOpenVPNProfile(second); err != nil {
		t.Fatal(err)
	}
	state, err := NewStore(settings).Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if state.OpenVPN == nil || len(state.OpenVPN.Profiles) != 2 {
		t.Fatalf("stored OpenVPN = %+v", state.OpenVPN)
	}
	profileID := state.OpenVPN.Profiles[0].ID
	if profileID == "" {
		t.Fatal("profile ID was not generated")
	}
	if err := store.SaveOpenVPNAccount(profileID, OpenVPNAccount{Username: "user-a", EncryptedPassword: "wrapped-password-a"}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveOpenVPNAccount(profileID, OpenVPNAccount{Username: "user-b", EncryptedPassword: "wrapped-password-b"}); err != nil {
		t.Fatal(err)
	}
	state, err = store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	_, storedProfile := state.OpenVPN.Profile(profileID)
	if storedProfile == nil || len(storedProfile.Accounts) != 2 {
		t.Fatalf("stored profile = %+v", storedProfile)
	}
	firstAccountID := storedProfile.Accounts[0].ID
	if _, err := store.UpdateOpenVPN(func(current *OpenVPNState) error {
		current.ActiveProfileID = profileID
		current.ActiveAccountID = firstAccountID
		current.ListenURL = "socks5://127.0.0.1:12345"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteOpenVPNAccount(profileID, firstAccountID); err != nil {
		t.Fatal(err)
	}
	state, err = store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	_, storedProfile = state.OpenVPN.Profile(profileID)
	if storedProfile == nil || len(storedProfile.Accounts) != 1 {
		t.Fatalf("accounts after delete = %+v", storedProfile)
	}
	if state.OpenVPN.ActiveAccountID != "" || state.OpenVPN.ActiveProfileID != "" {
		t.Fatalf("active markers after account delete = %+v", state.OpenVPN)
	}
	if err := store.DeleteOpenVPNProfile(profileID); err != nil {
		t.Fatal(err)
	}
	state, err = store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if state.OpenVPN == nil || len(state.OpenVPN.Profiles) != 1 {
		t.Fatalf("profiles after delete = %+v", state.OpenVPN)
	}
}

func TestOpenVPNStateMigratesLegacySingleProfile(t *testing.T) {
	raw := []byte(`{"profiles":[],"name":"legacy","remote":"192.0.2.30:1194","username":"user","encrypted_profile":"wrapped-profile","encrypted_password":"wrapped-password","active":true,"listen_url":"socks5://127.0.0.1:1080","updated_at":1700000000}`)
	var state OpenVPNState
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	if len(state.Profiles) != 1 {
		t.Fatalf("migrated profiles = %+v", state.Profiles)
	}
	profile := state.Profiles[0]
	if profile.ID != "legacy-openvpn" || profile.Remote != "192.0.2.30:1194" || len(profile.Accounts) != 1 {
		t.Fatalf("migrated profile = %+v", profile)
	}
	if profile.Accounts[0].ID != "legacy-account" || profile.Accounts[0].Username != "user" || profile.Accounts[0].EncryptedPassword != "wrapped-password" {
		t.Fatalf("migrated account = %+v", profile.Accounts[0])
	}
	if state.ActiveProfileID != "legacy-openvpn" || state.ActiveAccountID != "legacy-account" {
		t.Fatalf("migrated active state = %+v", state)
	}
}
