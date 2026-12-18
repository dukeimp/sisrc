package server

import (
	"strings"
	"testing"
)

func TestProxyVPNInputURLModesAndCredentialPreservation(t *testing.T) {
	server := &Server{m: &Manager{globalProxy: "socks5://user:old-pass@192.0.2.10:1080"}}
	raw, err := server.proxyVPNInputURL(proxyVPNInput{Mode: "proxy", Protocol: "socks5", Host: "192.0.2.10", Port: 1080, Username: "user"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(raw, "user:old-pass@") {
		t.Fatalf("omitted password should be retained for unchanged endpoint: %q", raw)
	}
	raw, err = server.proxyVPNInputURL(proxyVPNInput{Mode: "proxy", Protocol: "socks5", Host: "192.0.2.10", Port: 1080, Username: "user", ClearPassword: true})
	if err != nil || strings.Contains(raw, "old-pass") {
		t.Fatalf("clear_password failed: %q, %v", raw, err)
	}
	raw, err = server.proxyVPNInputURL(proxyVPNInput{Mode: "direct"})
	if err != nil || raw != "" {
		t.Fatalf("direct should clear proxy: %q, %v", raw, err)
	}
}

func TestProxyVPNInputRejectsUnsupportedProtocol(t *testing.T) {
	server := &Server{m: &Manager{}}
	for _, input := range []proxyVPNInput{
		{Mode: "proxy", Protocol: "vmess", Host: "192.0.2.10", Port: 443},
		{Mode: "proxy", Protocol: "http", Host: "", Port: 8080},
		{Mode: "proxy", Protocol: "http", Host: "192.0.2.10", Port: 70000},
	} {
		if _, err := server.proxyVPNInputURL(input); err == nil {
			t.Fatalf("expected invalid input error: %+v", input)
		}
	}
}
