package main

import (
	"fmt"
	"os"

	"github.com/dukeimp/sisrc/internal/proxyvpn"
)

func main() {
	if len(os.Args) != 2 {
		panic("profile path required")
	}
	content, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	parsed, err := proxyvpn.ParseOpenVPNProfile(string(content), "validation-user", "validation-password", true)
	if err != nil {
		panic(err)
	}
	legacy := len(parsed.Config.TLSAuth) == 0 && len(parsed.Config.TLSCryptV1) == 0 && len(parsed.Config.TLSCryptV2) == 0
	fmt.Printf("profile valid; remote=%s; network=%s; ciphers=%v; auth=%s; legacy_no_tls_auth=%t\n",
		parsed.Config.RemoteAddr, parsed.Config.Network, parsed.Config.Ciphers, parsed.Config.Auth, legacy)
}
