package proxyvpn

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestEndpointRoundTripAndRedaction(t *testing.T) {
	endpoint := Endpoint{Protocol: "socks5", Address: "2001:db8::1", Port: 1080, Username: "user@example.com", Password: "p@ss:word"}
	raw, err := endpoint.URL()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseEndpoint(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Protocol != endpoint.Protocol || parsed.Address != endpoint.Address || parsed.Port != endpoint.Port || parsed.Username != endpoint.Username || parsed.Password != endpoint.Password {
		t.Fatalf("round trip mismatch: got %+v want %+v", parsed, endpoint)
	}
	if redacted := RedactedURL(raw); strings.Contains(redacted, "user") || strings.Contains(redacted, "p@ss") || !strings.HasPrefix(redacted, "socks5://") {
		t.Fatalf("redaction leaked credentials: %q", redacted)
	}
}

func TestParseEndpointValidation(t *testing.T) {
	for _, raw := range []string{"vmess://host:443", "http://host:not-a-port", "http://host:80/path", "://bad"} {
		if _, err := ParseEndpoint(raw); err == nil {
			t.Errorf("ParseEndpoint(%q) expected error", raw)
		}
	}
	parsed, err := ParseEndpoint("https://proxy.example.com")
	if err != nil || parsed.Port != 443 {
		t.Fatalf("default HTTPS port: %+v, %v", parsed, err)
	}
}

func TestParseLineBase64AndJSONSubscriptions(t *testing.T) {
	plain := "http://user:pass@192.0.2.10:8080#edge\nsocks5://192.0.2.20:1080\n192.0.2.30:3128\nvless://secret@192.0.2.40:443\n"
	result := Parse(base64.StdEncoding.EncodeToString([]byte(plain)))
	if len(result.Nodes) != 4 || result.Unsupported != 0 {
		t.Fatalf("base64 parse: nodes=%d unsupported=%d (%+v)", len(result.Nodes), result.Unsupported, result)
	}
	if result.Nodes[0].Endpoint.Username != "user" || result.Nodes[0].Endpoint.Password != "pass" {
		t.Fatalf("URI authentication was not parsed: %+v", result.Nodes[0])
	}
	if result.Nodes[3].Endpoint.Protocol != "vless" || result.Nodes[3].Endpoint.UUID != "secret" {
		t.Fatalf("VLESS URI was not parsed: %+v", result.Nodes[3])
	}

	jsonList := `{"data":[{"ip":"192.0.2.50","port":1080,"protocol":"Socks5","country":"DE"},{"ip":"192.0.2.60","port":8443,"protocol":"Https"},{"ip":"192.0.2.70","port":80,"protocol":"Http"},{"ip":"192.0.2.50","port":1080,"protocol":"socks5"}]}`
	result = Parse(jsonList)
	if len(result.Nodes) != 3 || result.Found != 3 || result.Truncated {
		t.Fatalf("JSON parse: %+v", result)
	}
	if result.Nodes[0].Endpoint.Protocol != "socks5" || result.Nodes[1].Endpoint.Protocol != "https" || result.Nodes[2].Endpoint.Protocol != "http" {
		t.Fatalf("protocol priority/dedup mismatch: %+v", result.Nodes)
	}
}

func TestSourceFallbacks(t *testing.T) {
	got := SourceFallbacks("https://raw.githubusercontent.com/CharlesPikachu/freeproxy/master/proxies.json")
	if len(got) != 3 {
		t.Fatalf("fallbacks=%v", got)
	}
	if got[0] != "https://fastly.jsdelivr.net/gh/CharlesPikachu/freeproxy@master/proxies.json" {
		t.Fatalf("fastly fallback=%q", got[0])
	}
	if got[2] != "https://gh-proxy.com/https://raw.githubusercontent.com/CharlesPikachu/freeproxy/master/proxies.json" {
		t.Fatalf("gh-proxy fallback=%q", got[2])
	}
	if none := SourceFallbacks("https://example.com/list.json"); len(none) != 0 {
		t.Fatalf("unexpected fallbacks=%v", none)
	}
	if gist := SourceFallbacks("https://gist.githubusercontent.com/u/id/raw"); len(gist) != 1 || gist[0] != "https://gh-proxy.com/https://gist.githubusercontent.com/u/id/raw" {
		t.Fatalf("gist fallbacks=%v", gist)
	}
}

func TestParseTunnelProtocols(t *testing.T) {
	raw := strings.Join([]string{
		"vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?encryption=none&security=tls&type=ws&path=%2Fws&host=cdn.example.com&sni=cdn.example.com&fp=chrome&alpn=h2%2Chttp%2F1.1#%E9%A6%99%E6%B8%AF-01",
		"vless://b831381d-6324-4d53-ad4f-8cda48b30812@hk.example.net:8443?security=reality&type=tcp&flow=xtls-rprx-vision&pbk=eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHg=&sid=0011&fp=safari#Reality-HK",
		"vmess://eyJ2IjogIjIiLCAicHMiOiAi5pel5pysLTAxIiwgImFkZCI6ICJqcC5leGFtcGxlLmNvbSIsICJwb3J0IjogIjQ0MyIsICJpZCI6ICIxMTExMTExMS0yMjIyLTMzMzMtNDQ0NC01NTU1NTU1NTU1NTUiLCAiYWlkIjogIjAiLCAic2N5IjogImF1dG8iLCAibmV0IjogIndzIiwgInBhdGgiOiAiL3ZtIiwgImhvc3QiOiAianAuZXhhbXBsZS5jb20iLCAidGxzIjogInRscyIsICJzbmkiOiAianAuZXhhbXBsZS5jb20iLCAiZnAiOiAiZmlyZWZveCJ9",
		"trojan://p%40ssw0rd@trojan.example.com:443?type=ws&path=%2Ftr&host=trojan.example.com&sni=sni.example.com&fp=chrome&alpn=h2#%E9%9F%B3%E9%80%9A",
		"ss://YWVzLTI1Ni1nY206c2VjcmV0@ss.example.com:8388#SS-Node",
		"hysteria2://pass123@hy2.example.com:443/?insecure=1&sni=hy2.example.com&pinSHA256=abcdef&mport=60000-65530#HY2",
	}, "\n")
	result := Parse(raw)
	if len(result.Nodes) != 6 || result.Unsupported != 0 {
		t.Fatalf("tunnel parse: nodes=%d unsupported=%d (%+v)", len(result.Nodes), result.Unsupported, result)
	}
	byProtocol := map[string]Endpoint{}
	var vless, reality Endpoint
	for _, node := range result.Nodes {
		byProtocol[node.Endpoint.Protocol] = node.Endpoint
		if node.Endpoint.Protocol == "vless" && node.Endpoint.Security == "tls" {
			vless = node.Endpoint
		}
		if node.Endpoint.Protocol == "vless" && node.Endpoint.Security == "reality" {
			reality = node.Endpoint
		}
	}
	if vless.UUID != "b831381d-6324-4d53-ad4f-8cda48b30811" || vless.Security != "tls" || vless.Transport != "ws" || vless.Path != "/ws" || vless.Host != "cdn.example.com" || vless.ALPN != "h2,http/1.1" {
		t.Fatalf("vless fields: %+v", vless)
	}
	if err := vless.Validate(); err != nil {
		t.Fatalf("vless validate: %v", err)
	}
	if reality.Flow != "xtls-rprx-vision" || reality.PBK == "" || reality.SID != "0011" {
		t.Fatalf("reality fields: %+v", reality)
	}
	if err := reality.Validate(); err != nil {
		t.Fatalf("reality validate: %v", err)
	}
	vmess := byProtocol["vmess"]
	if vmess.UUID == "" || vmess.Transport != "ws" || vmess.Security != "tls" || vmess.Path != "/vm" {
		t.Fatalf("vmess fields: %+v", vmess)
	}
	if err := vmess.Validate(); err != nil {
		t.Fatalf("vmess validate: %v", err)
	}
	trojan := byProtocol["trojan"]
	if trojan.Password != "p@ssw0rd" || trojan.Security != "tls" || trojan.Host != "trojan.example.com" {
		t.Fatalf("trojan fields: %+v", trojan)
	}
	if err := trojan.Validate(); err != nil {
		t.Fatalf("trojan validate: %v", err)
	}
	ss := byProtocol["shadowsocks"]
	if ss.Method != "aes-256-gcm" || ss.Password != "secret" {
		t.Fatalf("shadowsocks fields: %+v", ss)
	}
	if err := ss.Validate(); err != nil {
		t.Fatalf("shadowsocks validate: %v", err)
	}
	hy2 := byProtocol["hysteria2"]
	if hy2.Password != "pass123" || !hy2.Insecure || hy2.MPort != "60000-65530" {
		t.Fatalf("hysteria2 fields: %+v", hy2)
	}
	if err := hy2.Validate(); err != nil {
		t.Fatalf("hysteria2 validate: %v", err)
	}
}

func TestParseRejectsUnsupportedOnlySubscription(t *testing.T) {
	result := Parse("ssr://abc\nhysteria://xxx@hy1.example.com:443\ntuic://uuid@host:443\nwireguard://key@host:51820\n")
	if len(result.Nodes) != 0 || result.Unsupported != 4 {
		t.Fatalf("unsupported nodes must be counted, not converted: %+v", result)
	}
}

func TestNormalizeSourceURL(t *testing.T) {
	raw := "https://github.com/example/list/blob/main/proxies.json"
	want := "https://raw.githubusercontent.com/example/list/main/proxies.json"
	if got := NormalizeSourceURL(raw); got != want {
		t.Fatalf("NormalizeSourceURL=%q, want %q", got, want)
	}
	if !LooksLikeHTML("<!doctype html><html></html>") || LooksLikeHTML("socks5://192.0.2.1:1080") {
		t.Fatal("HTML detection mismatch")
	}
}
