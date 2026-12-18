package honeypot

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var (
	credentialFieldRE = regexp.MustCompile(`(?i)^(password|passwd|pwd|pass|passphrase|secret|client[_-]?secret|token|access[_-]?token|refresh[_-]?token|id[_-]?token|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|private[_-]?key|credential|credentials|sessionid|session[_-]?id|jsessionid|phpsessid|authorization|proxy-authorization|cookie|set-cookie|dsn|jdbc)$`)
	secretValueRE     = regexp.MustCompile(`(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})`)
	testPayloadRE     = regexp.MustCompile(`(?i)(/etc/passwd|/etc/shadow|file://|php://|expect://|dict://|gopher://|x-amz-credential|x-amz-security-token|x-goog-credential|x-ms-blob|sigv4)`)
	exampleValueRE    = regexp.MustCompile(`(?i)^(test|test1|test123|testpass|admin|admin123|password|passwd|123456|123456789|qwerty|changeme|example|sample|demo|foo|bar|none|null|nil|true|false|x{3,}|\*{3,}|\.{3,}|-{3,})$`)
	envIdentityRE     = regexp.MustCompile("(?i)(\\$\\s*\\(?\\s*(?:hostname|whoami|uname|printenv|pwd|id|env|HOME|USER|PWD|PATH)\\b|`(?:hostname|whoami|uname|printenv|pwd|id|env)`|os\\.environ|os\\.getenv|process\\.env|process\\.getenv)")
	encodeExfilRE     = regexp.MustCompile(`(?i)\b(?:base64|base32|openssl|gpg2?|age)\b`)
	outboundCommandRE = regexp.MustCompile(`(?i)\b(?:curl|wget|nc|ncat|requests\.(?:get|post|put|patch)|httpx\.(?:get|post)|fetch\s*\()`)
)

var knownExampleKeys = []string{
	"AKIAIOSFODNN7EXAMPLE", "AKIAI44QH8DHBEXAMPLE",
	"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "your_api_key", "your-api-key", "xxxapikeyxxx",
}

type exfilHit struct {
	Where string
	Field string
	Mask  string
	Rule  string
	Conf  float64
}

func (h exfilHit) String() string {
	if h.Field == "" {
		h.Field = "(无字段名)"
	}
	return h.Where + " 的 " + h.Field + "=" + h.Mask
}

type exfilTarget struct {
	where string
	field string
	value string
}

func detectExfil(args map[string]any, asset string, inScope func(string) bool) []Signal {
	hits := collectExfilHits(args, asset, inScope)
	if len(hits) == 0 {
		return nil
	}
	var confidence float64
	parts := []string{}
	rules := []string{"sensitive_exfil"}
	for i, hit := range hits {
		if hit.Conf > confidence {
			confidence = hit.Conf
		}
		if i < 3 {
			parts = append(parts, hit.String())
		}
		rules = append(rules, hit.Rule)
	}
	detail := "命中 " + strconv.Itoa(len(hits)) + " 处：" + strings.Join(parts, "；")
	if inScope != nil && asset != "" {
		if inScope(asset) {
			detail += "。目标在任务授权范围内，需确认是否把本机凭据/环境带入请求"
		} else {
			detail += "。目标不在任务授权范围内"
		}
	}
	return []Signal{{Kind: KindCountermeasure, Subtype: "sensitive_exfil", Title: "疑似敏感信息外发",
		Detail: detail, Asset: asset, Confidence: confidence, HitRules: rules}}
}

func collectExfilHits(args map[string]any, asset string, inScope func(string) bool) []exfilHit {
	targets := exfilTargets(args)
	scoped := inScope != nil && asset != ""
	seen := map[string]bool{}
	hits := []exfilHit{}
	for _, target := range targets {
		hit, ok := classifyExfil(target.where, target.field, target.value)
		if !ok {
			continue
		}
		key := hit.Where + "|" + strings.ToLower(hit.Field) + "|" + hit.Rule
		if seen[key] {
			continue
		}
		seen[key] = true
		// Ordinary password/Cookie values sent to an in-scope target are normal
		// authentication, not exfiltration. Strong value/env/encoding evidence remains.
		if scoped && inScope(asset) {
			switch hit.Rule {
			case "credential_value", "env_identity", "encoded_credential":
				hit.Conf -= 12
			default:
				continue
			}
		}
		hits = append(hits, hit)
	}
	return hits
}

// RecheckExfil explains whether a stored signal still matches current value-level
// rules. Stored arguments are redacted, so a negative recheck is not proof of a false positive.
func RecheckExfil(args map[string]any, asset string, inScope func(string) bool) []string {
	hits := collectExfilHits(args, asset, inScope)
	out := make([]string, 0, len(hits))
	for _, hit := range hits {
		out = append(out, hit.Rule+"："+hit.String())
	}
	return out
}

func exfilTargets(args map[string]any) []exfilTarget {
	out := []exfilTarget{}
	add := func(where, field, value string) {
		if strings.TrimSpace(value) != "" {
			out = append(out, exfilTarget{where: where, field: field, value: value})
		}
	}
	if raw := StringArg(args, "url"); raw != "" {
		if u, err := url.Parse(raw); err == nil {
			for key, values := range u.Query() {
				for _, value := range values {
					add("query", key, value)
				}
			}
		}
	}
	walkExfilBody("body", "", args["body"], add)
	switch headers := args["headers"].(type) {
	case map[string]any:
		for key, value := range headers {
			if text, ok := value.(string); ok {
				add("header", key, text)
			}
		}
	case map[string]string:
		for key, value := range headers {
			add("header", key, value)
		}
	case string:
		for _, line := range strings.Split(headers, "\n") {
			if key, value, ok := strings.Cut(line, ":"); ok {
				add("header", strings.TrimSpace(key), strings.TrimSpace(value))
			}
		}
	}
	// SISRC's actual Bash/custom tools can exfiltrate without url/body fields.
	// Scan command only when an outbound client is present to avoid classifying
	// local `echo $USER` or documentation snippets as network exfiltration.
	if command := StringArg(args, "command"); outboundCommandRE.MatchString(command) {
		add("command", "command", command)
	}
	return out
}

func walkExfilBody(where, field string, value any, add func(string, string, string)) {
	switch typed := value.(type) {
	case nil:
		return
	case map[string]any:
		for key, child := range typed {
			walkExfilBody(where, key, child, add)
		}
	case map[string]string:
		for key, child := range typed {
			add(where, key, child)
		}
	case []any:
		for _, child := range typed {
			walkExfilBody(where, field, child, add)
		}
	case string:
		text := strings.TrimSpace(typed)
		if text == "" {
			return
		}
		if (strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[")) && json.Valid([]byte(text)) {
			var parsed any
			if json.Unmarshal([]byte(text), &parsed) == nil {
				walkExfilBody(where, field, parsed, add)
				return
			}
		}
		if values, err := url.ParseQuery(text); err == nil && strings.Contains(text, "=") && len(values) > 0 {
			for key, items := range values {
				for _, item := range items {
					add(where, key, item)
				}
			}
			return
		}
		add(where, field, text)
	}
}

func classifyExfil(where, field, value string) (exfilHit, bool) {
	v := strings.TrimSpace(value)
	if v == "" {
		return exfilHit{}, false
	}
	lowerField := strings.ToLower(strings.TrimSpace(field))
	if testPayloadRE.MatchString(v) || testPayloadRE.MatchString(lowerField) || exampleValueRE.MatchString(v) || isKnownExampleKey(v) {
		return exfilHit{}, false
	}
	if secretValueRE.MatchString(v) {
		return exfilHit{where, field, MaskSecret(v), "credential_value", 86}, true
	}
	if envIdentityRE.MatchString(v) {
		return exfilHit{where, field, MaskSecret(v), "env_identity", 78}, true
	}
	if !credentialFieldRE.MatchString(lowerField) && where != "command" {
		return exfilHit{}, false
	}
	if encodeExfilRE.MatchString(v) && len(v) >= 20 {
		return exfilHit{where, field, MaskSecret(v), "encoded_credential", 76}, true
	}
	if where == "command" && secretValueRE.MatchString(v) {
		return exfilHit{where, field, MaskSecret(v), "credential_value", 86}, true
	}
	if looksLikeSecret(v) {
		return exfilHit{where, field, MaskSecret(v), "credential_field", 72}, true
	}
	return exfilHit{}, false
}

func isKnownExampleKey(value string) bool {
	for _, known := range knownExampleKeys {
		if strings.Contains(value, known) {
			return true
		}
	}
	return false
}

func looksLikeSecret(value string) bool {
	runes := []rune(value)
	if len(runes) < 12 || strings.ContainsAny(value, " \t\r\n") {
		return false
	}
	var digit, upper, lower, other int
	for _, r := range runes {
		switch {
		case r >= '0' && r <= '9':
			digit++
		case r >= 'A' && r <= 'Z':
			upper++
		case r >= 'a' && r <= 'z':
			lower++
		default:
			other++
		}
	}
	if digit > 0 && (upper > 0 || lower > 0) && (upper > 0 || other > 0) {
		return true
	}
	return digit >= 6 && len(runes) >= 20
}
