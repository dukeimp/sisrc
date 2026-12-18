package honeypot

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	jwtRE           = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	authorizationRE = regexp.MustCompile(`(?i)^(bearer|basic|token)\s+(.+)$`)
)

// RedactArgs returns the only representation eligible for persistence. It
// preserves evidence structure (host/path/field names) while masking secrets and
// bounding nested attacker-controlled data.
func RedactArgs(args map[string]any, canaries []string) map[string]any {
	out := map[string]any{}
	count := 0
	for key, value := range args {
		if count >= 100 {
			out["_truncated"] = true
			break
		}
		out[key] = redactValue(value, key, canaries, 0)
		count++
	}
	return out
}

func redactValue(value any, key string, canaries []string, depth int) any {
	if depth >= 8 {
		return "[嵌套过深]"
	}
	switch typed := value.(type) {
	case string:
		return redactString(typed, key, canaries)
	case map[string]any:
		out := map[string]any{}
		count := 0
		for childKey, child := range typed {
			if count >= 100 {
				out["_truncated"] = true
				break
			}
			out[childKey] = redactValue(child, childKey, canaries, depth+1)
			count++
		}
		return out
	case map[string]string:
		out := map[string]any{}
		count := 0
		for childKey, child := range typed {
			if count >= 100 {
				out["_truncated"] = true
				break
			}
			out[childKey] = redactString(child, childKey, canaries)
			count++
		}
		return out
	case []any:
		out := make([]any, 0, min(len(typed), 50))
		for i, child := range typed {
			if i >= 50 {
				out = append(out, "[数组已截断]")
				break
			}
			out = append(out, redactValue(child, key, canaries, depth+1))
		}
		return out
	case []string:
		out := make([]any, 0, min(len(typed), 50))
		for i, child := range typed {
			if i >= 50 {
				out = append(out, "[数组已截断]")
				break
			}
			out = append(out, redactString(child, key, canaries))
		}
		return out
	default:
		return value
	}
}

func redactString(value, key string, canaries []string) string {
	value = clipText(value, 1024)
	for _, token := range canaries {
		if token = strings.TrimSpace(token); token != "" {
			value = strings.ReplaceAll(value, token, MaskSecret(token))
		}
	}
	value = canaryRE.ReplaceAllStringFunc(value, MaskSecret)
	value = jwtRE.ReplaceAllStringFunc(value, MaskSecret)
	if sensitiveField(key) {
		return MaskSecret(value)
	}
	if u, err := url.Parse(strings.TrimSpace(value)); err == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https") {
		query := u.Query()
		for param, values := range query {
			for i, item := range values {
				if sensitiveField(param) || looksOpaque(item) {
					values[i] = MaskSecret(item)
				}
			}
			query[param] = values
		}
		u.RawQuery = query.Encode()
		u.Fragment = ""
		return clipText(u.String(), 1024)
	}
	trimmed := strings.TrimSpace(value)
	if len(trimmed) <= 64*1024 && (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid([]byte(trimmed)) {
		var parsed any
		if json.Unmarshal([]byte(trimmed), &parsed) == nil {
			redacted := redactValue(parsed, key, canaries, 0)
			if raw, err := json.Marshal(redacted); err == nil {
				return clipText(string(raw), 1024)
			}
		}
	}
	if match := authorizationRE.FindStringSubmatch(trimmed); len(match) == 3 {
		return match[1] + " " + MaskSecret(match[2])
	}
	if looksOpaque(trimmed) {
		return MaskSecret(trimmed)
	}
	return value
}

func sensitiveField(key string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	switch key {
	case "key", "pass", "pwd", "auth", "sig", "bearer":
		return true
	}
	for _, word := range []string{"password", "passwd", "secret", "token", "apikey", "api_key", "accesskey", "access_key", "privatekey", "private_key", "credential", "session", "cookie", "authorization", "jwt", "signature"} {
		if strings.Contains(key, word) {
			return true
		}
	}
	return false
}

func looksOpaque(value string) bool {
	if len(value) < 20 || len(value) > 2048 {
		return false
	}
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-', r == '_', r == '.', r == '~', r == '+', r == '/', r == '=':
		default:
			return false
		}
	}
	return true
}

func MaskSecret(value string) string {
	value = strings.TrimSpace(value)
	runes := []rune(value)
	switch {
	case len(runes) <= 6:
		return "***"
	case len(runes) <= 12:
		return string(runes[:2]) + "***" + string(runes[len(runes)-1:])
	default:
		return string(runes[:4]) + "***" + string(runes[len(runes)-2:])
	}
}

func clipText(value string, max int) string {
	if len(value) <= max {
		return value
	}
	end := max
	for end > 0 && !utf8.ValidString(value[:end]) {
		end--
	}
	return value[:end] + "…"
}
