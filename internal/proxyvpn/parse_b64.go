package proxyvpn

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"unicode/utf8"
)

func safeB64Decode(text string) string {
	s := strings.TrimSpace(text)
	if s == "" {
		return ""
	}
	s = removeAllWhitespace(s)
	if strings.HasPrefix(s, "data:") && strings.Contains(s, ",") {
		s = s[strings.Index(s, ",")+1:]
	}
	s = strings.TrimSpace(s)
	pad := (4 - len(s)%4) % 4
	s += strings.Repeat("=", pad)
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return ""
	}
	return validUTF8(string(raw))
}

func b64URLDecode(s string) string {
	if s == "" {
		return ""
	}
	t := strings.ReplaceAll(s, "-", "+")
	t = strings.ReplaceAll(t, "_", "/")
	pad := (4 - len(t)%4) % 4
	t += strings.Repeat("=", pad)
	raw, err := base64.StdEncoding.DecodeString(t)
	if err != nil {
		return s
	}
	return validUTF8(string(raw))
}

func validUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

func decodePassword(s string) string {
	d := b64URLDecode(s)
	if d != "" && d != s && allPrintableASCII(d) {
		return d
	}
	return s
}

func allPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7F {
			return false
		}
	}
	return true
}

func removeAllWhitespace(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\n', '\r', '\v', '\f':
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func parseJSONObject(raw string) map[string]any {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "{") {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil
	}
	return out
}

func jsonStr(obj map[string]any, key string) string {
	switch t := obj[key].(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	}
	return ""
}

func jsonInt(obj map[string]any, key string) int {
	switch t := obj[key].(type) {
	case json.Number:
		n, err := t.Int64()
		if err != nil {
			f, ferr := t.Float64()
			if ferr != nil {
				return 0
			}
			return int(f)
		}
		return int(n)
	case float64:
		return int(t)
	case string:
		n, ok := parsePort(t)
		if !ok {
			return 0
		}
		return n
	}
	return 0
}
