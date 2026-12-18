package proxyvpn

import (
	"strconv"
	"strings"
)

type parsedURI struct {
	Scheme   string
	Username string
	Password string
	Hostname string
	Port     int
	HasPort  bool
	Path     string
	Query    string
	Fragment string
}

func parseURI(raw string) (parsedURI, bool) {
	var u parsedURI
	s := strings.TrimSpace(raw)
	if s == "" {
		return u, false
	}
	if i := strings.Index(s, "://"); i > 0 {
		u.Scheme = strings.ToLower(s[:i])
		s = s[i+3:]
	} else {
		return u, false
	}
	if i := strings.Index(s, "#"); i >= 0 {
		u.Fragment = s[i+1:]
		s = s[:i]
	}
	if i := strings.Index(s, "?"); i >= 0 {
		u.Query = s[i+1:]
		s = s[:i]
	}
	rest := s
	if i := strings.Index(s, "/"); i >= 0 {
		rest = s[:i]
		u.Path = s[i:]
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		userinfo := rest[:i]
		rest = rest[i+1:]
		if j := strings.Index(userinfo, ":"); j >= 0 {
			u.Username = userinfo[:j]
			u.Password = userinfo[j+1:]
		} else {
			u.Username = userinfo
		}
	}
	if strings.HasPrefix(rest, "[") {
		if j := strings.Index(rest, "]"); j >= 0 {
			u.Hostname = rest[1:j]
			tail := rest[j+1:]
			if strings.HasPrefix(tail, ":") {
				if p, ok := parsePort(tail[1:]); ok {
					u.Port = p
					u.HasPort = true
				}
			}
			return u, u.Hostname != ""
		}
		return u, false
	}
	if i := strings.LastIndex(rest, ":"); i >= 0 {
		host := rest[:i]
		if p, ok := parsePort(rest[i+1:]); ok {
			u.Port = p
			u.HasPort = true
			u.Hostname = host
			return u, u.Hostname != ""
		}
		u.Hostname = rest[:i]
		return u, u.Hostname != ""
	}
	u.Hostname = rest
	return u, u.Hostname != ""
}

func parsePort(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 65535 {
		return 0, false
	}
	return n, true
}

func parseQuery(q string) map[string][]string {
	out := map[string][]string{}
	if q == "" {
		return out
	}
	for _, part := range strings.Split(q, "&") {
		if part == "" {
			continue
		}
		key, val := part, ""
		if i := strings.Index(part, "="); i >= 0 {
			key, val = part[:i], part[i+1:]
		}
		key = pyUnquote(key)
		val = pyUnquote(val)
		if val == "" {
			continue
		}
		out[key] = append(out[key], val)
	}
	return out
}

func qFirst(q map[string][]string, key string) string {
	if v, ok := q[key]; ok && len(v) > 0 {
		return v[0]
	}
	return ""
}

func pyUnquote(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	buf := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := hexVal(s[i+1])
			lo, ok2 := hexVal(s[i+2])
			if ok1 && ok2 {
				buf = append(buf, hi<<4|lo)
				i += 2
				continue
			}
		}
		buf = append(buf, s[i])
	}
	return string(buf)
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}
