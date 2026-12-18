package proxyvpn

import "strings"

// The URI parsers below are ported from SISRC's internal/subscription/node.go
// so subscriptions that use VLESS / VMess / Trojan / Shadowsocks / Hysteria2
// links produce the same endpoint parameters as SISRC.

func parseVLESSNode(uri string) (ParsedNode, bool) {
	u, ok := parseURI(uri)
	if !ok || u.Hostname == "" || !u.HasPort || u.Port < 1 {
		return ParsedNode{}, false
	}
	q := parseQuery(u.Query)
	security := strings.ToLower(qFirst(q, "security"))
	if security != "tls" && security != "reality" {
		security = "none"
	}
	tp := strings.ToLower(qFirst(q, "type"))
	if tp == "" {
		tp = "tcp"
	}
	switch tp {
	case "tcp", "ws", "grpc", "http", "httpupgrade", "quic":
	default:
		tp = "tcp"
	}
	name := pyUnquote(u.Fragment)
	if name == "" {
		name = "VLESS-" + u.Hostname
	}
	return ParsedNode{
		Name: name,
		Endpoint: Endpoint{
			Protocol:  "vless",
			UUID:      pyUnquote(u.Username),
			Address:   u.Hostname,
			Port:      u.Port,
			Flow:      qFirst(q, "flow"),
			Security:  security,
			Transport: tp,
			Path:      qFirst(q, "path"),
			Host:      qFirst(q, "host"),
			SNI:       qFirst(q, "sni"),
			FP:        qFirst(q, "fp"),
			PBK:       qFirst(q, "pbk"),
			SID:       qFirst(q, "sid"),
			ALPN:      qFirst(q, "alpn"),
		},
	}, true
}

func parseVMessNode(uri string) (ParsedNode, bool) {
	if len(uri) < len("vmess://") {
		return ParsedNode{}, false
	}
	body := strings.TrimSpace(uri[len("vmess://"):])
	decoded := safeB64Decode(body)
	raw := decoded
	if raw == "" {
		raw = body
	}
	cfg := parseJSONObject(raw)
	if cfg == nil {
		return ParsedNode{}, false
	}
	addr := jsonStr(cfg, "add")
	port := jsonInt(cfg, "port")
	if addr == "" || port < 1 || port > 65535 {
		return ParsedNode{}, false
	}
	name := jsonStr(cfg, "ps")
	if name == "" {
		name = "VMess-" + addr
	}
	tp := strings.ToLower(jsonStr(cfg, "net"))
	if tp == "" {
		tp = "tcp"
	}
	switch tp {
	case "tcp", "ws", "grpc", "http", "h2", "quic":
	default:
		tp = "tcp"
	}
	tlsMode := strings.ToLower(jsonStr(cfg, "tls"))
	security := "none"
	if tlsMode == "tls" || tlsMode == "1" || tlsMode == "true" {
		security = "tls"
	}
	sni := jsonStr(cfg, "sni")
	if sni == "" {
		sni = jsonStr(cfg, "host")
	}
	cipher := jsonStr(cfg, "scy")
	if cipher == "" {
		cipher = "auto"
	}
	return ParsedNode{
		Name: name,
		Endpoint: Endpoint{
			Protocol:  "vmess",
			UUID:      jsonStr(cfg, "id"),
			Address:   addr,
			Port:      port,
			AlterID:   jsonInt(cfg, "aid"),
			Cipher:    cipher,
			Transport: tp,
			Path:      jsonStr(cfg, "path"),
			Host:      jsonStr(cfg, "host"),
			Security:  security,
			SNI:       sni,
			FP:        jsonStr(cfg, "fp"),
			ALPN:      jsonStr(cfg, "alpn"),
		},
	}, true
}

func parseTrojanNode(uri string) (ParsedNode, bool) {
	u, ok := parseURI(uri)
	if !ok || u.Hostname == "" || !u.HasPort || u.Port < 1 {
		return ParsedNode{}, false
	}
	q := parseQuery(u.Query)
	tp := strings.ToLower(qFirst(q, "type"))
	if tp == "" {
		tp = "tcp"
	}
	switch tp {
	case "tcp", "ws", "grpc":
	default:
		tp = "tcp"
	}
	name := pyUnquote(u.Fragment)
	if name == "" {
		name = "Trojan-" + u.Hostname
	}
	sni := qFirst(q, "sni")
	if sni == "" {
		sni = qFirst(q, "host")
	}
	if sni == "" {
		sni = u.Hostname
	}
	return ParsedNode{
		Name: name,
		Endpoint: Endpoint{
			Protocol:  "trojan",
			Password:  pyUnquote(u.Username),
			Address:   u.Hostname,
			Port:      u.Port,
			Security:  "tls",
			Transport: tp,
			Path:      qFirst(q, "path"),
			Host:      qFirst(q, "host"),
			SNI:       sni,
			FP:        qFirst(q, "fp"),
			ALPN:      qFirst(q, "alpn"),
		},
	}, true
}

func parseSSNode(uri string) (ParsedNode, bool) {
	if len(uri) < len("ss://") {
		return ParsedNode{}, false
	}
	body := uri[len("ss://"):]
	name := ""
	if i := strings.IndexByte(body, '#'); i >= 0 {
		name = pyUnquote(body[i+1:])
		body = body[:i]
	}
	if i := strings.IndexByte(body, '?'); i >= 0 {
		body = body[:i]
	}
	userinfo := ""
	hostport := body
	if i := strings.LastIndexByte(body, '@'); i >= 0 {
		userinfo = body[:i]
		hostport = body[i+1:]
	} else {
		decoded := safeB64Decode(body)
		if decoded != "" {
			if i := strings.LastIndexByte(decoded, '@'); i >= 0 {
				userinfo = decoded[:i]
				hostport = decoded[i+1:]
			} else {
				userinfo = decoded
			}
		}
	}
	ui := userinfo
	if !strings.Contains(ui, ":") {
		ui = safeB64Decode(ui)
	}
	if !strings.Contains(ui, ":") {
		return ParsedNode{}, false
	}
	i := strings.IndexByte(ui, ':')
	method := ui[:i]
	password := pyUnquote(ui[i+1:])
	if strings.HasPrefix(method, "2022-blake3-") {
		password = strings.ReplaceAll(password, "-", "+")
		password = strings.ReplaceAll(password, "_", "/")
	} else {
		password = decodePassword(password)
	}
	var host string
	var portStr string
	if strings.Contains(hostport, ":") && strings.Count(hostport, ":") == 1 {
		i := strings.LastIndexByte(hostport, ':')
		host = hostport[:i]
		portStr = hostport[i+1:]
	} else {
		if !strings.HasPrefix(hostport, "[") {
			return ParsedNode{}, false
		}
		j := strings.IndexByte(hostport, ']')
		if j < 0 || j+1 >= len(hostport) || hostport[j+1] != ':' {
			return ParsedNode{}, false
		}
		host = hostport[1:j]
		portStr = hostport[j+2:]
	}
	port, ok := parsePort(portStr)
	if !ok || port < 1 {
		return ParsedNode{}, false
	}
	if name == "" {
		name = "SS-" + host
	}
	return ParsedNode{
		Name: name,
		Endpoint: Endpoint{
			Protocol: "shadowsocks",
			Method:   method,
			Password: password,
			Address:  host,
			Port:     port,
		},
	}, true
}

func parseHysteria2Node(uri string) (ParsedNode, bool) {
	uri, mport := splitHy2MultiPort(uri)
	u, ok := parseURI(uri)
	if !ok || u.Hostname == "" || !u.HasPort || u.Port < 1 {
		return ParsedNode{}, false
	}
	q := parseQuery(u.Query)
	if mport == "" {
		mport = qFirst(q, "mport")
	}
	name := pyUnquote(u.Fragment)
	if name == "" {
		name = "Hysteria2-" + u.Hostname
	}
	sni := qFirst(q, "sni")
	if sni == "" {
		sni = u.Hostname
	}
	insecureRaw := strings.ToLower(qFirst(q, "insecure"))
	insecure := insecureRaw == "1" || insecureRaw == "true"
	pw := pyUnquote(u.Username)
	return ParsedNode{
		Name: name,
		Endpoint: Endpoint{
			Protocol:     "hysteria2",
			Password:     pw,
			Address:      u.Hostname,
			Port:         u.Port,
			SNI:          sni,
			ALPN:         qFirst(q, "alpn"),
			Insecure:     insecure,
			PinSHA256:    qFirst(q, "pinSHA256"),
			MPort:        mport,
			Obfs:         strings.ToLower(qFirst(q, "obfs")),
			ObfsPassword: qFirst(q, "obfs-password"),
		},
	}, true
}

// splitHy2MultiPort turns hysteria2://user@host:123,5000-6000/?... into
// hysteria2://user@host:123/?... plus "5000-6000".
func splitHy2MultiPort(raw string) (string, string) {
	i := strings.Index(raw, "://")
	if i < 0 {
		return raw, ""
	}
	head := raw[:i+3]
	tail := raw[i+3:]
	suffix := ""
	if j := strings.IndexAny(tail, "?#"); j >= 0 {
		suffix = tail[j:]
		tail = tail[:j]
	}
	path := ""
	if strings.HasSuffix(tail, "/") {
		path = "/"
		tail = strings.TrimSuffix(tail, "/")
	}
	at := strings.LastIndexByte(tail, '@')
	userinfo := ""
	hostport := tail
	if at >= 0 {
		userinfo = tail[:at+1]
		hostport = tail[at+1:]
	}
	host, port := hostport, ""
	if strings.HasPrefix(hostport, "[") {
		if j := strings.IndexByte(hostport, ']'); j >= 0 {
			host, port = hostport[:j+1], ""
			if strings.HasPrefix(hostport[j+1:], ":") {
				port = hostport[j+2:]
			}
		}
	} else if j := strings.LastIndexByte(hostport, ':'); j >= 0 {
		host, port = hostport[:j], hostport[j+1:]
	}
	if !strings.ContainsAny(port, ",-") {
		return raw, ""
	}
	parts := strings.Split(port, ",")
	first := strings.TrimSpace(parts[0])
	rest := ""
	if len(parts) > 1 {
		rest = strings.TrimSpace(strings.Join(parts[1:], ","))
	}
	if lo, _, ok := strings.Cut(first, "-"); ok {
		if rest != "" {
			rest = first + "," + rest
		} else {
			rest = first
		}
		first = lo
	}
	return head + userinfo + host + ":" + first + path + suffix, rest
}
