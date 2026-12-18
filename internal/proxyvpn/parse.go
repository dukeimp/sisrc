package proxyvpn

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const MaxNodesPerSubscription = 500

// ParsedNode is a subscription entry before it receives a persistent ID.
type ParsedNode struct {
	Name     string   `json:"name"`
	Endpoint Endpoint `json:"endpoint"`
}

// ParseResult reports both usable plain proxies and ignored tunnel/VPN entries.
type ParseResult struct {
	Nodes       []ParsedNode `json:"nodes"`
	Found       int          `json:"found"`
	Unsupported int          `json:"unsupported"`
	Truncated   bool         `json:"truncated"`
}

// Parse accepts JSON proxy lists, base64-wrapped line subscriptions and plain
// line subscriptions. Supported protocols match SISRC: VLESS, VMess, Trojan,
// Shadowsocks, Hysteria2 plus HTTP, HTTPS, SOCKS5 and SOCKS4 plain proxies.
func Parse(raw string) ParseResult {
	text := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if text == "" {
		return ParseResult{Nodes: []ParsedNode{}}
	}
	if result, ok := parseJSONList(text); ok {
		return result
	}
	if decoded := decodeBase64Subscription(text); decoded != "" {
		text = decoded
	}
	result := ParseResult{Nodes: []ParsedNode{}}
	seen := map[string]struct{}{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if isUnsupportedTunnelURI(line) {
			result.Unsupported++
			continue
		}
		node, ok := parseLine(line)
		if !ok {
			continue
		}
		key := nodeKey(node)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		result.Nodes = append(result.Nodes, node)
	}
	result.Found = len(result.Nodes)
	if len(result.Nodes) > MaxNodesPerSubscription {
		result.Nodes = result.Nodes[:MaxNodesPerSubscription]
		result.Truncated = true
	}
	return result
}

func nodeKey(node ParsedNode) string {
	e := node.Endpoint
	return strings.Join([]string{
		e.Protocol, strings.ToLower(e.Address), strconv.Itoa(e.Port), e.Username,
		e.UUID, e.Password, e.Method, e.Security, e.Transport, e.Path, e.Host,
	}, "|")
}

func isUnsupportedTunnelURI(line string) bool {
	lower := strings.ToLower(strings.TrimSpace(line))
	for _, scheme := range []string{"ssr://", "hysteria://", "tuic://", "wireguard://", "wg://"} {
		if strings.HasPrefix(lower, scheme) {
			return true
		}
	}
	return false
}

func decodeBase64Subscription(text string) string {
	if strings.Contains(text, "://") {
		return ""
	}
	compact := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, text)
	if strings.HasPrefix(compact, "data:") && strings.Contains(compact, ",") {
		compact = compact[strings.Index(compact, ",")+1:]
	}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		decoded, err := encoding.DecodeString(compact)
		if err != nil || !utf8.Valid(decoded) {
			continue
		}
		value := strings.TrimSpace(string(decoded))
		if strings.Contains(value, "://") || looksLikeBareProxy(value) {
			return value
		}
	}
	return ""
}

func looksLikeBareProxy(text string) bool {
	line, _, _ := strings.Cut(text, "\n")
	_, ok := parseBareProxy(strings.TrimSpace(line))
	return ok
}

func parseLine(line string) (ParsedNode, bool) {
	lower := strings.ToLower(strings.TrimSpace(line))
	switch {
	case strings.HasPrefix(lower, "vless://"):
		return parseVLESSNode(line)
	case strings.HasPrefix(lower, "vmess://"):
		return parseVMessNode(line)
	case strings.HasPrefix(lower, "trojan://"):
		return parseTrojanNode(line)
	case strings.HasPrefix(lower, "ss://"):
		return parseSSNode(line)
	case strings.HasPrefix(lower, "hysteria2://"), strings.HasPrefix(lower, "hy2://"):
		return parseHysteria2Node(line)
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"),
		strings.HasPrefix(lower, "socks://"), strings.HasPrefix(lower, "socks5://"),
		strings.HasPrefix(lower, "socks5h://"), strings.HasPrefix(lower, "socks4://"),
		strings.HasPrefix(lower, "socks4a://"):
		u, err := url.Parse(line)
		if err != nil || u.Hostname() == "" {
			return ParsedNode{}, false
		}
		protocol, ok := NormalizeProtocol(u.Scheme)
		if !ok || !IsPlainProtocol(protocol) {
			return ParsedNode{}, false
		}
		port, err := strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return ParsedNode{}, false
		}
		node := ParsedNode{Endpoint: Endpoint{Protocol: protocol, Address: u.Hostname(), Port: port}}
		if u.User != nil {
			node.Endpoint.Username = u.User.Username()
			node.Endpoint.Password, _ = u.User.Password()
		}
		node.Name = strings.TrimSpace(u.Fragment)
		if node.Name == "" {
			node.Name = defaultNodeName(node.Endpoint, "")
		}
		return node, true
	}
	return parseBareProxy(line)
}

// parseBareProxy handles the common public-list forms host:port and
// host:port:username:password. Bare entries are HTTP by convention.
func parseBareProxy(line string) (ParsedNode, bool) {
	line = strings.Trim(strings.TrimSpace(line), "\"'")
	if line == "" || strings.ContainsAny(line, " \t/\\") {
		return ParsedNode{}, false
	}
	parts := strings.Split(line, ":")
	if len(parts) != 2 && len(parts) != 4 {
		return ParsedNode{}, false
	}
	host := strings.Trim(parts[0], "[]")
	port, err := strconv.Atoi(parts[1])
	if err != nil || port < 1 || port > 65535 || !plausibleHost(host) {
		return ParsedNode{}, false
	}
	node := ParsedNode{Endpoint: Endpoint{Protocol: "http", Address: host, Port: port}}
	if len(parts) == 4 {
		node.Endpoint.Username = parts[2]
		node.Endpoint.Password = parts[3]
	}
	node.Name = defaultNodeName(node.Endpoint, "")
	return node, true
}

func plausibleHost(host string) bool {
	if host == "" || len(host) > 253 || net.ParseIP(host) != nil {
		return host != ""
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	for _, r := range host {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func defaultNodeName(endpoint Endpoint, country string) string {
	protocol := strings.ToUpper(endpoint.Protocol)
	if country = strings.ToUpper(strings.TrimSpace(country)); country != "" {
		protocol += "-" + country
	}
	return fmt.Sprintf("%s-%s:%d", protocol, endpoint.Address, endpoint.Port)
}

func parseJSONList(text string) (ParseResult, bool) {
	if !strings.HasPrefix(text, "[") && !strings.HasPrefix(text, "{") {
		return ParseResult{}, false
	}
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	var root any
	if err := decoder.Decode(&root); err != nil {
		return ParseResult{}, false
	}
	items := proxyItems(root)
	if len(items) == 0 {
		return ParseResult{}, false
	}
	result := ParseResult{Nodes: []ParsedNode{}}
	seen := map[string]struct{}{}
	for _, item := range items {
		host := firstString(item, "ip", "address", "addr", "hostname", "server", "host")
		port := firstInt(item, "port", "proxy_port", "server_port")
		if host == "" || port < 1 || port > 65535 || !plausibleHost(host) {
			continue
		}
		protocolText := firstString(item, "protocol", "scheme", "type", "kind")
		if protocolText == "" {
			protocolText = stringArray(item["protocols"])
		}
		protocol, ok := normalizeListProtocol(protocolText)
		if !ok {
			result.Unsupported++
			continue
		}
		var endpoint Endpoint
		if IsPlainProtocol(protocol) {
			endpoint = Endpoint{
				Protocol: protocol,
				Address:  host,
				Port:     port,
				Username: firstString(item, "username", "user", "login"),
				Password: firstString(item, "password", "pass", "pwd"),
			}
		} else {
			endpoint = tunnelEndpointFromList(item, protocol, host, port)
			if err := endpoint.Validate(); err != nil {
				result.Unsupported++
				continue
			}
		}
		node := ParsedNode{Endpoint: endpoint}
		node.Name = firstString(item, "name", "title", "remark", "remarks")
		if node.Name == "" {
			node.Name = defaultNodeName(node.Endpoint, firstString(item, "country", "country_code", "cc", "region"))
		}
		key := nodeKey(node)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		result.Nodes = append(result.Nodes, node)
	}
	if len(result.Nodes) == 0 && result.Unsupported == 0 {
		return ParseResult{}, false
	}
	// As in SISRC, prefer SOCKS5, then HTTPS, then HTTP. Stable secondary sorting
	// makes a refresh deterministic without claiming that list-provided speed data
	// is a real connectivity probe.
	rank := func(protocol string) int {
		switch protocol {
		case "socks5":
			return 0
		case "https":
			return 1
		default:
			return 2
		}
	}
	sort.SliceStable(result.Nodes, func(i, j int) bool {
		left, right := result.Nodes[i].Endpoint, result.Nodes[j].Endpoint
		if rank(left.Protocol) != rank(right.Protocol) {
			return rank(left.Protocol) < rank(right.Protocol)
		}
		return result.Nodes[i].Name < result.Nodes[j].Name
	})
	result.Found = len(result.Nodes)
	if len(result.Nodes) > MaxNodesPerSubscription {
		result.Nodes = result.Nodes[:MaxNodesPerSubscription]
		result.Truncated = true
	}
	return result, true
}

func proxyItems(root any) []map[string]any {
	switch value := root.(type) {
	case []any:
		return mapItems(value)
	case map[string]any:
		for _, key := range []string{"data", "list", "proxies", "servers", "nodes", "items", "results"} {
			if array, ok := value[key].([]any); ok {
				return mapItems(array)
			}
		}
	}
	return nil
}

func mapItems(items []any) []map[string]any {
	result := make([]map[string]any, 0, len(items))
	for _, item := range items {
		if object, ok := item.(map[string]any); ok {
			result = append(result, object)
		}
	}
	return result
}

func stringArray(value any) string {
	items, ok := value.([]any)
	if !ok {
		return ""
	}
	parts := make([]string, 0, len(items))
	for _, item := range items {
		if text, ok := item.(string); ok && strings.TrimSpace(text) != "" {
			parts = append(parts, strings.TrimSpace(text))
		}
	}
	return strings.Join(parts, ",")
}

func normalizeListProtocol(raw string) (string, bool) {
	// A combined capability list picks the strongest protocol SISRC implements.
	for _, token := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '/' || r == '|' || r == '+' || r == ' '
	}) {
		if protocol, ok := NormalizeProtocol(token); ok && protocol == "socks5" {
			return protocol, true
		}
	}
	for _, token := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '/' || r == '|' || r == '+' || r == ' '
	}) {
		if protocol, ok := NormalizeProtocol(token); ok {
			return protocol, true
		}
	}
	return "", false
}

func firstString(item map[string]any, keys ...string) string {
	for _, key := range keys {
		value, exists := item[key]
		if !exists || value == nil {
			continue
		}
		switch typed := value.(type) {
		case string:
			if strings.TrimSpace(typed) != "" {
				return strings.TrimSpace(typed)
			}
		case json.Number:
			return typed.String()
		}
	}
	return ""
}

func firstInt(item map[string]any, keys ...string) int {
	for _, key := range keys {
		value, exists := item[key]
		if !exists {
			continue
		}
		var text string
		switch typed := value.(type) {
		case json.Number:
			text = typed.String()
		case string:
			text = strings.TrimSpace(typed)
		case float64:
			return int(typed)
		case bool:
			if typed {
				return 1
			}
		}
		if number, err := strconv.Atoi(text); err == nil {
			return number
		}
	}
	return 0
}

func firstBool(item map[string]any, keys ...string) bool {
	for _, key := range keys {
		value, exists := item[key]
		if !exists || value == nil {
			continue
		}
		switch typed := value.(type) {
		case bool:
			return typed
		case string:
			switch strings.ToLower(strings.TrimSpace(typed)) {
			case "1", "true", "yes", "on":
				return true
			case "0", "false", "no", "off":
				return false
			}
		case json.Number:
			return typed.String() != "0"
		case float64:
			return typed != 0
		}
	}
	return false
}

func tunnelEndpointFromList(item map[string]any, protocol, host string, port int) Endpoint {
	e := Endpoint{
		Protocol:     protocol,
		Address:      host,
		Port:         port,
		Username:     firstString(item, "username", "user", "login"),
		Password:     firstString(item, "password", "pass", "pwd"),
		UUID:         firstString(item, "uuid", "id"),
		Flow:         firstString(item, "flow"),
		Security:     strings.ToLower(firstString(item, "security")),
		Transport:    strings.ToLower(firstString(item, "transport", "network", "net")),
		Path:         firstString(item, "path", "ws_path", "ws-path"),
		Host:         firstString(item, "host", "ws_host", "ws-host"),
		SNI:          firstString(item, "sni", "server_name", "servername"),
		ALPN:         firstString(item, "alpn"),
		FP:           firstString(item, "fp", "fingerprint"),
		PBK:          firstString(item, "pbk", "public_key", "public-key"),
		SID:          firstString(item, "sid", "short_id", "short-id"),
		Insecure:     firstBool(item, "insecure", "skip_cert_verify", "allow_insecure"),
		PinSHA256:    firstString(item, "pin_sha256", "pinSHA256", "pin"),
		MPort:        firstString(item, "mport", "ports"),
		Obfs:         strings.ToLower(firstString(item, "obfs")),
		ObfsPassword: firstString(item, "obfs_password", "obfs-password"),
		Method:       firstString(item, "method"),
		Cipher:       firstString(item, "cipher", "scy"),
		AlterID:      firstInt(item, "alter_id", "alterId", "aid"),
	}
	switch protocol {
	case "shadowsocks":
		if e.Method == "" {
			e.Method = firstString(item, "cipher", "scy")
		}
	case "trojan":
		if e.Password == "" {
			e.Password = firstString(item, "uuid", "id")
		}
	case "hysteria2":
		if e.Password == "" {
			e.Password = firstString(item, "uuid", "id")
		}
	}
	if e.Transport == "" {
		e.Transport = "tcp"
	}
	if e.Security == "" {
		e.Security = "none"
	}
	return e
}
