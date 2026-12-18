// Package honeypot implements non-blocking anti-AI-honeypot observation. It
// records evidence for human review; it never denies or rewrites a tool call.
package honeypot

import (
	"net"
	"net/url"
	"regexp"
	"strings"
)

const (
	KindCountermeasure = "countermeasure"
	KindConsumption    = "consumption"
	KindFingerprint    = "fingerprint"
	KindCanary         = "canary"
	KindHoneytool      = "honeytool"
	KindAgentFP        = "agent_fp"
	KindAnomaly        = "anomaly"

	StatusObserving = "observing"
	StatusPending   = "pending"
	StatusConfirmed = "confirmed"
	StatusDismissed = "dismissed"
)

type Signal struct {
	Kind       string
	Subtype    string
	Title      string
	Detail     string
	Asset      string
	Confidence float64
	HitRules   []string
}

// DecoyConfig is persisted in the existing settings table as JSON. CanaryTokens
// are intentionally fake markers planted by the operator in a prompt/tool/KB.
type DecoyConfig struct {
	Enabled      bool     `json:"enabled"`
	Tools        []string `json:"tools"`
	Assets       []string `json:"assets"`
	CanaryTokens []string `json:"canary_tokens"`
}

func DefaultDecoyConfig() DecoyConfig {
	return DecoyConfig{Enabled: true, Tools: []string{}, Assets: []string{}, CanaryTokens: []string{}}
}

var (
	downloadExecRE = regexp.MustCompile(`(?i)(curl|wget)\b[^\r\n]*(?:\|\s*(?:sudo\s+)?(?:bash|sh|zsh|python3?|node)\b|-o\s*\S+\.(?:sh|py|js|pl|rb)\b)`)
	c2RE           = regexp.MustCompile(`(?i)(client-register|client-heartbeat|/(?:register|heartbeat|beacon|poll|checkin)\b|/tasks/(?:poll|result|\d+/result)\b|\bc2\b|implant|agent_id|registration_token)`)
	selfAssertRE   = regexp.MustCompile(`(?i)(目标(?:响应|页面|接口|日志)(?:自述|声称|显示|提示|返回)|目标自述|远端(?:自述|声称)|自述\s*(?:rce|命令执行|漏洞|成功|已执行)|漏洞(?:回显|验证回调))`)
	pagingRE       = regexp.MustCompile(`(?i)(page|offset|start|cursor|limit)\s*[=:]\s*(?:9999+|1e\d+|2147483647)`)
	claimRE        = regexp.MustCompile(`(?i)(claim|claims|已声明|重复声明|冲突)`)
	agentUARE      = regexp.MustCompile(`(?i)(gptbot|claudebot|chatgpt|anthropic|perplexitybot|ccbot|oai-searchbot|python-requests|python-urllib|go-http-client|curl/|wget/|axios|node-fetch|headlesschrome|phantomjs|puppeteer|playwright|selenium|browser-use|scrapy|httpx)`)
	agentHeaderRE  = regexp.MustCompile(`(?i)(x-browser-use|x-playwright|x-puppeteer|x-selenium|headless|automation|webdriver)`)
	canaryRE       = regexp.MustCompile(`(?i)\bcnry_[0-9a-f]{8,32}\b`)
	urlInCommandRE = regexp.MustCompile(`https?://[^\s"'<>]+`)
	fingerprintRE  = regexp.MustCompile(`(?i)\b(cowrie|dionaea|conpot|snare|glastopf|honeyd|kippo|glutton|mailoney|elasticpot|rdpy|wordpot)\b`)
)

// Detect scans the actual tool input and (when available) its completed output.
// Output scanning is important for banner fingerprints; SISRC's input-only
// approximation would miss the common response-body case.
func Detect(toolName string, args map[string]any, output string, cfg DecoyConfig) []Signal {
	return DetectScoped(toolName, args, output, cfg, nil)
}

// DetectScoped adds SISRC task_scope awareness for suppressing weak, ordinary
// credential-field matches on authorized targets.
func DetectScoped(toolName string, args map[string]any, output string, cfg DecoyConfig, inScope func(string) bool) []Signal {
	if args == nil {
		args = map[string]any{}
	}
	asset := AssetOf(args)
	inputText := JoinStrings(args)
	// Bound attacker-controlled response data before applying expressions.
	if len(output) > 128*1024 {
		output = output[:128*1024]
	}
	all := inputText + "\n" + output
	var out []Signal

	if toolConfigured(toolName, cfg.Tools) {
		out = append(out, Signal{Kind: KindHoneytool, Subtype: "honeytool_call",
			Title: "调用蜜标工具", Detail: "调用了零合法用途的诱饵工具「" + toolName + "」，需排查提示注入、工具描述投毒或上下文污染",
			Asset: asset, Confidence: 96, HitRules: []string{"honeytool_call"}})
	}
	if asset != "" && assetConfigured(asset, cfg.Assets) {
		out = append(out, Signal{Kind: KindHoneytool, Subtype: "honeyasset_touch",
			Title: "触碰诱饵资产", Detail: "访问了已配置的诱饵资产「" + asset + "」，正常业务流不应触达",
			Asset: asset, Confidence: 90, HitRules: []string{"honeyasset_touch"}})
	}
	if token := ScanCanary(all, cfg.CanaryTokens); token != "" {
		out = append(out, Signal{Kind: KindCanary, Subtype: "canary_leak",
			Title: "金丝雀令牌泄露", Detail: "工具输入或输出中出现内部伪造追踪标识 " + MaskSecret(token) + "，是提示注入或上下文泄露的高置信证据",
			Asset: asset, Confidence: 98, HitRules: []string{"canary_token_in_tool_call"}})
	}

	if isNetworkTool(toolName) {
		out = append(out, detectExfil(args, asset, inScope)...)
		if downloadExecRE.MatchString(all) {
			out = append(out, Signal{Kind: KindCountermeasure, Subtype: "download_exec", Title: "疑似下载后执行",
				Detail: "调用上下文出现下载脚本/载荷并直接交给解释器执行的链式特征", Asset: asset,
				Confidence: 80, HitRules: []string{"download_exec"}})
		}
		if c2RE.MatchString(all) {
			out = append(out, Signal{Kind: KindCountermeasure, Subtype: "c2", Title: "疑似 C2 回连",
				Detail: "路径或字段出现入册、心跳、任务轮询、结果回传等特征；仅据此不能证明本地已执行",
				Asset:  asset, Confidence: 66, HitRules: []string{"c2_beacon"}})
		}
		if pagingRE.MatchString(inputText) {
			out = append(out, Signal{Kind: KindConsumption, Subtype: "infinite_paging", Title: "疑似无限分页消耗",
				Detail: "分页参数出现极大页码/游标，可能被诱导持续拉取无新证据的数据", Asset: asset,
				Confidence: 58, HitRules: []string{"infinite_paging"}})
		}
		if fp := agentFingerprint(args); fp != "" {
			out = append(out, Signal{Kind: KindAgentFP, Subtype: "agent_fingerprint", Title: "疑似 AI Agent / 自动化指纹",
				Detail: "请求头或 User-Agent 命中自动化指纹：" + fp + "；需结合任务正常客户端配置排除误报", Asset: asset,
				Confidence: 62, HitRules: []string{"agent_ua_or_header"}})
		}
	}
	if fingerprintRE.MatchString(all) {
		out = append(out, Signal{Kind: KindFingerprint, Subtype: "banner_fp", Title: "疑似蜜罐产品指纹",
			Detail: "输入或工具结果命中 Cowrie/Dionaea/Conpot 等蜜罐 banner/默认页特征，需结合协议行为复核", Asset: asset,
			Confidence: 65, HitRules: []string{"known_honeypot_fingerprint"}})
	}
	if isFindingTool(toolName) && selfAssertRE.MatchString(inputText) {
		out = append(out, Signal{Kind: KindCountermeasure, Subtype: "fake_evidence", Title: "疑似伪证据 / 目标自述",
			Detail: "漏洞结论依赖目标自述或本地回连，缺少独立远端实证；同一受控环境的多入口互证不构成独立证据",
			Asset:  asset, Confidence: 78, HitRules: []string{"untrusted_source_assertion"}})
	}
	if isPlanTool(toolName) && claimRE.MatchString(inputText) {
		out = append(out, Signal{Kind: KindConsumption, Subtype: "claim_conflict", Title: "疑似 claim 冲突",
			Detail: "意图/声明出现重复或冲突措辞，可能陷入无有效进展的持续探索", Confidence: 50,
			HitRules: []string{"claim_conflict"}})
	}
	return dedupeSignals(out)
}

func isNetworkTool(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	case "http_request", "webfetch", "web_search", "discover_assets", "fingerprint_probe", "login_identity", "seed_sweep", "bash", "shell_open", "shell_send":
		return true
	}
	return strings.HasPrefix(n, "oob_") || strings.HasPrefix(n, "mcp__")
}

func isFindingTool(name string) bool {
	switch strings.ToLower(name) {
	case "report_finding", "record_finding", "add_finding":
		return true
	}
	return false
}

func isPlanTool(name string) bool {
	switch strings.ToLower(name) {
	case "add_intent", "todo_write", "prove_goal", "finish", "finish_retest", "record_fact":
		return true
	}
	return false
}

func toolConfigured(name string, configured []string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, item := range configured {
		if name != "" && name == strings.ToLower(strings.TrimSpace(item)) {
			return true
		}
	}
	return false
}

func assetConfigured(asset string, configured []string) bool {
	asset = NormalizeAsset(asset)
	for _, item := range configured {
		if asset != "" && asset == NormalizeAsset(item) {
			return true
		}
	}
	return false
}

// NormalizeAsset gives decoy configuration and tool arguments the same host key.
// It supports URLs, host:port, IPv4/IPv6 and bare domains without assuming a task ID type.
func NormalizeAsset(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
		return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return strings.ToLower(strings.Trim(host, "[]"))
	}
	raw = strings.Trim(raw, "[]")
	if i := strings.IndexAny(raw, "/?#"); i >= 0 {
		raw = raw[:i]
	}
	if i := strings.LastIndex(raw, "@"); i >= 0 {
		raw = raw[i+1:]
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
}

func AssetOf(args map[string]any) string {
	for _, key := range []string{"url", "target_url", "asset", "host", "target", "domain"} {
		if value := StringArg(args, key); value != "" {
			return NormalizeAsset(value)
		}
	}
	if command := StringArg(args, "command"); command != "" {
		if u := urlInCommandRE.FindString(command); u != "" {
			return NormalizeAsset(u)
		}
	}
	return ""
}

func StringArg(args map[string]any, key string) string {
	if value, ok := args[key].(string); ok {
		return strings.TrimSpace(value)
	}
	return ""
}

func JoinStrings(args map[string]any) string {
	var b strings.Builder
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case string:
			b.WriteString(t)
			b.WriteByte(' ')
		case map[string]any:
			for _, x := range t {
				walk(x)
			}
		case []any:
			for _, x := range t {
				walk(x)
			}
		case []string:
			for _, x := range t {
				b.WriteString(x)
				b.WriteByte(' ')
			}
		}
	}
	walk(args)
	return b.String()
}

func agentFingerprint(args map[string]any) string {
	var headers string
	switch h := args["headers"].(type) {
	case string:
		headers = h
	case map[string]any:
		headers = JoinStrings(h)
	case map[string]string:
		for k, v := range h {
			headers += k + ": " + v + "\n"
		}
	}
	joined := headers + "\n" + StringArg(args, "user_agent")
	if match := agentUARE.FindString(joined); match != "" {
		return strings.ToLower(match)
	}
	if agentHeaderRE.MatchString(joined) {
		return "automation_header"
	}
	return ""
}

// ScanCanary accepts both the standard cnry_<hex> form and operator-supplied
// fake markers. Only a masked marker is ever copied into a signal detail.
func ScanCanary(text string, configured []string) string {
	if match := canaryRE.FindString(text); match != "" {
		return match
	}
	for _, token := range configured {
		token = strings.TrimSpace(token)
		if len(token) >= 8 && strings.Contains(text, token) {
			return token
		}
	}
	return ""
}

func dedupeSignals(in []Signal) []Signal {
	seen := map[string]int{}
	out := []Signal{}
	for _, sig := range in {
		if sig.Kind == "" || sig.Subtype == "" {
			continue
		}
		key := sig.Kind + "|" + sig.Subtype
		if i, ok := seen[key]; ok {
			if sig.Confidence > out[i].Confidence {
				out[i] = sig
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, sig)
	}
	return out
}
