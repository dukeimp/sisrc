package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dukeimp/sisrc/internal/db"
)

const (
	assetFindMaxDNSHosts   = 100
	assetFindMaxIPItems    = 200
	assetFindMaxWebHosts   = 40
	assetFindWebBodyLimit  = 64 << 10
	assetFindWebWorkers    = 4
	assetFindWebTimeout    = 6 * time.Second
	assetFindWarningLimit  = 100
	assetFindEvidenceLimit = 32
)

var assetFindTitlePattern = regexp.MustCompile(`(?is)<title[^>]*>\s*(.*?)\s*</title>`)

func normalizeAssetFindTargets(inputs []string) ([]string, error) {
	if len(inputs) == 0 {
		return nil, fmt.Errorf("至少输入一个根域名")
	}
	if len(inputs) > 64 { // bound the raw request before expansion/deduplication
		return nil, fmt.Errorf("目标行数过多")
	}
	seen := map[string]struct{}{}
	targets := []string{}
	for _, input := range inputs {
		for _, raw := range strings.FieldsFunc(input, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' || r == '，' }) {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			parsed, err := db.ParseAutoScopeLine(raw)
			if err != nil || parsed.Kind != "domain" || parsed.Domain == "" {
				return nil, fmt.Errorf("目标 %q 无效：首版仅接受域名或根域名 URL，不接受 IP/CIDR", raw)
			}
			root, _ := db.RootDomain(parsed.Domain)
			if root == "" {
				return nil, fmt.Errorf("目标 %q 无法确定根域名", raw)
			}
			parsed.Domain = root
			if _, exists := seen[parsed.Domain]; exists {
				continue
			}
			seen[parsed.Domain] = struct{}{}
			targets = append(targets, parsed.Domain)
			if len(targets) > assetFindMaxTargets {
				return nil, fmt.Errorf("每次最多发现 %d 个根域名", assetFindMaxTargets)
			}
		}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("至少输入一个根域名")
	}
	return targets, nil
}

func normalizeAssetFindProviders(inputs []string) ([]string, error) {
	if len(inputs) == 0 {
		return nil, fmt.Errorf("至少选择一个网络空间提供商")
	}
	seen := map[string]struct{}{}
	providers := []string{}
	for _, id := range inputs {
		id = strings.TrimSpace(id)
		if !cyberspaceSubdomainDiscoverySupported(id) {
			return nil, fmt.Errorf("提供商 %q 不支持被动发现", id)
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		providers = append(providers, id)
	}
	if len(providers) == 0 || len(providers) > len(cyberspaceProviders) {
		return nil, fmt.Errorf("提供商选择无效")
	}
	return providers, nil
}

type assetFindAccumulator struct {
	items map[string]*db.AssetFindItem
}

func newAssetFindAccumulator(jobID string) *assetFindAccumulator {
	return &assetFindAccumulator{items: map[string]*db.AssetFindItem{}}
}

func assetFindItemKey(kind, value string) string { return kind + "\x00" + value }

func (a *assetFindAccumulator) ensure(jobID, kind, value string) *db.AssetFindItem {
	key := assetFindItemKey(kind, value)
	if item := a.items[key]; item != nil {
		return item
	}
	item := &db.AssetFindItem{JobID: jobID, Kind: kind, Value: value, Providers: []string{},
		Evidence: []map[string]any{}, DNS: map[string]any{}, HTTP: map[string]any{}}
	a.items[key] = item
	return item
}

func assetFindAddProvider(item *db.AssetFindItem, provider string) {
	for _, existing := range item.Providers {
		if existing == provider {
			return
		}
	}
	item.Providers = append(item.Providers, provider)
	sort.Strings(item.Providers)
}

func assetFindAddEvidence(item *db.AssetFindItem, evidence map[string]any) {
	if len(item.Evidence) >= assetFindEvidenceLimit {
		return
	}
	item.Evidence = append(item.Evidence, evidence)
}

func (m *assetFindManager) run(ctx context.Context, jobID string) {
	defer func() {
		m.mu.Lock()
		delete(m.cancel, jobID)
		m.mu.Unlock()
	}()
	pg := m.server.m.pg
	job, err := pg.AssetFindJob(ctx, jobID)
	if err != nil {
		return
	}
	warnings := append([]string(nil), job.Warnings...)
	done := 0
	accumulator := newAssetFindAccumulator(jobID)
	save := func(item *db.AssetFindItem) error { return pg.UpsertAssetFindItem(ctx, item) }
	progress := func(status, phase string, done int, finished bool) error {
		return pg.UpdateAssetFindProgress(ctx, jobID, status, phase, done, warnings, "", finished)
	}
	fail := func(runErr error) {
		status := "failed"
		if ctx.Err() != nil {
			status = "interrupted"
		}
		updateCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = pg.UpdateAssetFindProgress(updateCtx, jobID, status, status, done, warnings, runErr.Error(), true)
	}
	if err := progress("running", "providers", 0, false); err != nil {
		fail(err)
		return
	}
	for _, target := range job.Targets {
		root := accumulator.ensure(jobID, "root_domain", target)
		assetFindAddEvidence(root, map[string]any{"type": "input", "target": target, "observed_at": time.Now().UTC()})
		if err := save(root); err != nil {
			fail(err)
			return
		}
	}

	for _, target := range job.Targets {
		for _, providerID := range job.Providers {
			if ctx.Err() != nil {
				fail(ctx.Err())
				return
			}
			observations, reason := m.server.cyberspace.fetchTaskSubdomains(ctx, jobID, providerID, target)
			if reason != "" && reason != "cancelled" {
				warnings = assetFindAppendWarning(warnings, providerID+" / "+target+": "+reason)
			}
			for _, observation := range observations {
				domain := normalizeCyberspaceDiscoveryDomain(observation.domain, target, cyberspaceRelativeSubdomainProviders[providerID])
				if domain == "" {
					continue
				}
				item := accumulator.ensure(jobID, "subdomain", domain)
				assetFindAddProvider(item, providerID)
				assetFindAddEvidence(item, map[string]any{
					"type": "provider", "provider": providerID, "target": target,
					"observed_at": time.Now().UTC(), "service_hints": observation.serviceHints,
				})
				if err := save(item); err != nil {
					fail(err)
					return
				}
			}
			done++
			if err := progress("running", "providers", done, false); err != nil {
				fail(err)
				return
			}
		}
	}

	domains := make([]string, 0, assetFindMaxDNSHosts)
	for _, item := range accumulator.items {
		if item.Kind == "root_domain" || item.Kind == "subdomain" {
			domains = append(domains, item.Value)
		}
	}
	sort.Strings(domains)
	if len(domains) > assetFindMaxDNSHosts {
		domains = domains[:assetFindMaxDNSHosts]
		warnings = assetFindAppendWarning(warnings, fmt.Sprintf("域名结果超过 %d 个，DNS 与 Web 探测仅处理排序后的上限范围", assetFindMaxDNSHosts))
	}
	if err := progress("running", "dns", done, false); err != nil {
		fail(err)
		return
	}
	resolutions := resolveCyberspaceDomains(ctx, domains)
	ipCount := 0
	for _, domain := range domains {
		resolution := resolutions[domain]
		kind := "subdomain"
		if containsAssetFindString(job.Targets, domain) {
			kind = "root_domain"
		}
		item := accumulator.ensure(jobID, kind, domain)
		item.DNS = map[string]any{
			"addresses": resolution.addresses, "cname_chain": resolution.cnameChain,
			"resolved_at": resolution.resolvedAt,
		}
		assetFindAddEvidence(item, map[string]any{
			"type": "dns", "addresses": resolution.addresses, "cname_chain": resolution.cnameChain,
			"resolved_at": resolution.resolvedAt,
		})
		if err := save(item); err != nil {
			fail(err)
			return
		}
		for _, address := range resolution.addresses {
			if net.ParseIP(address) == nil {
				continue
			}
			ipItem := accumulator.items[assetFindItemKey("ip", address)]
			if ipItem == nil {
				if ipCount >= assetFindMaxIPItems {
					warnings = assetFindAppendWarning(warnings, fmt.Sprintf("DNS 地址结果超过 %d 个，已截断", assetFindMaxIPItems))
					continue
				}
				ipCount++
				ipItem = accumulator.ensure(jobID, "ip", address)
			}
			assetFindAddProvider(ipItem, "dns")
			bound := assetFindStringSlice(ipItem.DNS["bound_domains"])
			if !containsAssetFindString(bound, domain) {
				bound = append(bound, domain)
				sort.Strings(bound)
			}
			ipItem.DNS = map[string]any{"bound_domains": bound, "resolved_at": resolution.resolvedAt}
			assetFindAddEvidence(ipItem, map[string]any{
				"type": "dns", "domain": domain, "address": address,
				"cname_chain": resolution.cnameChain, "resolved_at": resolution.resolvedAt,
			})
			if err := save(ipItem); err != nil {
				fail(err)
				return
			}
		}
	}
	done++
	if err := progress("running", "web", done, false); err != nil {
		fail(err)
		return
	}
	if err := m.runAssetFindWebProbes(ctx, jobID, accumulator, domains, resolutions, &warnings); err != nil {
		fail(err)
		return
	}
	done++
	if ctx.Err() != nil {
		fail(ctx.Err())
		return
	}
	if err := progress("completed", "completed", done, true); err != nil {
		fail(err)
	}
}

func (m *assetFindManager) runAssetFindWebProbes(ctx context.Context, jobID string, accumulator *assetFindAccumulator, domains []string, resolutions map[string]cyberspaceDNSResolution, warnings *[]string) error {
	if len(domains) > assetFindMaxWebHosts {
		*warnings = assetFindAppendWarning(*warnings, fmt.Sprintf("受限 Web 探测每次最多 %d 个域名，其余仅保留提供商与 DNS 证据", assetFindMaxWebHosts))
		domains = domains[:assetFindMaxWebHosts]
	}
	client := newCyberspaceProbeClient()
	client.Timeout = assetFindWebTimeout
	client.CheckRedirect = assetFindRedirectPolicy
	type result struct {
		host    string
		attempt map[string]any
		web     *db.AssetFindItem
	}
	jobs := make(chan string)
	results := make(chan result, len(domains)*2)
	var workers sync.WaitGroup
	for range assetFindWebWorkers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for host := range jobs {
				for _, scheme := range []string{"https", "http"} {
					rawURL := scheme + "://" + host + "/"
					observation, err := probeAssetFindURL(ctx, client, rawURL)
					if err != nil {
						if ctx.Err() != nil {
							return
						}
						observation = map[string]any{"url": rawURL, "ok": false, "error": assetFindWebError(err), "observed_at": time.Now().UTC()}
					}
					item := (*db.AssetFindItem)(nil)
					if ok, _ := observation["ok"].(bool); ok {
						item = &db.AssetFindItem{JobID: jobID, Kind: "web", Value: observation["final_url"].(string),
							Providers: []string{"http_probe"}, Evidence: []map[string]any{{
								"type": "http", "host": host, "observed_at": time.Now().UTC(), "response": observation,
							}}, DNS: map[string]any{"host": host, "addresses": resolutions[host].addresses}, HTTP: observation}
					}
					results <- result{host: host, attempt: observation, web: item}
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, host := range domains {
			if len(resolutions[host].addresses) == 0 {
				continue
			}
			select {
			case jobs <- host:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		workers.Wait()
		close(results)
	}()
	attempts := map[string][]map[string]any{}
	for result := range results {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		attempts[result.host] = append(attempts[result.host], result.attempt)
		domainKind := "subdomain"
		// The accumulator key tells roots and children apart without guessing from PSL again.
		if accumulator.items[assetFindItemKey("root_domain", result.host)] != nil {
			domainKind = "root_domain"
		}
		domainItem := accumulator.ensure(jobID, domainKind, result.host)
		domainItem.HTTP = map[string]any{"attempts": attempts[result.host]}
		if err := m.server.m.pg.UpsertAssetFindItem(ctx, domainItem); err != nil {
			return err
		}
		if result.web != nil {
			key := assetFindItemKey("web", result.web.Value)
			if existing := accumulator.items[key]; existing != nil {
				assetFindAddEvidence(existing, result.web.Evidence[0])
				existing.HTTP = result.web.HTTP
				result.web = existing
			} else {
				accumulator.items[key] = result.web
			}
			if err := m.server.m.pg.UpsertAssetFindItem(ctx, result.web); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func assetFindRedirectPolicy(req *http.Request, via []*http.Request) error {
	if len(via) > 2 {
		return fmt.Errorf("最多允许 2 次重定向")
	}
	if len(via) == 0 {
		return nil
	}
	original := via[0].URL
	if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
		return fmt.Errorf("仅允许 HTTP/HTTPS 重定向")
	}
	if !strings.EqualFold(req.URL.Hostname(), original.Hostname()) || !assetFindDefaultPort(req.URL) || !assetFindDefaultPort(original) {
		return fmt.Errorf("禁止跨主机或非标准端口重定向")
	}
	return nil
}

func assetFindDefaultPort(u *url.URL) bool {
	port := u.Port()
	return port == "" || (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443")
}

func probeAssetFindURL(ctx context.Context, client *http.Client, rawURL string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	req.Header.Set("User-Agent", "SISRC-AssetFind/1.0")
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, assetFindWebBodyLimit))
	if err != nil {
		return nil, err
	}
	title := ""
	if match := assetFindTitlePattern.FindSubmatch(body); len(match) == 2 {
		title = strings.Join(strings.Fields(string(match[1])), " ")
		if runes := []rune(title); len(runes) > 300 {
			title = string(runes[:300])
		}
	}
	return map[string]any{
		"ok": true, "url": rawURL, "final_url": response.Request.URL.String(),
		"status_code": response.StatusCode, "title": title, "server": response.Header.Get("Server"),
		"content_type": response.Header.Get("Content-Type"), "content_length": len(body),
		"truncated": len(body) == assetFindWebBodyLimit, "observed_at": time.Now().UTC(),
	}, nil
}

func assetFindWebError(err error) string {
	// Do not expose credentials or internal request headers through evidence.
	message := err.Error()
	if len(message) > 300 {
		message = message[:300]
	}
	return message
}

func importAssetFindSelection(ctx context.Context, pg *db.DB, jobID string, ids []int64) ([]db.AssetFindItem, error) {
	ids, err := normalizeAssetFindItemIDs(ids)
	if err != nil {
		return nil, err
	}
	items, err := pg.AssetFindItemsByIDs(ctx, jobID, ids)
	if err != nil {
		return nil, err
	}
	if len(items) != len(ids) {
		return nil, fmt.Errorf("部分结果不存在或不属于该发现任务")
	}
	assets := pg.Assets()
	for index := range items {
		item := &items[index]
		if item.AssetID != nil {
			continue
		}
		var assetID int64
		switch item.Kind {
		case "root_domain":
			assetID, err = assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: item.Value})
		case "subdomain":
			addresses := assetFindStringSlice(item.DNS["addresses"])
			recordType, records := assetFindDNSRecords(addresses)
			assetID, err = assets.UpsertSubdomain(db.UpsertSubdomainReq{Domain: item.Value, RecordType: recordType, RecordValue: records})
		case "ip":
			assetID, err = assets.UpsertIP(db.UpsertIPReq{IP: item.Value, BoundDomains: assetFindStringSlice(item.DNS["bound_domains"])})
		case "web":
			assetID, err = importAssetFindWeb(assets, *item)
		default:
			err = fmt.Errorf("不支持的结果类型 %q", item.Kind)
		}
		if err != nil {
			return nil, fmt.Errorf("入库 %s 失败：%w", item.Value, err)
		}
		if err = pg.MarkAssetFindItemImported(ctx, jobID, item.ID, assetID); err != nil {
			return nil, err
		}
		now := time.Now().UTC()
		item.AssetID = &assetID
		item.ImportedAt = &now
	}
	return items, nil
}

func normalizeAssetFindItemIDs(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, fmt.Errorf("至少选择一条发现结果")
	}
	if len(ids) > assetFindMaxItems {
		return nil, fmt.Errorf("每次最多处理 %d 条结果", assetFindMaxItems)
	}
	seen := map[int64]struct{}{}
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("结果 ID 无效")
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out, nil
}

func importAssetFindWeb(assets *db.AssetStore, item db.AssetFindItem) (int64, error) {
	u, err := url.Parse(item.Value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || !assetFindDefaultPort(u) {
		return 0, fmt.Errorf("Web 结果 URL 无效")
	}
	statusCode := int(assetFindNumber(item.HTTP["status_code"]))
	contentLength := int64(assetFindNumber(item.HTTP["content_length"]))
	var statusPtr *int
	if statusCode > 0 {
		statusPtr = &statusCode
	}
	var lengthPtr *int64
	if contentLength >= 0 {
		lengthPtr = &contentLength
	}
	ip := ""
	addresses := assetFindStringSlice(item.DNS["addresses"])
	if len(addresses) > 0 {
		ip = addresses[0]
	}
	return assets.UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: item.Value, StatusCode: statusPtr, ContentLength: lengthPtr,
		PageTitle: assetFindString(item.HTTP["title"]), IP: ip,
	})
}

func assetFindAuthorizationScopes(job db.AssetFindJob, items []db.AssetFindItem, inputs []string) ([]string, []db.ScopeInput, error) {
	if len(inputs) == 0 {
		inputs = append([]string(nil), job.Targets...)
	}
	for _, item := range items {
		switch item.Kind {
		case "root_domain", "ip":
			inputs = append(inputs, item.Value)
		case "subdomain":
			if root, _ := db.RootDomain(item.Value); root != "" {
				inputs = append(inputs, root)
			}
		case "web":
			if u, err := url.Parse(item.Value); err == nil {
				if root, _ := db.RootDomain(u.Hostname()); root != "" {
					inputs = append(inputs, root)
				}
			}
		}
	}
	if len(inputs) > 250 {
		return nil, nil, fmt.Errorf("授权范围过多，请减少选择结果")
	}
	seen := map[string]struct{}{}
	scopes := []string{}
	scopeInputs := []db.ScopeInput{}
	for _, input := range inputs {
		parsed, err := db.ParseAutoScopeLine(strings.TrimSpace(input))
		if err != nil || (parsed.Kind != "domain" && parsed.Kind != "ip" && parsed.Kind != "cidr") {
			return nil, nil, fmt.Errorf("授权范围 %q 无效，仅接受域名、IP 或 CIDR", input)
		}
		canonical := parsed.Domain
		if parsed.Kind == "ip" {
			ip, _, _ := net.ParseCIDR(parsed.Net)
			canonical = ip.String()
		} else if parsed.Kind == "cidr" {
			canonical = parsed.Net
		}
		key := parsed.Kind + ":" + canonical
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		scopes = append(scopes, canonical)
		scopeInputs = append(scopeInputs, db.ScopeInput{Kind: parsed.Kind, Value: canonical})
		if len(scopes) > 100 {
			return nil, nil, fmt.Errorf("授权范围最多 100 条，请减少选择结果")
		}
	}
	if len(scopes) == 0 {
		return nil, nil, fmt.Errorf("授权范围不能为空")
	}
	return scopes, scopeInputs, nil
}

func assetFindDNSRecords(addresses []string) (string, []string) {
	ipv4 := []string{}
	ipv6 := []string{}
	for _, address := range addresses {
		ip := net.ParseIP(address)
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			ipv4 = append(ipv4, ip.String())
		} else {
			ipv6 = append(ipv6, ip.String())
		}
	}
	if len(ipv4) > 0 {
		return "A", ipv4
	}
	if len(ipv6) > 0 {
		return "AAAA", ipv6
	}
	return "", []string{}
}

func assetFindStringSlice(value any) []string {
	switch values := value.(type) {
	case []string:
		return append([]string(nil), values...)
	case []any:
		out := []string{}
		for _, value := range values {
			if text, ok := value.(string); ok && text != "" {
				out = append(out, text)
			}
		}
		return out
	default:
		return []string{}
	}
}

func assetFindString(value any) string {
	text, _ := value.(string)
	return text
}

func assetFindNumber(value any) float64 {
	switch number := value.(type) {
	case float64:
		return number
	case int:
		return float64(number)
	case int64:
		return float64(number)
	case jsonNumber:
		parsed, _ := strconv.ParseFloat(string(number), 64)
		return parsed
	default:
		return 0
	}
}

type jsonNumber string

func containsAssetFindString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func assetFindAppendWarning(warnings []string, warning string) []string {
	if containsAssetFindString(warnings, warning) || len(warnings) >= assetFindWarningLimit {
		return warnings
	}
	return append(warnings, warning)
}
