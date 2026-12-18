package systemstatus

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// GeoInfo is the resolved country/region of an egress IP.
type GeoInfo struct {
	Country     string
	Region      string
	City        string
	CountryCode string
}

const geoLookupTimeout = 3 * time.Second

// lookupGeo resolves the country/region of an IP using a small set of public
// geolocation APIs. It is deliberately best-effort: failures return an empty
// GeoInfo and never prevent the egress IP itself from being shown.
func lookupGeo(ctx context.Context, ip string) GeoInfo {
	ip = strings.TrimSpace(ip)
	if net.ParseIP(ip) == nil {
		return GeoInfo{}
	}
	lookupCtx, cancel := context.WithTimeout(ctx, geoLookupTimeout)
	defer cancel()
	providers := []func(context.Context, string) (GeoInfo, error){
		lookupIPAPI,
		lookupIPWho,
		lookupIPSBB,
	}
	for _, provider := range providers {
		if lookupCtx.Err() != nil {
			break
		}
		attemptCtx, attemptCancel := context.WithTimeout(lookupCtx, 2*time.Second)
		info, err := provider(attemptCtx, ip)
		attemptCancel()
		if err == nil && (info.Country != "" || info.Region != "" || info.City != "") {
			return info
		}
	}
	return GeoInfo{}
}

func geoHTTPGet(ctx context.Context, rawURL string) ([]byte, error) {
	client := &http.Client{Transport: &http.Transport{
		Proxy:               nil,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 2 * time.Second,
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "SISRC-System-Status/1.0")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("geo HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<10))
}

func lookupIPAPI(ctx context.Context, ip string) (GeoInfo, error) {
	target := "http://ip-api.com/json/" + url.PathEscape(ip) + "?fields=status,country,countryCode,regionName,city&lang=zh-CN"
	body, err := geoHTTPGet(ctx, target)
	if err != nil {
		return GeoInfo{}, err
	}
	var payload struct {
		Status      string `json:"status"`
		Country     string `json:"country"`
		CountryCode string `json:"countryCode"`
		RegionName  string `json:"regionName"`
		City        string `json:"city"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.Status != "success" {
		return GeoInfo{}, fmt.Errorf("ip-api lookup failed")
	}
	return normalizeGeo(payload.Country, payload.RegionName, payload.City, payload.CountryCode), nil
}

func lookupIPWho(ctx context.Context, ip string) (GeoInfo, error) {
	body, err := geoHTTPGet(ctx, "https://ipwho.is/"+url.PathEscape(ip))
	if err != nil {
		return GeoInfo{}, err
	}
	var payload struct {
		Success     bool   `json:"success"`
		Country     string `json:"country"`
		CountryCode string `json:"country_code"`
		Region      string `json:"region"`
		City        string `json:"city"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || !payload.Success {
		return GeoInfo{}, fmt.Errorf("ipwho lookup failed")
	}
	return normalizeGeo(payload.Country, payload.Region, payload.City, payload.CountryCode), nil
}

func lookupIPSBB(ctx context.Context, ip string) (GeoInfo, error) {
	body, err := geoHTTPGet(ctx, "https://api.ip.sb/geoip/"+url.PathEscape(ip))
	if err != nil {
		return GeoInfo{}, err
	}
	var payload struct {
		Country     string `json:"country"`
		CountryCode string `json:"country_code"`
		Region      string `json:"region"`
		City        string `json:"city"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return GeoInfo{}, err
	}
	return normalizeGeo(payload.Country, payload.Region, payload.City, payload.CountryCode), nil
}

func normalizeGeo(country, region, city, countryCode string) GeoInfo {
	countryCode = strings.ToUpper(strings.TrimSpace(countryCode))
	country = geoLocalName(country)
	if country == "" && countryCode != "" {
		country = geoLocalName(countryCode)
	}
	region = geoLocalName(region)
	city = geoLocalName(city)
	if region == country {
		region = ""
	}
	return GeoInfo{
		Country:     strings.TrimSpace(country),
		Region:      strings.TrimSpace(region),
		City:        strings.TrimSpace(city),
		CountryCode: countryCode,
	}
}

func geoLocalName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	if localized, ok := geoZH[name]; ok {
		return localized
	}
	if localized, ok := geoZH[strings.ToUpper(name)]; ok {
		return localized
	}
	return name
}
