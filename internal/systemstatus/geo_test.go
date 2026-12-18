package systemstatus

import "testing"

func TestNormalizeGeoLocalizesNames(t *testing.T) {
	hk := normalizeGeo("Hong Kong", "Hong Kong", "Hong Kong", "hk")
	if hk.Country != "香港" || hk.Region != "" || hk.CountryCode != "HK" {
		t.Fatalf("HK geo normalization: %+v", hk)
	}
	us := normalizeGeo("United States", "California", "Los Angeles", "us")
	if us.Country != "美国" || us.Region != "加利福尼亚" || us.City != "Los Angeles" || us.CountryCode != "US" {
		t.Fatalf("US geo normalization: %+v", us)
	}
	ipAPI := normalizeGeo("香港", "中西區", "香港", "HK")
	if ipAPI.Country != "香港" || ipAPI.Region != "中西區" {
		t.Fatalf("already-localized geo must pass through: %+v", ipAPI)
	}
	if got := normalizeGeo("", "", "", "JP"); got.Country != "日本" {
		t.Fatalf("country code fallback: %+v", got)
	}
}

func TestLookupGeoRejectsInvalidIP(t *testing.T) {
	if got := lookupGeo(nil, "not-an-ip"); got != (GeoInfo{}) {
		t.Fatalf("invalid IP must not be looked up: %+v", got)
	}
}
