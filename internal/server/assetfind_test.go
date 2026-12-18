package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/dukeimp/sisrc/internal/db"
)

func TestAssetFindTargetAndProviderValidation(t *testing.T) {
	targets, err := normalizeAssetFindTargets([]string{"https://WWW.Example.com/path\nexample.com, api.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"example.com", "example.org"}; !reflect.DeepEqual(targets, want) {
		t.Fatalf("targets=%v, want %v", targets, want)
	}
	for _, input := range [][]string{{"192.0.2.1"}, {"10.0.0.0/8"}, {"not a domain"}, {""}} {
		if _, err := normalizeAssetFindTargets(input); err == nil {
			t.Errorf("accepted invalid targets %v", input)
		}
	}
	providers, err := normalizeAssetFindProviders([]string{"fofa", "fofa", "chaos"})
	if err != nil || !reflect.DeepEqual(providers, []string{"fofa", "chaos"}) {
		t.Fatalf("providers=%v err=%v", providers, err)
	}
	if _, err := normalizeAssetFindProviders([]string{"unknown"}); err == nil {
		t.Fatal("accepted an unknown provider")
	}
}

func TestAssetFindDNSRecordsAndAuthorizationScopes(t *testing.T) {
	recordType, records := assetFindDNSRecords([]string{"2001:db8::1", "192.0.2.1"})
	if recordType != "A" || !reflect.DeepEqual(records, []string{"192.0.2.1"}) {
		t.Fatalf("DNS records=%s %v", recordType, records)
	}
	job := db.AssetFindJob{Targets: []string{"example.com"}}
	items := []db.AssetFindItem{{Kind: "ip", Value: "192.0.2.1"}, {Kind: "subdomain", Value: "api.example.com"}}
	scopes, inputs, err := assetFindAuthorizationScopes(job, items, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"example.com", "192.0.2.1"}; !reflect.DeepEqual(scopes, want) {
		t.Fatalf("scopes=%v, want %v", scopes, want)
	}
	if len(inputs) != 2 || inputs[1].Kind != "ip" {
		t.Fatalf("scope inputs=%v", inputs)
	}
	parsedIP, err := db.ParseScopeInput(inputs[1])
	if err != nil || parsedIP.Kind != "ip" {
		t.Fatalf("IP scope does not round-trip: %+v, %v", parsedIP, err)
	}
	if _, _, err := assetFindAuthorizationScopes(job, nil, []string{"unstructured keyword"}); err == nil {
		t.Fatal("accepted a non-network authorization scope")
	}
}

func TestAssetFindWebProbeCapturesBoundedEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" || r.Method != http.MethodGet {
			t.Errorf("unexpected probe %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Server", "fixture")
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, "<html><title>  Synthetic   Portal </title><body>%s</body></html>", strings.Repeat("a", assetFindWebBodyLimit))
	}))
	defer server.Close()
	observation, err := probeAssetFindURL(context.Background(), server.Client(), server.URL+"/")
	if err != nil {
		t.Fatal(err)
	}
	if observation["ok"] != true || observation["status_code"] != http.StatusOK || observation["title"] != "Synthetic Portal" || observation["server"] != "fixture" {
		t.Fatalf("observation=%v", observation)
	}
	if observation["content_length"] != assetFindWebBodyLimit || observation["truncated"] != true {
		t.Fatalf("body limit not preserved: %v", observation)
	}
}

func TestAssetFindRedirectPolicy(t *testing.T) {
	original, _ := url.Parse("https://example.com/")
	sameHost, _ := url.Parse("https://example.com/login")
	crossHost, _ := url.Parse("https://other.example/")
	customPort, _ := url.Parse("https://example.com:8443/")
	via := []*http.Request{{URL: original}}
	if err := assetFindRedirectPolicy(&http.Request{URL: sameHost}, via); err != nil {
		t.Fatalf("same-host redirect rejected: %v", err)
	}
	if err := assetFindRedirectPolicy(&http.Request{URL: crossHost}, via); err == nil {
		t.Fatal("cross-host redirect accepted")
	}
	if err := assetFindRedirectPolicy(&http.Request{URL: customPort}, via); err == nil {
		t.Fatal("nonstandard-port redirect accepted")
	}
}

func TestAssetFindCreateTaskRequiresExplicitAuthorization(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/assetfind/jobs/job-1/create-task", strings.NewReader(`{"item_ids":[1],"authorization_confirmed":false,"authorization_scopes":["example.com"]}`))
	recorder := httptest.NewRecorder()
	(&assetFindManager{}).createTask(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%s, want explicit-authorization rejection", recorder.Code, recorder.Body.String())
	}
}

func TestRegisterAssetFindRoutes(t *testing.T) {
	mux := http.NewServeMux()
	(&Server{}).registerAssetFindRoutes(mux)
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, "/api/assetfind/providers"}, {http.MethodGet, "/api/assetfind/jobs"},
		{http.MethodPost, "/api/assetfind/jobs"}, {http.MethodGet, "/api/assetfind/jobs/job-1"},
		{http.MethodDelete, "/api/assetfind/jobs/job-1"}, {http.MethodGet, "/api/assetfind/jobs/job-1/items"},
		{http.MethodPost, "/api/assetfind/jobs/job-1/import"}, {http.MethodPost, "/api/assetfind/jobs/job-1/create-task"},
	} {
		request := httptest.NewRequest(route.method, route.path, nil)
		_, pattern := mux.Handler(request)
		if pattern == "" {
			t.Errorf("route not registered: %s %s", route.method, route.path)
		}
	}
}
