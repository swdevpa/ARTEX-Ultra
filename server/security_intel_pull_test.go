package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSecurityIntelPullHTTPAndTaxii(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	stamp := time.Now().UnixNano()
	ip := fmt.Sprintf("198.51.100.%d", stamp%200+1)
	var taxiiSince string

	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sigma":
			_, _ = fmt.Fprintf(w, `title: Pulled Rule %d
id: pulled-%d
level: medium
logsource:
  product: linux
detection:
  selection:
    CommandLine|contains:
      - 'pulled-marker-%d'
  condition: selection
`, stamp, stamp, stamp)
		case "/taxii":
			taxiiSince = r.URL.Query().Get("added_after")
			objects := []map[string]any{{
				"type": "indicator", "spec_version": "2.1",
				"id":         "indicator--aaaaaaaa-2222-3333-4444-555555555555",
				"pattern":    fmt.Sprintf("[ipv4-addr:value = '%s']", ip),
				"valid_from": "2026-01-02T03:04:05Z",
			}}
			if taxiiSince != "" {
				objects = []map[string]any{}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"objects": objects, "more": false})
		default:
			http.NotFound(w, r)
		}
	}))
	defer feed.Close()

	create := func(body string) int64 {
		t.Helper()
		w := request(http.MethodPost, "/api/v1/security/sources", body)
		if w.Code != http.StatusCreated {
			t.Fatalf("create source status=%d body=%s", w.Code, w.Body)
		}
		var src struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &src); err != nil || src.ID == 0 {
			t.Fatalf("create source body=%s err=%v", w.Body, err)
		}
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM sec_sources WHERE id=$1`, src.ID) })
		return src.ID
	}

	httpID := create(fmt.Sprintf(`{"name":"pull-http-%d","source_type":"http","source_uri":"%s/sigma","license":"MIT","trust_level":"community","default_format":"auto","sync_interval_seconds":3600}`, stamp, feed.URL))
	w := request(http.MethodPost, fmt.Sprintf("/api/v1/security/sources/%d/sync", httpID), `{}`)
	if w.Code != http.StatusOK {
		t.Fatalf("http sync status=%d body=%s", w.Code, w.Body)
	}
	var pull struct {
		Status   string `json:"status"`
		Format   string `json:"format"`
		Imported int    `json:"imported"`
		Rejected int    `json:"rejected"`
		Skipped  int    `json:"skipped"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &pull); err != nil {
		t.Fatal(err)
	}
	if pull.Status != "succeeded" || pull.Format != "sigma" || pull.Imported != 1 || pull.Rejected != 0 {
		t.Fatalf("http pull = %+v", pull)
	}

	w = request(http.MethodGet, fmt.Sprintf("/api/v1/security/sources/%d/sync-runs", httpID), "")
	var runs struct {
		Runs []struct {
			Trigger string `json:"trigger"`
			Status  string `json:"status"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &runs); err != nil || len(runs.Runs) == 0 {
		t.Fatalf("sync runs body=%s err=%v", w.Body, err)
	}
	if runs.Runs[0].Trigger != "manual" || runs.Runs[0].Status != "succeeded" {
		t.Fatalf("sync run = %+v", runs.Runs[0])
	}

	w = request(http.MethodGet, "/api/v1/security/sources", "")
	var list struct {
		Sources []struct {
			ID             int64  `json:"id"`
			LastSyncStatus string `json:"last_sync_status"`
			LastSyncedAt   string `json:"last_synced_at"`
			CursorAt       string `json:"cursor_at"`
			DefaultFormat  string `json:"default_format"`
		} `json:"sources"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, src := range list.Sources {
		if src.ID == httpID {
			found = src.LastSyncStatus == "succeeded" && src.LastSyncedAt != "" && src.DefaultFormat == "auto"
		}
	}
	if !found {
		t.Fatalf("source last-sync fields missing: %+v", list.Sources)
	}

	w = request(http.MethodPost, fmt.Sprintf("/api/v1/security/sources/%d/schedule", httpID), `{"sync_interval_seconds":0,"default_format":"sigma"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("schedule status=%d body=%s", w.Code, w.Body)
	}
	var scheduled struct {
		SyncIntervalSeconds int    `json:"sync_interval_seconds"`
		DefaultFormat       string `json:"default_format"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &scheduled); err != nil {
		t.Fatal(err)
	}
	if scheduled.SyncIntervalSeconds != 0 || scheduled.DefaultFormat != "sigma" {
		t.Fatalf("schedule = %+v", scheduled)
	}

	taxiiID := create(fmt.Sprintf(`{"name":"pull-taxii-%d","source_type":"taxii","source_uri":"%s/taxii","license":"MIT","trust_level":"community","default_format":"auto","sync_interval_seconds":0}`, stamp, feed.URL))
	w = request(http.MethodPost, fmt.Sprintf("/api/v1/security/sources/%d/sync", taxiiID), `{}`)
	if w.Code != http.StatusOK {
		t.Fatalf("taxii sync status=%d body=%s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &pull); err != nil {
		t.Fatal(err)
	}
	if pull.Status != "succeeded" || pull.Format != "stix" || pull.Imported != 1 {
		t.Fatalf("taxii pull = %+v", pull)
	}
	w = request(http.MethodGet, "/api/v1/security/sources", "")
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	var taxiiCursorSet bool
	for _, src := range list.Sources {
		if src.ID == taxiiID {
			taxiiCursorSet = src.CursorAt != ""
		}
	}
	if !taxiiCursorSet {
		t.Fatalf("taxii cursor not stored: %+v", list.Sources)
	}
	// The first pull stores a cursor; the second sends added_after and treats an
	// empty incremental page as success with zero imports.
	w = request(http.MethodPost, fmt.Sprintf("/api/v1/security/sources/%d/sync", taxiiID), `{}`)
	if w.Code != http.StatusOK {
		t.Fatalf("taxii incremental sync status=%d body=%s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &pull); err != nil {
		t.Fatal(err)
	}
	if pull.Status != "succeeded" || pull.Imported != 0 || taxiiSince == "" {
		t.Fatalf("taxii incremental pull = %+v since=%q", pull, taxiiSince)
	}

	// A manual source has nothing to fetch: the API must say so, not create a run.
	manualID := create(fmt.Sprintf(`{"name":"pull-manual-%d","source_type":"manual","license":"MIT","trust_level":"community"}`, stamp))
	if w := request(http.MethodPost, fmt.Sprintf("/api/v1/security/sources/%d/sync", manualID), `{}`); w.Code != http.StatusBadRequest {
		t.Fatalf("manual sync status=%d body=%s", w.Code, w.Body)
	}
}

func TestSecurityIntelMispPullAndTaxiiDiscovery(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	stamp := time.Now().UnixNano()
	var gotMispAuth, gotMispTimestamp string

	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/attributes/restSearch":
			gotMispAuth = r.Header.Get("Authorization")
			gotMispTimestamp = r.URL.Query().Get("timestamp")
			_, _ = w.Write([]byte(`{"response":[{"Event":{"Attribute":[
				{"type":"ip-dst","value":"198.51.100.31","to_ids":true},
				{"type":"domain","value":"misp-smoke.example"},
				{"type":"filename","value":"dropper.exe"}
			]}}]}`))
		case r.URL.Path == "/taxii2/":
			_, _ = w.Write([]byte(`{"api_roots":["` + "http://" + r.Host + `/api1/"]}`))
		case r.URL.Path == "/api1/collections/":
			_, _ = w.Write([]byte(`{"collections":[
				{"id":"91a7b528-80eb-42ed-a74d-c6fbd5a26116","title":"High confidence","can_read":true}
			]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer feed.Close()

	// MISP: the API key must never come back in a response, only auth_token_set.
	w := request(http.MethodPost, "/api/v1/security/sources", fmt.Sprintf(
		`{"name":"misp-%d","source_type":"misp","source_uri":"%s","license":"CC0","trust_level":"community","default_format":"auto","sync_interval_seconds":0,"auth_token":"misp-key-123"}`,
		stamp, feed.URL))
	if w.Code != http.StatusCreated {
		t.Fatalf("create misp source status=%d body=%s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "misp-key-123") {
		t.Fatalf("create response leaked the API key: %s", w.Body)
	}
	var misp struct {
		ID           int64  `json:"id"`
		AuthTokenSet bool   `json:"auth_token_set"`
		SourceType   string `json:"source_type"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &misp); err != nil || misp.ID == 0 {
		t.Fatalf("misp source body=%s err=%v", w.Body, err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM sec_sources WHERE id=$1`, misp.ID) })
	if !misp.AuthTokenSet || misp.SourceType != "misp" {
		t.Fatalf("misp source = %+v", misp)
	}
	// The stored value must be ciphertext, not the API key.
	var stored string
	if err := pg.QueryRow(`SELECT auth_token FROM sec_sources WHERE id=$1`, misp.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == "misp-key-123" || !strings.HasPrefix(stored, "enc:v1:") {
		t.Fatalf("auth token is not encrypted at rest: %q", stored)
	}

	w = request(http.MethodPost, fmt.Sprintf("/api/v1/security/sources/%d/sync", misp.ID), `{}`)
	if w.Code != http.StatusOK {
		t.Fatalf("misp sync status=%d body=%s", w.Code, w.Body)
	}
	var pull struct {
		Status   string `json:"status"`
		Format   string `json:"format"`
		Imported int    `json:"imported"`
		Rejected int    `json:"rejected"`
		Skipped  int    `json:"skipped"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &pull); err != nil {
		t.Fatal(err)
	}
	if pull.Status != "succeeded" || pull.Format != "misp" || pull.Imported != 2 || pull.Rejected != 0 || pull.Skipped != 1 {
		t.Fatalf("misp pull = %+v", pull)
	}
	if gotMispAuth != "misp-key-123" {
		t.Fatalf("MISP Authorization = %q", gotMispAuth)
	}
	if gotMispTimestamp != "" {
		t.Fatalf("first MISP pull must not send timestamp, got %q", gotMispTimestamp)
	}
	// The cursor is advanced, so the next pull sends MISP's timestamp filter.
	w = request(http.MethodPost, fmt.Sprintf("/api/v1/security/sources/%d/sync", misp.ID), `{}`)
	if w.Code != http.StatusOK {
		t.Fatalf("misp incremental sync status=%d body=%s", w.Code, w.Body)
	}
	if gotMispTimestamp == "" {
		t.Fatal("second MISP pull must send timestamp")
	}

	w = request(http.MethodGet, "/api/v1/security/indicators?limit=500", "")
	var indicators struct {
		Indicators []struct {
			Value string `json:"value"`
		} `json:"indicators"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &indicators); err != nil {
		t.Fatal(err)
	}
	var foundDomain bool
	for _, ind := range indicators.Indicators {
		if ind.Value == "misp-smoke.example" {
			foundDomain = true
		}
	}
	if !foundDomain {
		t.Fatalf("MISP domain indicator not stored: %+v", indicators.Indicators)
	}

	// TAXII discovery returns the collection's objects URL so it can be used
	// directly as a source_uri.
	w = request(http.MethodPost, "/api/v1/security/taxii/discover", fmt.Sprintf(`{"base_url":"%s"}`, feed.URL))
	if w.Code != http.StatusOK {
		t.Fatalf("taxii discovery status=%d body=%s", w.Code, w.Body)
	}
	var disc struct {
		Collections []struct {
			ID         string `json:"id"`
			Title      string `json:"title"`
			ObjectsURL string `json:"objects_url"`
		} `json:"collections"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &disc); err != nil {
		t.Fatal(err)
	}
	wantURL := feed.URL + "/api1/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/objects/"
	if len(disc.Collections) != 1 || disc.Collections[0].Title != "High confidence" || disc.Collections[0].ObjectsURL != wantURL {
		t.Fatalf("taxii discovery = %+v", disc.Collections)
	}
}
