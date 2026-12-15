package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestListModelsPreservesMagpieRoutingGroups(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			t.Errorf("path=%q, want /v1/models", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer magpie" {
			t.Errorf("authorization=%q", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{
			{"id": "group/daily-coding"},
			{"id": "deepseek/deepseek-chat"},
		}})
	}))
	defer upstream.Close()

	body, _ := json.Marshal(map[string]string{
		"provider": "openai",
		"base_url": upstream.URL + "/v1",
		"api_key":  "magpie",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/llm/models", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	(&Server{}).pgListModels(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
	}
	var result struct {
		OK     bool     `json:"ok"`
		Models []string `json:"models"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || len(result.Models) != 2 || result.Models[0] != "group/daily-coding" {
		t.Fatalf("result=%+v", result)
	}
}
