package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLocalGatewayCatalogCoversCommonRouters(t *testing.T) {
	seen := map[string]bool{}
	for _, g := range localGatewayCatalog() {
		seen[g.ID] = true
		if g.Name == "" || g.BaseURL == "" || g.DefaultPort == 0 {
			t.Fatalf("incomplete gateway: %+v", g)
		}
	}
	for _, id := range []string{"magpie", "cc-switch", "claude-code-router", "litellm", "ollama", "lm-studio"} {
		if !seen[id] {
			t.Errorf("missing gateway %s", id)
		}
	}
}

func TestLocalGatewaysProbeLoopbackModels(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"id": "local-model"}}})
	}))
	defer upstream.Close()

	old := localGatewayCatalog
	localGatewayCatalog = func() []localGateway {
		return []localGateway{{ID: "test", Name: "Test", Format: "openai", BaseURL: upstream.URL, DefaultPort: 1}}
	}
	defer func() { localGatewayCatalog = old }()

	rec := httptest.NewRecorder()
	(&Server{}).localGateways(rec, httptest.NewRequest(http.MethodGet, "/api/llm/gateways", nil))
	var result struct {
		Gateways []localGateway `json:"gateways"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Gateways) != 1 || !result.Gateways[0].Detected || result.Gateways[0].ModelCount != 1 {
		t.Fatalf("result=%+v", result)
	}
}
