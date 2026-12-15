package agent

import (
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// TestConfigFromOpenAIResponses locks the openai-responses format wiring:
// ConfigFrom resolves the Responses format, strips a full /responses endpoint
// back to the API base, and Provider() round-trips the short name. NewProvider
// must build a working provider for it.
func TestConfigFromOpenAIResponses(t *testing.T) {
	c := ConfigFrom("openai-responses", "gpt-5", "https://gw.example/v1/responses", "sk-x", "")
	if c.Format != llm.FormatOpenAIResponses {
		t.Fatalf("format=%v, want FormatOpenAIResponses", c.Format)
	}
	if c.BaseURL != "https://gw.example/v1" {
		t.Fatalf("base_url=%q, want the /responses suffix stripped", c.BaseURL)
	}
	if c.Provider() != "openai-responses" {
		t.Fatalf("Provider()=%q", c.Provider())
	}
	if !c.Stream { // default streaming preserved
		t.Fatal("Stream should default true")
	}
	if _, err := c.NewProvider(); err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
}

// Magpie routing groups are selected by putting group/<id> in the OpenAI model
// field. The gateway performs the routing; Ultra must not rewrite the model or
// mistake the group reference for a model name.
func TestConfigFromMagpieRoutingGroup(t *testing.T) {
	c := ConfigFrom("openai", "group/daily-coding", "http://127.0.0.1:3425/v1/chat/completions", "magpie", "")
	if c.Format != llm.FormatOpenAI {
		t.Fatalf("format=%v, want FormatOpenAI", c.Format)
	}
	if c.Model != "group/daily-coding" {
		t.Fatalf("model=%q, want the routing group unchanged", c.Model)
	}
	if c.BaseURL != "http://127.0.0.1:3425/v1" {
		t.Fatalf("base_url=%q, want the API base", c.BaseURL)
	}
}
