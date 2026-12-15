package agent

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/transcript"
)

type headerSpy struct{ got http.Header }

func (h *headerSpy) RoundTrip(req *http.Request) (*http.Response, error) {
	h.got = req.Header.Clone()
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}")), Request: req}, nil
}

func roundTripHeaders(t *testing.T, sessionHeader string, ctx context.Context, preset map[string]string) http.Header {
	t.Helper()
	spy := &headerSpy{}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://gateway.example/v1/chat/completions", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range preset {
		req.Header.Set(k, v)
	}
	resp, err := quotaAwareTransport{base: spy, sessionHeaderKey: sessionHeader}.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return spy.got
}

func TestLLMRequestsIdentifyAsArtex(t *testing.T) {
	if got := roundTripHeaders(t, "", context.Background(), nil).Get("User-Agent"); got != defaultLLMUserAgent {
		t.Fatalf("default user agent = %q, want %q", got, defaultLLMUserAgent)
	}

	t.Setenv("ARTEX_LLM_USER_AGENT", "my-agent/2.3")
	if got := roundTripHeaders(t, "", context.Background(), nil).Get("User-Agent"); got != "my-agent/2.3" {
		t.Fatalf("override ignored: %q", got)
	}

	// A value the caller set explicitly is never replaced.
	if got := roundTripHeaders(t, "", context.Background(), map[string]string{"User-Agent": "caller/1"}).Get("User-Agent"); got != "caller/1" {
		t.Fatalf("caller-set user agent was overwritten: %q", got)
	}

	// "-" opts out, leaving the header for net/http to fill in.
	t.Setenv("ARTEX_LLM_USER_AGENT", "-")
	if got := roundTripHeaders(t, "", context.Background(), nil).Get("User-Agent"); got != "" {
		t.Fatalf("opt-out still set a user agent: %q", got)
	}
}

// The gateway needs both headers on the same request: the session id from the
// profile's custom session header and the application user agent.
func TestLLMRequestCarriesSessionHeaderAndUserAgent(t *testing.T) {
	ctx := transcript.WithSessionID(context.Background(), "exp3-worker-i87")
	h := roundTripHeaders(t, "x-opencode-session", ctx, nil)
	if got := h.Get("x-opencode-session"); got != "exp3-worker-i87" {
		t.Fatalf("session header = %q", got)
	}
	if got := h.Get("User-Agent"); got != defaultLLMUserAgent {
		t.Fatalf("user agent = %q", got)
	}
}
