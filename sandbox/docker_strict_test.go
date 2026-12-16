package sandbox

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// Strict (programme profile) capture marks the chained proxy strict, and a
// change between strict and not recreates it.
func TestDockerCaptureStrictProxyEnv(t *testing.T) {
	f := &captureDocker{}
	b, _ := newCaptureBackend(t, f, "artex:8788")
	ctx := context.Background()
	if _, err := b.ensureTaskCapture(ctx, "t1", []string{"=www.example.com"}, nil, nil, &captureRequest{on: true, token: "tok", strict: true}); err != nil {
		t.Fatal(err)
	}
	proxies, _, _ := f.snapshot()
	if len(proxies) != 1 || !slices.Contains(proxies[0], EnvProgramStrict+"=1") || hasEnv(proxies[0], EnvProgramNoSOCKS) || envValue(proxies[0], "ARTEX_SCOPE_DOMAINS") != "=www.example.com" {
		t.Fatalf("proxy env = %v, want strict mode and the exact scope", proxies)
	}
	if _, err := b.ensureTaskCapture(ctx, "t1", []string{"=www.example.com"}, nil, nil, &captureRequest{on: true, token: "tok"}); err != nil {
		t.Fatal(err)
	}
	if proxies, _, _ = f.snapshot(); len(proxies) != 2 || hasEnv(proxies[1], EnvProgramStrict) {
		t.Fatalf("leaving strict mode: proxies = %v, want a recreated non-strict proxy", proxies)
	}
	if _, err := b.ensureTaskCapture(ctx, "t1", []string{"=www.example.com"}, nil, nil, &captureRequest{on: true, token: "tok", strict: true, noSOCKS: true}); err != nil {
		t.Fatal(err)
	}
	if proxies, _, _ = f.snapshot(); len(proxies) != 3 || !slices.Contains(proxies[2], EnvProgramNoSOCKS+"=1") {
		t.Fatalf("socks: false: proxies = %v, want SOCKS turned off", proxies)
	}
}

// A strict exec on a runner without a capture upstream is refused rather
// than run unrecorded.
func TestDockerStrictExecWithoutUpstreamRefused(t *testing.T) {
	f := &captureDocker{}
	b, _ := newCaptureBackend(t, f, "")
	_, err := b.Exec(context.Background(), "t1", ExecRequest{Argv: []string{"true"}, Capture: &ExecCapture{Token: "tok", Strict: true}})
	if !errors.Is(err, ErrBadRequest) {
		t.Fatalf("err = %v, want a refusal", err)
	}
	if proxies, workers, _ := f.snapshot(); len(proxies)+len(workers) != 0 {
		t.Fatal("containers were created for a refused strict exec")
	}
}

// An MCP call with capture state chains the task proxy as an exec does, and
// its container trusts the recording CA; the capture token stays with the
// proxy.
func TestDockerMCPCaptureChainsProxyAndTrustsCA(t *testing.T) {
	f := &captureDocker{}
	b, _ := newCaptureBackend(t, f, "artex:8788")
	b.cfg.MCPProfiles = map[string]MCPProfile{"fixture": {Image: "test:local", Command: "/usr/bin/python3", MemoryMiB: 512}}
	_, _ = b.MCP(context.Background(), "t1", MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 5000,
		ScopeDomains: []string{"=www.example.com"}, Capture: &ExecCapture{Token: "secret-token", Strict: true}})
	proxies, _, _ := f.snapshot()
	if len(proxies) < 2 {
		t.Fatalf("creates = %v, want the task proxy and the MCP container", proxies)
	}
	if !slices.Contains(proxies[0], EnvCaptureUpstream+"=artex:8788") || !slices.Contains(proxies[0], EnvProgramStrict+"=1") {
		t.Fatalf("task proxy env = %v, want a strict chained proxy", proxies[0])
	}
	mcp := proxies[len(proxies)-1]
	if envValue(mcp, "SSL_CERT_FILE") != WorkerCaptureDir+"/"+captureCAFile {
		t.Fatalf("MCP container env = %v, want the recording CA trusted", mcp)
	}
	for _, kv := range mcp {
		if strings.Contains(kv, "secret-token") {
			t.Fatalf("capture token leaked into the MCP container: %v", mcp)
		}
	}
}

func TestDockerMCPStrictWithoutUpstreamRefused(t *testing.T) {
	f := &captureDocker{}
	b, _ := newCaptureBackend(t, f, "")
	b.cfg.MCPProfiles = map[string]MCPProfile{"fixture": {Image: "test:local", Command: "/usr/bin/python3", MemoryMiB: 512}}
	_, err := b.MCP(context.Background(), "t1", MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 5000, Capture: &ExecCapture{Token: "tok", Strict: true}})
	if !errors.Is(err, ErrBadRequest) {
		t.Fatalf("err = %v, want a refusal", err)
	}
}
