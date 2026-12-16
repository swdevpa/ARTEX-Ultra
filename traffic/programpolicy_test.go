package traffic

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/Autumn-27/artex/program"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

const testProfile = `
name: t
in_scope: ["*.pwn.example.rocks", "www.example.com", "https://shop.example.net/api/*"]
out_scope: ["https://www.example.com/hubfs/*", "posthog.example.com"]
headers: ["X-Researcher: alice"]
user_agent_suffix: " alice-bb"
rate: "600/min"
`

func programTraffic(t *testing.T) (*Traffic, *sink) {
	t.Helper()
	prof, err := program.Parse([]byte(testProfile))
	if err != nil {
		t.Fatal(err)
	}
	tr := &Traffic{closed: make(chan struct{})}
	tr.SetProgramProfile(prof)
	return tr, &sink{t: tr}
}

func flow(t *testing.T, raw, ua string) *mproxy.Flow {
	h := http.Header{}
	if ua != "" {
		h.Set("User-Agent", ua)
	}
	return &mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: mustURL(t, raw), Header: h}}
}

func TestProgramProfileStampsInScopeRequests(t *testing.T) {
	tr, s := programTraffic(t)
	f := flow(t, "https://app.pwn.example.rocks/x", "curl/8")
	s.Request(f)
	if f.Response != nil {
		t.Fatalf("in-scope request answered by the proxy: %d", f.Response.StatusCode)
	}
	if f.Request.Header.Get("X-Researcher") != "alice" || f.Request.Header.Get("User-Agent") != "curl/8 alice-bb" {
		t.Fatalf("not stamped: %v", f.Request.Header)
	}
	if got := tr.target.Load().rps; got != 10 {
		t.Fatalf("600/min = %v/s", got)
	}
	other := flow(t, "https://cdn.thirdparty.example/x", "curl/8")
	s.Request(other)
	if other.Request.Header.Get("X-Researcher") != "" || other.Request.Header.Get("User-Agent") != "curl/8" {
		t.Fatalf("rules leaked to an out-of-scope host: %v", other.Request.Header)
	}
}

func TestProgramProfileRefusesOutOfScopePaths(t *testing.T) {
	_, s := programTraffic(t)
	for _, raw := range []string{
		"https://www.example.com/hubfs/a.png",
		"https://www.example.com/blog/../HUBFS/a",
		"https://shop.example.net/admin",
		"https://posthog.example.com/e/",
	} {
		f := flow(t, raw, "")
		s.Request(f)
		if f.Response == nil || f.Response.StatusCode != http.StatusForbidden || f.Response.Header.Get("X-Artex-Policy") != "programme-scope" {
			t.Errorf("%s: not refused: %+v", raw, f.Response)
		}
		if f.Request.Header.Get("X-Researcher") != "" {
			t.Errorf("%s: refused request was stamped", raw)
		}
	}
	ok := flow(t, "https://shop.example.net/api/v1", "")
	s.Request(ok)
	if ok.Response != nil {
		t.Fatalf("in-scope API path refused: %+v", ok.Response)
	}
}

func TestProgramProfileHostNeverPassthrough(t *testing.T) {
	tr, _ := programTraffic(t)
	tr.maybePassthrough(&mproxy.Flow{Request: &mproxy.Request{URL: mustURL(t, "https://app.pwn.example.rocks/")}}, errors.New("http2: stream error"))
	if _, tunneled := tr.pass.Load("app.pwn.example.rocks"); tunneled {
		t.Fatal("in-scope host moved to an opaque tunnel")
	}
}

// An excluded host is refused at CONNECT, before go-mitmproxy would dial it
// for its certificate.
func TestProgramProfileRefusesExcludedConnect(t *testing.T) {
	prof, err := program.Parse([]byte(testProfile + "out_scope: [\"posthog.example.com\"]\n"))
	if err == nil {
		t.Fatal("duplicate out_scope key accepted")
	}
	prof, err = program.Parse([]byte(`
name: t
in_scope: ["www.example.com"]
out_scope: ["posthog.example.com"]
`))
	if err != nil {
		t.Fatal(err)
	}
	tr := &Traffic{closed: make(chan struct{})}
	tr.SetProgramProfile(prof)
	req := httptest.NewRequest(http.MethodConnect, "http://posthog.example.com:443", nil)
	req.URL = &url.URL{Host: "posthog.example.com:443"}
	req.Host = "posthog.example.com:443"
	rec := httptest.NewRecorder()
	if ok, _ := tr.admit(rec, req); ok || rec.Code != http.StatusForbidden || rec.Header().Get("X-Artex-Policy") != "programme-scope" {
		t.Fatalf("CONNECT to an excluded host: ok=%v code=%d", ok, rec.Code)
	}
}
