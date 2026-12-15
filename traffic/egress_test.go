package traffic

import (
	"net/url"
	"testing"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestEgressMatcher(t *testing.T) {
	m := parseEgressAllow([]string{"example.com, .corp.example, 10.0.0.0/8, 203.0.113.7"})
	if !m.Allowed("example.com") || !m.Allowed("EXAMPLE.com") {
		t.Fatal("exact host not allowed")
	}
	if m.Allowed("evil.com") {
		t.Fatal("unlisted host allowed")
	}
	sub := parseEgressAllow([]string{".corp.example"})
	if !sub.Allowed("a.corp.example") || !sub.Allowed("corp.example") || sub.Allowed("evilcorp.example") {
		t.Fatal("suffix matching is wrong")
	}
	cidr := parseEgressAllow([]string{"10.0.0.0/8"})
	if !cidr.Allowed("10.2.3.4") || cidr.Allowed("11.2.3.4") {
		t.Fatal("cidr matching is wrong")
	}
	ip := parseEgressAllow([]string{"203.0.113.7"})
	if !ip.Allowed("203.0.113.7") || !ip.Allowed("203.0.113.7:8443") {
		t.Fatal("ip matching is wrong")
	}
	star := parseEgressAllow([]string{"*"})
	if !star.Allowed("anything.example") {
		t.Fatal("wildcard should allow all")
	}
}

func TestSinkBlocksUnlistedHostWhenEnforcing(t *testing.T) {
	tr := &Traffic{}
	tr.SetEgressPolicy(EgressEnforce, "example.com")
	var blocked []string
	tr.OnEgressBlock(func(host, method, url string) { blocked = append(blocked, host) })

	s := &sink{t: tr}
	denied := &mproxy.Flow{Request: &mproxy.Request{
		Method: "GET",
		URL:    mustURL(t, "https://evil.example/path"),
	}}
	s.Request(denied)
	if denied.Response == nil || denied.Response.StatusCode != 403 {
		t.Fatalf("denied request was not blocked: %+v", denied.Response)
	}
	if len(blocked) != 1 || blocked[0] != "evil.example" {
		t.Fatalf("block callback=%v", blocked)
	}

	allowed := &mproxy.Flow{Request: &mproxy.Request{
		Method: "GET",
		URL:    mustURL(t, "https://example.com/ok"),
	}}
	s.Request(allowed)
	if allowed.Response != nil {
		t.Fatal("allowed request was blocked")
	}
	if len(blocked) != 1 {
		t.Fatalf("callback fired for an allowed host: %v", blocked)
	}
}

func TestSinkDoesNotBlockWhenRecordingOnly(t *testing.T) {
	tr := &Traffic{}
	tr.SetEgressPolicy(EgressOff, "")
	s := &sink{t: tr}
	f := &mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: mustURL(t, "https://evil.example/")}}
	s.Request(f)
	if f.Response != nil {
		t.Fatal("record-only mode blocked a request")
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestEgressExclusionsWinOverBroaderAllows(t *testing.T) {
	m := parseEgressAllow([]string{".example.com, !dev.example.com, !.internal.example.com; 10.0.0.0/8, !10.0.0.5, other.org\n!other.org:443"})
	cases := map[string]bool{
		"example.com":            true,
		"www.example.com":        true,
		"WWW.Example.com.":       true,
		"www.example.com:8443":   true,
		"dev.example.com":        false,
		"DEV.example.com:443":    false,
		"a.dev.example.com":      true, // exact exclusion does not cover subdomains
		"internal.example.com":   false,
		"x.internal.example.com": false,
		"10.1.2.3":               true,
		"10.0.0.5":               false,
		"10.0.0.5:80":            false,
		"unrelated.net":          false,
	}
	// Entries are hosts, not host:port; "!other.org:443" is stored verbatim and
	// therefore never matches, so other.org stays allowed by its exact entry.
	cases["other.org"] = true
	for host, want := range cases {
		if got := m.Allowed(host); got != want {
			t.Errorf("Allowed(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestEgressExclusionsApplyUnderAllowAll(t *testing.T) {
	m := parseEgressAllow([]string{"*, !blocked.example, !*"})
	if !m.Allowed("anything.example") {
		t.Fatal("* should still allow unrelated hosts")
	}
	if m.Allowed("blocked.example") {
		t.Fatal("exclusion must win over *")
	}
	if m.Allowed("") {
		t.Fatal("an empty host is never allowed")
	}
}
