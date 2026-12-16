package program

import (
	"reflect"
	"sort"
	"testing"
)

const typicalProgramme = `
name: test
in_scope:
  - "*.pwn.example.rocks"
  - "www.example.com"
  - "*.example.me"
  - "https://vpn.example.rocks/*"
  - "https://shop.example.net/api/*"
  - "203.0.113.0/24"
out_scope:
  - "posthog.example.com"
  - "*.internal.pwn.example.rocks"
  - "https://www.example.com/hubfs/*"
  - "https://www.example.com/landing*"
  - "198.51.100.7"
headers: ["X-Researcher: alice"]
user_agent_suffix: " alice-bb"
rate: "45/min"
forbid_tools: [nuclei, sqlmap]
`

func mustParse(t *testing.T, s string) *Profile {
	t.Helper()
	p, err := Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestIntersectScope(t *testing.T) {
	p := mustParse(t, typicalProgramme)
	// The operator approved broad suffixes; the profile narrows them.
	domains, cidrs := p.IntersectScope(
		[]string{"example.rocks", "example.com", "a.example.me", "unrelated.org"},
		[]string{"203.0.113.0/25", "10.0.0.0/8"})
	sort.Strings(domains)
	want := []string{"=vpn.example.rocks", "=www.example.com", "a.example.me", "~pwn.example.rocks"}
	if !reflect.DeepEqual(domains, want) {
		t.Fatalf("domains = %v, want %v", domains, want)
	}
	if !reflect.DeepEqual(cidrs, []string{"203.0.113.0/25"}) {
		t.Fatalf("cidrs = %v", cidrs)
	}
	// A task scope outside the profile yields nothing: fail closed.
	if d, c := p.IntersectScope([]string{"other.com"}, nil); len(d)+len(c) != 0 {
		t.Fatalf("unrelated scope leaked: %v %v", d, c)
	}
}

func TestDenyRules(t *testing.T) {
	p := mustParse(t, typicalProgramme)
	got := p.DenyRules()
	want := []DenyRule{{"exact_domain", "posthog.example.com"}, {"subdomain_of", "internal.pwn.example.rocks"}, {"exact_ip", "198.51.100.7"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("deny = %v, want %v", got, want)
	}
}

func TestInScopeHostAndPaths(t *testing.T) {
	p := mustParse(t, typicalProgramme)
	for host, want := range map[string]bool{
		"app.pwn.example.rocks": true, "pwn.example.rocks": false, "x.internal.pwn.example.rocks": false,
		"www.example.com": true, "WWW.EXAMPLE.COM:443": true, "example.com": false, "posthog.example.com": false,
		"203.0.113.9": true, "198.51.100.7": false,
	} {
		if got := p.InScopeHost(host); got != want {
			t.Errorf("InScopeHost(%q) = %v, want %v", host, got, want)
		}
	}
	for _, c := range []struct {
		host, path string
		want       bool
	}{
		{"www.example.com", "/", true},
		{"www.example.com", "/hubfs/logo.png", false},
		{"www.example.com", "/HUBFS/x", false},
		{"www.example.com", "/blog/../hubfs/x", false},
		{"www.example.com", "//hubfs/x", false},
		{"www.example.com", "/hubfs", false}, // "/hubfs/*" covers the directory too
		{"www.example.com", "/landing-page", false},
		{"www.example.com", "/pricing", true},
		{"shop.example.net", "/api/v1/users", true},
		{"shop.example.net", "/api", true},
		{"shop.example.net", "/admin", false},
		{"vpn.example.rocks", "/anything", true},
	} {
		if got, _ := p.PathAllowed(c.host, c.path); got != c.want {
			t.Errorf("PathAllowed(%s%s) = %v, want %v", c.host, c.path, got, c.want)
		}
	}
}

func TestRateAndUserAgent(t *testing.T) {
	p := mustParse(t, typicalProgramme)
	if got := p.Rate.PerSecond(); got != 0.75 {
		t.Fatalf("45/min = %v/s", got)
	}
	if got := p.UserAgentFor("curl/8"); got != "curl/8 alice-bb" {
		t.Fatalf("suffix: %q", got)
	}
	if got := p.UserAgentFor("curl/8 alice-bb"); got != "curl/8 alice-bb" {
		t.Fatalf("suffix twice: %q", got)
	}
	if got := p.UserAgentFor(""); got != "alice-bb" {
		t.Fatalf("empty UA: %q", got)
	}
}

func TestParseRejectsMistakes(t *testing.T) {
	for name, s := range map[string]string{
		"no scope":     "name: x\n",
		"unknown key":  "in_scope: [a.com]\nheaderz: [x]\n",
		"bad header":   "in_scope: [a.com]\nheaders: [\"nocolon\"]\n",
		"bad rate":     "in_scope: [a.com]\nrate: fast\n",
		"mid wildcard": "in_scope: [\"a.*.com\"]\n",
		"both ua":      "in_scope: [a.com]\nuser_agent: x\nuser_agent_suffix: y\n",
		"tool path":    "in_scope: [a.com]\nforbid_tools: [/usr/bin/nmap]\n",
	} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSOCKSDefaultOn(t *testing.T) {
	if p := mustParse(t, "in_scope: [a.com]\n"); p.NoSOCKS {
		t.Fatal("SOCKS must stay on by default")
	}
	if p := mustParse(t, "in_scope: [a.com]\nsocks: false\n"); !p.NoSOCKS {
		t.Fatal("socks: false ignored")
	}
}

func TestPanelHostAllowed(t *testing.T) {
	p := mustParse(t, `
in_scope: ["www.example.com", "*.pwn.example.rocks", "203.0.113.0/24"]
out_scope: ["status.example.com"]
allow_hosts: ["login.example.com"]
`)
	for host, want := range map[string]bool{
		"www.example.com":       true,  // in scope
		"app.pwn.example.rocks": true,  // in scope
		"login.example.com":     true,  // allow_hosts
		"cdn.jsdelivr.net":      true,  // unrelated third party
		"fonts.gstatic.com":     true,  // unrelated third party
		"api.example.com":       false, // unlisted host of the programme's domain
		"example.com":           false, // apex, not listed
		"pwn.example.rocks":     false, // "*." does not cover the apex
		"other.example.rocks":   false, // same registrable domain
		"status.example.com":    false, // excluded
		"203.0.113.7":           true,
		"198.51.100.1":          false, // IP outside the ranges
	} {
		if got, why := p.PanelHostAllowed(host); got != want {
			t.Errorf("PanelHostAllowed(%q) = %v (%s), want %v", host, got, why, want)
		}
	}
	if _, err := Parse([]byte("in_scope: [a.com]\nallow_hosts: [\"https://a.com/x/*\"]\n")); err == nil {
		t.Error("allow_hosts with a path accepted")
	}
}
