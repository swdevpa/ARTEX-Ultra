package sandbox

import "testing"

func TestEgressPolicyExactAndSubdomainScope(t *testing.T) {
	p, err := NewEgressPolicy("1", []string{"=www.example.com", "~pwn.example.org", "legacy.example.net"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"www.example.com":      true,
		"WWW.example.com.":     true,
		"a.www.example.com":    false, // exact means exact
		"example.com":          false,
		"app.pwn.example.org":  true,
		"x.y.pwn.example.org":  true,
		"pwn.example.org":      false, // subdomains only, not the apex
		"legacy.example.net":   true,  // plain entries stay suffixes
		"a.legacy.example.net": true,
		"evil.com":             false,
	} {
		if got := p.domainAllowed(host); got != want {
			t.Errorf("domainAllowed(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestDenySubdomainOfKeepsApex(t *testing.T) {
	p, err := NewEgressPolicy("1", []string{"example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.SetDeny([]DenyRule{{Kind: "subdomain_of", Pattern: "*.example.com"}}); err != nil {
		t.Fatal(err)
	}
	if !p.AllowsDomain("example.com") {
		t.Error("apex must stay allowed")
	}
	if p.AllowsDomain("api.example.com") || p.AllowsDomain("a.b.example.com") {
		t.Error("subdomains must be denied")
	}
}

func TestCanonScopeDomainMarkers(t *testing.T) {
	for in, want := range map[string]bool{
		"=www.example.com": true, "~example.com": true, "=*.example.com": false,
		"==example.com": false, "~": false, "=bad host": false,
	} {
		if _, ok := canonScopeDomain(in); ok != want {
			t.Errorf("canonScopeDomain(%q) ok = %v, want %v", in, ok, want)
		}
	}
}
