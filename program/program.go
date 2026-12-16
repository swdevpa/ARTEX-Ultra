// Package program loads a bug bounty programme profile: the scope and rules of
// engagement of one programme, as platforms such as YesWeHack, HackerOne,
// Intigriti and Bugcrowd publish them, in one YAML file.
//
// A profile is stack-wide (ARTEX_PROGRAM_PROFILE names the file). It never
// widens anything: it narrows what the operator already approved.
//
//   - Network scope: a task's egress scope becomes the intersection of its own
//     scope with the profile's in-scope hosts (exact hosts stay exact,
//     "*.example.com" means subdomains only), minus the out-of-scope hosts.
//     The sandbox egress proxy enforces it (server/sandbox.go).
//   - HTTP rules: path allow/deny lists, mandatory headers, a User-Agent value
//     or suffix and a request rate ceiling are enforced in the recording proxy
//     on every in-scope request (traffic/programpolicy.go).
//   - Fail closed: with a profile, traffic capture is forced on, the task
//     egress proxies run without SOCKS5 and their direct leg accepts only the
//     recording proxy, so no request reaches a target without the HTTP rules.
//   - Forbidden tools: shell commands that run a listed program are refused by
//     the interceptor (intercept/program.go).
//
// Example:
//
//	name: example-programme
//	in_scope:
//	  - "*.example.com"                 # subdomains of example.com, not the apex
//	  - "example.com"                   # the apex, exactly
//	  - "https://shop.example.net/api/*" # only these paths of this host
//	  - "203.0.113.0/24"
//	out_scope:
//	  - "dev.example.com"
//	  - "*.internal.example.com"
//	  - "https://example.com/blog/*"
//	headers: ["X-Bug-Bounty: alice"]
//	user_agent_suffix: " alice-yeswehack"
//	rate: "10/s"                         # or "45/min", "1000/h"
//	forbid_tools: [nuclei, sqlmap, ffuf]
package program

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
	"gopkg.in/yaml.v3"
)

// EnvProfile names the profile file. Empty: no profile.
const EnvProfile = "ARTEX_PROGRAM_PROFILE"

// File is the YAML form of a profile.
type File struct {
	Name            string   `yaml:"name"`
	InScope         []string `yaml:"in_scope"`
	OutScope        []string `yaml:"out_scope"`
	Headers         []string `yaml:"headers"`
	UserAgent       string   `yaml:"user_agent"`
	UserAgentSuffix string   `yaml:"user_agent_suffix"`
	Rate            string   `yaml:"rate"`
	ForbidTools     []string `yaml:"forbid_tools"`
	// SOCKS says whether task proxies serve SOCKS5 (raw TCP: nmap, database
	// clients). Default on: the egress scope applies to it, but the HTTP
	// rules (headers, rate, paths) cannot. false turns it off.
	SOCKS *bool `yaml:"socks"`
	// AllowHosts are hosts panel-side clients (the browser, a person using
	// the recording proxy) may reach although they share a domain with the
	// programme without being in scope, such as a login or asset host the
	// in-scope site loads. They are not targets: no headers, no rate. Task
	// sandboxes use the task's allow rules instead.
	AllowHosts []string `yaml:"allow_hosts"`
}

// hostKind is how a host pattern matches.
type hostKind int

const (
	hostExact hostKind = iota // example.com
	hostSub                   // *.example.com: subdomains, not the apex
)

type hostPattern struct {
	kind hostKind
	name string // lower-case punycode, no trailing dot
}

func (h hostPattern) match(host string) bool {
	switch h.kind {
	case hostExact:
		return host == h.name
	case hostSub:
		return strings.HasSuffix(host, "."+h.name)
	}
	return false
}

// entry is one parsed in_scope or out_scope line.
type entry struct {
	raw    string
	host   *hostPattern  // nil for an IP or CIDR entry
	prefix *netip.Prefix // nil for a host entry
	path   *regexp.Regexp
}

func (e entry) matchHost(host string) bool {
	if e.host != nil {
		return e.host.match(host)
	}
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return e.prefix.Contains(addr.Unmap())
	}
	return false
}

// Header is one mandatory request header.
type Header struct{ Name, Value string }

// Rate is a request ceiling: Count requests per Per seconds.
type Rate struct {
	Count float64
	Per   float64
}

// PerSecond is the ceiling as requests per second.
func (r Rate) PerSecond() float64 {
	if r.Count <= 0 || r.Per <= 0 {
		return 0
	}
	return r.Count / r.Per
}

// Profile is a compiled programme profile.
type Profile struct {
	Name            string
	Path            string
	in, out         []entry
	Headers         []Header
	UserAgent       string
	UserAgentSuffix string
	Rate            Rate
	ForbidTools     []string
	// NoSOCKS is socks: false.
	NoSOCKS bool
	allow   []entry
	// domains are the registrable domains (eTLD+1) of every host entry in
	// in_scope and out_scope: a host under one of them that no entry lists
	// belongs to the programme's owner but not to its scope.
	domains map[string]bool
}

// Parse compiles a profile. Every problem is an error: a profile that does not
// say what the operator believes it says is worse than none.
func Parse(data []byte) (*Profile, error) {
	var f File
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("parse profile: %w", err)
	}
	p := &Profile{Name: strings.TrimSpace(f.Name), UserAgent: f.UserAgent, UserAgentSuffix: f.UserAgentSuffix,
		NoSOCKS: f.SOCKS != nil && !*f.SOCKS}
	if len(f.InScope) == 0 {
		return nil, errors.New("profile has no in_scope entries")
	}
	for _, raw := range f.InScope {
		e, err := parseEntry(raw)
		if err != nil {
			return nil, fmt.Errorf("in_scope %q: %w", raw, err)
		}
		p.in = append(p.in, e)
	}
	for _, raw := range f.OutScope {
		e, err := parseEntry(raw)
		if err != nil {
			return nil, fmt.Errorf("out_scope %q: %w", raw, err)
		}
		p.out = append(p.out, e)
	}
	for _, raw := range f.AllowHosts {
		e, err := parseEntry(raw)
		if err != nil {
			return nil, fmt.Errorf("allow_hosts %q: %w", raw, err)
		}
		if e.path != nil || e.host == nil {
			return nil, fmt.Errorf("allow_hosts %q: only a host or *.host", raw)
		}
		p.allow = append(p.allow, e)
	}
	p.domains = map[string]bool{}
	for _, e := range append(append([]entry{}, p.in...), p.out...) {
		if e.host == nil {
			continue
		}
		name := e.host.name
		if e.host.kind == hostSub {
			name = "x." + name
		}
		if d, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil {
			p.domains[d] = true
		}
	}
	for _, raw := range f.Headers {
		name, value, ok := strings.Cut(raw, ":")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || name == "" || value == "" {
			return nil, fmt.Errorf("header %q is not in \"Name: value\" form", raw)
		}
		if strings.ContainsAny(name, " \t\r\n:") || strings.ContainsAny(value, "\r\n") {
			return nil, fmt.Errorf("header %q contains whitespace or a line break", raw)
		}
		p.Headers = append(p.Headers, Header{Name: http.CanonicalHeaderKey(name), Value: value})
	}
	if strings.ContainsAny(p.UserAgent+p.UserAgentSuffix, "\r\n") {
		return nil, errors.New("user_agent or user_agent_suffix contains a line break")
	}
	if p.UserAgent != "" && p.UserAgentSuffix != "" {
		return nil, errors.New("set user_agent or user_agent_suffix, not both")
	}
	if strings.TrimSpace(f.Rate) != "" {
		r, err := parseRate(f.Rate)
		if err != nil {
			return nil, err
		}
		p.Rate = r
	}
	for _, t := range f.ForbidTools {
		t = strings.TrimSpace(t)
		if t == "" || strings.ContainsAny(t, " \t/\\") {
			return nil, fmt.Errorf("forbid_tools entry %q must be a bare program name", t)
		}
		p.ForbidTools = append(p.ForbidTools, t)
	}
	return p, nil
}

// parseEntry reads a host, *.host, IP, CIDR or URL with a path pattern.
func parseEntry(raw string) (entry, error) {
	e := entry{raw: raw}
	s := strings.TrimSpace(raw)
	if s == "" {
		return e, errors.New("empty entry")
	}
	lower := strings.ToLower(s)
	for _, scheme := range []string{"https://", "http://", "wss://", "ws://"} {
		if strings.HasPrefix(lower, scheme) {
			s = s[len(scheme):]
			break
		}
	}
	if pfx, err := netip.ParsePrefix(s); err == nil {
		m := pfx.Masked()
		e.prefix = &m
		return e, nil
	}
	hostPart, pathPart := s, ""
	if i := strings.IndexByte(s, '/'); i >= 0 {
		hostPart, pathPart = s[:i], s[i:]
	}
	if addr, err := netip.ParseAddr(strings.Trim(hostPart, "[]")); err == nil {
		m := netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen())
		e.prefix = &m
	} else {
		h := hostPart
		if i := strings.LastIndexByte(h, ':'); i > 0 && !strings.Contains(h, "]") {
			h = h[:i] // a port names the service; scope is per host
		}
		kind := hostExact
		if rest, ok := strings.CutPrefix(h, "*."); ok {
			kind, h = hostSub, rest
		}
		if strings.ContainsAny(h, "*?[]") {
			return e, errors.New("only a leading \"*.\" wildcard is supported in a host")
		}
		name, err := canonHost(h)
		if err != nil {
			return e, err
		}
		e.host = &hostPattern{kind: kind, name: name}
	}
	if pathPart != "" && pathPart != "/" && pathPart != "/*" {
		re, err := globRegexp(pathPart)
		if err != nil {
			return e, err
		}
		e.path = re
	}
	return e, nil
}

func canonHost(h string) (string, error) {
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	if h == "" {
		return "", errors.New("empty host")
	}
	ascii, err := idna.Lookup.ToASCII(h)
	if err != nil {
		// Underscores and similar are valid in DNS but not under STD3; keep
		// the name as written when it is otherwise plain ASCII.
		for _, c := range h {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
				return "", fmt.Errorf("invalid host %q", h)
			}
		}
		return h, nil
	}
	return strings.TrimSuffix(ascii, "."), nil
}

// globRegexp turns a path pattern into a case-insensitive anchored regexp: "*"
// matches any run of characters, "/" included; a pattern ending in "/*" also
// matches the directory itself ("/api/*" matches "/api").
func globRegexp(pattern string) (*regexp.Regexp, error) {
	if !strings.HasPrefix(pattern, "/") {
		return nil, fmt.Errorf("path %q must start with /", pattern)
	}
	var b strings.Builder
	b.WriteString("(?i)^")
	body := pattern
	dirStar := strings.HasSuffix(body, "/*")
	if dirStar {
		body = strings.TrimSuffix(body, "/*")
	}
	for _, part := range strings.Split(body, "*") {
		b.WriteString(regexp.QuoteMeta(part))
		b.WriteString(".*")
	}
	re := strings.TrimSuffix(b.String(), ".*")
	if dirStar {
		re += "(/.*)?"
	}
	return regexp.Compile(re + "$")
}

var rateRE = regexp.MustCompile(`^\s*([0-9]+(?:\.[0-9]+)?)\s*/\s*(s|sec|second|m|min|minute|h|hour)\s*$`)

func parseRate(raw string) (Rate, error) {
	m := rateRE.FindStringSubmatch(strings.ToLower(raw))
	if m == nil {
		return Rate{}, fmt.Errorf("rate %q must look like 10/s, 45/min or 1000/h", raw)
	}
	n, _ := strconv.ParseFloat(m[1], 64)
	if n <= 0 {
		return Rate{}, fmt.Errorf("rate %q must be positive", raw)
	}
	per := 1.0
	switch m[2] {
	case "m", "min", "minute":
		per = 60
	case "h", "hour":
		per = 3600
	}
	return Rate{Count: n, Per: per}, nil
}

// --- network scope ---

// DenyRule is a network block rule in the sandbox egress policy's terms
// (sandbox.DenyRule); this package does not import sandbox.
type DenyRule struct{ Kind, Pattern string }

// IntersectScope narrows a task's egress scope to the profile. domains are the
// task's suffix entries (the sandbox form: "example.com" covers the apex and
// its subdomains); the result uses the sandbox markers "=host" (exactly that
// host) and "~host" (subdomains only). cidrs are intersected by containment.
func (p *Profile) IntersectScope(domains, cidrs []string) (outDomains, outCIDRs []string) {
	seen := map[string]bool{}
	add := func(s string, list *[]string) {
		if !seen[s] {
			seen[s] = true
			*list = append(*list, s)
		}
	}
	under := func(child, parent string) bool { return strings.HasSuffix(child, "."+parent) }
	for _, raw := range domains {
		d := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "*."), "."), ".")
		if d == "" {
			continue
		}
		for _, e := range p.in {
			if e.host == nil {
				continue
			}
			n := e.host.name
			switch e.host.kind {
			case hostExact:
				if n == d || under(n, d) {
					add("="+n, &outDomains)
				}
			case hostSub:
				switch {
				case under(d, n):
					add(d, &outDomains) // the task's suffix lies inside the wildcard
				case d == n || under(n, d):
					add("~"+n, &outDomains)
				}
			}
		}
	}
	for _, raw := range cidrs {
		t, err := parsePrefixOrAddr(raw)
		if err != nil {
			continue
		}
		for _, e := range p.in {
			if e.prefix == nil {
				continue
			}
			switch {
			case e.prefix.Bits() <= t.Bits() && e.prefix.Contains(t.Addr()):
				add(t.String(), &outCIDRs)
			case t.Bits() <= e.prefix.Bits() && t.Contains(e.prefix.Addr()):
				add(e.prefix.String(), &outCIDRs)
			}
		}
	}
	return outDomains, outCIDRs
}

func parsePrefixOrAddr(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// DenyRules are the out-of-scope entries without a path, as network block
// rules. Entries with a path are enforced per request (PathAllowed).
func (p *Profile) DenyRules() []DenyRule {
	var out []DenyRule
	for _, e := range p.out {
		if e.path != nil {
			continue
		}
		switch {
		case e.prefix != nil && e.prefix.IsSingleIP():
			out = append(out, DenyRule{"exact_ip", e.prefix.Addr().String()})
		case e.prefix != nil:
			out = append(out, DenyRule{"cidr", e.prefix.String()})
		case e.host.kind == hostExact:
			out = append(out, DenyRule{"exact_domain", e.host.name})
		default:
			out = append(out, DenyRule{"subdomain_of", e.host.name})
		}
	}
	return out
}

// --- HTTP rules ---

// InScopeHost reports whether host is covered by an in-scope entry and not by
// an out-of-scope host entry (one without a path).
func (p *Profile) InScopeHost(host string) bool {
	h := normHost(host)
	if h == "" {
		return false
	}
	for _, e := range p.out {
		if e.path == nil && e.matchHost(h) {
			return false
		}
	}
	for _, e := range p.in {
		if e.matchHost(h) {
			return true
		}
	}
	return false
}

// OutOfScopeHost reports whether an out-of-scope entry without a path names
// host. Such a host is never contacted, whoever asks.
func (p *Profile) OutOfScopeHost(host string) (bool, string) {
	h := normHost(host)
	for _, e := range p.out {
		if e.path == nil && e.matchHost(h) {
			return true, "out of scope: " + e.raw
		}
	}
	return false, ""
}

// PanelHostAllowed decides a host for a panel-side client, one whose traffic
// does not pass a task's egress policy (the browser, a person using the
// recording proxy). Allowed: hosts in scope, allow_hosts, and hosts of
// unrelated third parties (CDNs, fonts, analytics a page loads), which are
// not the programme's to rule. Refused: excluded hosts, IP addresses outside
// the scope's ranges, and every other host under one of the programme's own
// registrable domains, which the programme did not list and so did not put in
// scope ("all other subdomains are out of scope").
func (p *Profile) PanelHostAllowed(host string) (bool, string) {
	h := normHost(host)
	if out, why := p.OutOfScopeHost(h); out {
		return false, why
	}
	if p.InScopeHost(h) {
		return true, ""
	}
	for _, e := range p.allow {
		if e.matchHost(h) {
			return true, ""
		}
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false, "IP address outside the programme's scope: " + h
	}
	if d, err := publicsuffix.EffectiveTLDPlusOne(h); err == nil && p.domains[d] {
		return false, "unlisted host of the programme's domain " + d + ": " + h
	}
	return true, ""
}

// PathAllowed decides one request path on host. A path is refused when an
// out-of-scope entry with a path matches it, or when every in-scope entry for
// the host restricts paths and none matches. reason names the deciding entry.
func (p *Profile) PathAllowed(host, rawPath string) (ok bool, reason string) {
	h := normHost(host)
	cp := cleanPath(rawPath)
	for _, e := range p.out {
		if e.path != nil && e.matchHost(h) && e.path.MatchString(cp) {
			return false, "out of scope: " + e.raw
		}
	}
	restricted := false
	for _, e := range p.in {
		if !e.matchHost(h) {
			continue
		}
		if e.path == nil {
			return true, ""
		}
		restricted = true
		if e.path.MatchString(cp) {
			return true, ""
		}
	}
	if restricted {
		return false, "path not in scope for " + h
	}
	return true, ""
}

func normHost(host string) string {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") {
		if i := strings.IndexByte(h, ']'); i > 0 {
			return strings.ToLower(h[1:i])
		}
	}
	if i := strings.LastIndexByte(h, ':'); i > 0 && strings.Count(h, ":") == 1 {
		h = h[:i]
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if ascii, err := idna.Lookup.ToASCII(h); err == nil && ascii != "" {
		return ascii
	}
	return h
}

// cleanPath resolves dot segments and repeated slashes, so "/a/../blog/x" and
// "//blog/x" are judged as "/blog/x". It works on the decoded path.
func cleanPath(p string) string {
	if p == "" {
		return "/"
	}
	c := path.Clean("/" + p)
	if strings.HasSuffix(p, "/") && c != "/" {
		c += "/"
	}
	return c
}

// UserAgentFor returns the User-Agent a request carrying ua must be sent with.
func (p *Profile) UserAgentFor(ua string) string {
	switch {
	case p.UserAgent != "":
		return p.UserAgent
	case p.UserAgentSuffix != "":
		if strings.HasSuffix(ua, p.UserAgentSuffix) {
			return ua
		}
		if ua == "" {
			return strings.TrimSpace(p.UserAgentSuffix)
		}
		return ua + p.UserAgentSuffix
	}
	return ua
}

// --- the active profile ---

var (
	activeOnce sync.Once
	active     *Profile
	activeErr  error
)

// Active returns the stack's profile, read once from the file EnvProfile
// names; nil without one. A file that is set but cannot be read or parsed is
// an error, and callers stop rather than run without the rules.
func Active() (*Profile, error) {
	activeOnce.Do(func() {
		path := strings.TrimSpace(os.Getenv(EnvProfile))
		if path == "" {
			return
		}
		data, err := os.ReadFile(path)
		if err != nil {
			activeErr = fmt.Errorf("%s: %w", EnvProfile, err)
			return
		}
		p, err := Parse(data)
		if err != nil {
			activeErr = fmt.Errorf("%s %s: %w", EnvProfile, path, err)
			return
		}
		p.Path = path
		active = p
	})
	return active, activeErr
}

// MustActive is Active for callers that already checked the error at startup.
func MustActive() *Profile {
	p, err := Active()
	if err != nil {
		return nil
	}
	return p
}

// SetActiveForTest replaces the active profile.
func SetActiveForTest(p *Profile) func() {
	activeOnce.Do(func() {})
	old, oldErr := active, activeErr
	active, activeErr = p, nil
	return func() { active, activeErr = old, oldErr }
}
