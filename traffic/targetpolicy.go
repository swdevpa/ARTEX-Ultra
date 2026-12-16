package traffic

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/program"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// Target policy: rules of engagement that a programme imposes on every request
// sent to its assets, enforced at the proxy because it is the one place all
// captured worker traffic passes through.
//
//   - mandatory request headers (for example a researcher-identification header)
//   - a hard ceiling on requests per second
//
// Both apply only to the configured target hosts, so an identifying header is
// never sent to unrelated third parties such as search engines.
//
// Environment (read once in Open):
//
//	ARTEX_TARGET_HOSTS    hosts the policy applies to, same syntax as the host
//	                      allowlist (exact host, .suffix, CIDR, IP, or *).
//	                      Empty means every host.
//	ARTEX_TARGET_HEADERS  "Name: value" pairs separated by newlines or "||".
//	ARTEX_TARGET_RPS      maximum requests per second across all target hosts,
//	                      evenly paced with 10% headroom (see paceLimiter).
//	                      Empty or 0 means unlimited.
const (
	envTargetHosts   = "ARTEX_TARGET_HOSTS"
	envTargetHeaders = "ARTEX_TARGET_HEADERS"
	envTargetRPS     = "ARTEX_TARGET_RPS"
)

type targetHeader struct{ name, value string }

type targetPolicy struct {
	// prog, when set, is the programme profile this policy was built from: it
	// decides the target hosts and the paths, and supplies the User-Agent rule.
	prog    *program.Profile
	hosts   string
	matcher *hostMatcher // nil = every host
	headers []targetHeader
	rps     float64
	limiter *paceLimiter // nil = unlimited
}

// applies reports whether the policy covers host.
func (p *targetPolicy) applies(host string) bool {
	if p == nil {
		return false
	}
	if p.prog != nil {
		return p.prog.InScopeHost(host)
	}
	if p.matcher == nil {
		return true
	}
	return p.matcher.Allowed(host)
}

// SetTargetPolicy installs the target policy. hosts uses the egress allowlist
// syntax ("" = every host); headers are "Name: value" strings; rps <= 0 disables
// the rate limit. Passing no headers and no limit clears the policy.
func (t *Traffic) SetTargetPolicy(hosts string, headers []string, rps float64) error {
	parsed := make([]targetHeader, 0, len(headers))
	for _, raw := range headers {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		name, value, ok := strings.Cut(raw, ":")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || name == "" || value == "" {
			return fmt.Errorf("target header %q is not in \"Name: value\" form", raw)
		}
		if strings.ContainsAny(name, " \t\r\n") || strings.ContainsAny(value, "\r\n") {
			return fmt.Errorf("target header %q contains whitespace or a line break", name)
		}
		parsed = append(parsed, targetHeader{name: http.CanonicalHeaderKey(name), value: value})
	}
	if rps < 0 {
		return fmt.Errorf("target rate limit must not be negative")
	}
	if len(parsed) == 0 && rps == 0 {
		t.target.Store(nil)
		return nil
	}
	p := &targetPolicy{hosts: strings.TrimSpace(hosts), headers: parsed, rps: rps}
	if p.hosts != "" {
		p.matcher = parseHostList([]string{p.hosts})
	}
	if rps > 0 {
		p.limiter = newPaceLimiter(rps)
	}
	t.target.Store(p)
	return nil
}

// SetProgramProfile installs a programme profile as the target policy: its
// in-scope hosts are the target hosts, its headers, User-Agent rule and rate
// apply to them, and its path rules are checked on every request.
func (t *Traffic) SetProgramProfile(prof *program.Profile) {
	p := &targetPolicy{prog: prof, hosts: "programme " + prof.Name, rps: prof.Rate.PerSecond()}
	for _, h := range prof.Headers {
		p.headers = append(p.headers, targetHeader{name: h.Name, value: h.Value})
	}
	if p.rps > 0 {
		p.limiter = newPaceLimiter(p.rps)
	}
	t.target.Store(p)
}

// applyProgramProfile installs the stack's programme profile, if any. It and
// the ARTEX_TARGET_* variables are two ways to say the same thing: both set
// is refused rather than one silently winning.
func (t *Traffic) applyProgramProfile() error {
	prof, err := program.Active()
	if err != nil {
		return err
	}
	if prof == nil {
		return nil
	}
	if t.target.Load() != nil {
		return fmt.Errorf("both ARTEX_TARGET_* and a programme profile (%s) are set; use the profile only", program.EnvProfile)
	}
	t.SetProgramProfile(prof)
	names := make([]string, 0, len(prof.Headers))
	for _, h := range prof.Headers {
		names = append(names, h.Name)
	}
	slog.Info("[traffic] programme profile active", "name", prof.Name, "file", prof.Path, "headers", names,
		"user_agent", prof.UserAgent != "", "user_agent_suffix", prof.UserAgentSuffix != "", "max_rps", prof.Rate.PerSecond())
	return nil
}

// applyTargetPolicyFromEnv loads the policy from the environment. A malformed
// value is an error rather than a silent no-op: running without a rule the
// operator believes is active is the failure this feature exists to prevent.
func (t *Traffic) applyTargetPolicyFromEnv() error {
	rawHeaders := os.Getenv(envTargetHeaders)
	rawRPS := strings.TrimSpace(os.Getenv(envTargetRPS))
	hosts := os.Getenv(envTargetHosts)
	if strings.TrimSpace(rawHeaders) == "" && rawRPS == "" {
		return nil
	}
	var rps float64
	if rawRPS != "" {
		v, err := strconv.ParseFloat(rawRPS, 64)
		if err != nil {
			return fmt.Errorf("%s=%q is not a number", envTargetRPS, rawRPS)
		}
		rps = v
	}
	headers := strings.FieldsFunc(strings.ReplaceAll(rawHeaders, "||", "\n"), func(r rune) bool { return r == '\n' })
	if err := t.SetTargetPolicy(hosts, headers, rps); err != nil {
		return err
	}
	if p := t.target.Load(); p != nil {
		names := make([]string, 0, len(p.headers))
		for _, h := range p.headers {
			names = append(names, h.name)
		}
		scope := p.hosts
		if scope == "" {
			scope = "*"
		}
		slog.Info("[traffic] target policy active", "hosts", scope, "headers", names, "max_rps", p.rps)
	}
	return nil
}

// applyTargetPolicy runs the target policy for one proxied request. It reports
// false when the request was answered by the proxy itself (shutdown while it
// waited for rate budget) and must not be forwarded.
func (s *sink) applyTargetPolicy(f *mproxy.Flow) bool {
	host := f.Request.URL.Hostname()
	if host == "" {
		host = f.Request.URL.Host
	}
	if f.Request.Header == nil {
		f.Request.Header = http.Header{}
	}
	if p := s.t.target.Load(); p != nil && p.prog != nil {
		ok, reason := p.prog.PathAllowed(host, f.Request.URL.Path)
		if out, why := p.prog.OutOfScopeHost(host); out {
			// Panel-side clients (browser, http tools) reach the recording
			// proxy without a task egress proxy in front: a host the programme
			// excludes is refused here as well.
			ok, reason = false, why
		}
		if !ok {
			body, _ := json.Marshal(map[string]string{
				"error":  "ARTEX programme policy refused this request before it was sent; the target never saw it. Do not retry or work around it: it is out of the programme's scope.",
				"reason": reason,
			})
			f.Response = &mproxy.Response{
				StatusCode: http.StatusForbidden,
				Header:     http.Header{"Content-Type": {"application/json"}, "X-Artex-Policy": {"programme-scope"}},
				Body:       body,
			}
			slog.Warn("[traffic] programme policy refused an out-of-scope path", "host", host, "path", f.Request.URL.Path, "reason", reason)
			return false
		}
	}
	if s.t.enforceTargetPolicy(f.Request.Header, host) {
		return true
	}
	f.Response = &mproxy.Response{
		StatusCode: 503,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       []byte(`{"error":"ARTEX proxy is shutting down"}`),
	}
	return false
}

// enforceTargetPolicy stamps the mandatory headers on the request and blocks
// until the rate limit admits it. It reports false when the proxy is shutting
// down while the request was still waiting.
func (t *Traffic) enforceTargetPolicy(header http.Header, host string) bool {
	p := t.target.Load()
	if !p.applies(host) {
		return true
	}
	for _, h := range p.headers {
		header.Set(h.name, h.value)
	}
	if p.prog != nil {
		if ua := p.prog.UserAgentFor(header.Get("User-Agent")); ua != "" {
			header.Set("User-Agent", ua)
		}
	}
	if p.limiter == nil {
		return true
	}
	return p.limiter.wait(t.closed)
}

// paceLimiter spaces requests evenly instead of admitting them in bursts.
//
// A programme's "max N requests per second" is counted on the target's side,
// where arrival times differ from send times by connection setup and network
// jitter. A limiter that releases N requests at once and the next N exactly one
// second later is correct on paper, yet a few milliseconds of jitter put the
// tail of one batch and the head of the next inside the same second. Even
// spacing removes the batches, and paceHeadroom keeps the steady rate a little
// under the ceiling so that jitter of up to roughly one interval still cannot
// push an observed second over the limit.
type paceLimiter struct {
	mu       sync.Mutex
	interval time.Duration
	last     time.Time // send time reserved for the most recent request
	now      func() time.Time
	sleep    func(d time.Duration, stop <-chan struct{}) bool
}

// paceHeadroom stretches the spacing by 3%: a limit of 10/s is paced at one
// request every 103ms (about 9.7/s). Eleven requests need ten intervals, so
// no one-second window can hold more than ten even with up to 30ms of total
// jitter compressing those ten intervals.
const paceHeadroom = 1.03

func newPaceLimiter(rps float64) *paceLimiter {
	return &paceLimiter{
		interval: time.Duration(paceHeadroom / rps * float64(time.Second)),
		now:      time.Now,
		sleep:    sleepOrStop,
	}
}

// wait blocks until the request may be sent. The send time is reserved under
// the lock, so concurrent callers queue one interval apart instead of all
// waking at the same instant.
func (l *paceLimiter) wait(stop <-chan struct{}) bool {
	l.mu.Lock()
	now := l.now()
	at := now
	if !l.last.IsZero() {
		if earliest := l.last.Add(l.interval); earliest.After(at) {
			at = earliest
		}
	}
	l.last = at
	l.mu.Unlock()
	if d := at.Sub(now); d > 0 {
		return l.sleep(d, stop)
	}
	return true
}

func sleepOrStop(d time.Duration, stop <-chan struct{}) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-stop: // a nil channel never fires, which is what the zero value wants
		return false
	}
}
