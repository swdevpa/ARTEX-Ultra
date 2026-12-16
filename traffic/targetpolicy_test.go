package traffic

import (
	"errors"
	"net/http"
	"net/url"
	"sort"
	"sync"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestTargetPolicyStampsHeaderOnTargetHostsOnly(t *testing.T) {
	tr := &Traffic{}
	if err := tr.SetTargetPolicy(".pwn.example, www.example.com", []string{"X-Researcher-Username: alice"}, 0); err != nil {
		t.Fatal(err)
	}
	s := &sink{t: tr}

	target := &mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: mustURL(t, "https://app.pwn.example/api"),
		Header: http.Header{"X-Researcher-Username": {"spoofed"}}}}
	s.Request(target)
	if got := target.Request.Header.Values("X-Researcher-Username"); len(got) != 1 || got[0] != "alice" {
		t.Fatalf("target host header = %v, want exactly [alice]", got)
	}
	if target.Response != nil {
		t.Fatalf("target request was short-circuited: %+v", target.Response)
	}

	// The identifying header must not leak to a host outside the programme.
	other := &mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: mustURL(t, "https://search.example.org/?q=x")}}
	s.Request(other)
	if got := other.Request.Header.Get("X-Researcher-Username"); got != "" {
		t.Fatalf("header leaked to a non-target host: %q", got)
	}

	// A request with no header map at all must still be stamped, not panic.
	bare := &mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: mustURL(t, "https://www.example.com/")}}
	s.Request(bare)
	if got := bare.Request.Header.Get("X-Researcher-Username"); got != "alice" {
		t.Fatalf("nil-header request not stamped: %q", got)
	}
}

func TestTargetPolicyAppliesToEveryHostWhenNoHostsGiven(t *testing.T) {
	tr := &Traffic{}
	if err := tr.SetTargetPolicy("", []string{"X-Test: 1"}, 0); err != nil {
		t.Fatal(err)
	}
	f := &mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: mustURL(t, "https://anything.example/")}}
	(&sink{t: tr}).Request(f)
	if f.Request.Header.Get("X-Test") != "1" {
		t.Fatal("policy without a host list must cover every host")
	}
}

func TestTargetPolicyRejectsMalformedInput(t *testing.T) {
	tr := &Traffic{}
	for _, bad := range []string{"no-colon", ": value", "Name:", "Bad Name: v", "X-A: line\r\nX-Injected: 1"} {
		if err := tr.SetTargetPolicy("", []string{bad}, 0); err == nil {
			t.Fatalf("header %q was accepted", bad)
		}
	}
	if err := tr.SetTargetPolicy("", nil, -1); err == nil {
		t.Fatal("negative rate accepted")
	}
	if tr.target.Load() != nil {
		t.Fatal("a rejected policy must not be installed")
	}
}

func TestTargetPolicyFromEnv(t *testing.T) {
	t.Setenv(envTargetHosts, ".pwn.example")
	t.Setenv(envTargetHeaders, "X-A: 1||X-B: two words")
	t.Setenv(envTargetRPS, "10")
	tr := &Traffic{}
	if err := tr.applyTargetPolicyFromEnv(); err != nil {
		t.Fatal(err)
	}
	p := tr.target.Load()
	if p == nil || len(p.headers) != 2 || p.headers[1].value != "two words" || p.rps != 10 || p.limiter == nil {
		t.Fatalf("policy from env is wrong: %+v", p)
	}
	if !p.applies("app.pwn.example") || p.applies("example.org") {
		t.Fatal("host scope from env is wrong")
	}

	// A typo must stop startup instead of silently running without the limit.
	t.Setenv(envTargetRPS, "ten")
	if err := (&Traffic{}).applyTargetPolicyFromEnv(); err == nil {
		t.Fatal("non-numeric rate accepted")
	}
}

func TestPolicyHostIsNeverSwitchedToPassthrough(t *testing.T) {
	tr := &Traffic{}
	if err := tr.SetTargetPolicy(".pwn.example", []string{"X-Test: 1"}, 0); err != nil {
		t.Fatal(err)
	}
	h2err := errors.New("http2: stream error")

	tr.maybePassthrough(&mproxy.Flow{Request: &mproxy.Request{URL: mustURL(t, "https://app.pwn.example/")}}, h2err)
	if _, tunneled := tr.pass.Load("app.pwn.example"); tunneled {
		t.Fatal("a host under target policy was moved to an unfiltered tunnel")
	}

	// Hosts outside the policy keep the original fail-open behaviour.
	tr.maybePassthrough(&mproxy.Flow{Request: &mproxy.Request{URL: mustURL(t, "https://cdn.example.org/")}}, h2err)
	if _, tunneled := tr.pass.Load("cdn.example.org"); !tunneled {
		t.Fatal("non-policy host lost its passthrough fallback")
	}
}

// paceClock lets the limiter run thousands of simulated requests instantly:
// sleeping advances the clock instead of blocking.
type paceClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *paceClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *paceClock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func TestPaceLimiterNeverExceedsRateInAnySecond(t *testing.T) {
	for _, rps := range []float64{1, 3, 10} {
		clock := &paceClock{now: time.Unix(1_700_000_000, 0)}
		l := newPaceLimiter(rps)
		l.now = clock.Now
		var sent []time.Time
		l.sleep = func(d time.Duration, _ <-chan struct{}) bool { clock.advance(d); return true }

		// Bursts with irregular idle gaps: the worst case for a per-second rule.
		for burst := 0; burst < 20; burst++ {
			for i := 0; i < 37; i++ {
				if !l.wait(nil) {
					t.Fatal("wait reported shutdown")
				}
				sent = append(sent, clock.Now())
			}
			clock.advance(time.Duration(burst%4) * 350 * time.Millisecond)
		}

		sort.Slice(sent, func(i, j int) bool { return sent[i].Before(sent[j]) })
		limit := int(rps)
		for i := range sent {
			// Count requests in the half-open second starting at sent[i].
			n := 0
			for j := i; j < len(sent) && sent[j].Sub(sent[i]) < time.Second; j++ {
				n++
			}
			if n > limit {
				t.Fatalf("rps=%g: %d requests within one second starting at index %d", rps, n, i)
			}
		}
	}
}

func TestPaceLimiterSpacesRequestsEvenlyWithHeadroom(t *testing.T) {
	clock := &paceClock{now: time.Unix(1_700_000_000, 0)}
	l := newPaceLimiter(10)
	l.now = clock.Now
	var slept []time.Duration
	l.sleep = func(d time.Duration, _ <-chan struct{}) bool { slept = append(slept, d); clock.advance(d); return true }

	l.wait(nil) // the first request is never delayed
	if len(slept) != 0 {
		t.Fatalf("first request slept %v", slept)
	}
	for i := 0; i < 5; i++ {
		l.wait(nil)
	}
	for _, d := range slept {
		if d != 103*time.Millisecond {
			t.Fatalf("back-to-back requests must be 103ms apart at 10/s, got %v", slept)
		}
	}

	// After an idle period there is no debt and no saved-up burst either.
	clock.advance(5 * time.Second)
	slept = nil
	l.wait(nil)
	if len(slept) != 0 {
		t.Fatalf("request after idle slept %v", slept)
	}
	l.wait(nil)
	if len(slept) != 1 || slept[0] != 103*time.Millisecond {
		t.Fatalf("idle time must not be banked as burst capacity, got %v", slept)
	}
}

func TestPaceLimiterToleratesArrivalJitter(t *testing.T) {
	clock := &paceClock{now: time.Unix(1_700_000_000, 0)}
	l := newPaceLimiter(10)
	l.now = clock.Now
	l.sleep = func(d time.Duration, _ <-chan struct{}) bool { clock.advance(d); return true }
	var arrivals []time.Time
	for i := 0; i < 400; i++ {
		l.wait(nil)
		// Worst-case alternating delay of 0 / 90ms between send and arrival.
		arrivals = append(arrivals, clock.Now().Add(time.Duration(i%2)*90*time.Millisecond))
	}
	sort.Slice(arrivals, func(i, j int) bool { return arrivals[i].Before(arrivals[j]) })
	for i := range arrivals {
		n := 0
		for j := i; j < len(arrivals) && arrivals[j].Sub(arrivals[i]) < time.Second; j++ {
			n++
		}
		if n > 10 {
			t.Fatalf("%d arrivals within one second despite pacing", n)
		}
	}
}

func TestPaceLimiterStopsWaitingOnShutdown(t *testing.T) {
	l := newPaceLimiter(1)
	l.wait(nil) // the next request now has to wait a full interval
	stop := make(chan struct{})
	close(stop)
	if l.wait(stop) {
		t.Fatal("wait must report false when the proxy closes during the wait")
	}
}

func TestSinkAnswers503WhenClosedWhileRateLimited(t *testing.T) {
	tr := &Traffic{closed: make(chan struct{})}
	if err := tr.SetTargetPolicy("", nil, 1); err != nil {
		t.Fatal(err)
	}
	s := &sink{t: tr}
	s.Request(&mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: mustURL(t, "https://a.example/")}})
	close(tr.closed)
	f := &mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: mustURL(t, "https://a.example/")}}
	s.Request(f)
	if f.Response == nil || f.Response.StatusCode != 503 {
		t.Fatalf("want 503 on shutdown, got %+v", f.Response)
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

func TestTargetHostsExclusionWins(t *testing.T) {
	m := parseHostList([]string{".example.com, !dev.example.com, 10.0.0.0/8, !10.1.2.3"})
	for host, want := range map[string]bool{
		"example.com": true, "app.example.com": true, "dev.example.com": false,
		"DEV.example.com.": false, "app.example.com:8443": true, "10.9.9.9": true,
		"10.1.2.3": false, "evil.org": false,
	} {
		if got := m.Allowed(host); got != want {
			t.Errorf("Allowed(%q) = %v, want %v", host, got, want)
		}
	}
	if parseHostList([]string{"*, !blocked.example"}).Allowed("blocked.example") {
		t.Error("exclusion must win over *")
	}
}
