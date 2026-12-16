package intercept

import (
	"errors"
	"testing"
	"time"

	"github.com/Autumn-27/artex/honeypot"
)

func honeypotInterceptor(load func() (map[string]honeypot.Assessment, error), clock func() time.Time) *Interceptor {
	return &Interceptor{honeypots: &honeypotHosts{load: load, clock: clock}}
}

func TestMatchHoneypotAsksHumanForFlaggedTarget(t *testing.T) {
	flagged := honeypot.Assess(honeypot.Observation{Technologies: []string{"Cowrie"}})
	i := honeypotInterceptor(func() (map[string]honeypot.Assessment, error) {
		return map[string]honeypot.Assessment{"trap.example.com": flagged, "203.0.113.7": flagged}, nil
	}, time.Now)

	for name, input := range map[string]string{
		"WebFetch":                 `{"url":"https://TRAP.example.com/login"}`,
		"Bash ip":                  `{"command":"curl -s http://203.0.113.7:8080/"}`,
		"ExecuteExtraTool wrapped": `{"tool_name":"WebFetch","params":{"url":"https://trap.example.com/"}}`,
	} {
		tool := "WebFetch"
		switch name {
		case "Bash ip":
			tool = "Bash"
		case "ExecuteExtraTool wrapped":
			tool = "ExecuteExtraTool"
		}
		dec, ok := i.MatchHoneypot(tool, []byte(input))
		if !ok || dec.Action != "ask" || !dec.HumanOnly {
			t.Errorf("%s: want a human-only ask, got ok=%v %+v", name, ok, dec)
		}
	}

	if _, ok := i.MatchHoneypot("WebFetch", []byte(`{"url":"https://shop.example.com/"}`)); ok {
		t.Error("an unflagged target must not ask")
	}
}

func TestMatchHoneypotFailsOpenAndRetries(t *testing.T) {
	calls := 0
	now := time.Unix(1_700_000_000, 0)
	i := honeypotInterceptor(func() (map[string]honeypot.Assessment, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("db down")
		}
		return map[string]honeypot.Assessment{"trap.example.com": {RiskLevel: honeypot.LevelHigh}}, nil
	}, func() time.Time { return now })

	if _, ok := i.MatchHoneypot("WebFetch", []byte(`{"url":"https://trap.example.com/"}`)); ok {
		t.Fatal("a failed lookup must not ask")
	}
	// The failure is not cached: the next call loads again.
	if _, ok := i.MatchHoneypot("WebFetch", []byte(`{"url":"https://trap.example.com/"}`)); !ok {
		t.Fatal("lookup was not retried after a failure")
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
	// A fresh set is cached for honeypotCacheTTL.
	i.MatchHoneypot("WebFetch", []byte(`{"url":"https://trap.example.com/"}`))
	if calls != 2 {
		t.Fatalf("fresh set was not cached, calls = %d", calls)
	}
}

func TestMatchHoneypotNilSafe(t *testing.T) {
	var i *Interceptor
	if _, ok := i.MatchHoneypot("WebFetch", []byte(`{"url":"https://x.example/"}`)); ok {
		t.Fatal("nil interceptor must not ask")
	}
}
