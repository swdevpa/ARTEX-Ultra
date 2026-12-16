package traffic

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/program"
)

func TestPaceServiceSharesTheProgrammeRate(t *testing.T) {
	prof, err := program.Parse([]byte("name: t\nin_scope: [\"*.example.com\"]\nout_scope: [\"admin.example.com\"]\nrate: \"600/min\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	tr := &Traffic{closed: make(chan struct{}), captureToken: "tok"}
	tr.SetProgramProfile(prof)
	clock := &paceClock{now: time.Unix(1_700_000_000, 0)}
	var slept int
	l := tr.target.Load().limiter
	l.now = clock.Now
	l.sleep = func(d time.Duration, _ <-chan struct{}) bool { slept++; clock.advance(d); return true }
	h := tr.paceHandler()
	get := func(host, token string) int {
		req := httptest.NewRequest(http.MethodGet, PacePath+"?host="+host, nil)
		if token != "" {
			req.Header.Set(PaceTokenHeader, token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := get("app.example.com", ""); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", code)
	}
	if code := get("admin.example.com", "tok"); code != http.StatusForbidden {
		t.Fatalf("excluded host: %d", code)
	}
	for i := 0; i < 3; i++ {
		if code := get("app.example.com", "tok"); code != http.StatusNoContent {
			t.Fatalf("in scope: %d", code)
		}
	}
	if slept != 2 {
		t.Fatalf("three in-scope slots slept %d times, want 2 (shared limiter)", slept)
	}
	if code := get("cdn.other.net", "tok"); code != http.StatusNoContent || slept != 2 {
		t.Fatalf("host outside the programme must not be paced: %d slept=%d", code, slept)
	}
}
