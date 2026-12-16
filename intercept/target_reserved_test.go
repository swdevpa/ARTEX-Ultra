package intercept

import (
	"testing"

	"github.com/Autumn-27/artex/program"
)

// Under a programme profile a foreign origin under .example or .invalid is not
// asked for: it resolves nowhere and can never be in scope. Without a profile,
// and for any other name, the gate asks as before.
func TestReservedNamesSkippedUnderProgrammeProfile(t *testing.T) {
	cors := `curl -s -H 'X-Probe: https://evil.example' https://x.target.example/ ; ` +
		`python3 -c "o=['https://target.example.evil.example','https://y.invalid']"`
	// Without a profile the reserved names are asked for like any name.
	g := newGate(t)
	if v := g.check("Bash", bashCall(cors)); len(v.reqs) == 0 {
		t.Fatalf("no profile: requests=%+v, want the reserved names asked for", v.reqs)
	}

	prof, err := program.Parse([]byte("name: t\nin_scope: [target.example]\n"))
	if err != nil {
		t.Fatal(err)
	}
	defer program.SetActiveForTest(prof)()
	g = newGate(t)
	// Only reserved names: the call passes without a request.
	g.passes("reserved only", g.check("Bash", bashCall(
		`python3 -c "o=['https://target.example.evil.example','https://u@evil.example','https://y.invalid']"`)))
	// A real-looking foreign name is still asked for.
	req := g.requests("real name", g.check("Bash", bashCall(`curl -H 'X-Probe: https://evil-target.example.net' https://evil-target.example.net/`)))
	if req.Host != "evil-target.example.net" {
		t.Fatalf("request = %+v, want evil-target.example.net", req)
	}
}
