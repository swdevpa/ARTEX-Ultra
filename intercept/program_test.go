package intercept

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/program"
)

func TestMatchProgramTools(t *testing.T) {
	prof, err := program.Parse([]byte("name: t\nin_scope: [example.com]\nforbid_tools: [nuclei, sqlmap]\n"))
	if err != nil {
		t.Fatal(err)
	}
	defer program.SetActiveForTest(prof)()
	bash := func(cmd string) []byte { b, _ := json.Marshal(map[string]string{"command": cmd}); return b }
	var i *Interceptor
	for cmd, want := range map[string]string{
		"nuclei -u https://example.com":             "deny",
		"/opt/tools/nuclei -l hosts.txt":            "deny",
		"cd /tmp && sudo timeout 60 sqlmap -u x":    "deny",
		"bash -c 'echo hi; nuclei -u x'":            "deny",
		"curl -s https://example.com | grep nuclei": "",
		"echo sqlmap":          "",
		"httpx -u example.com": "",
		"T=nucl; ${T}ei -u x":  "ask",
	} {
		dec, hit := i.MatchProgramTools("Bash", bash(cmd))
		got := ""
		if hit {
			got = dec.Action
		}
		if got != want {
			t.Errorf("%q: got %q, want %q (%s)", cmd, got, want, dec.Message)
		}
	}
	if _, hit := i.MatchProgramTools("WebFetch", []byte(`{"url":"https://example.com"}`)); hit {
		t.Error("non-shell tool matched")
	}
}
