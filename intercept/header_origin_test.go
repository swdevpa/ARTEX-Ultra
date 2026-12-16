package intercept

import "testing"

func targetHosts(ts []Target) map[string]bool {
	out := map[string]bool{}
	for _, t := range ts {
		out[t.Host] = true
	}
	return out
}

// A CORS or referer probe writes a foreign origin into a header on purpose;
// that value is not where the request goes.
func TestExtractTargetsIgnoresOriginRefererValues(t *testing.T) {
	cases := []struct {
		cmd      string
		want     []string
		mustSkip []string
	}{
		{`curl -H 'Origin: https://evil.example' https://target.example/x`, []string{"target.example"}, []string{"evil.example"}},
		{`curl -X OPTIONS -H "origin:https://evil.example" "https://target.example/x"`, []string{"target.example"}, []string{"evil.example"}},
		{`curl -H 'Referer: http://evil.example/a' https://target.example/`, []string{"target.example"}, []string{"evil.example"}},
		{`python3 -c "requests.get('https://target.example/', headers={'Origin': 'https://evil.example'})"`, []string{"target.example"}, []string{"evil.example"}},
		// The request URL itself is always read, whatever the headers say.
		{`curl -H 'Origin: https://target.example' https://evil.example/`, []string{"evil.example"}, nil},
		// Only the header named Origin, not one that ends in -origin.
		{`echo 'x-origin: https://other.example'`, []string{"other.example"}, nil},
	}
	for _, c := range cases {
		got := targetHosts(ExtractTargets("Bash", bashInput(c.cmd)))
		for _, h := range c.want {
			if !got[h] {
				t.Errorf("%q: want target %s, got %v", c.cmd, h, got)
			}
		}
		for _, h := range c.mustSkip {
			if got[h] {
				t.Errorf("%q: %s read as a target, got %v", c.cmd, h, got)
			}
		}
	}
}

// The test command "[" is a literal program word, not a glob that may expand
// to a forbidden program; a real bracket expression still is.
func TestArgvTestBracketIsLiteral(t *testing.T) {
	cases := []struct {
		cmd  string
		want argvMatch
	}{
		{`[ -e "$f" ] && echo x`, argvNoMatch},
		{`for f in a b; do [ -f "$f" ] && head "$f"; done`, argvNoMatch},
		{`[ -e x ]`, argvNoMatch},
		{`/usr/bin/[n]uclei -u x`, argvPossible},
		{`nucle[i] -u x`, argvPossible},
		{`nuclei -u x`, argvMatched},
	}
	for _, c := range cases {
		f, _, ok := parseBashCommand(bashInput(c.cmd))
		if !ok {
			t.Fatalf("parse %q", c.cmd)
		}
		if got := argvCompoundMatchFile([]string{"nuclei"}, f); got != c.want {
			t.Errorf("%q: got %v, want %v", c.cmd, got, c.want)
		}
	}
}
