package db

import (
	"encoding/json"
	"regexp"
	"testing"
)

func TestCriticalPathDeletePattern(t *testing.T) {
	re := regexp.MustCompile(criticalPathDeletePattern)
	cases := []struct {
		cmd  string
		want bool
	}{
		{`rm -f /`, true},
		{`rm -f /etc/passwd`, true},
		{`rm /usr`, true},
		{`sudo rm -f /var/log/x; echo ok`, true},
		{`rm -f a.txt "/root"`, true},
		{`rm -f cj_anon2.txt; reqA x /shop/rest/V1/wishlist`, false},
		{"rm -f cj_anon2.txt\nreqA x '/shop/rest/V1/wishlist'", false},
		{`rm -f /workspace/i52/body.txt`, false},
		{`rm -f /tmp/x`, false},
		{`rm -f out.txt && curl https://target.example/`, false},
		{`rm -f /variants.json`, false},
	}
	for _, c := range cases {
		raw, _ := json.Marshal(map[string]string{"command": c.cmd})
		got := re.MatchString(c.cmd) || re.MatchString(string(raw))
		if got != c.want {
			t.Errorf("%q: got %v, want %v", c.cmd, got, c.want)
		}
	}
}
