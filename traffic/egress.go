package traffic

import (
	"fmt"
	"net"
	"strings"
)

// Egress modes. "off" keeps the historical record-only behaviour; "enforce"
// refuses any host not on the allowlist before a connection is attempted.
const (
	EgressOff     = "off"
	EgressEnforce = "enforce"
)

// egressMatcher decides whether a host may be reached. Matching rules:
//
//   - any host
//     example.com  exact host
//     .example.com example.com and every subdomain
//     10.0.0.0/8   any address inside the CIDR
//     203.0.113.7  exact IP
//
// Any of these forms prefixed with "!" is an exclusion: it refuses the host
// even when a broader entry (a suffix, a CIDR or "*") allows it. Exclusions
// always win, so a programme's out-of-scope subdomains can be carved out of an
// in-scope wildcard, for example ".example.com, !dev.example.com".
type egressMatcher struct {
	allowAll bool
	allow    hostSet
	deny     hostSet
}

// hostSet is one side (allow or deny) of an egressMatcher.
type hostSet struct {
	exact    map[string]bool
	suffixes []string
	nets     []*net.IPNet
}

func (s *hostSet) add(item string) {
	switch {
	case strings.Contains(item, "/"):
		if _, n, err := net.ParseCIDR(item); err == nil {
			s.nets = append(s.nets, n)
		}
	case strings.HasPrefix(item, "."):
		s.suffixes = append(s.suffixes, strings.ToLower(item))
	default:
		if s.exact == nil {
			s.exact = map[string]bool{}
		}
		s.exact[strings.TrimSuffix(strings.ToLower(item), ".")] = true
	}
}

// contains matches an already normalised host (lower case, no port, no
// trailing dot); ip is its parsed form when the host is a literal address.
func (s *hostSet) contains(h string, ip net.IP) bool {
	if ip != nil {
		if s.exact[ip.String()] {
			return true
		}
		for _, n := range s.nets {
			if n.Contains(ip) {
				return true
			}
		}
	}
	if s.exact[h] {
		return true
	}
	for _, suf := range s.suffixes {
		// ".example.com" matches "a.example.com" and "example.com" itself.
		if h == strings.TrimPrefix(suf, ".") || strings.HasSuffix(h, suf) {
			return true
		}
	}
	return false
}

func parseEgressAllow(list []string) *egressMatcher {
	m := &egressMatcher{}
	for _, raw := range list {
		for _, item := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == ';' }) {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if rest, ok := strings.CutPrefix(item, "!"); ok {
				if rest = strings.TrimSpace(rest); rest != "" && rest != "*" {
					m.deny.add(rest)
				}
				continue
			}
			if item == "*" {
				m.allowAll = true
				continue
			}
			m.allow.add(item)
		}
	}
	return m
}

// Allowed reports whether the host may be reached. A bare host from the request
// may include a port; it is stripped before matching. Exclusions are checked
// first and win over every allow entry, "*" included.
func (m *egressMatcher) Allowed(host string) bool {
	if m == nil {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	ip := net.ParseIP(strings.Trim(h, "[]"))
	if ip == nil {
		// Strip a port, but not an IPv6 literal's colons.
		if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h, "]") && strings.Count(h, ":") == 1 {
			h = h[:i]
			ip = net.ParseIP(h)
		}
	}
	h = strings.TrimSuffix(h, ".")
	if m.deny.contains(h, ip) {
		return false
	}
	if m.allowAll {
		return true
	}
	return m.allow.contains(h, ip)
}

// egressBlockBody is deliberately explicit that the block comes from the platform,
// not the target. A pentest agent that reads a bare 403 assumes a WAF and starts
// evasion attempts; this message tells it the operation is out of scope instead.
func egressBlockBody(host string) string {
	return fmt.Sprintf(`{"error":"egress blocked by ARTEX platform policy","host":%q,`+
		`"message":"【ARTEX 平台管控·非目标防御】该目标不在授权出站白名单内，连接未建立。`+
		`请在运行策略中登记该主机后再试，不要尝试绕过。"}`, host)
}
