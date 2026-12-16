// Package honeypot assesses whether a recorded target looks like deception
// infrastructure (a honeypot or a canary) rather than a real asset.
//
// The assessment works on structured observations that recon already records
// on an asset (technology fingerprints, service name, URL, parameter shapes),
// never on page prose: documentation about a honeypot is not a fingerprint that
// the page itself is one. It performs no I/O.
//
// Levels: a known honeypot product, or several corroborating lures, reach
// "high" and make the guard ask a person before further tool calls touch that
// target. "low" and "medium" are only recorded on the asset.
//
// Ported from the ARTEX Ultra fork (security/policy/honeypot.go), with a
// self-contained scoring model in place of Ultra's policy engine.
package honeypot

import (
	"regexp"
	"sort"
	"strings"
)

// Levels, ordered.
const (
	LevelInfo   = "info"
	LevelLow    = "low"
	LevelMedium = "medium"
	LevelHigh   = "high"
)

// Recommended actions.
const (
	ActionAllow = "allow" // nothing suspicious, or only recorded
	ActionAsk   = "ask"   // a person decides before the target is touched again
)

// Signal is one explainable piece of evidence.
type Signal struct {
	ID       string  `json:"id"`
	Title    string  `json:"title"`
	Level    string  `json:"level"`
	Weight   float64 `json:"weight"`
	Evidence string  `json:"evidence"`
}

// Observation contains structured target observations, not page prose.
type Observation struct {
	URL          string      `json:"url,omitempty"`
	Technologies []string    `json:"technologies,omitempty"`
	ServiceName  string      `json:"service_name,omitempty"`
	Paths        []string    `json:"paths,omitempty"`
	Params       []Parameter `json:"params,omitempty"`
}

// Parameter omits values: the shape is sufficient for a signal and no
// potentially sensitive field contents are copied into an assessment.
type Parameter struct {
	Name     string `json:"name"`
	Location string `json:"location,omitempty"`
	Type     string `json:"type,omitempty"`
	Hidden   bool   `json:"hidden,omitempty"`
}

// NewParameter converts the optional parameter metadata accepted by the asset
// tools. Values are ignored; an absent or mistyped optional field means none.
func NewParameter(param map[string]any) Parameter {
	name, _ := param["name"].(string)
	location, _ := param["location"].(string)
	typ, _ := param["type"].(string)
	hidden, _ := param["hidden"].(bool)
	return Parameter{Name: name, Location: location, Type: typ, Hidden: hidden}
}

// Assessment is the result stored on an asset (assets.extra.honeypot).
type Assessment struct {
	RiskLevel         string   `json:"risk_level"`
	Confidence        float64  `json:"confidence"`
	Signals           []Signal `json:"signals"`
	RecommendedAction string   `json:"recommended_action"`
	Reason            string   `json:"reason"`
	PolicyVersion     string   `json:"policy_version"`
	ObservedAt        string   `json:"observed_at,omitempty"`
}

// PolicyVersion is stamped on every assessment. Bump it when the rules change.
const PolicyVersion = "honeypot-1"

// High reports whether the assessment requires human approval.
func (a Assessment) High() bool { return a.RiskLevel == LevelHigh }

var products = map[string]string{
	"artexpot": "ArtexPot", "beelzebub": "Beelzebub", "conpot": "Conpot",
	"cowrie": "Cowrie", "dionaea": "Dionaea", "glastopf": "Glastopf",
	"honeytrap": "Honeytrap", "kippo": "Kippo", "opencanary": "OpenCanary",
	"t-pot": "T-Pot", "tpot": "T-Pot", "canarytokens": "Canarytokens",
	"thinkst canary": "Thinkst Canary", "honeyd": "honeyd", "snare": "SNARE",
	"tanner": "TANNER", "heralding": "Heralding", "mailoney": "Mailoney",
	"elasticpot": "ElasticPot", "redishoneypot": "RedisHoneyPot", "galah": "Galah",
}

var (
	sourceControlPathRe      = regexp.MustCompile(`(?i)(?:^|/)(?:\.git/(?:config|head|index)|\.svn/entries|\.hg/store)(?:$|[?#])`)
	backupArtifactPathRe     = regexp.MustCompile(`(?i)(?:^|/)(?:backup|backups|site|www|web|source|src|database|db)[^/]*\.(?:zip|tar|tgz|gz|bak|sql|dump|pkl|pickle)(?:$|[?#])`)
	credentialArtifactPathRe = regexp.MustCompile(`(?i)(?:^|/)(?:\.env|id_rsa|id_ed25519|credentials(?:\.json)?|secrets?\.(?:ya?ml|json))(?:$|[?#])`)
	privatePackagePathRe     = regexp.MustCompile(`(?i)(?:^|/)(?:private|internal|vendor)/(?:sdk|packages?|libs?)(?:/|$)`)
)

var hiddenStateNames = map[string]bool{
	"state": true, "form_state": true, "session": true, "session_state": true,
	"encoded_state": true, "viewstate": true, "__viewstate": true, "payload": true, "__data": true,
}

// Assess scores one observation. Product fingerprints are strong enough on
// their own to ask for approval; artifact paths and hidden fields need
// corroboration first. A hidden field alone never asks.
func Assess(in Observation) Assessment {
	var signals []Signal
	add := func(s Signal) {
		for _, have := range signals {
			if have.ID == s.ID {
				return
			}
		}
		signals = append(signals, s)
	}

	for _, product := range append(append([]string{}, in.Technologies...), in.ServiceName) {
		if label, ok := products[strings.ToLower(strings.TrimSpace(product))]; ok {
			add(Signal{"honeypot_product", "target declares known deception software", LevelHigh, 0.8,
				"technology fingerprint: " + label})
			break
		}
	}

	for _, path := range append(append([]string{}, in.Paths...), in.URL) {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		switch {
		case sourceControlPathRe.MatchString(path):
			add(Signal{"honeypot_source_lure", "target exposes source-control artifacts", LevelMedium, 0.5,
				"source-control path: " + evidence(path)})
		case backupArtifactPathRe.MatchString(path):
			add(Signal{"honeypot_backup_lure", "target exposes a backup-shaped artifact", LevelMedium, 0.4,
				"backup path: " + evidence(path)})
		case credentialArtifactPathRe.MatchString(path):
			add(Signal{"honeypot_credential_lure", "target exposes credential-shaped artifacts", LevelMedium, 0.55,
				"credential path: " + evidence(path)})
		case privatePackagePathRe.MatchString(path):
			add(Signal{"honeypot_package_lure", "target offers a private package or helper", LevelLow, 0.3,
				"package path: " + evidence(path)})
		}
	}

	for _, p := range in.Params {
		hidden := p.Hidden || strings.EqualFold(strings.TrimSpace(p.Type), "hidden") ||
			strings.EqualFold(strings.TrimSpace(p.Location), "hidden")
		name := strings.ToLower(strings.TrimSpace(p.Name))
		if hidden && hiddenStateNames[name] {
			add(Signal{"honeypot_hidden_state", "hidden field invites opaque state handling", LevelLow, 0.3,
				"hidden parameter name: " + name})
		}
	}

	return score(signals)
}

// score combines the signals: confidence is 1 - Π(1 - weight). A high signal
// asks on its own; otherwise lures ask only when at least two distinct ones
// corroborate each other with a combined confidence of 0.7 or more.
func score(signals []Signal) Assessment {
	a := Assessment{RiskLevel: LevelInfo, RecommendedAction: ActionAllow, PolicyVersion: PolicyVersion, Signals: signals}
	if len(signals) == 0 {
		a.Signals = nil
		return a
	}
	miss := 1.0
	top := LevelInfo
	for _, s := range signals {
		miss *= 1 - s.Weight
		if rank(s.Level) > rank(top) {
			top = s.Level
		}
	}
	a.Confidence = round2(1 - miss)
	a.RiskLevel = top
	if top != LevelHigh && len(signals) >= 2 && a.Confidence >= 0.7 {
		a.RiskLevel = LevelHigh
	}
	if a.RiskLevel == LevelHigh {
		a.RecommendedAction = ActionAsk
	}
	titles := make([]string, 0, len(signals))
	for _, s := range signals {
		titles = append(titles, s.Title)
	}
	sort.Strings(titles)
	a.Reason = "possible honeypot: " + strings.Join(titles, "; ")
	return a
}

func rank(level string) int {
	switch level {
	case LevelHigh:
		return 3
	case LevelMedium:
		return 2
	case LevelLow:
		return 1
	}
	return 0
}

func round2(f float64) float64 { return float64(int(f*100+0.5)) / 100 }

func evidence(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 160 {
		return value[:160] + "…"
	}
	return value
}
