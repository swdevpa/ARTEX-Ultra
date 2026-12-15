package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/security/policy"
)

// RiskEvaluator turns a tool call into a §2.4 assessment and records it. It is
// the "Policy Decision" source that plugs into the existing guard hook chain.
type RiskEvaluator struct {
	db    *db.DB
	taint *policy.Taint

	mu           sync.RWMutex
	policy       db.RuntimePolicy
	loadedAt     time.Time
	rules        []compiledRule
	rulesAt      time.Time
	indicatorSet map[string][]string
	indicatorsAt time.Time
	honeypots    map[string]policy.HoneypotMetadata
	honeypotsAt  time.Time
}

const (
	policyCacheTTL    = 5 * time.Second
	indicatorCacheTTL = 30 * time.Second
)

func NewRiskEvaluator(d *db.DB) *RiskEvaluator { return &RiskEvaluator{db: d} }

// WithTaint shares the untrusted-content tracker with the evaluator, so a call
// that follows flagged content is escalated rather than treated as fresh.
func (r *RiskEvaluator) WithTaint(t *policy.Taint) *RiskEvaluator {
	r.taint = t
	return r
}

// toolRisk describes how a tool's argument surface is read.
type toolRisk struct {
	shell    bool
	write    bool
	readOnly bool
}

var toolRiskByType = map[string]toolRisk{
	"Bash":       {shell: true},
	"shell_open": {shell: true},
	"shell_send": {shell: true},
	"Write":      {write: true},
	"Edit":       {write: true},
	"MultiEdit":  {write: true},
	"WebFetch":   {readOnly: true},
	"web_search": {readOnly: true},
}

// Assess evaluates one call. A nil return means "no opinion" (the risk engine is
// disabled) and the caller keeps its existing behaviour.
func (r *RiskEvaluator) Assess(ctx context.Context, tool string, input []byte) *policy.Assessment {
	if r == nil || r.db == nil {
		return nil
	}
	pol := r.policySnapshot()
	if !pol.RiskEngineEnabled {
		return nil
	}

	cmd, targets := callSurface(tool, input)
	in := policy.Input{
		Tool:    tool,
		Command: cmd,
		Targets: targets,
	}
	if r.taint != nil {
		if taskID, _ := taskContext(ctx); taskID != "" {
			in.UntrustedOutput, _ = r.taint.Active(taskID)
		}
	}
	in.CredentialEnvNames = policy.SecretEnvNamesIn(os.Environ())

	tr, known := toolRiskByType[tool]
	if known && tr.readOnly && pol.ReadOnlyMode {
		// Read-only mode still allows reads; nothing to add.
	}
	if known && (tr.shell || tr.write) && pol.ReadOnlyMode {
		in.ToolDrift = "read-only mode forbids this tool"
	}

	// Indicator hits: a named IOC in the command raises the verdict.
	if len(targets) > 0 {
		if hit, tags := r.matchIndicators(targets); hit != "" {
			in.ToolDrift = strings.TrimSpace(in.ToolDrift + "; target matches active IOC " + hit)
			in.IndicatorTags = tags
		}
		if assessment, lookupErr := r.matchHoneypots(targets, pol.FailClosed); lookupErr != "" {
			in.AssessmentError = lookupErr
		} else {
			in.Honeypot = assessment
		}
	}
	// Active detection rules whose literal selection matches the command.
	if cmd != "" {
		if name := r.matchRules(cmd); name != "" {
			in.ToolDrift = strings.TrimSpace(in.ToolDrift + "; matches active rule " + name)
		}
	}

	a := policy.Assess(in)
	r.record(ctx, tool, input, &a)
	return &a
}

// matchHoneypots associates a call with previously recorded target evidence.
// Lookup errors are explicit: fail-closed requests approval instead of silently
// treating an unavailable reputation database as a clean target.
func (r *RiskEvaluator) matchHoneypots(targets []string, failClosed bool) (*policy.Assessment, string) {
	r.mu.RLock()
	set, fresh := r.honeypots, time.Since(r.honeypotsAt) < indicatorCacheTTL
	r.mu.RUnlock()
	if !fresh {
		var err error
		set, err = r.db.HoneypotAssessments()
		if err != nil {
			// A stale success cache must not outlive a failed refresh: otherwise a
			// database outage can keep presenting old evidence as a live decision.
			r.mu.Lock()
			r.honeypots, r.honeypotsAt = nil, time.Time{}
			r.mu.Unlock()
			log.Printf("[guard] honeypot assessment lookup failed: %v", err)
			if failClosed {
				return nil, "honeypot assessment lookup failed: " + err.Error()
			}
			return nil, ""
		}
		r.mu.Lock()
		r.honeypots, r.honeypotsAt = set, time.Now()
		r.mu.Unlock()
	}
	for _, target := range targets {
		if metadata, ok := set[strings.ToLower(strings.TrimSpace(target))]; ok {
			a := metadata.Assessment()
			return &a, ""
		}
	}
	return nil, ""
}

// FailClosed reports whether an assessment error should refuse the call.
func (r *RiskEvaluator) FailClosed() bool {
	if r == nil || r.db == nil {
		return true
	}
	return r.policySnapshot().FailClosed
}

func (r *RiskEvaluator) policySnapshot() db.RuntimePolicy {
	r.mu.RLock()
	pol, fresh := r.policy, time.Since(r.loadedAt) < policyCacheTTL
	r.mu.RUnlock()
	if fresh {
		return pol
	}
	pol = r.db.GetRuntimePolicy()
	r.mu.Lock()
	r.policy, r.loadedAt = pol, time.Now()
	r.mu.Unlock()
	return pol
}

func (r *RiskEvaluator) matchIndicators(targets []string) (string, []string) {
	r.mu.RLock()
	set, fresh := r.indicatorSet, time.Since(r.indicatorsAt) < indicatorCacheTTL
	r.mu.RUnlock()
	if !fresh {
		set = map[string][]string{}
		for _, kind := range []string{db.IndicatorDomain, db.IndicatorIPv4, db.IndicatorIPv6, db.IndicatorURL} {
			vals, err := r.db.ActiveIndicatorsWithTags(kind)
			if err != nil {
				// A broken indicator lookup must not silently downgrade risk:
				// leave the set empty and let FailClosed handle the rest.
				log.Printf("[guard] indicator lookup failed (%s): %v", kind, err)
				continue
			}
			for _, v := range vals {
				set[strings.ToLower(v.Value)] = v.Tags
			}
		}
		r.mu.Lock()
		r.indicatorSet, r.indicatorsAt = set, time.Now()
		r.mu.Unlock()
	}
	for _, t := range targets {
		if tags, ok := set[strings.ToLower(t)]; ok {
			return t, tags
		}
	}
	return "", nil
}

func (r *RiskEvaluator) matchRules(cmd string) string {
	r.mu.RLock()
	rules, fresh := r.rules, time.Since(r.rulesAt) < policyCacheTTL
	r.mu.RUnlock()
	if !fresh {
		rules = r.loadRules()
		r.mu.Lock()
		r.rules, r.rulesAt = rules, time.Now()
		r.mu.Unlock()
	}
	lower := strings.ToLower(cmd)
	for _, rule := range rules {
		if rule.re != nil && rule.re.MatchString(cmd) {
			return rule.Name
		}
		if rule.Pattern != "" && strings.Contains(lower, strings.ToLower(rule.Pattern)) {
			return rule.Name
		}
	}
	return ""
}

// compiledRule is a minimal runtime rule: a literal substring or a regex.
type compiledRule struct {
	Name    string
	Pattern string
	re      *regexp.Regexp
}

// loadRules converts active Sigma rules into runtime matchers. Only the
// `CommandLine|contains` selection form is understood; anything else is skipped
// rather than guessed at.
func (r *RiskEvaluator) loadRules() []compiledRule {
	rows, err := r.db.ActiveRulesForRuntime("sigma")
	if err != nil {
		log.Printf("[guard] active rule lookup failed: %v", err)
		return nil
	}
	out := make([]compiledRule, 0, len(rows))
	for _, row := range rows {
		for _, lit := range sigmaContainsLiterals(row.Content) {
			out = append(out, compiledRule{Name: row.Name, Pattern: lit})
		}
	}
	return out
}

// sigmaContainsLiterals extracts the string values under any `...|contains:`
// key from a Sigma document. It is a line-oriented scan on purpose: the parser
// already validated the document, and this only needs the literal needles.
func sigmaContainsLiterals(content string) []string {
	var out []string
	inContains := false
	baseIndent := -1
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if strings.Contains(trimmed, "|contains:") {
			inContains, baseIndent = true, indent
			if rest := strings.TrimSpace(strings.SplitN(trimmed, "|contains:", 2)[1]); rest != "" && rest != "[]" {
				out = append(out, strings.Trim(rest, `'"`))
			}
			continue
		}
		if inContains {
			if indent <= baseIndent || !strings.HasPrefix(trimmed, "-") {
				inContains = false
				continue
			}
			lit := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			lit = strings.Trim(lit, `'"`)
			if lit != "" {
				out = append(out, lit)
			}
		}
	}
	return out
}

// callSurface extracts the command text and the hosts/IPs a call names.
func callSurface(tool string, input []byte) (string, []string) {
	var m map[string]any
	if err := json.Unmarshal(input, &m); err != nil {
		return "", nil
	}
	var cmd string
	for _, key := range []string{"command", "text", "content", "new_string"} {
		if v, ok := m[key].(string); ok && v != "" {
			cmd = v
			break
		}
	}
	var targets []string
	if v, ok := m["url"].(string); ok && v != "" {
		targets = append(targets, v)
		if host := hostOf(v); host != "" {
			targets = append(targets, host)
		}
	}
	if cmd != "" {
		targets = append(targets, hostPattern.FindAllString(cmd, 8)...)
	}
	return cmd, dedupe(targets)
}

// hostPattern matches a dotted hostname with a plausible TLD, or a bare IPv4.
// Requiring two labels avoids mistaking a file path fragment for a host.
var hostPattern = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24}\b|\b\d{1,3}(?:\.\d{1,3}){3}\b`)

func hostOf(raw string) string {
	s := strings.TrimSpace(raw)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.Index(s, ":"); i >= 0 {
		s = s[:i]
	}
	return strings.ToLower(s)
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func (r *RiskEvaluator) record(ctx context.Context, tool string, input []byte, a *policy.Assessment) {
	signals, _ := json.Marshal(a.Signals)
	taskID, agentName := taskContext(ctx)
	sum := sha256.Sum256(input)
	if _, err := r.db.RecordPolicyDecision(db.PolicyDecision{
		TaskID:        taskID,
		AgentName:     agentName,
		ToolName:      tool,
		RiskLevel:     a.Level.String(),
		Confidence:    a.Confidence,
		Decision:      a.Recommended,
		Reason:        a.Reason,
		Signals:       signals,
		InputDigest:   hex.EncodeToString(sum[:]),
		PolicyVersion: a.PolicyVersion,
	}); err != nil {
		// Recording must never change the call's outcome, but it must be visible.
		log.Printf("[guard] failed to record policy decision for %s: %v", tool, err)
	}
}
