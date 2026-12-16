package intercept

import (
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/Autumn-27/artex/honeypot"
)

// honeypotCacheTTL bounds how stale the set of flagged hosts may be. An asset
// flagged by a worker reaches the other workers within this time.
const honeypotCacheTTL = 15 * time.Second

// honeypotHosts is the cached set of hosts whose asset carries a high honeypot
// assessment (assets.extra.honeypot, written on insert_assets).
type honeypotHosts struct {
	mu    sync.Mutex
	set   map[string]honeypot.Assessment
	at    time.Time
	load  func() (map[string]honeypot.Assessment, error)
	clock func() time.Time
}

func (h *honeypotHosts) get() map[string]honeypot.Assessment {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.clock()
	if h.set != nil && now.Sub(h.at) < honeypotCacheTTL {
		return h.set
	}
	set, err := h.load()
	if err != nil {
		// Fail open, visibly: the honeypot check adds a human review to calls
		// that would otherwise run; a lookup outage must not stop every call.
		// A stale set does not outlive a failed refresh.
		slog.Warn("[intercept] honeypot assessment lookup failed", "err", err)
		h.set, h.at = nil, time.Time{}
		return nil
	}
	h.set, h.at = set, now
	return set
}

// MatchHoneypot returns an ask when the call names a target whose asset was
// assessed as a likely honeypot (risk level high). Only a person answers it:
// Turbo and the model judge never approve a call against a suspected trap.
func (i *Interceptor) MatchHoneypot(toolName string, input []byte) (Decision, bool) {
	if i == nil || i.honeypots == nil {
		return Decision{}, false
	}
	targets := ExtractTargets(toolName, input)
	if inner, innerInput, ok := UnwrapExtraTool(toolName, input); ok {
		targets = append(targets, ExtractTargets(inner, innerInput)...)
	}
	if len(targets) == 0 {
		return Decision{}, false
	}
	set := i.honeypots.get()
	if len(set) == 0 {
		return Decision{}, false
	}
	for _, t := range targets {
		a, ok := set[t.Host]
		if !ok {
			continue
		}
		return Decision{
			Action:    "ask",
			RuleName:  "[built-in] honeypot target",
			HumanOnly: true,
			Message: fmt.Sprintf("Target %s was assessed as a likely honeypot (confidence %.2f: %s). "+
				"A person must approve further calls against it.", t.Host, a.Confidence, a.Reason),
		}, true
	}
	return Decision{}, false
}
