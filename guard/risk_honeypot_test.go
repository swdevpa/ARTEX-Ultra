package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/security/policy"
	"github.com/Autumn-27/norma/hook"
)

func TestRecordedHoneypotEscalatesLaterTargetCall(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config: %v", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer d.Close()

	domain := "runtime.honeypot-guard.example"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE domain=$1`, domain) })
	id, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://" + domain})
	if err != nil {
		t.Fatal(err)
	}
	assessment := policy.AssessHoneypot(policy.HoneypotObservation{Technologies: []string{"Cowrie"}})
	if err := d.Assets().RecordAssetHoneypot(id, policy.NewHoneypotMetadata(assessment, time.Now().UTC().Format(time.RFC3339))); err != nil {
		t.Fatal(err)
	}

	ev := NewRiskEvaluator(d)
	input, _ := json.Marshal(map[string]string{"url": "https://" + domain + "/login"})
	a := ev.Assess(context.Background(), "WebFetch", input)
	if a == nil || a.Recommended != policy.ActionPause {
		t.Fatalf("recorded target assessment=%+v", a)
	}
	for _, signal := range a.Signals {
		if signal.ID == "honeypot_product" && strings.Contains(signal.Evidence, "Cowrie") {
			return
		}
	}
	t.Fatalf("honeypot evidence missing: %+v", a.Signals)
}

func TestHoneypotApprovalFailsClosedWithoutQueue(t *testing.T) {
	g := newGuard(nil)
	g.risk = stubAssessor(func(string, []byte) *policy.Assessment {
		a := policy.AssessHoneypot(policy.HoneypotObservation{Technologies: []string{"Cowrie"}})
		return &a
	})
	res := g.preToolUse(context.Background(), hook.Event{ToolName: "WebFetch", Input: json.RawMessage(`{"url":"https://target.example"}`)})
	if res.Decision != "block" || !strings.Contains(res.Message, "人工审批") {
		t.Fatalf("approval fallback=%+v", res)
	}
}
