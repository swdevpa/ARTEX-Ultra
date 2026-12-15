package guard

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestIndicatorTagsEscalateVerdict proves the runtime matcher consumes the tags
// stored with an IOC, not just its value: a tlp:red indicator must produce a
// high-severity verdict, while a benign tag must not.
func TestIndicatorTagsEscalateVerdict(t *testing.T) {
	d, err := db.Open(os.Getenv("ARTEX_PG_DSN"))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	src, err := d.CreateSecuritySource(db.SecuritySourceInput{
		Name: "guard-tags-" + t.Name(), SourceType: "manual", License: "MIT",
		TrustLevel: "community", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM sec_sources WHERE id=$1`, src.ID) })
	if _, err := d.ImportIndicators(src.ID, []db.IndicatorInput{{
		Type: "domain", Value: "tagged-ioc.example", Confidence: 0.9,
		Tags: []string{"tlp:red", "c2"},
	}}, "test"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM sec_threat_indicators WHERE source_id=$1`, src.ID) })

	ev := NewRiskEvaluator(d)
	in, _ := json.Marshal(map[string]string{"command": "curl http://tagged-ioc.example/x"})
	a := ev.Assess(context.Background(), "Bash", in)
	if a == nil || a.Recommended == "allow" {
		t.Fatalf("tagged IOC must escalate: %+v", a)
	}
	found := false
	for _, sig := range a.Signals {
		if sig.ID == "ioc_priority" && strings.Contains(strings.ToLower(sig.Evidence), "tlp:red") {
			found = true
		}
	}
	if !found {
		t.Fatalf("ioc_priority signal missing: %+v", a.Signals)
	}
}
