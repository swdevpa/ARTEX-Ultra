package honeypot

import "testing"

func TestKnownProductAsks(t *testing.T) {
	a := Assess(Observation{URL: "https://target.example", Technologies: []string{"Nginx", " Cowrie "}})
	if !a.High() || a.RecommendedAction != ActionAsk || a.Signals[0].ID != "honeypot_product" {
		t.Fatalf("known product must ask: %+v", a)
	}
	if a := Assess(Observation{ServiceName: "opencanary"}); !a.High() {
		t.Fatalf("service name fingerprint must ask: %+v", a)
	}
}

func TestCorroboratedLuresAsk(t *testing.T) {
	a := Assess(Observation{
		URL:    "https://target.example/.git/config",
		Paths:  []string{"/backups/site.pkl"},
		Params: []Parameter{{Name: "state", Type: "hidden"}},
	})
	if !a.High() || len(a.Signals) != 3 {
		t.Fatalf("three corroborating lures must ask: %+v", a)
	}
}

func TestSingleFindingShapedArtifactOnlyRecords(t *testing.T) {
	// An exposed .env or .git on a real site is a finding, not proof of a trap:
	// on its own it is recorded and never stops the work.
	for _, u := range []string{"https://shop.example/.env", "https://shop.example/.git/config", "https://shop.example/backup.zip"} {
		a := Assess(Observation{URL: u})
		if a.High() || a.RecommendedAction != ActionAllow || len(a.Signals) != 1 {
			t.Fatalf("%s: a single artifact must only be recorded: %+v", u, a)
		}
	}
}

func TestHiddenStateAloneIsLow(t *testing.T) {
	a := Assess(Observation{URL: "https://target.example/login", Params: []Parameter{{Name: "state", Hidden: true}}})
	if a.RiskLevel != LevelLow || a.High() {
		t.Fatalf("hidden state alone must be low: %+v", a)
	}
}

func TestDocumentationIsNotAFingerprint(t *testing.T) {
	a := Assess(Observation{URL: "https://docs.example/cowrie/setup", Technologies: []string{"Nginx"}})
	if len(a.Signals) != 0 || a.RiskLevel != LevelInfo {
		t.Fatalf("a page about a honeypot is not one: %+v", a)
	}
}

func TestNewParameterIgnoresValuesAndBadTypes(t *testing.T) {
	p := NewParameter(map[string]any{"name": "state", "type": 7, "hidden": "yes", "value": "secret"})
	if p != (Parameter{Name: "state"}) {
		t.Fatalf("unexpected parameter: %+v", p)
	}
}
