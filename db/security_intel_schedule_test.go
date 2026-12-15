package db

import (
	"fmt"
	"testing"
	"time"
)

func TestSecuritySourceScheduleAndDueList(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	stamp := time.Now().UnixNano()
	src, err := d.CreateSecuritySource(SecuritySourceInput{
		Name: fmt.Sprintf("due-%d", stamp), SourceType: "http",
		SourceURI: "https://feeds.example.test/sigma.yml",
		License:   "MIT", TrustLevel: "community", Enabled: true,
		DefaultFormat: "auto", SyncIntervalSeconds: 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM sec_sources WHERE id=$1`, src.ID) })

	if src.SyncIntervalSeconds != 3600 || src.DefaultFormat != "auto" {
		t.Fatalf("source = %+v", src)
	}
	due, err := d.ListDueSecuritySources(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !containsSource(due, src.ID) {
		t.Fatalf("new source should be due: %+v", due)
	}

	// A completed run stamps last_synced_at; it must leave the due list until the
	// interval elapses.
	run, err := d.StartSourceSyncRunWithTrigger(src.ID, "test", "schedule")
	if err != nil {
		t.Fatal(err)
	}
	if run.Trigger != "schedule" {
		t.Fatalf("run trigger = %q", run.Trigger)
	}
	if err := d.FinishSourceSyncRun(run.ID, "succeeded", 1, 0, ""); err != nil {
		t.Fatal(err)
	}
	cursor := time.Now().UTC().Truncate(time.Second)
	if err := d.UpdateSecuritySourceCursor(src.ID, cursor); err != nil {
		t.Fatal(err)
	}
	due, err = d.ListDueSecuritySources(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if containsSource(due, src.ID) {
		t.Fatalf("just-synced source is still due: %+v", due)
	}
	updated, err := d.GetSecuritySource(src.ID)
	if err != nil || updated == nil || updated.LastSyncStatus != "succeeded" || updated.LastSyncedAt == nil ||
		updated.CursorAt == nil || !updated.CursorAt.Equal(cursor) {
		t.Fatalf("source after sync = %+v err=%v", updated, err)
	}

	// Disabling the source removes it even when the interval has elapsed.
	if _, err := d.SetSecuritySourceEnabled(src.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateSecuritySourceSchedule(src.ID, 60, "sigma"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE sec_sources SET last_synced_at=now()-interval '2 hours' WHERE id=$1`, src.ID); err != nil {
		t.Fatal(err)
	}
	due, err = d.ListDueSecuritySources(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if containsSource(due, src.ID) {
		t.Fatalf("disabled source is due: %+v", due)
	}
}

func containsSource(list []*SecuritySource, id int64) bool {
	for _, src := range list {
		if src.ID == id {
			return true
		}
	}
	return false
}
