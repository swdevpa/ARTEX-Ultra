package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Planner quiet-mode (#79): an edge round is dropped only when BOTH hold — the
// open-goal fingerprint is unchanged since the last completed round AND active
// work exists (open or running intents). Every other combination plans.
func TestPlannerQuietSkipEdge(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}

	created, err := m.CreateTaskWithOptions("quiet-mode probe", "probe goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	tt, ok := m.Task(created.ID)
	if !ok {
		t.Fatal("task not found after creation")
	}
	store := tt.Store
	e := NewEngine(m)

	gid, err := store.AddGoal(map[string]any{"summary": "g1"}, "seed")
	if err != nil {
		t.Fatal(err)
	}
	iid, err := store.AddIntent(map[string]any{"summary": "i1"}, 0, nil, "seed")
	if err != nil {
		t.Fatal(err)
	}
	fp, err := store.OpenGoalFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if fp == "" {
		t.Fatal("fingerprint must not be empty with an open goal")
	}
	e.goalFP.Store(tt.ID, fp)
	if !e.quietSkipEdge(tt) {
		t.Fatal("unchanged goals + active intent must skip the edge round")
	}

	// a goal closes -> the fingerprint changes -> plan
	if err := store.SetNodeState(gid, "met"); err != nil {
		t.Fatal(err)
	}
	if e.quietSkipEdge(tt) {
		t.Fatal("a closed goal must allow planning")
	}

	// goal back open, intent drained -> no active work -> plan
	if err := store.SetNodeState(gid, "open"); err != nil {
		t.Fatal(err)
	}
	fp2, err := store.OpenGoalFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	e.goalFP.Store(tt.ID, fp2)
	if err := store.SetIntentState(iid, "done"); err != nil {
		t.Fatal(err)
	}
	if e.quietSkipEdge(tt) {
		t.Fatal("no active intent must allow planning")
	}
}

// The quiet-mode switch is editable mid-run (#86): PATCHing plan_quiet_mode
// updates both the stored row and the live Task the engine reads per round.
func TestPlannerQuietModeToggleMidRun(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}

	created, err := m.CreateTaskWithOptions("quiet-toggle probe", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	tt, ok := m.Task(created.ID)
	if !ok {
		t.Fatal("task not found")
	}
	if !tt.PlanQuietMode {
		t.Fatal("quiet mode must default on")
	}

	off := false
	updated, err := m.UpdateTaskMetadata(created.ID, db.TaskPatch{PlanQuietMode: &off})
	if err != nil || updated == nil {
		t.Fatalf("UpdateTaskMetadata: %v %v", updated, err)
	}
	live, ok := m.Task(created.ID)
	if !ok || live.PlanQuietMode {
		t.Fatal("mid-run toggle must turn the live flag off")
	}
	stored, err := m.pg.GetTask(mustTaskID(t, created.ID))
	if err != nil || stored == nil || stored.PlanQuietMode {
		t.Fatalf("stored row must reflect the toggle: %v %v", stored, err)
	}

	on := true
	if _, err := m.UpdateTaskMetadata(created.ID, db.TaskPatch{PlanQuietMode: &on}); err != nil {
		t.Fatal(err)
	}
	live, _ = m.Task(created.ID)
	if !live.PlanQuietMode {
		t.Fatal("toggle back on failed")
	}
}

// A goal added while a planning round runs lands in that round's stored
// fingerprint, so quietSkipEdge alone would drop the follow-up edge and its
// goal trigger. Operator triggers must survive the quiet drain; routine worker
// done/finding triggers may still be folded away.
func TestQuietDrainKeepsOperatorTriggers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		notify func(*Task)
		kind   string
	}{
		{"goal added", func(t *Task) { t.NotifyGoal([]string{"new direction"}) }, "goal"},
		{"goal deleted", func(t *Task) { t.NotifyGoalDeleted("old") }, "goal_deleted"},
		{"goal edited", func(t *Task) { t.NotifyGoalEdited("a", "b") }, "goal_edited"},
		{"goal waived", func(t *Task) { t.NotifyGoalWaived("g", "done by hand") }, "goal_waived"},
		{"hint", func(t *Task) { t.NotifyHint("human", []string{"try X"}) }, "hint"},
		{"intent cancelled", func(t *Task) { t.NotifyCancelled(7, "s", "r") }, "cancelled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task := &Task{ID: "902", notify: make(chan struct{}, 1)}
			task.NotifyDone(5)
			tc.notify(task)
			if task.drainTriggersIfQuietable() {
				t.Fatalf("%s trigger must block the quiet drain", tc.kind)
			}
			got := task.drainTriggers()
			if len(got) != 2 || got[1].Kind != tc.kind {
				t.Fatalf("triggers must be preserved intact, got %+v", got)
			}
		})
	}

	task := &Task{ID: "903", notify: make(chan struct{}, 1)}
	task.NotifyDone(1)
	task.NotifyFinding(2, "x")
	if !task.drainTriggersIfQuietable() {
		t.Fatal("done/finding triggers alone may be drained in quiet mode")
	}
	if got := task.drainTriggers(); len(got) != 0 {
		t.Fatalf("expected empty triggers after drain, got %+v", got)
	}
}
