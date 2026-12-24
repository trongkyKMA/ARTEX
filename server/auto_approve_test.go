package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/promptlang"
)

func TestSameApprovalTarget(t *testing.T) {
	f := func(cve, text string, anchors ...int64) db.CVEApprovalFact {
		return db.CVEApprovalFact{CVE: cve, Text: text, Anchors: anchors}
	}
	const a, b = "CVE-2021-41773", "CVE-2021-42013"
	for i, c := range []struct {
		x, y db.CVEApprovalFact
		want bool
	}{
		{f(a, "needs_approval on http://h1/: id"), f(a, "needs_approval on http://H1 (asset 3): whoami"), true},
		{f(a, "needs_approval on http://h1/: id"), f(a, "needs_approval on http://h2/: id"), false},
		{f(a, "needs_approval on http://h1/: id"), f(b, "needs_approval on http://h1/: id"), false},
		{f(a, "needs_approval on http://h1/: id", 7), f(a, "needs_approval on the web server", 7, 8), true},
	} {
		if got := sameApprovalTarget(c.x, c.y); got != c.want {
			t.Errorf("case %d: %v, want %v", i, got, c.want)
		}
	}
}

// TestAutoApprove: with the switch on nothing waits for a person, everything is on
// record as automatic, and what was forbidden stays forbidden; off, all of it waits again.
func TestAutoApprove(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{ctx: ctx, m: m, engine: NewEngine(m)}
	task, err := m.CreateTask("auto-approve test", "assess", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	oldRevive := reviveForApproval
	reviveForApproval = func(*Server, *Task) { t.Error("auto-approve must not revive a task") }
	defer func() {
		reviveForApproval = oldRevive
		_ = m.interceptor.SetAutoApprove(false)
		cancel()
		drain, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = s.waitTaskQuiescent(drain, task.ID)
		_, _ = m.pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, task.ID)
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	}()
	set := func(body string, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		s.setAutoApprove(w, httptest.NewRequest("PUT", "/", strings.NewReader(body)))
		if w.Code != want {
			t.Fatalf("set %s: %d %s", body, w.Code, w.Body)
		}
	}
	// call runs one Bash call; onHold answers it when it is held.
	call := func(intent *db.Node, cmd string, onHold func(id int64)) (held, blocked bool) {
		t.Helper()
		c := intercept.WithTaskContext(promptlang.With(ctx, promptlang.EN), task.ID, "worker-1 · #1", func(a db.Activity) {
			if a.Kind != "intercept_request" {
				return
			}
			held = true
			var d struct {
				ID int64 `json:"pending_id"`
			}
			_ = json.Unmarshal([]byte(a.Detail), &d)
			onHold(d.ID)
		})
		if intent != nil {
			if check := approvedStep(task.Store, intent); check != nil {
				c = intercept.WithApprovedStep(c, check)
			}
		}
		in, _ := json.Marshal(map[string]string{"command": cmd})
		blocked, _, _ = task.Guard.Hooks().PreToolUse(c, "Bash", in)
		return
	}
	deny := func(id int64) {
		if err := m.interceptor.Decide(id, false); err != nil {
			t.Error(err)
		}
	}
	fact := func(summary string) int64 {
		t.Helper()
		id, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": summary}, 0, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	item := func(id int64) CVEApprovalDTO {
		t.Helper()
		f, err := task.Store.CVEApprovalFact(id)
		if err != nil || f == nil {
			t.Fatalf("fact %d: %v", id, err)
		}
		cs, err := task.Store.ListConstraints()
		if err != nil {
			t.Fatal(err)
		}
		return cveApprovalDTO(*f, cs)
	}

	// Off is the default; a request without the field must not change anything.
	set(`{}`, 400)
	if held, blocked := call(nil, labRCE, deny); !held || !blocked {
		t.Fatalf("switch off: held=%v blocked=%v, want both", held, blocked)
	}
	rejected := fact("[CVE] CVE-2024-38475 needs_approval on http://webapp/: file write")
	if _, err := task.Store.AddConstraint("deny", approvalTag(rejected)+" no", "human"); err != nil {
		t.Fatal(err)
	}
	step := fact("[CVE] CVE-2021-41773 needs_approval on http://webapp/: POST /bin/sh with id")
	s.engine.autoApproveCVE(task)
	if item(step).Status != "pending" {
		t.Fatal("switch off: the step must wait for a person")
	}

	// A paused task keeps its steps waiting when the switch goes on.
	s.engine.paused.Store(task.ID, true)
	set(`{"enabled":true}`, 200)
	if item(step).Status != "pending" {
		t.Fatal("a paused task must not be fed")
	}
	s.engine.paused.Delete(task.ID)
	set(`{"enabled":false}`, 200)

	// Turning it on releases the call that is waiting and approves the waiting step.
	held, blocked := call(nil, labRCE, func(int64) { set(`{"enabled":true}`, 200) })
	if !held || blocked {
		t.Fatalf("switched on while waiting: held=%v blocked=%v, want held and run", held, blocked)
	}
	d := item(step)
	if d.Status != "approved" || !d.Auto || strings.Contains(d.Decision, "by a human") || strings.Contains(d.Decision, "人工批准") {
		t.Fatalf("step = %+v, want an automatic approval", d)
	}
	if active, err := task.Store.HasActiveHumanIntent(); err != nil || !active {
		t.Fatalf("the approved step must keep the task alive: %v %v", active, err)
	}

	// Once per CVE and asset, and never against a rejection.
	again := fact("[CVE] CVE-2021-41773 needs_approval on http://webapp/ : now cat /etc/passwd")
	reworded := fact("[CVE] CVE-2024-38475 needs_approval on http://webapp/: another path")
	otherHost := fact("[CVE] CVE-2021-41773 needs_approval on http://web2/: POST /bin/sh with id")
	s.engine.autoApproveCVE(task)
	s.engine.autoApproveCVE(task)
	for id, want := range map[int64]string{again: "pending", reworded: "pending", rejected: "rejected", otherHost: "approved"} {
		if got := item(id).Status; got != want {
			t.Errorf("fact %d (%s): %s, want %s", id, item(id).Text, got, want)
		}
	}
	var intents int
	var intentID int64
	if err := m.pg.QueryRow(`SELECT count(*), min(id) FROM exploration_nodes WHERE kind='intent' AND origin='auto' AND (payload->>'approval_fact_id')::bigint IN ($1,$2)`, step, otherHost).Scan(&intents, &intentID); err != nil || intents != 2 {
		t.Fatalf("intents = %d (%v), want one per approved step", intents, err)
	}
	intent, err := task.Store.GetNode(intentID)
	if err != nil {
		t.Fatal(err)
	}

	// On: both impact rules pass and are recorded; a deny rule still blocks.
	for _, cmd := range []string{labRCE, shell} {
		if held, blocked := call(nil, cmd, deny); held || blocked {
			t.Fatalf("switch on, %s: held=%v blocked=%v", cmd, held, blocked)
		}
	}
	if _, blocked := call(nil, "hydra -l admin -P pass.txt ssh://webapp", deny); !blocked {
		t.Fatal("a deny rule must still block")
	}
	rows, err := m.pg.ListTaskIntercepts(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	auto := 0
	for _, r := range rows {
		if r.Status == "allowed" && strings.HasPrefix(r.Reason, "Auto-approved") {
			auto++
		}
	}
	if auto != 2 {
		t.Fatalf("auto-approved records = %d, want 2", auto)
	}

	// Off again: also the commands of a step that was approved automatically wait.
	set(`{"enabled":false}`, 200)
	if held, blocked := call(intent, labRCE, deny); !held || !blocked {
		t.Fatalf("switched off: held=%v blocked=%v, want both", held, blocked)
	}
}
