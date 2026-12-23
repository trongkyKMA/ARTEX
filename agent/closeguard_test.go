package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

type closeFixture struct {
	t     *testing.T
	d     *db.DB
	task  int64
	ts    *db.ExplorationStore
	tools *ToolSet
	goal  int64
	fact  int64
}

func newCloseFixture(t *testing.T, opts db.TaskCreateOptions) *closeFixture {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTaskWithOptions("close guard", "detect all findings", opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	f := &closeFixture{t: t, d: d, task: task.ID, ts: d.Exploration(task.ExplorationID)}
	f.tools = NewToolSet(f.ts, "planner")
	f.tools.SetLang(LangEN)
	f.tools.SetTaskID(task.ID)
	f.goal = f.node(db.KindGoal, "open", "detect all findings")
	f.fact = f.node(db.KindFact, "confirmed", "own evidence")
	return f
}

func (f *closeFixture) node(kind, state, text string) int64 {
	f.t.Helper()
	id, err := f.ts.AddNode(kind, map[string]any{"summary": text, "text": text}, 0, state, "planner", nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *closeFixture) intent(state, summary string) int64 {
	f.t.Helper()
	id, err := f.ts.AddIntent(map[string]any{"summary": summary}, 1, nil, "planner")
	if err != nil {
		f.t.Fatal(err)
	}
	f.setState(id, state)
	return id
}

func (f *closeFixture) setState(id int64, state string) {
	f.t.Helper()
	if err := f.ts.SetIntentState(id, state); err != nil {
		f.t.Fatal(err)
	}
}

func (f *closeFixture) call(tool actool.CoreTool, format string, args ...any) (string, bool) {
	f.t.Helper()
	res, err := tool.Call(WithLang(context.Background(), LangEN), json.RawMessage(fmt.Sprintf(format, args...)), nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return res.Flatten(), !res.IsError
}

func (f *closeFixture) prove(unfinished string) (string, bool) {
	f.t.Helper()
	if unfinished == "" {
		unfinished = "[]"
	}
	return f.call(f.tools.proveGoal(), `{"goal_id":%d,"evidence_id":%d,"reason":"r","unfinished":%s}`, f.goal, f.fact, unfinished)
}

func (f *closeFixture) mustRefuse(unfinished string, want ...string) {
	f.t.Helper()
	out, ok := f.prove(unfinished)
	if ok || f.tools.GoalMet {
		f.t.Fatalf("task closed although a direction is unfinished: %s", out)
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			f.t.Fatalf("refusal lacks %q: %s", w, out)
		}
	}
	if g, _ := f.ts.GetNode(f.goal); g == nil || g.State != "open" {
		f.t.Fatalf("a refused goal must stay open: %+v", g)
	}
}

func (f *closeFixture) mustClose(unfinished string) {
	f.t.Helper()
	if out, ok := f.prove(unfinished); !ok || !f.tools.GoalMet {
		f.t.Fatalf("task should close: %s", out)
	}
}

func TestCloseGuardClosesWhenEverythingFinished(t *testing.T) {
	f := newCloseFixture(t, db.TaskCreateOptions{})
	f.intent("done", "a")
	f.intent("stopped", "b") // stopped on purpose, not cut short
	before, _ := f.ts.ListByKind(db.KindFact, 100)
	f.mustClose("")
	if after, _ := f.ts.ListByKind(db.KindFact, 100); len(after) != len(before) {
		t.Fatal("no closing record expected when nothing was left unfinished")
	}
}

// The real case: a direction was cut before its management paths ran, and its
// partial fact only led to an intent about a different host. That must not count.
func TestCloseGuardDerivedIntentIsNotContinuation(t *testing.T) {
	f := newCloseFixture(t, db.TaskCreateOptions{})
	cut := f.intent("exhausted", "probe 18 management paths")
	partial := f.node(db.KindFact, "confirmed", "templates done, management paths not run")
	_ = f.ts.Link(cut, db.RelYields, partial)
	out, ok := f.call(f.tools.addIntent(), `{"summary":"map another host","parent_ids":[%d]}`, partial)
	if !ok {
		t.Fatal(out)
	}
	var other int64
	fmt.Sscanf(out, "intent created: %d", &other)
	f.setState(other, "done")

	f.mustRefuse("", fmt.Sprintf("#%d [exhausted] probe 18 management paths", cut))
	ov := f.tools.graphOverviewData()["unfinished_intents"].(map[string]any)
	if ov["total"] != 1 {
		t.Fatalf("overview must show it: %#v", ov)
	}
}

func TestCloseGuardContinuation(t *testing.T) {
	f := newCloseFixture(t, db.TaskCreateOptions{})
	cut := f.intent("blocked", "cut direction")
	out, ok := f.call(f.tools.addIntent(), `{"intents":[{"summary":"finish it","continues":[%d]}]}`, cut)
	if !ok {
		t.Fatal(out)
	}
	var ids struct {
		IDs []int64 `json:"ids"`
	}
	if err := json.Unmarshal([]byte(out), &ids); err != nil || len(ids.IDs) != 1 || ids.IDs[0] == 0 {
		t.Fatalf("add_intent: %s (%v)", out, err)
	}
	next := ids.IDs[0]
	f.mustRefuse("", fmt.Sprintf("#%d [open]", next)) // the continuation has not run yet
	f.setState(next, "exhausted")
	f.mustRefuse("", fmt.Sprintf("#%d [exhausted]", next)) // cut short itself
	f.setState(next, "stopped")
	f.mustRefuse("", fmt.Sprintf("#%d [blocked]", cut)) // nobody finished the original
	f.setState(next, "done")
	f.mustClose("")
}

func TestCloseGuardDecisions(t *testing.T) {
	f := newCloseFixture(t, db.TaskCreateOptions{})
	earlier := f.intent("done", "earlier")
	a, b, c := f.intent("exhausted", "dir a"), f.intent("exhausted", "dir b"), f.intent("blocked", "dir c")

	f.mustRefuse(fmt.Sprintf(`[{"intent_ids":[%d],"resolution":"not_needed"}]`, a), "needs a note")
	f.mustRefuse(fmt.Sprintf(`[{"intent_ids":[%d],"resolution":"continued_by","by_intent_id":%d}]`, a, earlier), "by_intent_id")
	f.mustRefuse(fmt.Sprintf(`[{"intent_ids":[%d],"resolution":"whatever","note":"x"}]`, a), "invalid resolution")

	// Valid decisions survive a refusal, so the planner never has to repeat them.
	f.mustRefuse(fmt.Sprintf(`[{"intent_ids":[%d,%d],"resolution":"not_needed","note":"same host already covered"}]`, a, b), fmt.Sprintf("#%d [blocked]", c))
	f.mustClose(fmt.Sprintf(`[{"intent_ids":[%d],"resolution":"needs_human","note":"needs VPN account"}]`, c))

	facts, _ := f.ts.ListByKind(db.KindFact, 1)
	record := string(facts[0].Payload)
	for _, w := range []string{"3 directions not fully tested", "needs VPN account", "same host already covered"} {
		if !strings.Contains(record, w) {
			t.Fatalf("closing record lacks %q: %s", w, record)
		}
	}
}

func TestCloseGuardActiveIntents(t *testing.T) {
	f := newCloseFixture(t, db.TaskCreateOptions{})
	run := f.intent("running", "still running")
	if _, err := f.ts.AddIntent(map[string]any{"summary": "approved step"}, 1, nil, "human"); err != nil {
		t.Fatal(err)
	}
	f.mustRefuse("", fmt.Sprintf("#%d [running]", run), "0 cut-short", "1 intents")
	f.mustClose(fmt.Sprintf(`[{"intent_ids":[%d],"resolution":"not_needed","note":"flag already captured"}]`, run))
	facts, _ := f.ts.ListByKind(db.KindFact, 1)
	if !strings.Contains(string(facts[0].Payload), "flag already captured") {
		t.Fatalf("abandoned running intent must be recorded: %s", facts[0].Payload)
	}
}

func TestCloseGuardOnlyOnLastGoal(t *testing.T) {
	f := newCloseFixture(t, db.TaskCreateOptions{})
	second := f.node(db.KindGoal, "open", "second goal")
	f.intent("exhausted", "cut")
	if out, ok := f.prove(""); !ok || f.tools.GoalMet {
		t.Fatalf("a goal that does not end the task needs no accounting: %s", out)
	}
	if out, ok := f.call(f.tools.proveGoal(), `{"goal_id":%d,"evidence_id":%d}`, second, f.fact); ok || f.tools.GoalMet {
		t.Fatalf("last goal must be guarded: %s", out)
	}
	if out, ok := f.call(f.tools.goalMet(), `{"reason":"done"}`); ok || f.tools.GoalMet {
		t.Fatalf("goal_met must be guarded too: %s", out)
	}
}

func TestCloseGuardDeclareExhausted(t *testing.T) {
	f := newCloseFixture(t, db.TaskCreateOptions{})
	for i := 0; i < minFinishedIntentsForExhausted; i++ {
		f.intent("done", fmt.Sprintf("d%d", i))
	}
	cut := f.intent("exhausted", "cut")
	if out, ok := f.call(f.tools.declareExhausted(), `{"reason":"r","covered":"c"}`); ok || f.tools.GoalMet {
		t.Fatalf("declare_exhausted must be guarded: %s", out)
	}
	if out, ok := f.call(f.tools.declareExhausted(), `{"reason":"r","covered":"c","unfinished":[{"intent_ids":[%d],"resolution":"needs_human","note":"no access"}]}`, cut); !ok || !f.tools.GoalMet {
		t.Fatal(out)
	}
	facts, _ := f.ts.ListByKind(db.KindFact, 1)
	if !strings.Contains(string(facts[0].Payload), "no access") {
		t.Fatalf("conclusion must name what was left: %s", facts[0].Payload)
	}
}

func TestResumedIntentMustBeAccountedForAgain(t *testing.T) {
	f := newCloseFixture(t, db.TaskCreateOptions{})
	cut := f.intent("exhausted", "cut")
	if err := f.ts.SetIntentFollowup(cut, db.IntentFollowup{Resolution: db.FollowupNotNeeded, Note: "n"}); err != nil {
		t.Fatal(err)
	}
	f.setState(cut, "open")
	if ok, err := f.ts.ClaimIntent(cut, "w"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	f.setState(cut, "exhausted")
	f.mustRefuse("", fmt.Sprintf("#%d", cut))
}

func TestContinuesMustReferToCutShortIntent(t *testing.T) {
	f := newCloseFixture(t, db.TaskCreateOptions{})
	done := f.intent("done", "finished")
	before, _ := f.ts.ListByKind(db.KindIntent, 100)
	if out, ok := f.call(f.tools.addIntent(), `{"summary":"x","continues":[%d]}`, done); ok {
		t.Fatalf("continuing a finished intent must be refused: %s", out)
	}
	if after, _ := f.ts.ListByKind(db.KindIntent, 100); len(after) != len(before) {
		t.Fatal("a refused intent must not be created")
	}
}

func TestProveGoalRejectsInheritedEvidence(t *testing.T) {
	src := newCloseFixture(t, db.TaskCreateOptions{})
	src.intent("exhausted", "source task's own cut") // must not block the inheriting task
	f := newCloseFixture(t, db.TaskCreateOptions{SourceTaskIDs: []int64{src.task}})
	out, ok := f.call(f.tools.proveGoal(), `{"goal_id":%d,"evidence_id":%d}`, f.goal, src.fact)
	if ok || f.tools.GoalMet || !strings.Contains(out, fmt.Sprintf("linked task #%d", src.task)) {
		t.Fatalf("inherited evidence must not prove a goal: %s", out)
	}
	f.mustClose("")
}

// The stored schema is what the model sees. One without "unfinished" (failed refresh,
// edited row) left a live planner refused over an argument it had no way to pass.
func TestStoredSchemaAlwaysShowsUnfinished(t *testing.T) {
	ts := &ToolSet{lang: LangEN}
	stored := func() map[string]any {
		return map[string]any{"type": "object", "properties": map[string]any{"reason": map[string]any{"type": "string"}}}
	}
	props := func(tool actool.CoreTool) map[string]any {
		return tool.InputSchema()["properties"].(map[string]any)
	}
	for _, tool := range []actool.CoreTool{ts.proveGoal(), ts.goalMet()} {
		in := stored()
		got := props(DecorateTool(tool, "", in))
		if got["unfinished"] == nil || got["reason"] == nil || len(got) != 2 {
			t.Fatalf("%s: properties = %v", tool.Name(), got)
		}
		if len(in["properties"].(map[string]any)) != 1 {
			t.Fatalf("%s: the stored schema was modified", tool.Name())
		}
	}
	if got := props(DecorateTool(ts.addIntent(), "", stored())); len(got) != 1 {
		t.Fatalf("add_intent has no close guard, properties = %v", got)
	}
	edited := map[string]any{"properties": map[string]any{"unfinished": map[string]any{"description": "edited"}}}
	if got := props(DecorateTool(ts.proveGoal(), "", edited)); got["unfinished"].(map[string]any)["description"] != "edited" {
		t.Fatal("an edited description was overwritten")
	}
}
