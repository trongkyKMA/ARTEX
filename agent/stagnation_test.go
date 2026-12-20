package agent

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func stagnationIntent(id int64, summary string) *db.Node {
	payload, _ := json.Marshal(map[string]any{"summary": summary})
	return &db.Node{ID: id, Kind: db.KindIntent, State: "done", Payload: payload}
}

func TestStagnationNormalizeDirection(t *testing.T) {
	a := normalizeDirection("Enumerate  endpoints on https://t.example.com/api/v2 (round 12)")
	b := normalizeDirection("enumerate endpoints on https://t.example.com/api/v9 (round 3)")
	if a != b {
		t.Fatalf("fingerprints differ: %q vs %q", a, b)
	}
	if got, want := normalizeDirection("Port 8080 and 443"), "port # and #"; got != want {
		t.Fatalf("normalizeDirection = %q, want %q", got, want)
	}
}

func TestDetectStagnation(t *testing.T) {
	done := []*db.Node{
		stagnationIntent(10, "Enumerate endpoints on https://target.example.com/api/v2"),
		stagnationIntent(22, "Enumerate endpoints on https://target.example.com/api/v3"),
		stagnationIntent(35, "enumerate endpoints on https://target.example.com/api/v9"),
		stagnationIntent(40, "Review authentication flow for token replay"),
	}
	got := detectStagnation(done, nil)
	if len(got) != 1 {
		t.Fatalf("expected 1 stagnating direction, got %d: %+v", len(got), got)
	}
	if got[0]["repeats"] != 3 || got[0]["since"] != int64(10) {
		t.Fatalf("repeats=%v since=%v, want 3 / 10", got[0]["repeats"], got[0]["since"])
	}

	// a finding produced after the first attempt disarms the direction
	findingPayload, _ := json.Marshal(map[string]any{"summary": "IDOR found"})
	findings := []*db.Node{{ID: 25, Kind: db.KindFinding, Payload: findingPayload}}
	if got := detectStagnation(done, findings); len(got) != 0 {
		t.Fatalf("expected no stagnation once a finding exists, got %+v", got)
	}
	// a finding older than the first attempt does not
	old := []*db.Node{{ID: 5, Kind: db.KindFinding, Payload: findingPayload}}
	if got := detectStagnation(done, old); len(got) != 1 {
		t.Fatalf("an older finding must not disarm the direction, got %+v", got)
	}

	// below the repeat threshold: nothing
	if got := detectStagnation(done[:2], nil); len(got) != 0 {
		t.Fatalf("expected no stagnation below threshold, got %+v", got)
	}

	// inherited intents (a related task's blackboard) are not this planner's repeats
	inh := stagnationIntent(36, "Enumerate endpoints on https://target.example.com/api/v4")
	inh.Inherited = true
	if got := detectStagnation(append(done[:2:2], inh), nil); len(got) != 0 {
		t.Fatalf("inherited intents must not count, got %+v", got)
	}
}

func TestStagnationOverviewPlannerOnly(t *testing.T) {
	done := []*db.Node{
		stagnationIntent(1, "Brute force login form 1"),
		stagnationIntent(2, "Brute force login form 2"),
		stagnationIntent(3, "Brute force login form 3"),
	}
	st := stagnationOverview(LangZH, done, nil)
	if st == nil || st["instruction"] == "" {
		t.Fatalf("stagnationOverview = %+v, want a block with an instruction", st)
	}
	if dirs, _ := st["directions"].([]map[string]any); len(dirs) != 1 {
		t.Fatalf("directions = %+v", st["directions"])
	}
	if stagnationOverview(LangZH, done[:1], nil) != nil {
		t.Fatal("no block expected when nothing stagnates")
	}
	for _, who := range []string{"planner", "human", "orchestrator"} {
		if !stagnationViewers[who] {
			t.Fatalf("%s must see stagnation", who)
		}
	}
	// worker ToolSets are named work#N by the engine and must not get it
	for _, who := range []string{"work#1", "work#12", "", "worker"} {
		if stagnationViewers[who] {
			t.Fatalf("%q must not see stagnation", who)
		}
	}
}
