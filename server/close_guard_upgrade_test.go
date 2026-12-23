package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// An upgraded install keeps the tool rows it seeded long ago, and those are what
// the planner sees. The one-time refresh must add the close-guard parameters
// without touching a description or binding the operator changed.
func TestCloseGuardSchemaReachesSeededTools(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer pg.Close()
	const flag = "tool_schema_refresh_close_guard_v1"
	restore := func() { _, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, flag) }
	restore()
	keys := []string{"prove_goal", "add_intent", "goal_met"}
	for _, k := range keys {
		old, err := pg.GetTool(k)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if old == nil {
				_, _ = pg.Exec(`DELETE FROM tools WHERE key=$1`, k)
				return
			}
			agents, _ := json.Marshal(old.Agents)
			_ = pg.UpsertToolForce(k, old.Description, old.Schema, agents)
		})
		if err := pg.UpsertToolForce(k, "edited by operator", json.RawMessage(`{"type":"object"}`), json.RawMessage(`["planner","custom"]`)); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(restore)

	s := &Server{m: &Manager{pg: pg}}
	s.refreshCloseGuardToolSchemas()
	want := map[string]string{"prove_goal": "unfinished", "add_intent": "continues", "goal_met": "unfinished"}
	for _, k := range keys {
		tool, err := pg.GetTool(k)
		if err != nil || tool == nil {
			t.Fatal(k, err)
		}
		if !strings.Contains(string(tool.Schema), `"`+want[k]+`"`) {
			t.Errorf("%s: schema lacks %s", k, want[k])
		}
		if tool.Description != "edited by operator" || len(tool.Agents) != 2 {
			t.Errorf("%s: operator settings lost: %q %v", k, tool.Description, tool.Agents)
		}
	}

	// Once only: a schema the operator edits afterwards stays.
	_ = pg.UpsertToolForce("prove_goal", "d", json.RawMessage(`{"type":"object"}`), json.RawMessage(`[]`))
	s.refreshCloseGuardToolSchemas()
	if tool, _ := pg.GetTool("prove_goal"); tool == nil || strings.Contains(string(tool.Schema), "unfinished") {
		t.Error("the refresh must run only once")
	}
}
