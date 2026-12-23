package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The conclusion fact used to be anchored to the origin fact's NODE id as if it
// were an asset id: a foreign-key error (the task could never end), or a random
// asset marked as tested when the ids happened to collide.
func TestDeclareExhaustedDoesNotAnchorNodeIDAsAsset(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("exhausted anchor", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := d.Exploration(task.ExplorationID)
	if origin, err := ts.OriginFactID(); err != nil || origin == 0 {
		// The engine seeds the origin fact on start; do the same here.
		if _, err := ts.AddNode(db.KindFact, map[string]any{"summary": "origin"}, 0, "origin", "system", nil); err != nil {
			t.Fatal(err)
		}
	}
	origin, err := ts.OriginFactID()
	if err != nil || origin == 0 {
		t.Fatalf("no origin fact: %d %v", origin, err)
	}
	for i := 0; i < minFinishedIntentsForExhausted; i++ {
		id, err := ts.AddIntent(map[string]any{"summary": fmt.Sprintf("direction %d", i)}, 1, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := ts.SetIntentState(id, "done"); err != nil {
			t.Fatal(err)
		}
	}
	tools := NewToolSet(ts, "planner")
	res, err := tools.declareExhausted().Call(context.Background(), json.RawMessage(`{"reason":"r","covered":"c"}`), nil)
	if err != nil || res.IsError || !tools.GoalMet {
		t.Fatalf("declare_exhausted failed: err=%v result=%s", err, res.Flatten())
	}
	var anchors int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_anchors a JOIN exploration_nodes n ON n.id=a.node_id
WHERE n.exploration_id=$1`, task.ExplorationID).Scan(&anchors); err != nil || anchors != 0 {
		t.Fatalf("conclusion must not be anchored to an asset: anchors=%d err=%v", anchors, err)
	}
}
