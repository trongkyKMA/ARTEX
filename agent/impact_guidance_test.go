package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestImpactGuidance(t *testing.T) {
	prev := SkillVisible
	SkillVisible = nil // the rule must not depend on cve-verify
	t.Cleanup(func() { SkillVisible = prev })
	for _, key := range []string{"worker", "pentest", "auto", "mainagent", "retester", "planner"} {
		_, def, cleanup := AugmentTools(WithLang(t.Context(), LangEN), key, nil)
		cleanup()
		if g := def.SkillGuidance; !strings.Contains(g, "need human approval") || !strings.Contains(g, "printenv") || hasHan(g) {
			t.Errorf("%s (en): %q", key, g)
		}
		if g := impactGuidance(LangZH, key); !strings.Contains(g, "人工批准") {
			t.Errorf("%s (zh): %q", key, g)
		}
	}
	for lang, want := range map[Lang]string{LangEN: "do not dispatch it again or any variant", LangZH: "不要再派发它或其任何变体"} {
		if g := impactGuidance(lang, "planner"); !strings.Contains(g, want) || !strings.Contains(g, "waiting_approval") {
			t.Errorf("planner (%s): %q", lang, g)
		}
	}
	if s := SiblingApprovalNotice(LangEN, []string{"[CVE] CVE-2021-41773 needs_approval on http://h/: x"}); hasHan(s) || !strings.Contains(s, "CVE-2021-41773") {
		t.Errorf("notice (en): %q", s)
	}
}

// TestPendingApprovalBlock: a new worker sees undecided steps, not decided ones.
func TestPendingApprovalBlock(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("pending approvals", "goal")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) //nolint:errcheck
	ts := d.Exploration(expID)
	add := func(s string) int64 {
		id, err := ts.AddNode(db.KindFact, map[string]any{"summary": s}, 0, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	if s := pendingApprovalBlock(LangEN, ts); s != "" {
		t.Fatalf("no steps: %q", s)
	}
	add("[CVE] CVE-2021-41773 needs_approval on http://h/: RCE")
	decided := add("[CVE] CVE-2021-42013 needs_approval on http://h/: RCE")
	if _, err := ts.AddConstraint("deny", db.ApprovalTag(decided)+" Rejected by a human", "human"); err != nil {
		t.Fatal(err)
	}
	if s := pendingApprovalBlock(LangEN, ts); !strings.Contains(s, "CVE-2021-41773") || strings.Contains(s, "CVE-2021-42013") || hasHan(s) {
		t.Fatalf("block = %q", s)
	}
}
