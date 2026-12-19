package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestParseCVEApproval(t *testing.T) {
	cases := []struct {
		text string
		cve  string
		ok   bool
	}{
		{"[CVE] CVE-2021-41773 RCE escalation needs_approval on http://webapp/ (asset 1466): mod_cgi …", "CVE-2021-41773", true},
		{"[CVE] CVE-2024-38475 needs_approval on https://h/: tier 3 write", "CVE-2024-38475", true},
		{"[CVE] CVE-2021-42013 inconclusive on http://webapp/: blocked", "", false},
		{"[CVE] 逐条裁决：CVE-2021-41773 confirmed；零 needs_approval 待批项", "", false},
		{"cve-verify run summary | needs_approval=0", "", false},
		{"[CVE] CVE-2021-41773 confirmed | needs_approval=0", "", false},
		{"CVE-2021-41773 needs_approval (no prefix)", "", false},
	}
	for _, c := range cases {
		cve, ok := db.ParseCVEApproval(c.text)
		if ok != c.ok || cve != c.cve {
			t.Errorf("ParseCVEApproval(%q) = %q,%v want %q,%v", c.text, cve, ok, c.cve, c.ok)
		}
	}
}

// TestCVEApprovalFlow: list → reject one → approve another (allow constraint +
// direct intent + revive + planner trigger) → a second decision is refused, also
// when two approvals race.
func TestCVEApprovalFlow(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{ctx: ctx, m: m, engine: NewEngine(m)}
	task, err := m.CreateTask("CVE approval test", "assess", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		drain, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = s.waitTaskQuiescent(drain, task.ID)
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	}()
	revived := 0
	oldRevive := reviveForApproval
	reviveForApproval = func(*Server, *Task) { revived++ }
	defer func() { reviveForApproval = oldRevive }()

	addFact := func(summary string) int64 {
		id, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": summary}, 0, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	rce := addFact("[CVE] CVE-2021-41773 RCE escalation needs_approval on http://webapp/: POST /cgi-bin/.%2e/bin/sh with id")
	other := addFact("[CVE] CVE-2024-38475 needs_approval on http://webapp/: needs a file write")
	addFact("cve-verify run summary | needs_approval=0") // not an item
	addFact("[CVE] CVE-2021-42013 inconclusive on http://webapp/: blocked")

	list := func() []CVEApprovalDTO {
		r := httptest.NewRequest("GET", "/", nil)
		r.SetPathValue("id", task.ID)
		w := httptest.NewRecorder()
		s.listCVEApprovals(w, r)
		if w.Code != 200 {
			t.Fatalf("list: %d %s", w.Code, w.Body)
		}
		var resp struct{ Items []CVEApprovalDTO }
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		return resp.Items
	}
	decide := func(fid int64, decision string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/", strings.NewReader(fmt.Sprintf(`{"decision":%q,"note":"id only"}`, decision)))
		r.SetPathValue("id", task.ID)
		r.SetPathValue("fid", fmt.Sprint(fid))
		w := httptest.NewRecorder()
		s.decideCVEApproval(w, r)
		return w
	}

	items := list()
	if len(items) != 2 || items[0].Status != "pending" || items[0].CVE != "CVE-2021-41773" {
		t.Fatalf("items = %+v", items)
	}

	if w := decide(other, "reject"); w.Code != 200 {
		t.Fatalf("reject: %d %s", w.Code, w.Body)
	}
	if revived != 0 {
		t.Fatal("reject must not revive the task")
	}

	// Two approvals of the same fact at once: exactly one wins.
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range codes {
		wg.Add(1)
		go func(i int) { defer wg.Done(); codes[i] = decide(rce, "approve").Code }(i)
	}
	wg.Wait()
	if !(codes[0] == 200 && codes[1] == 409 || codes[0] == 409 && codes[1] == 200) {
		t.Fatalf("racing approvals: codes %v, want one 200 and one 409", codes)
	}
	if revived != 1 {
		t.Fatalf("revived %d times, want 1", revived)
	}

	items = list()
	if items[0].Status != "approved" || items[1].Status != "rejected" {
		t.Fatalf("statuses: %+v", items)
	}
	cs, _ := task.Store.ListConstraints()
	var allow, deny int
	for _, c := range cs {
		if strings.HasPrefix(c.Text, approvalTag(rce)) && c.Kind == "allow" && c.Origin == "human" && strings.Contains(c.Text, "id only") {
			allow++
		}
		if strings.HasPrefix(c.Text, approvalTag(other)) && c.Kind == "deny" {
			deny++
		}
	}
	if allow != 1 || deny != 1 {
		t.Fatalf("constraints allow=%d deny=%d: %+v", allow, deny, cs)
	}
	intents, _ := task.Store.ListByKind(db.KindIntent, 50)
	var dispatched int
	for _, n := range intents {
		if strings.Contains(string(n.Payload), "CVE-2021-41773") && strings.Contains(string(n.Payload), approvalTag(rce)) {
			dispatched++
			// The operator's note must reach the worker as the binding limit.
			if !strings.Contains(string(n.Payload), "操作员限定") || !strings.Contains(string(n.Payload), "id only") {
				t.Fatalf("intent lacks the operator limit: %s", n.Payload)
			}
		}
	}
	if dispatched != 1 {
		t.Fatalf("dispatched %d approval intents, want 1", dispatched)
	}
	// The engine keeps a task with an active human intent running when the
	// planner declares the goals met (engine.go), so the approved step is not
	// cancelled under the worker.
	if human, err := task.Store.HasActiveHumanIntent(); err != nil || !human {
		t.Fatalf("HasActiveHumanIntent = %v, %v; want true", human, err)
	}
	trig := task.drainTriggers()
	var approve, reject int
	for _, ev := range trig {
		if ev.Kind == "approval" && ev.Summary == "approve" && ev.IntentID > 0 {
			approve++
		}
		if ev.Kind == "approval" && ev.Summary == "reject" {
			reject++
		}
	}
	if approve != 1 || reject != 1 {
		t.Fatalf("planner triggers: %+v", trig)
	}

	// Not an approval fact / unknown id.
	if w := decide(addFact("plain fact"), "approve"); w.Code != 404 {
		t.Fatalf("plain fact: %d", w.Code)
	}
	if w := decide(rce, "maybe"); w.Code != 400 {
		t.Fatalf("bad decision: %d", w.Code)
	}
}
