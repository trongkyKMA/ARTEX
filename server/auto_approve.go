package server

import (
	"log"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Auto-approve (System -> Approval records) stands in for a person who approves at once,
// so a server nobody watches does not stall. intercept.HandleAsk covers held calls; this
// file covers the needs_approval steps of cve-verify.

// autoOrigin marks the constraint and intent of an automatic approval. approvedStep
// accepts only "human": once the switch is off, the commands of such a step are held again.
const autoOrigin = "auto"

var approvalTarget = regexp.MustCompile(`\bneeds_approval\s+on\s+(\S+)`)

// sameApprovalTarget reports whether two needs_approval facts are about the same CVE on
// the same asset.
func sameApprovalTarget(a, b db.CVEApprovalFact) bool {
	if a.CVE != b.CVE {
		return false
	}
	for _, id := range a.Anchors {
		if slices.Contains(b.Anchors, id) {
			return true
		}
	}
	target := func(f db.CVEApprovalFact) string {
		m := approvalTarget.FindStringSubmatch(f.Text)
		if m == nil {
			return ""
		}
		return strings.ToLower(strings.TrimRight(m[1], "/:,;."))
	}
	return target(a) == target(b)
}

// autoApproveCVE approves t's waiting needs_approval steps when the switch is on. It only
// feeds a running task: it never revives a paused or finished one.
//
// A CVE is approved once per asset. A later fact about the same pair is left to a person:
// a step that ends in another needs_approval would otherwise repeat without end, and a
// step a person rejected must not come back reworded.
func (e *Engine) autoApproveCVE(t *Task) {
	if !e.m.interceptor.AutoApprove() {
		return
	}
	state := t.lifecycleSnapshot()
	if state.Paused || state.Queued || isTerminalStatus(state.Status) || e.IsPaused(t.ID) || e.isSettling(t.ID) {
		return
	}
	if !e.beginTaskOperation(t.ID) {
		return
	}
	defer e.decInflight(t.ID)
	cveApprovalMu.Lock()
	defer cveApprovalMu.Unlock()

	facts, err := t.Store.CVEApprovalFacts()
	if err != nil || len(facts) == 0 {
		return
	}
	cs, err := t.Store.ListConstraints()
	if err != nil {
		return
	}
	var decided []db.CVEApprovalFact
	for _, f := range facts {
		if status, _ := approvalDecision(cs, f.FactID); status != "pending" {
			decided = append(decided, f)
		}
	}
	for _, f := range facts {
		if slices.ContainsFunc(decided, func(d db.CVEApprovalFact) bool {
			return d.FactID == f.FactID || sameApprovalTarget(d, f)
		}) {
			continue
		}
		d, _, err := e.approveCVEStep(t, f, cs, "", true)
		if err != nil {
			log.Printf("[approval] task %s fact #%d left for a person: %v", t.ID, f.FactID, err)
			continue
		}
		decided = append(decided, f)
		log.Printf("[approval] task %s auto-approved %s (fact #%d), intent #%s dispatched", t.ID, f.CVE, f.FactID, d.IntentID)
	}
}

func (s *Server) getAutoApprove(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"enabled": s.m.interceptor.AutoApprove()})
}

// setAutoApprove flips the switch. Turning it on also decides what is waiting now.
func (s *Server) setAutoApprove(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Enabled == nil {
		writeErr(w, 400, "enabled is required")
		return
	}
	if err := s.m.interceptor.SetAutoApprove(*req.Enabled); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if *req.Enabled {
		s.m.mu.RLock()
		tasks := make([]*Task, 0, len(s.m.tasks))
		for _, t := range s.m.tasks {
			tasks = append(tasks, t)
		}
		s.m.mu.RUnlock()
		for _, t := range tasks {
			s.engine.autoApproveCVE(t)
		}
	}
	writeJSON(w, 200, map[string]any{"enabled": *req.Enabled})
}
