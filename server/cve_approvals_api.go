package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// CVE approvals: the cve-verify skill stops impactful (tier-3) steps at the
// needs_approval verdict and records a fact. Agents may not approve those steps
// themselves (agent/skill_guidance.go). Here a human does, from the task page, or the
// auto-approve switch does on their behalf (auto_approve.go):
//
//   - approve: an allow constraint quoting the fact, plus an intent dispatched
//     directly (like a main-agent direct intent) and the task revived, so the
//     step runs even when every goal is already met and the planner no longer
//     plans;
//   - reject: a deny constraint quoting the fact.
//
// Both wake the planner with an "approval" trigger. The decision lives in the
// constraint (tagged approvalTag(factID)); deleting that constraint on the
// constraints card resets the item to pending. A decided item cannot be decided
// again here, so one click never dispatches a second intent.

// cveApprovalMu serialises decisions: check-then-insert must not race into two
// constraints and two intents for one fact.
var cveApprovalMu sync.Mutex

// reviveForApproval is s.reviveTask; tests replace it so no planner run starts.
var reviveForApproval = func(s *Server, t *Task) { s.reviveTask(t) }

func approvalTag(factID int64) string { return db.ApprovalTag(factID) }

// approvalFactKey marks the intent an approval dispatched with its fact id. Only
// decideCVEApproval writes it: the agents' add_intent tool builds its payload from
// fixed fields, so an agent cannot give itself an approved intent.
const approvalFactKey = "approval_fact_id"

// approvedStep returns the check that lets a human-approved intent pass the
// command-execution rule, or nil when intent is not one. The allow constraint is
// read on every call: deleting it withdraws the approval from a running worker.
func approvedStep(store *db.ExplorationStore, intent *db.Node) func() (string, bool) {
	var p map[string]json.RawMessage
	var factID int64
	if intent.Origin != "human" || json.Unmarshal(intent.Payload, &p) != nil ||
		json.Unmarshal(p[approvalFactKey], &factID) != nil || factID <= 0 {
		return nil
	}
	return func() (string, bool) {
		cs, err := store.ListConstraints()
		if err != nil {
			return "", false
		}
		status, c := approvalDecision(cs, factID)
		if status != "approved" || c.Origin != "human" {
			return "", false
		}
		return c.Text, true
	}
}

// CVEApprovalDTO is one needs_approval item on the task page.
type CVEApprovalDTO struct {
	FactID       string `json:"fact_id"`
	CVE          string `json:"cve"`
	Text         string `json:"text"`
	Status       string `json:"status"` // pending | approved | rejected
	ConstraintID string `json:"constraint_id,omitempty"`
	Decision     string `json:"decision,omitempty"` // the constraint text
	Auto         bool   `json:"auto,omitempty"`     // decided by the auto-approve switch
	IntentID     string `json:"intent_id,omitempty"`
	TS           string `json:"ts"`
}

// approvalDecision finds the constraint carrying factID's tag.
func approvalDecision(cs []db.Constraint, factID int64) (string, *db.Constraint) {
	tag := approvalTag(factID)
	for i := range cs {
		if strings.HasPrefix(strings.TrimSpace(cs[i].Text), tag) {
			if cs[i].Kind == "allow" {
				return "approved", &cs[i]
			}
			return "rejected", &cs[i]
		}
	}
	return "pending", nil
}

func cveApprovalDTO(f db.CVEApprovalFact, cs []db.Constraint) CVEApprovalDTO {
	d := CVEApprovalDTO{
		FactID: strconv.FormatInt(f.FactID, 10),
		CVE:    f.CVE,
		Text:   f.Text,
		TS:     f.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
	}
	status, c := approvalDecision(cs, f.FactID)
	d.Status = status
	if c != nil {
		d.ConstraintID = strconv.FormatInt(c.ID, 10)
		d.Decision = c.Text
		d.Auto = c.Origin == autoOrigin
	}
	return d
}

// clipRunes shortens s to at most n runes, marking the cut.
func clipRunes(s string, n int) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "…"
}

// listCVEApprovals returns the task's needs_approval facts and their status.
func (s *Server) listCVEApprovals(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	facts, err := t.Store.CVEApprovalFacts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	cs, err := t.Store.ListConstraints()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	items := make([]CVEApprovalDTO, 0, len(facts))
	for _, f := range facts {
		items = append(items, cveApprovalDTO(f, cs))
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// decideCVEApproval records a human approve/reject for one needs_approval fact.
func (s *Server) decideCVEApproval(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "Task is being deleted, cannot record an approval")
		return
	}
	defer s.engine.decInflight(t.ID)

	factID, err := strconv.ParseInt(r.PathValue("fid"), 10, 64)
	if err != nil || factID <= 0 {
		writeErr(w, 400, "bad fact id")
		return
	}
	var body struct {
		Decision string `json:"decision"` // approve | reject
		Note     string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	decision := strings.ToLower(strings.TrimSpace(body.Decision))
	if decision != "approve" && decision != "reject" {
		writeErr(w, 400, "decision must be approve or reject")
		return
	}
	note := clipRunes(body.Note, 300)

	cveApprovalMu.Lock()
	defer cveApprovalMu.Unlock()

	fact, err := t.Store.CVEApprovalFact(factID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if fact == nil {
		writeErr(w, 404, "no needs_approval fact with this id in the task")
		return
	}
	cs, err := t.Store.ListConstraints()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if status, _ := approvalDecision(cs, factID); status != "pending" {
		writeErr(w, 409, "already "+status+"; delete its constraint to decide again")
		return
	}

	step := clipRunes(fact.Text, 400)
	tag := approvalTag(factID)
	// The constraint and intent text are read by the planner and the worker, so
	// they are written in the planner's language. The tag stays language-neutral:
	// approvalDecision matches on it.
	lang := agent.LangOf("planner")
	if decision == "reject" {
		text := fmt.Sprintf(lang.T("%s 人工拒绝：不得执行 %s 的 needs_approval 步骤（%s）或其任何变体。", "%s Rejected by a human: do not execute the needs_approval step of %s (%s) or any variant of it."), tag, fact.CVE, step)
		if note != "" {
			text += lang.T(" 操作员备注：", " Operator note: ") + note
		}
		cid, err := t.Store.AddConstraint("deny", text, "human")
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		t.NotifyApproval(false, 0, text)
		cs = append(cs, db.Constraint{ID: cid, Kind: "deny", Text: text, Origin: "human"})
		writeJSON(w, 200, cveApprovalDTO(*fact, cs))
		return
	}

	d, code, err := s.engine.approveCVEStep(t, *fact, cs, note, false)
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	reviveForApproval(s, t) // a done/paused task must run again for the intent to be claimed
	writeJSON(w, 200, d)
}

// approveCVEStep records the approval of one needs_approval fact and dispatches its
// intent. auto = decided by the auto-approve switch, not by a person. On error it also
// returns the HTTP status. The caller holds cveApprovalMu.
func (e *Engine) approveCVEStep(t *Task, fact db.CVEApprovalFact, cs []db.Constraint, note string, auto bool) (CVEApprovalDTO, int, error) {
	lang := agent.LangOf("planner")
	step, tag := clipRunes(fact.Text, 400), approvalTag(fact.FactID)
	origin := "human"
	approvedBy := lang.T("%s 人工批准：可执行 %s 的 needs_approval 步骤——%s。", "%s Approved by a human: the needs_approval step of %s may be executed: %s.")
	run := lang.T("执行已获人工批准的 cve-verify needs_approval 步骤", "Execute the human-approved cve-verify needs_approval step ")
	if auto {
		origin = autoOrigin
		approvedBy = lang.T("%s 自动批准（操作员已开启自动批准）：可执行 %s 的 needs_approval 步骤——%s。", "%s Approved automatically (the operator switched auto-approve on): the needs_approval step of %s may be executed: %s.")
		run = lang.T("执行已自动批准（操作员已开启自动批准）的 cve-verify needs_approval 步骤", "Execute the cve-verify needs_approval step approved automatically (the operator switched auto-approve on) ")
	}

	// approve: refuse up front when the fact's assets are out of scope for this
	// task, so no allow constraint is left behind without a runnable intent.
	if as := e.m.Assets(); as != nil && len(fact.Anchors) > 0 {
		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		hits, err := as.CheckAssetsIntercept(taskID, fact.Anchors)
		if err != nil {
			return CVEApprovalDTO{}, 500, err
		}
		if len(hits) > 0 {
			return CVEApprovalDTO{}, 409, fmt.Errorf("the fact's assets are blocked by the test scope: %s", hits[0].Describe())
		}
	}
	text := fmt.Sprintf(approvedBy, tag, fact.CVE, step)
	if note != "" {
		// The operator's note is the binding limit; examples would only widen it.
		text += lang.T(" 操作员限定（必须严格遵守，超出即视为未获批准）：", " Operator limit (must be followed strictly; anything beyond it counts as not approved): ") + note + lang.T("。不得扩大范围、不得写文件或持久化。", ". Do not widen the scope, write files or persist anything.")
	} else {
		text += lang.T("仅限该步骤所需的最小影响操作（如单条 id 级只读命令），不得扩大范围、不得写文件或持久化。", " Only the minimum-impact operation the step needs (e.g. a single read-only id-level command); do not widen the scope, write files or persist anything.")
	}
	cid, err := t.Store.AddConstraint("allow", text, origin)
	if err != nil {
		return CVEApprovalDTO{}, 500, err
	}
	limit := ""
	if note != "" {
		limit = lang.T("操作员限定（必须严格遵守，超出即视为未获批准）：", "Operator limit (must be followed strictly; anything beyond it counts as not approved): ") + note + "。"
	}
	payload := map[string]any{"summary": fmt.Sprintf(
		run+lang.T("（%s，事实 #%d）：%s。授权依据：操作约束「%s」。%s按 cve-verify 规则只做该步骤所需的最小影响验证并保留请求/响应证据：成立则 report_finding，不成立则记录事实。", "(%s, fact #%d): %s. Authorization: operation constraint \"%s\". %sFollowing the cve-verify rules, do only the minimum-impact verification this step needs and keep the request/response evidence: report_finding if it holds, otherwise record a fact."),
		fact.CVE, fact.FactID, step, tag, limit),
		approvalFactKey: fact.FactID}
	if len(fact.Anchors) > 0 {
		payload["asset_ids"] = fact.Anchors
	}
	intentID, err := t.Store.AddIntent(payload, 8, fact.Anchors, origin)
	if err != nil {
		// Without the intent the approval would do nothing on a finished task:
		// take the constraint back so the item stays pending and can be retried.
		_ = t.Store.DeleteConstraint(cid)
		return CVEApprovalDTO{}, 500, err
	}
	_ = t.Store.Link(fact.FactID, db.RelDerivedFrom, intentID)
	t.NotifyApproval(true, intentID, text)

	cs = append(cs, db.Constraint{ID: cid, Kind: "allow", Text: text, Origin: origin})
	d := cveApprovalDTO(fact, cs)
	d.IntentID = strconv.FormatInt(intentID, 10)
	return d, 200, nil
}
