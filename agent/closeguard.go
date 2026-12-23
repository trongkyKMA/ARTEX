package agent

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Close guard: a task may only end once every direction that was cut short is
// accounted for. An "exhausted" intent ran out of budget halfway and a "blocked"
// one failed on the model/network, so part of what it set out to test never ran.
// The planner used to be able to mark the last goal met (e.g. "detect all
// findings") with such remainders simply forgotten. Having derived some later
// intent from the partial result proves nothing — that intent may chase another
// lead — so the planner has to say explicitly what became of each one.

const (
	unfinishedListCap    = 30 // per refusal; decisions are stored, so the next call lists the rest
	unfinishedPreviewCap = 15 // in every graph overview
	unfinishedSummaryCap = 200
)

// unfinishedDecision is one element of the closing tools' "unfinished" argument.
type unfinishedDecision struct {
	IntentIDs  []json.RawMessage `json:"intent_ids"`
	Resolution string            `json:"resolution"`
	By         json.RawMessage   `json:"by_intent_id"`
	Note       string            `json:"note"`
}

func (t *ToolSet) unfinishedParam() map[string]any {
	return map[string]any{
		"type": "array",
		"description": t.T("收官时必填（仅当还有没善终的方向）：说明每条被掐断(exhausted/blocked)或仍在 open/running 的意图如何了结。先用 get_worker_output / get_worker_trace 看它到底还剩什么没测，再填；同一处理可把多个 id 放进一个元素。已填过的会保存，不必重复。",
			"Required when ending the task while directions are unfinished: states what became of every intent that was cut short (exhausted/blocked) or is still open/running. First check with get_worker_output / get_worker_trace what it left untested. Ids with the same outcome can share one element. Decisions are stored; do not repeat them."),
		"items": obj(map[string]any{
			"intent_ids":   map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": t.T("意图 id", "intent ids")},
			"resolution":   map[string]any{"type": "string", "enum": []string{db.FollowupContinuedBy, db.FollowupNotNeeded, db.FollowupNeedsHuman}, "description": t.T("continued_by=剩余部分已由之后的意图接着测（填 by_intent_id）；not_needed=剩余部分对目标无影响；needs_human=需人工/授权才能测", "continued_by = a later intent tested the remainder (give by_intent_id); not_needed = the remainder does not affect the goal; needs_human = needs a person or authorization")},
			"by_intent_id": idp(t.T("接着测的意图 id（continued_by 必填）", "id of the intent that carried on (required for continued_by)")),
			"note":         str(t.T("还剩什么没测、为什么可以不测（not_needed / needs_human 必填）", "what was left untested and why that is acceptable (required for not_needed / needs_human)")),
		}, "intent_ids", "resolution"),
	}
}

// closeGuard applies the planner's decisions and reports what still prevents the
// task from ending ("" = may end). dropped lists the still-active intents the
// planner chose to abandon. An error means the state could not be read: refuse.
func (t *ToolSet) closeGuard(decisions []unfinishedDecision) (refusal string, dropped []string, err error) {
	active, err := t.ts.ActiveAgentIntents()
	if err != nil {
		return "", nil, err
	}
	activeByID := make(map[int64]*db.Node, len(active))
	for _, n := range active {
		activeByID[n.ID] = n
	}
	var problems []string
	for _, d := range decisions {
		note := strings.TrimSpace(d.Note)
		for _, id := range pidList(d.IntentIDs) {
			if n := activeByID[id]; n != nil {
				// Nothing to store yet: closing cancels it. Only an explicit reason lets it go.
				if d.Resolution == db.FollowupContinuedBy || note == "" {
					problems = append(problems, fmt.Sprintf(t.T("#%d 仍在 %s：等它结束，或用 not_needed / needs_human 并写明 note", "#%d is still %s: wait for it, or use not_needed / needs_human with a note"), id, n.State))
					continue
				}
				dropped = append(dropped, fmt.Sprintf("#%d [%s] %s — %s", id, d.Resolution, shortSummary(n), note))
				delete(activeByID, id)
				continue
			}
			if e := t.resolveCutShort(id, db.IntentFollowup{Resolution: d.Resolution, By: pid(d.By), Note: note}); e != nil {
				problems = append(problems, fmt.Sprintf("#%d: %v", id, e))
			}
		}
	}
	cut, total, err := t.ts.UnresolvedCutShortIntents(unfinishedListCap)
	if err != nil {
		return "", nil, err
	}
	if total == 0 && len(activeByID) == 0 {
		return "", dropped, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, t.T("拒绝结束任务：还有 %d 条被掐断的意图没有交代、%d 条意图仍在 open/running。", "Refused to end the task: %d cut-short intents are unaccounted for and %d intents are still open/running."), total, len(activeByID))
	b.WriteString(t.T("请先看它们剩下什么没测：值得测的用 add_intent(continues=[id]) 续派并等结果；否则在本工具的 unfinished 里逐条说明后重试。", " Check what each left untested: carry on what matters with add_intent(continues=[id]) and wait for the result; otherwise account for each in this tool's unfinished argument and call again."))
	for _, p := range problems {
		b.WriteString("\n ! " + p)
	}
	for _, n := range cut {
		fmt.Fprintf(&b, "\n - #%d [%s] %s", n.ID, n.State, shortSummary(n))
	}
	if total > len(cut) {
		fmt.Fprintf(&b, t.T("\n （另有 %d 条，处理完以上后会列出）", "\n (%d more, listed once these are settled)"), total-len(cut))
	}
	listed := 0
	for _, n := range active {
		if activeByID[n.ID] == nil {
			continue
		}
		if listed++; listed > unfinishedListCap {
			break
		}
		fmt.Fprintf(&b, "\n - #%d [%s] %s", n.ID, n.State, shortSummary(n))
	}
	return b.String(), nil, nil
}

// resolveCutShort validates and stores what became of one cut-short intent.
func (t *ToolSet) resolveCutShort(id int64, f db.IntentFollowup) error {
	switch f.Resolution {
	case db.FollowupContinuedBy:
		by, err := t.ts.GetNode(f.By)
		if err != nil {
			return err
		}
		// Later id only: an intent created before the cut cannot have been its
		// continuation, and this also rules out two intents vouching for each other.
		if by == nil || by.Kind != db.KindIntent || f.By <= id || by.State == "deleted" || by.State == "stopped" {
			return fmt.Errorf(t.T("by_intent_id %d 不是本任务中在它之后创建且未被停止/删除的意图", "by_intent_id %d is not an intent of this task created after it and not stopped/deleted"), f.By)
		}
	case db.FollowupNotNeeded, db.FollowupNeedsHuman:
		f.By = 0
		if f.Note == "" {
			return fmt.Errorf(t.T("%s 必须写 note：还剩什么没测、为什么", "%s needs a note: what was left untested and why"), f.Resolution)
		}
	default:
		return fmt.Errorf(t.T("resolution %q 无效", "invalid resolution %q"), f.Resolution)
	}
	return t.ts.SetIntentFollowup(id, f)
}

// unfinishedAtClose describes every direction the task ends without having
// finished, for the closing record a person reads.
func (t *ToolSet) unfinishedAtClose(dropped []string) []string {
	nodes, err := t.ts.IntentsLeftUnfinished()
	if err != nil {
		return dropped
	}
	out := make([]string, 0, len(nodes)+len(dropped))
	for _, n := range nodes {
		var p struct {
			Followup db.IntentFollowup `json:"followup"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		out = append(out, fmt.Sprintf("#%d [%s] %s — %s", n.ID, p.Followup.Resolution, shortSummary(n), p.Followup.Note))
	}
	return append(out, dropped...)
}

// recordUnfinishedAtClose keeps the untested remainder visible after the task
// ended as "done". Nothing is written when everything was finished.
func (t *ToolSet) recordUnfinishedAtClose(dropped []string) error {
	left := t.unfinishedAtClose(dropped)
	if len(left) == 0 {
		return nil
	}
	_, err := t.ts.AddNode(db.KindFact, map[string]any{
		"summary":    fmt.Sprintf(t.T("【任务结束时仍有 %d 个方向未测完】", "[Task ended with %d directions not fully tested]"), len(left)),
		"detail":     strings.Join(left, "\n"),
		"confidence": "observed",
	}, 0, "confirmed", "planner", nil)
	return err
}

// unfinishedOverview is the graph-overview block that shows the planner cut-short
// directions while there is still time to continue them. nil = none.
func (t *ToolSet) unfinishedOverview() map[string]any {
	nodes, total, err := t.ts.UnresolvedCutShortIntents(unfinishedPreviewCap)
	if err != nil || total == 0 {
		return nil
	}
	items := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		items = append(items, map[string]any{"id": n.ID, "state": n.State, "summary": shortSummary(n)})
	}
	return map[string]any{
		"total":   total,
		"intents": items,
		"note": t.T("这些意图中途被掐断、剩余部分没人接手：不处理完任务无法结束。剩余部分值得测的用 add_intent 续派并在 continues 填它的 id；不需要的留到收官时在 unfinished 里说明。",
			"These intents were cut short and nobody took over what they left untested; the task cannot end until they are settled. Carry on what matters with add_intent, putting the id in continues; account for the rest in the unfinished argument when ending the task."),
	}
}

func shortSummary(n *db.Node) string {
	s := strings.Join(strings.Fields(nodeSummary(n)), " ")
	if r := []rune(s); len(r) > unfinishedSummaryCap {
		return string(r[:unfinishedSummaryCap]) + "…"
	}
	return s
}
