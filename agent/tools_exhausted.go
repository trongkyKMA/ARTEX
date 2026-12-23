package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// minFinishedIntentsForExhausted is the floor of finished (non open/running) intents
// before the planner may declare a task exhausted. It keeps a lazy planner from
// ending a task after a couple of shallow probes; real engagements on VPS ran
// 30+ intents before running out of directions.
const minFinishedIntentsForExhausted = 8

// exhaustedReasonPrefix marks a planner round that ended the task because every
// in-scope direction was exhausted (as opposed to all goals proven met).
const exhaustedReasonPrefix = "exhausted: "

// IsExhaustedReason reports whether a Plan() reason came from declare_exhausted.
func IsExhaustedReason(reason string) bool { return strings.HasPrefix(reason, exhaustedReasonPrefix) }

// declareExhausted lets the planner end a task whose goals cannot be met within
// scope (e.g. "find RCE on any host" when nothing exploitable exists). Before this
// tool the prompt's hard rule forced ≥1 new intent every round while a goal was
// open, so such tasks never stopped and kept re-issuing reworded directions.
// Guards (checked server-side, not left to the model):
//   - no intent may be open or running (nothing left to wait for);
//   - at least minFinishedIntentsForExhausted intents must have finished;
//   - every cut-short intent must be accounted for (closeguard.go).
//
// The conclusion is written as a fact so the report / UI shows why the task ended.
func (t *ToolSet) declareExhausted() actool.CoreTool {
	return writeTool("declare_exhausted",
		t.T("【范围内方向已穷尽、结束任务】仅当：目标仍未达成，但你已核对 recent_done / stagnation / 事实，确认范围内所有有价值的方向都已测过（done，或 exhausted/blocked 已按 trace 续派/换打法过）、再派只会是换措辞重复时才调。系统会校验：当前不得有 open/running 意图，且已完成意图数需达到下限；不满足会被拒绝。调用后任务结束，结论作为事实记录。不要用它来“结束本轮”——本轮无新意图直接结束即可。", "[Directions in scope exhausted, end the task] Call only when: the goal is still not met, but you have checked recent_done / stagnation / facts and confirmed that every valuable direction in scope has been tested (done, or exhausted/blocked ones were already continued/changed according to their trace), and any further dispatch would only be a reworded repeat. The system checks: there must be no open/running intent, and the number of finished intents must reach a minimum; otherwise the call is refused. After the call the task ends and the conclusion is recorded as a fact. Do not use it to \"end this round\": a round without new intents simply ends."),
		obj(map[string]any{
			"reason":     str(t.T("为什么判定已穷尽：一句话结论", "why the directions are judged exhausted: a one-sentence conclusion")),
			"covered":    str(t.T("已覆盖的方向/资产面清单（简要，逗号分隔）", "list of covered directions/asset surfaces (brief, comma-separated)")),
			"gaps":       str(t.T("可选：仍未覆盖但因范围/约束/授权不能测的部分，留给人工", "optional: parts still uncovered that cannot be tested because of scope/constraints/authorization, left to a human")),
			"unfinished": t.unfinishedParam(),
		}, "reason", "covered"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Reason, Covered, Gaps string
				Unfinished            []unfinishedDecision `json:"unfinished"`
			}
			_ = json.Unmarshal(in, &a)
			a.Reason = strings.TrimSpace(a.Reason)
			if a.Reason == "" || strings.TrimSpace(a.Covered) == "" {
				return actool.Errorf(tr(ctx, "reason 和 covered 必填", "reason and covered are required")), nil
			}
			active, err := t.ts.HasActiveIntent()
			if err != nil {
				return actool.Errorf(fmt.Sprintf(tr(ctx, "无法读取意图状态: %v", "cannot read intent states: %v"), err)), nil
			}
			if active {
				return actool.Errorf(tr(ctx, "拒绝：仍有 open/running 意图在推进，等它们结束后再判断", "refused: open/running intents are still in progress; judge again after they finish")), nil
			}
			finished, err := t.finishedIntentCount()
			if err != nil {
				return actool.Errorf(fmt.Sprintf(tr(ctx, "无法统计意图: %v", "cannot count intents: %v"), err)), nil
			}
			if finished < minFinishedIntentsForExhausted {
				return actool.Errorf(fmt.Sprintf(tr(ctx, "拒绝：仅完成 %d 个意图（下限 %d），探索还不充分；请继续派本质不同的方向", "refused: only %d intents finished (minimum %d), exploration is not thorough enough; keep dispatching substantively different directions"), finished, minFinishedIntentsForExhausted)), nil
			}
			refusal, dropped, err := t.closeGuard(a.Unfinished)
			if err != nil {
				return actool.Errorf(fmt.Sprintf(tr(ctx, "无法读取意图状态: %v", "cannot read intent states: %v"), err)), nil
			}
			if refusal != "" {
				return actool.Errorf(refusal), nil
			}
			payload := map[string]any{
				"summary":    tr(ctx, "【任务探索已穷尽】", "[Task exploration exhausted] ") + a.Reason,
				"detail":     tr(ctx, "已覆盖：", "Covered: ") + a.Covered,
				"confidence": "inferred",
			}
			if g := strings.TrimSpace(a.Gaps); g != "" {
				payload["detail"] = payload["detail"].(string) + tr(ctx, "\n未覆盖（需人工/授权）：", `
Not covered (needs a human/authorization): `) + g
			}
			if left := t.unfinishedAtClose(dropped); len(left) > 0 {
				payload["detail"] = payload["detail"].(string) + tr(ctx, "\n未测完的方向：\n", "\nDirections not fully tested:\n") + strings.Join(left, "\n")
			}
			// No anchors: they reference ASSETS. This used to pass the origin fact's node
			// id, which either violated the foreign key (the task could never end) or, when
			// an asset happened to have that id, marked an unrelated asset as tested.
			if _, err := t.ts.AddNode(db.KindFact, payload, 0, "confirmed", "planner", nil); err != nil {
				return actool.Errorf(fmt.Sprintf(tr(ctx, "记录结论失败: %v", "failed to record the conclusion: %v"), err)), nil
			}
			t.GoalMet = true // ends the task through the same engine path as goal_met
			t.Reason = exhaustedReasonPrefix + a.Reason
			return actool.Text(fmt.Sprintf(tr(ctx, "acknowledged: 已完成 %d 个意图，任务以「方向已穷尽」结束", "acknowledged: %d intents finished; the task ends as \"directions exhausted\""), finished)), nil
		})
}

// finishedIntentCount counts this task's intents in a terminal state.
func (t *ToolSet) finishedIntentCount() (int, error) {
	nodes, err := t.ts.ListByKind(db.KindIntent, 100000)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, x := range nodes {
		switch x.State {
		case "done", "exhausted", "blocked", "stopped":
			n++
		}
	}
	return n, nil
}
