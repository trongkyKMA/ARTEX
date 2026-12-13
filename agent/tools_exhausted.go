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
//   - at least minFinishedIntentsForExhausted intents must have finished.
//
// The conclusion is written as a fact so the report / UI shows why the task ended.
func (t *ToolSet) declareExhausted() actool.CoreTool {
	return writeTool("declare_exhausted",
		"【范围内方向已穷尽、结束任务】仅当：目标仍未达成，但你已核对 recent_done / stagnation / 事实，确认范围内所有有价值的方向都已测过（done，或 exhausted/blocked 已按 trace 续派/换打法过）、再派只会是换措辞重复时才调。系统会校验：当前不得有 open/running 意图，且已完成意图数需达到下限；不满足会被拒绝。调用后任务结束，结论作为事实记录。不要用它来“结束本轮”——本轮无新意图直接结束即可。",
		obj(map[string]any{
			"reason":  str("为什么判定已穷尽：一句话结论"),
			"covered": str("已覆盖的方向/资产面清单（简要，逗号分隔）"),
			"gaps":    str("可选：仍未覆盖但因范围/约束/授权不能测的部分，留给人工"),
		}, "reason", "covered"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Reason, Covered, Gaps string }
			_ = json.Unmarshal(in, &a)
			a.Reason = strings.TrimSpace(a.Reason)
			if a.Reason == "" || strings.TrimSpace(a.Covered) == "" {
				return actool.Errorf("reason 和 covered 必填"), nil
			}
			active, err := t.ts.HasActiveIntent()
			if err != nil {
				return actool.Errorf(fmt.Sprintf("无法读取意图状态: %v", err)), nil
			}
			if active {
				return actool.Errorf("拒绝：仍有 open/running 意图在推进，等它们结束后再判断"), nil
			}
			finished, err := t.finishedIntentCount()
			if err != nil {
				return actool.Errorf(fmt.Sprintf("无法统计意图: %v", err)), nil
			}
			if finished < minFinishedIntentsForExhausted {
				return actool.Errorf(fmt.Sprintf("拒绝：仅完成 %d 个意图（下限 %d），探索还不充分；请继续派本质不同的方向", finished, minFinishedIntentsForExhausted)), nil
			}
			payload := map[string]any{
				"summary":    "【任务探索已穷尽】" + a.Reason,
				"detail":     "已覆盖：" + a.Covered,
				"confidence": "inferred",
			}
			if g := strings.TrimSpace(a.Gaps); g != "" {
				payload["detail"] = payload["detail"].(string) + "\n未覆盖（需人工/授权）：" + g
			}
			origin, _ := t.ts.OriginFactID()
			var anchors []int64
			if origin > 0 {
				anchors = []int64{origin}
			}
			if _, err := t.ts.AddNode(db.KindFact, payload, 0, "confirmed", "planner", anchors); err != nil {
				return actool.Errorf(fmt.Sprintf("记录结论失败: %v", err)), nil
			}
			t.GoalMet = true // ends the task through the same engine path as goal_met
			t.Reason = exhaustedReasonPrefix + a.Reason
			return actool.Text(fmt.Sprintf("acknowledged: 已完成 %d 个意图，任务以「方向已穷尽」结束", finished)), nil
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
