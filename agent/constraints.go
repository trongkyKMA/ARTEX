package agent

import (
	"strings"

	"github.com/Autumn-27/artex/db"
)

// constraintBlock renders this task's operation constraints (task_constraints) as a
// high-priority block appended to the planner/worker system prompt. allow/deny are
// grouped; empty string when there are no constraints (or ts is nil). The framing
// deliberately puts these ABOVE the exploration/expansion heuristics so a declared
// boundary wins the tug-of-war against "chase another entry surface".
func constraintBlock(lang Lang, ts *db.ExplorationStore) string {
	if ts == nil {
		return ""
	}
	rows, err := ts.ListConstraints()
	if err != nil || len(rows) == 0 {
		return ""
	}
	var allow, deny []string
	for _, c := range rows {
		text := strings.TrimSpace(c.Text)
		if text == "" {
			continue
		}
		if c.Kind == "allow" {
			allow = append(allow, "- "+text)
		} else {
			deny = append(deny, "- "+text)
		}
	}
	if len(allow) == 0 && len(deny) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(lang.T("\n\n【操作约束（最高优先级，凌驾于下方一切探索/拓面启发式；每生成一条意图、每执行一个动作前都必须先自检是否违反，违反即不得进行）】：", `

[Operation constraints (highest priority, above every exploration/surface-widening heuristic below; before generating each intent and before every action, check whether it violates them; if it does, it must not be done)]:`))
	if len(allow) > 0 {
		b.WriteString(lang.T("\n允许的操作：\n", `
Allowed operations:
`))
		b.WriteString(strings.Join(allow, "\n"))
	}
	if len(deny) > 0 {
		b.WriteString(lang.T("\n禁止的操作：\n", `
Forbidden operations:
`))
		b.WriteString(strings.Join(deny, "\n"))
	}
	b.WriteString(lang.T("\n（发现约束之外的新目标/新端口/新主机，不等于获得授权：除非它落在上述允许范围内，否则记为 out-of-scope 事实并跳过，不得为其派生意图或执行动作。）", `
(Finding a new target/port/host outside the constraints does not grant authorization: unless it falls within the allowed scope above, record it as an out-of-scope fact and skip it; never derive an intent or take an action for it.)`))
	return b.String()
}
