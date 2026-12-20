package agent

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/norma/harness"
)

// runTrace retains the latest tool call so an interrupted run can identify the
// operation that was still in flight.
type runTrace struct {
	startedAt time.Time
	id        string
	name      string
	input     string
	at        time.Time
	pending   bool
}

func (t *runTrace) start(id, name, input string) {
	t.id, t.name, t.input, t.at, t.pending = id, name, input, time.Now(), true
}

func (t *runTrace) done(id string) {
	if id == t.id {
		t.pending = false
	}
}

var reasonHint = map[harness.TerminalReason]string{
	harness.ReasonCompleted:         "模型正常结束了本轮，但没有留下文字总结；事实和资产以本轮工具调用记录为准",
	harness.ReasonMaxTurns:          "达到步数上限(MaxTurns)：SDK 已执行收尾并写回事实和资产，意图会标记为 exhausted，供规划者换方向继续，而不是作为失败处理",
	harness.ReasonTimeout:           "达到单次运行的墙钟预算(MaxDuration)：到点会打断在跑的工具并就地进收尾，把已识别的事实和资产写回，意图会标记为 exhausted",
	harness.ReasonModelError:        "模型或 API 调用失败（网络、鉴权、限流、供应商 5xx 等），重试用尽后意图标记为 blocked——传输层故障导致这条意图基本没真正探成；查其执行过程（get_worker_trace）后再决定重派或换法",
	harness.ReasonBlockingLimit:     "上下文长度达到硬上限，请求在发出前被拦截；应收窄意图粒度或压缩工具返回",
	harness.ReasonPromptTooLong:     "提示词过长且上下文压缩重试已经用尽，无法继续执行",
	harness.ReasonImageError:        "当前模型不支持本轮多模态内容；请切换支持视觉的模型或避免工具返回图片",
	harness.ReasonStopHookPrevented: "Stop 钩子阻止本轮结束，随后未能继续；请检查任务 Guard 规则是否过严",
	harness.ReasonHookStopped:       "工具或钩子主动停止继续执行，例如越界目标或禁用命令；请检查最后一条 tool_result 的拦截说明",
	harness.ReasonAbortedStreaming:  "运行在模型输出流式生成阶段被取消",
	harness.ReasonAbortedTools:      "运行在工具执行阶段被取消",
}

// reasonHintEN is reasonHint in English.
var reasonHintEN = map[harness.TerminalReason]string{
	harness.ReasonCompleted:         "The model ended this round normally but left no text summary; the tool calls of this round are the record of facts and assets",
	harness.ReasonMaxTurns:          "Reached the step limit (MaxTurns): the SDK ran the wrap-up and wrote back facts and assets; the intent is marked exhausted so the planner can continue in another direction, not treated as a failure",
	harness.ReasonTimeout:           "Reached the single-run wall-clock budget (MaxDuration): when time is up the running tool is interrupted and wrap-up runs in place, writing back the identified facts and assets; the intent is marked exhausted",
	harness.ReasonModelError:        "The model or API call failed (network, auth, rate limit, provider 5xx, etc.); after retries ran out the intent is marked blocked: a transport-level failure means this intent was barely explored. Check its execution (get_worker_trace) before deciding to re-dispatch or change approach",
	harness.ReasonBlockingLimit:     "The context length hit the hard limit and the request was blocked before sending; narrow the intent or compress tool output",
	harness.ReasonPromptTooLong:     "The prompt is too long and the context-compaction retries are used up; execution cannot continue",
	harness.ReasonImageError:        "The current model does not support this round's multimodal content; switch to a vision-capable model or avoid tools returning images",
	harness.ReasonStopHookPrevented: "A Stop hook prevented this round from ending and it could not continue afterwards; check whether the task Guard rules are too strict",
	harness.ReasonHookStopped:       "A tool or hook stopped execution on purpose, e.g. an out-of-scope target or a forbidden command; check the blocking note in the last tool_result",
	harness.ReasonAbortedStreaming:  "The run was cancelled while the model was streaming output",
	harness.ReasonAbortedTools:      "The run was cancelled while tools were executing",
}

// terminalText renders a terminal event with no final text into a compact summary
// and a Markdown detail block.
func terminalText(ctx context.Context, term *harness.Terminal, tr *runTrace) (string, string) {
	lang := LangFrom(ctx)
	reason := term.Reason
	aborted := reason == harness.ReasonAbortedStreaming || reason == harness.ReasonAbortedTools
	// Prompt may return ctx.Err directly without a terminal event. Preserve the
	// cancellation cause instead of falling back to an empty/unknown terminal reason.
	if reason == "" && ctx.Err() != nil {
		aborted = true
	}

	var sum string
	if aborted {
		_, short, _, ok := AbortReasonLang(ctx, lang)
		if !ok {
			short = lang.T("未能取得取消原因", "could not get the cancellation cause")
		}
		stage := lang.T("执行过程中", "during execution")
		switch reason {
		case harness.ReasonAbortedStreaming:
			stage = lang.T("模型输出阶段", "the model output stage")
		case harness.ReasonAbortedTools:
			stage = lang.T("工具执行阶段", "the tool execution stage")
		}
		sum = lang.T("（运行被中断：", "(Run interrupted: ") + short + lang.T("；停在", "; stopped in ") + stage + progressSuffix(lang, term, tr) + lang.T("，未完成）", ", not finished)")
	} else if reason == harness.ReasonMaxTurns || reason == harness.ReasonTimeout {
		sum = lang.T("（达到运行预算上限(", "(Reached the run budget limit (") + string(reason) + lang.T(")，已收尾写回事实", "), wrapped up and wrote back facts") + progressSuffix(lang, term, tr) + lang.T("；本次无文字总结）", "; no text summary this time)")
	} else {
		hint := terminalReasonHint(lang, reason)
		sum = lang.T("（无文字总结，终态 ", "(No text summary, terminal state ") + terminalReasonLabel(reason) + "：" + firstLine(hint, 80) + "）"
	}

	var b strings.Builder
	b.WriteString(sum)
	b.WriteString("\n\n")
	displayReason := terminalReasonLabel(reason)
	fmt.Fprintf(&b, lang.T("- **终态**: `%s` - %s\n", "- **Terminal state**: `%s` - %s\n"), displayReason, terminalReasonHint(lang, reason))
	if aborted {
		code, _, why, ok := AbortReasonLang(ctx, lang)
		if ok {
			fmt.Fprintf(&b, lang.T("- **中断原因** (`%s`): %s\n", "- **Interruption cause** (`%s`): %s\n"), code, why)
		} else {
			b.WriteString(lang.T("- **中断原因**: 无法取得；取消方可能没有通过 context.WithCancelCause 附加具名原因\n", `- **Interruption cause**: unavailable; the canceller probably attached no named cause with context.WithCancelCause
`))
		}
	}
	if term.Err != nil {
		fmt.Fprintf(&b, lang.T("- **底层错误**: `%v`\n", "- **Underlying error**: `%v`\n"), term.Err)
	}
	if aborted && strings.TrimSpace(term.Text) != "" {
		b.WriteString(lang.T("- **取消前已生成的部分输出**:\n\n", `- **Partial output generated before cancellation**:

`))
		b.WriteString(term.Text)
		b.WriteString("\n\n")
	}
	if term.Turns > 0 {
		fmt.Fprintf(&b, lang.T("- **已执行**: %d 轮模型回合\n", `- **Executed**: %d model turns
`), term.Turns)
	}
	if !tr.startedAt.IsZero() {
		fmt.Fprintf(&b, lang.T("- **本次运行耗时**: %s\n", `- **Run time**: %s
`), roundDur(time.Since(tr.startedAt)))
	}
	if u := term.Usage; u.InputTokens+u.OutputTokens+u.CacheReadTokens+u.CacheWriteTokens > 0 {
		fmt.Fprintf(&b, lang.T("- **累计 token**: 输入 %d / 输出 %d / 缓存读 %d / 缓存写 %d\n", `- **Total tokens**: input %d / output %d / cache read %d / cache write %d
`),
			u.InputTokens, u.OutputTokens, u.CacheReadTokens, u.CacheWriteTokens)
	}
	if tr.name == "" {
		b.WriteString(lang.T("- **工具调用**: 本次运行还没有发出工具调用就结束了\n", `- **Tool calls**: the run ended before issuing any tool call
`))
	} else if tr.pending {
		fmt.Fprintf(&b, lang.T("- **中断时正在执行的工具**: `%s`（已运行 %s，**未返回结果**）\n\n  ```json\n  %s\n  ```\n", "- **Tool running at interruption**: `%s` (running for %s, **no result returned**)\n\n  ```json\n  %s\n  ```\n"),
			tr.name, roundDur(time.Since(tr.at)), firstLine(tr.input, 300))
	} else {
		fmt.Fprintf(&b, lang.T("- **中断前最后一个工具**: `%s`（已正常返回）\n", "- **Last tool before interruption**: `%s` (returned normally)\n"), tr.name)
	}
	return sum, b.String()
}

func terminalReasonLabel(reason harness.TerminalReason) string {
	if reason == "" {
		return "context_canceled"
	}
	return string(reason)
}

func terminalReasonHint(lang Lang, reason harness.TerminalReason) string {
	if lang == LangEN {
		if hint := reasonHintEN[reason]; hint != "" {
			return hint
		}
	} else if hint := reasonHint[reason]; hint != "" {
		return hint
	}
	if reason == "" {
		return lang.T("运行的 context 已取消，但底层没有产生 Terminal 事件", "The run's context was cancelled, but no Terminal event was produced underneath")
	}
	return lang.T("未知终态；harness 可能新增了 TerminalReason，请补充 reasonHint", "Unknown terminal state; the harness may have added a TerminalReason, add it to reasonHint")
}

func progressSuffix(lang Lang, term *harness.Terminal, tr *runTrace) string {
	var parts []string
	if term.Turns > 0 {
		parts = append(parts, fmt.Sprintf(lang.T("%d 轮", "%d turns"), term.Turns))
	}
	if !tr.startedAt.IsZero() {
		parts = append(parts, roundDur(time.Since(tr.startedAt)))
	}
	if len(parts) == 0 {
		return ""
	}
	return lang.T("，已运行 ", ", ran ") + strings.Join(parts, " / ")
}

func roundDur(d time.Duration) string {
	switch {
	case d < time.Minute:
		return d.Round(100 * time.Millisecond).String()
	case d < time.Hour:
		return d.Round(time.Second).String()
	default:
		return d.Round(time.Minute).String()
	}
}
