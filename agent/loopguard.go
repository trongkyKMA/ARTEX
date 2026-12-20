package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// loopGuard is the per-run loop breaker for workers. Upstream artex aborts the
// run (ErrFailLoopDetected / ErrPollLoopDetected) and lets the engine settle it
// into an operator handoff; this fork's engine has no such settle path, so the
// guard steers the model instead:
//
//   - detection runs in captureRunSession over the run's tool_use/tool_result
//     events (it sees every tool, including the SDK-added WebFetch/TaskOutput);
//   - enforcement runs in guardedTool.Call (assembly.go), which wraps every tool
//     that goes through AugmentTools (built-ins Bash/sleep/Read/…, domain tools,
//     MCP, skills): a call that would repeat a detected loop is refused without
//     running, and a pending notice is appended to the next tool result.
//
// norma v0.4.3's PostToolUse hook cannot rewrite a result, and the session's
// HookRunner is fixed before captureRunSession runs, so the tool wrapper is the
// only place a message can be injected into a result. The guard rides on the
// run ctx (harness passes it down to every tool Call), so the state is scoped
// to one captureRunSession call.
type loopGuard struct {
	mu      sync.Mutex
	fail    *failLoopDetector
	poll    *pollLoopDetector
	tripped map[string]int // tool+"\x00"+canonical input -> identical failure count
	notices []string       // one-shot notices for the next guarded tool result
	lang    Lang           // language of the messages put in front of the model
}

func newLoopGuard(lang Lang) *loopGuard {
	return &loopGuard{fail: newFailLoopDetector(), poll: newPollLoopDetector(), tripped: map[string]int{}, lang: lang}
}

// loopGuardTag prefixes every message the guard puts in front of the model, so
// the detectors can recognise (and skip) the guard's own output.
const loopGuardTag = "【循环防护】"

// loopGuardTagEN is loopGuardTag for English runs; both are recognised.
const loopGuardTagEN = "[Loop guard]"

type loopGuardKey struct{}

func withLoopGuard(ctx context.Context, g *loopGuard) context.Context {
	return context.WithValue(ctx, loopGuardKey{}, g)
}

func loopGuardFrom(ctx context.Context) *loopGuard {
	g, _ := ctx.Value(loopGuardKey{}).(*loopGuard)
	return g
}

// loopGuardEnabled scopes the guard to worker runs: only workers attach a
// RunInfo with an IntentID. Planner / main agent / chat / goal runs share
// captureRunSession but run without the guard.
func loopGuardEnabled(ctx context.Context) bool { return RunInfoFrom(ctx).IntentID > 0 }

// onToolUse feeds a tool_use event to the detectors.
func (g *loopGuard) onToolUse(toolUseID, toolName, input string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.poll.onToolUse(toolUseID, toolName, input)
	g.fail.onToolUse(toolUseID, toolName, input)
}

// onToolResult feeds a tool_result event to the detectors and returns a short
// description of a loop that was just detected ("" if none), for the activity
// trace / log. Detecting a loop arms the guard for the next guarded call.
func (g *loopGuard) onToolResult(toolUseID, output string, isError bool) string {
	if g == nil {
		return ""
	}
	output, ours := stripLoopGuardNotice(output)
	g.mu.Lock()
	defer g.mu.Unlock()
	if ours {
		// The guard's own refusal: drop the pending entries, count nothing.
		delete(g.fail.pending, toolUseID)
		delete(g.poll.pending, toolUseID)
		return ""
	}
	var events []string
	if g.poll.onToolResult(toolUseID, output, isError) {
		if g.poll.repeats >= pollLoopRepeatThreshold {
			events = append(events, fmt.Sprintf(g.lang.T("轮询循环：同一只读轮询 %d 次返回相同输出（中间有 sleep）", "polling loop: the same read-only poll returned the same output %d times (with sleeps in between)"), g.poll.repeats))
		} else {
			events = append(events, fmt.Sprintf(g.lang.T("轮询循环：连续 %d 次纯 sleep", "polling loop: %d pure sleeps in a row"), g.poll.sleepStreak))
		}
		g.addNotice(g.lang.T(pollLoopNotice, pollLoopNoticeEN))
	}
	if ferr := g.fail.onToolResult(toolUseID, output, isError); ferr != nil {
		g.tripped[ferr.Tool+"\x00"+ferr.Input] = ferr.Count
		events = append(events, fmt.Sprintf(g.lang.T("重复失败：%s 以相同参数 %d 次返回相同错误", "repeated failure: %s returned the same error %d times with the same arguments"), ferr.Tool, ferr.Count))
		g.addNotice(fmt.Sprintf(g.lang.T(failLoopNoticeFmt, failLoopNoticeFmtEN), ferr.Tool, ferr.Count))
	}
	return strings.Join(events, "；")
}

func (g *loopGuard) addNotice(n string) {
	for _, have := range g.notices {
		if have == n {
			return
		}
	}
	g.notices = append(g.notices, n)
}

// beforeCall refuses a call that would only continue a detected loop. The
// refusal message replaces the tool's result; the tool does not run.
func (g *loopGuard) beforeCall(toolName string, input json.RawMessage) (actool.Result, bool) {
	if g == nil {
		return actool.Result{}, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	in := string(input)
	if n, ok := g.tripped[toolName+"\x00"+canonicalToolInput(in)]; ok {
		g.notices = nil // the refusal says it all
		return actool.Errorf(fmt.Sprintf(g.lang.T(failLoopRefusalFmt, failLoopRefusalFmtEN), toolName, n)), true
	}
	if g.poll.shouldRefuse(toolName, in) {
		g.notices = nil
		return actool.Errorf(g.lang.T(pollLoopRefusal, pollLoopRefusalEN)), true
	}
	return actool.Result{}, false
}

// afterCall appends any pending one-shot notice to a guarded tool's result.
func (g *loopGuard) afterCall(res actool.Result) actool.Result {
	if g == nil {
		return res
	}
	g.mu.Lock()
	notices := g.notices
	g.notices = nil
	g.mu.Unlock()
	if len(notices) == 0 {
		return res
	}
	res.Content = append(res.Content, llm.TextBlock("\n"+strings.Join(notices, "\n")))
	return res
}

// stripLoopGuardNotice removes a notice the guard appended to a tool result so
// the detectors hash the tool's own output; ours reports a result that is
// entirely a guard refusal.
func stripLoopGuardNotice(output string) (string, bool) {
	trimmed := strings.TrimSpace(output)
	for _, tag := range []string{loopGuardTag, loopGuardTagEN} {
		if strings.HasPrefix(trimmed, tag) || strings.HasPrefix(trimmed, "Error: "+tag) {
			return output, true
		}
	}
	for _, tag := range []string{loopGuardTag, loopGuardTagEN} {
		if i := strings.Index(output, "\n"+tag); i >= 0 {
			return strings.TrimRight(output[:i], "\n"), false
		}
	}
	return output, false
}

const (
	failLoopNoticeFmt = loopGuardTag + "%s 以完全相同的参数已连续 %d 次返回相同错误。重复同一调用不会得到不同结果，再发起完全相同的调用将被直接拒绝：请换方法/参数/工具，或基于已有证据写回事实并结束本意图。"

	failLoopRefusalFmt = loopGuardTag + "本次调用未执行：%s 以完全相同的参数已 %d 次返回相同错误，重试不会改变结果。请改变做法（换参数、换工具、先排查报错原因），或者把已确认的结论（含否定结论）写回事实后结束本意图。"

	pollLoopNotice = loopGuardTag + "检测到轮询循环：反复 sleep 后读取同一输出却没有任何新内容。不要继续 sleep+轮询：后台任务请用 TaskOutput(block=true) 一次性等待，或先推进本意图的其他步骤、稍后只读一次；若迟迟无产出，记下现状后收尾。"

	pollLoopRefusal = loopGuardTag + "本次调用未执行：你在重复 sleep/轮询，而输出一直没有变化。停止轮询——后台任务请用 TaskOutput(block=true) 一次性等待结果，或先做本意图的其他步骤、之后只读取一次；没有新进展就把现状写回事实并结束本意图。"
)

const (
	failLoopNoticeFmtEN = loopGuardTagEN + " %s has returned the same error %d times in a row with exactly the same arguments. Repeating the same call will not give a different result, and another identical call will be refused: change the method/arguments/tool, or write back a fact from the evidence you have and end this intent."

	failLoopRefusalFmtEN = loopGuardTagEN + " This call was not executed: %s has returned the same error %d times with exactly the same arguments, and retrying will not change the result. Change approach (other arguments, another tool, investigate the error first), or write the confirmed conclusion (including a negative one) back as a fact and end this intent."

	pollLoopNoticeEN = loopGuardTagEN + " Polling loop detected: repeated sleeps followed by reading the same output with nothing new. Do not keep sleeping and polling: wait for a background task once with TaskOutput(block=true), or move on with other steps of this intent and read once later; if nothing comes out for long, record the current state and wrap up."

	pollLoopRefusalEN = loopGuardTagEN + " This call was not executed: you keep sleeping/polling and the output has not changed. Stop polling: wait for a background task's result once with TaskOutput(block=true), or do other steps of this intent and read only once afterwards; if there is no new progress, write the current state back as a fact and end this intent."
)
