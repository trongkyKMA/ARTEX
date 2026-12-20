package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func TestFailLoopDetector(t *testing.T) {
	type step struct {
		id        string
		tool      string
		input     string
		output    string
		isError   bool
		noToolUse bool
		want      bool // onToolResult returns a *FailLoopError on this step
	}
	cases := []struct {
		name  string
		steps []step
	}{
		{
			name: "three_identical_failures_trigger",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "ls: cannot access '/nope': No such file or directory\n\n[exit code 2]", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /nope"}`, output: "ls: cannot access '/nope': No such file or directory\n\n[exit code 2]", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"ls /nope"}`, output: "ls: cannot access '/nope': No such file or directory\n\n[exit code 2]", isError: true, want: true},
			},
		},
		{
			name: "two_failures_do_not_trigger",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
			},
		},
		{
			name: "different_inputs_do_not_accumulate",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /a"}`, output: "missing", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /a"}`, output: "missing", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"ls /b"}`, output: "missing", isError: true},
				{id: "4", tool: "Bash", input: `{"command":"ls /b"}`, output: "missing", isError: true},
				{id: "5", tool: "Bash", input: `{"command":"ls /c"}`, output: "missing", isError: true},
			},
		},
		{
			name: "same_call_failing_three_times_triggers_even_when_interleaved",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /a"}`, output: "missing", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /b"}`, output: "missing", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"ls /a"}`, output: "missing", isError: true},
				{id: "4", tool: "Bash", input: `{"command":"ls /b"}`, output: "missing", isError: true},
				{id: "5", tool: "Bash", input: `{"command":"ls /a"}`, output: "missing", isError: true, want: true},
			},
		},
		{
			name: "different_error_text_does_not_accumulate",
			steps: []step{
				{id: "1", tool: "WebFetch", input: `{"url":"https://x.ctf/api"}`, output: "timeout after 5s", isError: true},
				{id: "2", tool: "WebFetch", input: `{"url":"https://x.ctf/api"}`, output: "connection refused", isError: true},
				{id: "3", tool: "WebFetch", input: `{"url":"https://x.ctf/api"}`, output: "timeout after 5s", isError: true},
			},
		},
		{
			name: "success_on_same_call_resets_count",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"curl -s https://x.ctf"}`, output: "refused", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"curl -s https://x.ctf"}`, output: "refused", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"curl -s https://x.ctf"}`, output: "ok 200"},
				{id: "4", tool: "Bash", input: `{"command":"curl -s https://x.ctf"}`, output: "refused", isError: true},
				{id: "5", tool: "Bash", input: `{"command":"curl -s https://x.ctf"}`, output: "refused", isError: true},
			},
		},
		{
			name: "interleaved_other_tools_do_not_hide_the_loop",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "2", tool: "Read", input: `{"file_path":"/etc/hostname"}`, output: "other error", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "4", tool: "Read", input: `{"file_path":"/etc/hosts"}`, output: "another error", isError: true},
				{id: "5", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true, want: true},
			},
		},
		{
			name: "untrusted_fence_nonce_differences_are_ignored",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "<<<UNTRUSTED_OUTPUT aaaa1111>>>>\nmissing\n\n[exit code 2]\n<<<END_UNTRUSTED_OUTPUT aaaa1111>>>>", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /nope"}`, output: "<<<UNTRUSTED_OUTPUT bbbb2222>>>>\nmissing\n\n[exit code 2]\n<<<END_UNTRUSTED_OUTPUT bbbb2222>>>>", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"ls /nope"}`, output: "<<<UNTRUSTED_OUTPUT cccc3333>>>>\nmissing\n\n[exit code 2]\n<<<END_UNTRUSTED_OUTPUT cccc3333>>>>", isError: true, want: true},
			},
		},
		{
			name: "json_formatting_differences_are_the_same_call",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "2", tool: "Bash", input: `{ "command" : "ls /nope" }`, output: "missing", isError: true},
				{id: "3", tool: "Bash", input: "{\"command\":\"ls /nope\"}", output: "missing", isError: true, want: true},
			},
		},
		{
			name: "results_without_a_pending_call_are_ignored",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "x1", output: "orphan result", isError: true, noToolUse: true},
				{id: "x2", output: "orphan result", isError: true, noToolUse: true},
				{id: "x3", output: "orphan result", isError: true, noToolUse: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
			},
		},
		{
			// Hook denials (intercept rules, approval waits, planner steering) and
			// permission refusals never ran the tool: an approval wait is retried
			// verbatim by design, so identical refusals must not trip the guard,
			// and they must not hide or clear the real failures around them.
			name: "hook_and_permission_refusals_are_not_counted",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"ls /nope"}`, output: "Blocked by hook: awaiting operator approval", isError: true},
				{id: "4", tool: "Bash", input: `{"command":"ls /nope"}`, output: "Blocked by hook: awaiting operator approval", isError: true},
				{id: "5", tool: "Bash", input: `{"command":"ls /nope"}`, output: "Tool call was not permitted: denied", isError: true},
				{id: "6", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true, want: true},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := newFailLoopDetector()
			for i, st := range tc.steps {
				if !st.noToolUse {
					d.onToolUse(st.id, st.tool, st.input)
				}
				got := d.onToolResult(st.id, st.output, st.isError)
				if (got != nil) != st.want {
					t.Fatalf("step %d (%s): got triggered=%v (err=%v), want %v", i, st.tool, got != nil, got, st.want)
				}
			}
		})
	}
}

func TestFailLoopErrorMatchesSentinel(t *testing.T) {
	d := newFailLoopDetector()
	for i := 1; i <= 2; i++ {
		d.onToolUse(fmt.Sprint(i), "record_coverage", `{"summary":"x"}`)
		d.onToolResult(fmt.Sprint(i), "record_coverage requires a task context", true)
	}
	d.onToolUse("3", "record_coverage", `{"summary":"x"}`)
	err := d.onToolResult("3", "record_coverage requires a task context", true)
	if err == nil {
		t.Fatal("expected the third identical failure to trigger")
	}
	if !errors.Is(err, ErrFailLoopDetected) {
		t.Fatalf("errors.Is(err, ErrFailLoopDetected) = false for %T", err)
	}
	var flErr *FailLoopError
	if !errors.As(err, &flErr) || flErr.Tool != "record_coverage" || flErr.Count != 3 || flErr.Input != `{"summary":"x"}` {
		t.Fatalf("errors.As extraction = %+v, want record_coverage x3", flErr)
	}
}

func TestFailLoopCanonicalToolInput(t *testing.T) {
	if got, want := canonicalToolInput(`{ "command" : "ls /x" , "b":1}`), `{"b":1,"command":"ls /x"}`; got != want {
		t.Fatalf("canonicalToolInput = %q, want %q", got, want)
	}
	if got, want := canonicalToolInput("  ls    /x \n"), "ls /x"; got != want {
		t.Fatalf("non-JSON canonicalToolInput = %q, want %q", got, want)
	}
}

// TestFailLoopGuardScopedToWorkers pins the worker-only scoping: only worker
// runs attach a RunInfo with an IntentID.
func TestFailLoopGuardScopedToWorkers(t *testing.T) {
	if loopGuardEnabled(context.Background()) {
		t.Fatal("loop guard must be off without RunInfo")
	}
	if loopGuardEnabled(WithRunInfo(context.Background(), RunInfo{TaskID: 1, ExplorationID: 2})) {
		t.Fatal("loop guard must be off for planner/main-agent runs (no IntentID)")
	}
	if !loopGuardEnabled(WithRunInfo(context.Background(), RunInfo{TaskID: 1, IntentID: 7})) {
		t.Fatal("loop guard must be on for worker runs")
	}
}

// TestFailLoopGuardRefusesAndNotifies drives the guard the way captureRunSession
// and guardedTool do: the 4th identical failing call is refused without
// running, and the next different call carries a one-shot notice.
func TestFailLoopGuardRefusesAndNotifies(t *testing.T) {
	var runs atomic.Int32
	failing := guardPanic(actool.Build(actool.Spec{
		Name: "probe", Schema: obj(map[string]any{"q": map[string]any{"type": "string"}}),
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			runs.Add(1)
			return actool.Errorf("connection refused"), nil
		},
	}))
	g := newLoopGuard(LangZH)
	ctx := withLoopGuard(context.Background(), g)
	call := func(id, input string) (string, bool) {
		g.onToolUse(id, "probe", input)
		res, err := failing.Call(ctx, json.RawMessage(input), &actool.ToolContext{ToolUseID: id})
		if err != nil {
			t.Fatal(err)
		}
		out := blocksText(res.Content)
		g.onToolResult(id, out, res.IsError)
		return out, res.IsError
	}
	for i := 1; i <= 3; i++ {
		call(fmt.Sprint(i), `{"q":"a"}`)
	}
	if runs.Load() != 3 {
		t.Fatalf("runs = %d, want 3", runs.Load())
	}
	out, isErr := call("4", `{ "q" : "a" }`) // same call, different formatting
	if runs.Load() != 3 || !isErr || !strings.HasPrefix(out, loopGuardTag) {
		t.Fatalf("4th identical call: runs=%d isErr=%v out=%q, want refused without running", runs.Load(), isErr, out)
	}
	// A different call still runs; the refusal already delivered the message,
	// so no extra notice is appended.
	if out, _ = call("5", `{"q":"b"}`); runs.Load() != 4 || strings.Contains(out, loopGuardTag) {
		t.Fatalf("different call: runs=%d out=%q", runs.Load(), out)
	}
	// Refusals are not counted as failures of their own.
	if n := g.tripped["probe\x00"+`{"q":"a"}`]; n != 3 {
		t.Fatalf("tripped count = %d, want 3", n)
	}

	// Fresh guard: after the 3rd failure, a different next call gets the notice once.
	g2 := newLoopGuard(LangZH)
	ctx2 := withLoopGuard(context.Background(), g2)
	for i := 1; i <= 3; i++ {
		id := fmt.Sprint(i)
		g2.onToolUse(id, "probe", `{"q":"a"}`)
		res, _ := failing.Call(ctx2, json.RawMessage(`{"q":"a"}`), &actool.ToolContext{ToolUseID: id})
		if ev := g2.onToolResult(id, blocksText(res.Content), res.IsError); (ev != "") != (i == 3) {
			t.Fatalf("step %d: event=%q", i, ev)
		}
	}
	res, _ := failing.Call(ctx2, json.RawMessage(`{"q":"c"}`), &actool.ToolContext{ToolUseID: "4"})
	if out := blocksText(res.Content); !strings.Contains(out, loopGuardTag) {
		t.Fatalf("next call missing notice: %q", out)
	}
	res, _ = failing.Call(ctx2, json.RawMessage(`{"q":"d"}`), &actool.ToolContext{ToolUseID: "5"})
	if out := blocksText(res.Content); strings.Contains(out, loopGuardTag) {
		t.Fatalf("notice must be one-shot, got %q", out)
	}
}

// loopScriptProvider replays scripted tool calls (one per turn), then ends.
type loopScriptProvider struct {
	mu    sync.Mutex
	steps []llm.ContentBlock
	i     int
}

func (p *loopScriptProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.i < len(p.steps) {
		b := p.steps[p.i]
		p.i++
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{b}}, "tool_use", llm.Usage{}, nil
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
}

func (p *loopScriptProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(y func(llm.StreamEvent, error) bool) {
		msg, stop, _, _ := p.Complete(ctx, req)
		for _, b := range msg.Content {
			if b.Type == llm.BlockToolUse {
				if !y(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: b.ID, ToolName: b.Name}, nil) ||
					!y(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(b.Input)}, nil) {
					return
				}
			} else if !y(llm.StreamEvent{Type: llm.SETextDelta, Text: b.Text}, nil) {
				return
			}
		}
		if y(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop}, nil) {
			y(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
		}
	}
}

func loopToolUse(id, name, input string) llm.ContentBlock {
	return llm.ContentBlock{Type: llm.BlockToolUse, ID: id, Name: name, Input: json.RawMessage(input)}
}

// runLoopScript runs a scripted session through captureRun with the given
// tools wrapped exactly as AugmentTools wraps them.
func runLoopScript(t *testing.T, ctx context.Context, steps []llm.ContentBlock, tools ...actool.CoreTool) []db.Activity {
	t.Helper()
	for i := range tools {
		tools[i] = guardPanic(tools[i])
	}
	var acts []db.Activity
	var mu sync.Mutex
	_, _, err := captureRun(ctx, agentcore.Options{
		Provider: &loopScriptProvider{steps: steps}, Tools: tools, PermissionMode: permission.ModeBypass,
		NonStreaming: true, MaxTurns: len(steps) + 2, WorkingDir: t.TempDir(),
	}, "go", func(a db.Activity) { mu.Lock(); acts = append(acts, a); mu.Unlock() })
	if err != nil {
		t.Fatalf("captureRun: %v", err)
	}
	return acts
}

func TestFailLoopGuardEndToEnd(t *testing.T) {
	newProbe := func(runs *atomic.Int32) actool.CoreTool {
		return actool.Build(actool.Spec{
			Name: "probe", Schema: obj(map[string]any{"q": map[string]any{"type": "string"}}),
			Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
				runs.Add(1)
				return actool.Errorf("connection refused"), nil
			},
		})
	}
	steps := []llm.ContentBlock{
		loopToolUse("t1", "probe", `{"q":"a"}`), loopToolUse("t2", "probe", `{"q":"a"}`),
		loopToolUse("t3", "probe", `{"q":"a"}`), loopToolUse("t4", "probe", `{"q":"a"}`),
	}

	t.Run("worker", func(t *testing.T) {
		var runs atomic.Int32
		ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 1, IntentID: 9})
		acts := runLoopScript(t, ctx, steps, newProbe(&runs))
		if runs.Load() != 3 {
			t.Fatalf("tool ran %d times, want 3 (4th refused)", runs.Load())
		}
		var system, refused bool
		for _, a := range acts {
			if a.Kind == "system" && strings.Contains(a.Summary, "probe") {
				system = true
			}
			if a.Kind == "tool_result" && a.ToolUseID == "t4" && strings.HasPrefix(a.Detail, loopGuardTag) {
				refused = true
			}
		}
		if !system || !refused {
			t.Fatalf("system activity=%v refused=%v; activities=%+v", system, refused, acts)
		}
	})

	t.Run("planner_unguarded", func(t *testing.T) {
		var runs atomic.Int32
		ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 1})
		runLoopScript(t, ctx, steps, newProbe(&runs))
		if runs.Load() != 4 {
			t.Fatalf("planner run: tool ran %d times, want 4 (guard is worker-only)", runs.Load())
		}
	})
}
