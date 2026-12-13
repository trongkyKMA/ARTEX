package agent

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

type antiPollStep struct {
	id, tool, input, output string
	isError, want           bool
}

func TestAntiPollDetector(t *testing.T) {
	cases := []struct {
		name  string
		steps []antiPollStep
	}{
		{
			name: "three_identical_webfetch_polls_interleaved_with_sleep_triggers",
			steps: []antiPollStep{
				{id: "1", tool: "WebFetch", input: `{"url":"https://a.ctf/api/v1/estate"}`, output: `{"records":173}`},
				{id: "s1", tool: "sleep", input: `{"seconds":60}`, output: "slept 60s"},
				{id: "2", tool: "WebFetch", input: `{"url":"https://a.ctf/api/v1/estate"}`, output: `{"records":173}`},
				{id: "s2", tool: "Sleep", input: `{"seconds":60}`, output: "slept 60s"},
				{id: "3", tool: "WebFetch", input: `{"url":"https://a.ctf/api/v1/estate"}`, output: `{"records":173}`, want: true},
			},
		},
		{
			name: "bash_curl_get_and_bash_sleep_triggers_on_third_repeat",
			steps: []antiPollStep{
				{id: "1", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "churned"},
				{id: "s1", tool: "Bash", input: `{"command":"sleep 30"}`, output: ""},
				{id: "2", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "churned"},
				{id: "s2", tool: "Bash", input: `{"command":"sleep 30"}`, output: ""},
				{id: "3", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "churned", want: true},
			},
		},
		{
			name: "sleep_and_tail_in_one_command_triggers",
			steps: []antiPollStep{
				{id: "1", tool: "Bash", input: `{"command":"sleep 30 && tail -5 scan.log"}`, output: "scanning..."},
				{id: "2", tool: "Bash", input: `{"command":"sleep 30 && tail -5 scan.log"}`, output: "scanning..."},
				{id: "3", tool: "Bash", input: `{"command":"sleep  30 &&  tail -5 scan.log"}`, output: "scanning...", want: true},
			},
		},
		{
			name: "taskoutput_poll_with_sleep_triggers",
			steps: []antiPollStep{
				{id: "1", tool: "TaskOutput", input: `{"task_id":"task_1"}`, output: "[task task_1 | running]\n"},
				{id: "s1", tool: "sleep", input: `{"seconds":30}`, output: "slept 30s"},
				{id: "2", tool: "TaskOutput", input: `{"task_id":"task_1"}`, output: "[task task_1 | running]\n"},
				{id: "s2", tool: "sleep", input: `{"seconds":30}`, output: "slept 30s"},
				{id: "3", tool: "TaskOutput", input: `{"task_id":"task_1"}`, output: "[task task_1 | running]\n", want: true},
			},
		},
		{
			name: "changing_response_body_resets_streak",
			steps: []antiPollStep{
				{id: "1", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "v1"},
				{id: "s1", tool: "sleep", input: `{"seconds":10}`, output: "ok"},
				{id: "2", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "v2"},
				{id: "s2", tool: "sleep", input: `{"seconds":10}`, output: "ok"},
				{id: "3", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "v2"},
			},
		},
		{
			name: "identical_reads_without_sleep_do_not_trigger",
			steps: []antiPollStep{
				{id: "1", tool: "Bash", input: `{"command":"cat out.txt"}`, output: "same"},
				{id: "2", tool: "Bash", input: `{"command":"cat out.txt"}`, output: "same"},
				{id: "3", tool: "Bash", input: `{"command":"cat out.txt"}`, output: "same"},
			},
		},
		{
			name: "other_tool_in_between_resets_streak",
			steps: []antiPollStep{
				{id: "1", tool: "Bash", input: `{"command":"cat out.txt"}`, output: "same"},
				{id: "s1", tool: "sleep", input: `{"seconds":10}`, output: "ok"},
				{id: "2", tool: "Bash", input: `{"command":"cat out.txt"}`, output: "same"},
				{id: "f", tool: "record_fact", input: `{"summary":"x"}`, output: "ok"},
				{id: "s2", tool: "sleep", input: `{"seconds":10}`, output: "ok"},
				{id: "3", tool: "Bash", input: `{"command":"cat out.txt"}`, output: "same"},
			},
		},
		{
			name: "three_bare_sleeps_in_a_row_trigger",
			steps: []antiPollStep{
				{id: "s1", tool: "sleep", input: `{"seconds":60}`, output: "slept 60s"},
				{id: "s2", tool: "Bash", input: `{"command":"sleep 60"}`, output: ""},
				{id: "s3", tool: "sleep", input: `{"seconds":60}`, output: "slept 60s", want: true},
			},
		},
		{
			name: "background_job_start_breaks_sleep_streak",
			steps: []antiPollStep{
				{id: "s1", tool: "sleep", input: `{"seconds":60}`, output: "slept 60s"},
				{id: "s2", tool: "sleep", input: `{"seconds":60}`, output: "slept 60s"},
				{id: "b", tool: "Bash", input: `{"command":"nmap -p- host","run_in_background":true}`, output: "task_2 started"},
				{id: "s3", tool: "sleep", input: `{"seconds":60}`, output: "slept 60s"},
			},
		},
		{
			name: "mutating_requests_are_not_polls",
			steps: []antiPollStep{
				{id: "1", tool: "Bash", input: `{"command":"curl -s -X POST https://a.ctf/login -d u=a"}`, output: "denied"},
				{id: "s1", tool: "sleep", input: `{"seconds":5}`, output: "ok"},
				{id: "2", tool: "Bash", input: `{"command":"curl -s -X POST https://a.ctf/login -d u=a"}`, output: "denied"},
				{id: "s2", tool: "sleep", input: `{"seconds":5}`, output: "ok"},
				{id: "3", tool: "Bash", input: `{"command":"curl -s -X POST https://a.ctf/login -d u=a"}`, output: "denied"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := newPollLoopDetector()
			for _, st := range tc.steps {
				d.onToolUse(st.id, st.tool, st.input)
				if got := d.onToolResult(st.id, st.output, st.isError); got != st.want {
					t.Fatalf("step %s (%s): got triggered=%v, want %v", st.id, st.tool, got, st.want)
				}
			}
		})
	}
}

func TestAntiPollShouldRefuse(t *testing.T) {
	d := newPollLoopDetector()
	poll := `{"command":"sleep 30 && tail -5 scan.log"}`
	for i, id := range []string{"1", "2", "3"} {
		if d.shouldRefuse("Bash", poll) {
			t.Fatalf("refused before the loop was detected (step %d)", i)
		}
		d.onToolUse(id, "Bash", poll)
		d.onToolResult(id, "scanning...", false)
	}
	if !d.shouldRefuse("sleep", `{"seconds":30}`) || !d.shouldRefuse("Bash", `{"command":"sleep 10"}`) {
		t.Fatal("a further sleep must be refused once the poll loop is detected")
	}
	if !d.shouldRefuse("Bash", poll) {
		t.Fatal("the looping poll itself must be refused")
	}
	if d.shouldRefuse("Bash", `{"command":"cat other.log"}`) || d.shouldRefuse("record_fact", `{}`) {
		t.Fatal("a different call must not be refused")
	}
	// A guard refusal (error result) leaves the loop armed; real progress disarms it.
	d.onToolUse("4", "Bash", poll)
	d.onToolResult("4", loopGuardTag+"refused", true)
	if !d.shouldRefuse("Bash", poll) {
		t.Fatal("an error result must not disarm the loop")
	}
	d.onToolUse("5", "record_fact", `{"summary":"scan still running"}`)
	if d.shouldRefuse("sleep", `{"seconds":30}`) {
		t.Fatal("another tool call must disarm the loop")
	}
}

// TestAntiPollGuardEndToEnd runs a scripted worker session: three identical
// Read polls with sleeps in between, then a 4th sleep — which must be refused
// without sleeping, with the poll notice shown to the model.
func TestAntiPollGuardEndToEnd(t *testing.T) {
	var sleeps, reads atomic.Int32
	sleepTool := actool.Build(actool.Spec{
		Name: "sleep", Schema: obj(map[string]any{"seconds": map[string]any{"type": "integer"}}),
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			sleeps.Add(1)
			return actool.Text("slept 1s"), nil
		},
	})
	readTool := actool.Build(actool.Spec{
		Name: "Read", Schema: obj(map[string]any{"file_path": map[string]any{"type": "string"}}),
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			reads.Add(1)
			return actool.Text("[task running] no new output"), nil
		},
	})
	read := `{"file_path":"/tmp/scan.log"}`
	steps := []llm.ContentBlock{
		loopToolUse("r1", "Read", read), loopToolUse("s1", "sleep", `{"seconds":1}`),
		loopToolUse("r2", "Read", read), loopToolUse("s2", "sleep", `{"seconds":1}`),
		loopToolUse("r3", "Read", read), loopToolUse("s3", "sleep", `{"seconds":1}`),
	}
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 1, IntentID: 3})
	acts := runLoopScript(t, ctx, steps, sleepTool, readTool)
	if sleeps.Load() != 2 || reads.Load() != 3 {
		t.Fatalf("sleeps=%d reads=%d, want 2 sleeps (3rd refused) and 3 reads", sleeps.Load(), reads.Load())
	}
	var system, refused bool
	for _, a := range acts {
		if a.Kind == "system" && strings.Contains(a.Summary, "轮询") {
			system = true
		}
		if a.Kind == "tool_result" && a.ToolUseID == "s3" && strings.HasPrefix(a.Detail, loopGuardTag) {
			refused = true
		}
	}
	if !system || !refused {
		t.Fatalf("system activity=%v refused=%v; activities=%+v", system, refused, acts)
	}
}
