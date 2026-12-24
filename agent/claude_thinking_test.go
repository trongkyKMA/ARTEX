package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// fakeClaude answers like Claude 5.6: thinking blocks without text, and a 400 when
// a replayed block has no "thinking" field or its system prompt changed.
type fakeClaude struct {
	n      int
	system map[string]string // signature -> system prompt it was produced under
	bodies []map[string]any
	blocks int // thinking blocks per answer
}

func (f *fakeClaude) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	f.bodies = append(f.bodies, body)
	system, _ := json.Marshal(body["system"])
	if th, ok := body["thinking"].(map[string]any); ok && th["type"] == "disabled" {
		http.Error(w, "thinking.type: disabled is not supported by this model", 400)
		return
	}
	for _, b := range replayedThinking(body) {
		if _, ok := b["thinking"]; !ok {
			http.Error(w, "messages.1.content.0.thinking.thinking: Field required", 400)
			return
		}
		if f.system[fmt.Sprint(b["signature"])] != string(system) {
			http.Error(w, "messages.1.content.0: Invalid `signature` in `thinking` block. The block is bound to a different conversation.", 400)
			return
		}
	}
	f.n++
	var sigs []string
	for i := 0; i < f.blocks; i++ {
		sig := fmt.Sprintf("sig%d.%d", f.n, i)
		f.system[sig] = string(system)
		sigs = append(sigs, sig)
	}
	tool := fmt.Sprintf(`{"type":"tool_use","id":"t%d","name":"Bash","input":{}}`, f.n)
	if body["stream"] != true {
		var c []string
		for _, s := range sigs {
			c = append(c, fmt.Sprintf(`{"type":"thinking","thinking":"","signature":%q}`, s))
		}
		fmt.Fprintf(w, `{"type":"message","content":[%s],"stop_reason":"tool_use"}`, strings.Join(append(c, tool), ","))
		return
	}
	for _, s := range sigs {
		fmt.Fprint(w, "data: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"thinking\"}}\n\n")
		fmt.Fprint(w, "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"\"}}\n\n")
		fmt.Fprintf(w, "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"signature_delta\",\"signature\":%q}}\n\n", s)
		fmt.Fprint(w, "data: {\"type\":\"content_block_stop\"}\n\n")
	}
	fmt.Fprintf(w, "data: {\"type\":\"content_block_start\",\"content_block\":%s}\n\n", tool)
	fmt.Fprint(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\ndata: {\"type\":\"message_stop\"}\n\n")
}

func replayedThinking(body map[string]any) []map[string]any {
	var out []map[string]any
	msgs, _ := body["messages"].([]any)
	for _, m := range msgs {
		content, _ := m.(map[string]any)["content"].([]any)
		for _, c := range content {
			if b := c.(map[string]any); b["type"] == "thinking" {
				out = append(out, b)
			}
		}
	}
	return out
}

func replayedSignatures(body map[string]any) string {
	var out []string
	for _, b := range replayedThinking(body) {
		out = append(out, fmt.Sprint(b["signature"]))
	}
	return strings.Join(out, " ")
}

func newFakeClaude(t *testing.T, blocks int) (*fakeClaude, llm.Provider) {
	t.Helper()
	f := &fakeClaude{system: map[string]string{}, blocks: blocks}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c := ConfigFrom("anthropic", "claude-opus-5-6", srv.URL, "test-key", "")
	c.ThinkingType = "enabled"
	c.Retry.ConnectAttempts = -1
	p, err := c.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	return f, p
}

func call(t *testing.T, p llm.Provider, stream bool, req llm.CompletionRequest) llm.Message {
	t.Helper()
	if !stream {
		m, _, _, err := p.Complete(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(context.Background(), req) {
		if err != nil {
			t.Fatal(err)
		}
		acc.Add(ev)
	}
	return acc.Message()
}

// step sends the history and appends the answer plus its tool result.
func step(t *testing.T, p llm.Provider, stream bool, system string, history *[]llm.Message) {
	t.Helper()
	m := call(t, p, stream, llm.CompletionRequest{System: []string{system}, Messages: *history})
	*history = append(*history, m, llm.Message{Role: llm.RoleUser,
		Content: []llm.ContentBlock{llm.ToolResultText(m.ToolUses()[0].ID, "ok", false)}})
}

func TestClaudeReasoningSurvivesToolLoop(t *testing.T) {
	for _, stream := range []bool{true, false} {
		for _, blocks := range []int{1, 2} {
			t.Run(fmt.Sprintf("stream=%v/blocks=%d", stream, blocks), func(t *testing.T) {
				f, p := newFakeClaude(t, blocks)
				history := []llm.Message{llm.UserText("q")}
				for range 3 {
					step(t, p, stream, "s", &history)
				}
				want := "sig1.0 sig2.0"
				if blocks == 2 {
					want = "sig1.0 sig1.1 sig2.0 sig2.1"
				}
				if got := replayedSignatures(f.bodies[len(f.bodies)-1]); got != want || len(f.bodies) != 3 {
					t.Fatalf("replayed %q in %d requests, want %q in 3", got, len(f.bodies), want)
				}
			})
		}
	}
}

// A resumed session has a new time in its system prompt: one refused request, then
// the old reasoning stays out and the new one is kept.
func TestClaudeReasoningAfterPromptChange(t *testing.T) {
	for _, stream := range []bool{true, false} {
		t.Run(fmt.Sprintf("stream=%v", stream), func(t *testing.T) {
			f, p := newFakeClaude(t, 1)
			history := []llm.Message{llm.UserText("q")}
			step(t, p, stream, "09:00", &history)
			step(t, p, stream, "09:00", &history)
			f.bodies = nil
			step(t, p, stream, "10:00", &history)
			step(t, p, stream, "10:00", &history)
			step(t, p, stream, "10:00", &history)
			var got []string
			for _, b := range f.bodies {
				got = append(got, "["+replayedSignatures(b)+"]")
			}
			if s := strings.Join(got, " "); s != "[sig1.0 sig2.0] [] [sig3.0] [sig3.0 sig4.0]" {
				t.Fatalf("replayed %s", s)
			}
			if !hasThinkingBlocks(history[1:2]) {
				t.Fatal("the session's own history was modified")
			}
		})
	}
}

// Internal calls carry the history under another system prompt. They must neither
// fail nor make the main conversation lose its reasoning.
func TestClaudeInternalCallKeepsMainReasoning(t *testing.T) {
	f, p := newFakeClaude(t, 1)
	history := []llm.Message{llm.UserText("q")}
	step(t, p, true, "main", &history)
	for range 2 {
		call(t, p, false, llm.CompletionRequest{System: []string{"summarize"}, Messages: history, Thinking: "disabled"})
	}
	f.bodies = nil
	step(t, p, true, "main", &history)
	if got := replayedSignatures(f.bodies[0]); len(f.bodies) != 1 || got != "sig1.0" {
		t.Fatalf("replayed %q in %d requests", got, len(f.bodies))
	}
}

// Reasoning of another vendor's model has no signature; Claude would refuse it.
func TestClaudeIgnoresForeignReasoning(t *testing.T) {
	f, p := newFakeClaude(t, 1)
	call(t, p, false, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("q"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockThinking, Thinking: "glm"}, llm.TextBlock("a")}},
		llm.UserText("q2")}})
	if len(f.bodies) != 1 || len(replayedThinking(f.bodies[0])) != 0 {
		t.Fatalf("%d requests, last %v", len(f.bodies), f.bodies[len(f.bodies)-1]["messages"])
	}
}
