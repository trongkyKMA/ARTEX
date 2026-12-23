package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// fakeLLM answers every format in both transfer modes and records the bodies.
// reject returns a non-empty message to answer 400.
type fakeLLM struct {
	mu     sync.Mutex
	bodies []map[string]any
	reject func(body map[string]any) string
}

func (f *fakeLLM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	body := map[string]any{}
	_ = json.Unmarshal(raw, &body)
	f.mu.Lock()
	f.bodies = append(f.bodies, body)
	f.mu.Unlock()
	if f.reject != nil {
		if msg := f.reject(body); msg != "" {
			http.Error(w, msg, http.StatusBadRequest)
			return
		}
	}
	stream := body["stream"] == true
	switch {
	case strings.HasSuffix(r.URL.Path, "/chat/completions") && stream:
		fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"OK\"}}]}\n\ndata: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	case strings.HasSuffix(r.URL.Path, "/chat/completions"):
		fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}]}`)
	case strings.HasSuffix(r.URL.Path, "/responses"):
		fmt.Fprint(w, `{"status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"OK"}]}]}`)
	default:
		fmt.Fprint(w, `{"role":"assistant","content":[{"type":"text","text":"OK"}],"stop_reason":"end_turn"}`)
	}
}

func (f *fakeLLM) take() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.bodies
	f.bodies = nil
	return out
}

func thinkingTestProvider(t *testing.T, f *fakeLLM, format, model, thinking, effort string) llm.Provider {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c := ConfigFrom(format, model, srv.URL, "test-key", "")
	c.ThinkingType, c.ReasoningEffort = thinking, effort
	c.Retry.ConnectAttempts, c.Retry.EmptyAttempts = -1, -1
	p, err := c.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func internalCall() llm.CompletionRequest {
	temp := 0.0
	return llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("q")}, MaxTokens: 1024, Temperature: &temp, Thinking: "disabled",
	}
}

func rejectDisabled(body map[string]any) string {
	if th, ok := body["thinking"].(map[string]any); ok && th["type"] == "disabled" {
		return "thinking cannot be disabled for this model"
	}
	return ""
}

func thinkingFields(body map[string]any) string {
	out := map[string]any{}
	for _, k := range []string{"thinking", "reasoning_effort", "output_config", "reasoning"} {
		if v, ok := body[k]; ok {
			out[k] = v
		}
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// The switch and effort of a profile, as they reach each endpoint.
func TestThinkingSettingsOnTheWire(t *testing.T) {
	for _, tc := range []struct{ format, model, thinking, effort, want string }{
		{"openai", "glm-5.4", "", "", `{}`},
		{"openai", "glm-5.4", "enabled", "low", `{"reasoning_effort":"low","thinking":{"type":"enabled"}}`},
		{"openai", "deepseek-v4-pro", "disabled", "", `{"thinking":{"type":"disabled"}}`},
		{"openai", "claude-opus-4-8", "enabled", "", `{"thinking":{"type":"enabled"}}`},
		{"openai-responses", "gpt-5.1", "disabled", "high", `{"reasoning":{"effort":"none"}}`},
		{"openai-responses", "gpt-5.1", "disabled", "", `{"reasoning":{"effort":"none"}}`},
		{"openai-responses", "gpt-5.1", "enabled", "high", `{"reasoning":{"effort":"high"}}`},
		{"openai-responses", "gpt-5.1", "", "", `{}`},
		{"anthropic", "claude-opus-4-8", "enabled", "high", `{"output_config":{"effort":"high"},"thinking":{"type":"adaptive"}}`},
		{"anthropic", "claude-opus-4-8", "disabled", "", `{"thinking":{"type":"disabled"}}`},
		{"anthropic", "deepseek-v4-pro", "enabled", "", `{"thinking":{"type":"enabled"}}`},
	} {
		f := &fakeLLM{}
		p := thinkingTestProvider(t, f, tc.format, tc.model, tc.thinking, tc.effort)
		if _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("q")}}); err != nil {
			t.Fatalf("%+v: %v", tc, err)
		}
		if got := thinkingFields(f.take()[0]); got != tc.want {
			t.Errorf("%s %s switch=%q effort=%q: got %s, want %s", tc.format, tc.model, tc.thinking, tc.effort, got, tc.want)
		}
	}
}

func TestLegacyClaudeKeepsEnabled(t *testing.T) {
	for model, want := range map[string]string{
		"claude-opus-5-6": "adaptive", "claude-haiku-5-5": "adaptive", "claude-sonnet-4-6": "adaptive",
		"claude-opus-4-8": "adaptive", "anthropic/claude-sonnet-4.6": "adaptive", "claude-fable-5": "adaptive",
		"claude-haiku-4-5-20251001": "enabled", "claude-opus-4-5": "enabled", "claude-sonnet-4.5": "enabled",
		"claude-sonnet-4-20250514": "enabled", "claude-3-7-sonnet-latest": "enabled", "glm-5.4": "enabled",
	} {
		if got, _ := (Config{Format: llm.FormatAnthropic, Model: model, ThinkingType: "enabled"}).WireThinking(); got != want {
			t.Errorf("%s: got %q, want %q", model, got, want)
		}
	}
}

// Internal calls ask for thinking off; a model that refuses must still answer.
func TestInternalCallSurvivesForcedThinking(t *testing.T) {
	complete := func(p llm.Provider) (string, error) {
		msg, _, _, err := p.Complete(context.Background(), internalCall())
		return msg.Text(), err
	}
	stream := func(p llm.Provider) (string, error) {
		var sb strings.Builder
		for ev, err := range p.Stream(context.Background(), internalCall()) {
			if err != nil {
				return "", err
			}
			if ev.Type == llm.SETextDelta {
				sb.WriteString(ev.Text)
			}
		}
		return sb.String(), nil
	}
	for name, call := range map[string]func(llm.Provider) (string, error){"complete": complete, "stream": stream} {
		t.Run(name, func(t *testing.T) {
			f := &fakeLLM{reject: rejectDisabled}
			p := thinkingTestProvider(t, f, "openai", "glm-5.4", "", "low")
			if got, err := call(p); err != nil || got != "OK" {
				t.Fatalf("got %q, %v", got, err)
			}
			if n := len(f.take()); n != 2 {
				t.Fatalf("first call sent %d requests, want 2 (refused, then retried)", n)
			}
			if got, err := call(p); err != nil || got != "OK" {
				t.Fatalf("got %q, %v", got, err)
			}
			bodies := f.take()
			if len(bodies) != 1 {
				t.Fatalf("second call sent %d requests, want 1 (refusal remembered)", len(bodies))
			}
			b := bodies[0]
			if thinkingFields(b) != `{"reasoning_effort":"low"}` || b["temperature"] != nil || b["max_tokens"].(float64) != 1024+thinkingHeadroom {
				t.Errorf("unexpected retry body: %v", b)
			}
		})
	}
}

func TestInternalCallUnchangedWhenThinkingOffWorks(t *testing.T) {
	f := &fakeLLM{}
	p := thinkingTestProvider(t, f, "openai", "deepseek-v4-pro", "enabled", "")
	if _, _, _, err := p.Complete(context.Background(), internalCall()); err != nil {
		t.Fatal(err)
	}
	bodies := f.take()
	if len(bodies) != 1 || thinkingFields(bodies[0]) != `{"thinking":{"type":"disabled"}}` || bodies[0]["max_tokens"].(float64) != 1024 {
		t.Fatalf("unexpected requests: %v", bodies)
	}
}

func TestUnrelatedErrorsAreNotLearned(t *testing.T) {
	msg := "model does not exist"
	f := &fakeLLM{reject: func(map[string]any) string { return msg }}
	p := thinkingTestProvider(t, f, "openai", "m", "", "")
	_, _, _, err := p.Complete(context.Background(), internalCall())
	if err == nil || !strings.Contains(err.Error(), msg) {
		t.Fatalf("want the original error, got %v", err)
	}
	if p.(*thinkingProvider).forced.Load() {
		t.Error("an unrelated 400 was remembered as forced thinking")
	}
	f.take()
	msg = "maximum context length exceeded"
	if _, _, _, err := p.Complete(context.Background(), internalCall()); err == nil {
		t.Fatal("want an overflow error")
	}
	if n := len(f.take()); n != 1 {
		t.Errorf("overflow sent %d requests, want 1", n)
	}
}

func TestResponsesInternalCalls(t *testing.T) {
	f := &fakeLLM{}
	p := thinkingTestProvider(t, f, "openai-responses", "gpt-5.1", "disabled", "high")
	if _, _, _, err := p.Complete(context.Background(), internalCall()); err != nil {
		t.Fatal(err)
	}
	if b := f.take()[0]; thinkingFields(b) != `{"reasoning":{"effort":"none"}}` || b["max_output_tokens"].(float64) != 1024 {
		t.Errorf("switch off: %v", b)
	}
	p = thinkingTestProvider(t, f, "openai-responses", "gpt-5.1", "", "high")
	if _, _, _, err := p.Complete(context.Background(), internalCall()); err != nil {
		t.Fatal(err)
	}
	if b := f.take()[0]; thinkingFields(b) != `{}` || b["max_output_tokens"].(float64) != 1024+thinkingHeadroom {
		t.Errorf("switch unset: %v", b)
	}
}
