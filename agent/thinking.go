package agent

import (
	"context"
	"iter"
	"log"
	"regexp"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/llm"
)

const (
	thinkingDisabled = "disabled"
	thinkingEnabled  = "enabled"
	thinkingAdaptive = "adaptive"
	effortNone       = "none"
)

// thinkingHeadroom is added to a call's output cap when the caller asked for no
// thinking but the model thinks anyway: reasoning counts against the cap, so the
// tight caps of internal calls (1024 for the intercept judge, 1500 for a graph
// digest) could be spent before any text is written.
const thinkingHeadroom = 16384

// legacyClaude matches Claude models that have no adaptive thinking (4.5 and
// older): claude-3-7-sonnet-…, claude-sonnet-4-20250514, claude-haiku-4.5, …
var legacyClaude = regexp.MustCompile(`claude-(?:instant|[123](?:[-.]|$)|(?:opus|sonnet|haiku)-(?:3|4(?:[-.][0-5])?(?:$|[^0-9.-]|-\d{8}|-latest)))`)

// WireThinking translates the profile's thinking switch and effort into the
// values the endpoint of this format understands:
//
//   - openai-responses has no thinking field; reasoning.effort "none" is its off
//     switch, so "disabled" wins over any configured effort. "enabled" has no
//     equivalent there (the effort alone decides).
//   - Claude 4.6+ takes "adaptive"; "enabled" needs a budget_tokens we never send
//     and is rejected outright from 4.7 on. Other vendors' Anthropic-compatible
//     endpoints keep "enabled".
func (c Config) WireThinking() (thinkingType, effort string) {
	thinkingType, effort = c.ThinkingType, c.ReasoningEffort
	switch c.Format {
	case llm.FormatOpenAIResponses:
		if thinkingType == thinkingDisabled {
			effort = effortNone
		}
		thinkingType = ""
	case llm.FormatAnthropic, "":
		model := strings.ToLower(c.Model)
		if thinkingType == thinkingEnabled && strings.Contains(model, "claude") && !legacyClaude.MatchString(model) {
			thinkingType = thinkingAdaptive
		}
	}
	return thinkingType, effort
}

// thinkingProvider makes per-request "thinking off" safe. Internal calls (context
// summary, graph digest, intercept judge) always ask for it to save tokens, but
// some models cannot stop thinking and answer 400 (GLM-5.3/5.4, Claude Opus
// 5.5+, …). On such a rejection the call is sent once more with the profile's own
// thinking setting; when that works the provider remembers it and stops asking.
type thinkingProvider struct {
	inner  llm.Provider
	model  string
	format llm.Format
	effort string
	forced atomic.Bool // the endpoint is known to reject "thinking off"
}

func (p *thinkingProvider) prepare(req llm.CompletionRequest) llm.CompletionRequest {
	if req.Thinking != thinkingDisabled {
		return req
	}
	if p.forced.Load() {
		return p.withoutThinkingOverride(req)
	}
	if p.format == llm.FormatOpenAIResponses {
		if p.effort == effortNone {
			// The override would drop reasoning altogether, i.e. fall back to the
			// model's default effort. Inheriting is what sends "none".
			req.Thinking = ""
		} else {
			req.MaxTokens = addHeadroom(req.MaxTokens)
		}
	}
	return req
}

// withoutThinkingOverride lets the call think as the profile says. Temperature
// goes too: models with forced thinking accept only their default. Claude's earlier
// reasoning is left out, as it is with thinking off: these calls bring their own
// system prompt, which newer models refuse to combine with it.
func (p *thinkingProvider) withoutThinkingOverride(req llm.CompletionRequest) llm.CompletionRequest {
	req.Thinking = ""
	req.Temperature = nil
	if p.format != llm.FormatOpenAI && isClaude(p.model) {
		req.Messages = withoutThinkingBlocks(req.Messages)
	}
	req.MaxTokens = addHeadroom(req.MaxTokens)
	return req
}

func addHeadroom(maxTokens int) int {
	if maxTokens <= 0 {
		return maxTokens // no explicit cap: the default already has room
	}
	return maxTokens + thinkingHeadroom
}

// retryable reports whether err may be the endpoint refusing "thinking off". The
// wording differs per vendor, so any 400/422 qualifies except a context overflow,
// which callers handle themselves.
func (p *thinkingProvider) retryable(req llm.CompletionRequest, err error) bool {
	if err == nil || req.Thinking != thinkingDisabled || compaction.IsOverflow(err) {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "status 400:") || strings.Contains(msg, "status 422:")
}

func (p *thinkingProvider) remember(cause error) {
	if !p.forced.Swap(true) {
		log.Printf("[llm] model %s rejects turning thinking off; internal calls now use the profile's thinking setting (%.200s)", p.model, cause)
	}
}

func (p *thinkingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	req = p.prepare(req)
	msg, stop, usage, err := p.inner.Complete(ctx, req)
	if !p.retryable(req, err) {
		return msg, stop, usage, err
	}
	msg2, stop2, usage2, err2 := p.inner.Complete(ctx, p.withoutThinkingOverride(req))
	if err2 != nil {
		return msg, stop, usage, err // not about thinking: report the original error
	}
	p.remember(err)
	return msg2, stop2, usage2, nil
}

func (p *thinkingProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	req = p.prepare(req)
	return func(yield func(llm.StreamEvent, error) bool) {
		var rejected error
		started := false
		for ev, err := range p.inner.Stream(ctx, req) {
			if !started && p.retryable(req, err) {
				rejected = err
				break
			}
			started = true
			if !yield(ev, err) {
				return
			}
		}
		if rejected == nil {
			return
		}
		started = false
		for ev, err := range p.inner.Stream(ctx, p.withoutThinkingOverride(req)) {
			if !started {
				if err != nil {
					yield(llm.StreamEvent{}, rejected)
					return
				}
				started = true
				p.remember(rejected)
			}
			if !yield(ev, err) {
				return
			}
		}
	}
}
