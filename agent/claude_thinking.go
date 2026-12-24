package agent

import (
	"context"
	"crypto/sha256"
	"iter"
	"log"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/llm"
)

// omittedThinking stands in for reasoning text Claude did not return. The API
// ignores text added to such a block; its signature is what carries the reasoning.
const omittedThinking = "…"

// maxStaleThinking bounds the memory of rejected signatures.
const maxStaleThinking = 50000

func isClaude(model string) bool { return strings.Contains(strings.ToLower(model), "claude") }

// claudeThinkingProvider keeps Claude's reasoning across the calls of a tool loop.
//
// Claude 4.7 and later return thinking blocks with an empty text and only a
// signature. The SDK drops such a block when streaming, and without streaming
// replays it without its required "thinking" field. Both are avoided by giving
// the block a placeholder text.
//
// Newer models also tie a block to everything before it (system prompt, tools,
// earlier messages) and answer 400 once that changed, which happens here when a
// session resumes with a fresh time in its prompt or its history is compacted.
// Such a call is sent again without the old reasoning, and the rejected blocks
// are left out from then on; reasoning produced afterwards is kept.
type claudeThinkingProvider struct {
	inner llm.Provider
	model string

	mu    sync.Mutex
	stale map[[sha256.Size]byte]struct{}
}

func (p *claudeThinkingProvider) isStale(signature string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.stale[sha256.Sum256([]byte(signature))]
	return ok
}

// reject remembers every thinking block of a refused request. All of them go:
// the API does not accept a gap between the blocks that are kept.
func (p *claudeThinkingProvider) reject(msgs []llm.Message, cause error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stale == nil || len(p.stale) > maxStaleThinking {
		p.stale = map[[sha256.Size]byte]struct{}{}
	}
	n := 0
	for _, m := range msgs {
		for _, b := range m.Content {
			if b.Type == llm.BlockThinking {
				p.stale[sha256.Sum256([]byte(b.Signature))] = struct{}{}
				n++
			}
		}
	}
	log.Printf("[llm] model %s refused %d earlier thinking block(s); continuing without them (%.200s)", p.model, n, cause)
}

// prepare leaves out blocks Claude cannot accept: reasoning of another vendor's
// model (no signature, after a failover) and blocks it already refused.
func (p *claudeThinkingProvider) prepare(req llm.CompletionRequest) llm.CompletionRequest {
	req.Messages = filterThinking(req.Messages, func(b llm.ContentBlock) bool {
		return b.Signature != "" && !p.isStale(b.Signature)
	})
	return req
}

// filterThinking returns msgs with only the thinking blocks keep accepts. The
// input is not modified: it is the session's own history.
func filterThinking(msgs []llm.Message, keep func(llm.ContentBlock) bool) []llm.Message {
	out := make([]llm.Message, len(msgs))
	for i, m := range msgs {
		out[i] = m
		var content []llm.ContentBlock
		for _, b := range m.Content {
			if b.Type != llm.BlockThinking || keep(b) {
				content = append(content, b)
			}
		}
		if len(content) != len(m.Content) {
			out[i].Content = content // the SDK drops a message left empty
		}
	}
	return out
}

func withoutThinkingBlocks(msgs []llm.Message) []llm.Message {
	return filterThinking(msgs, func(llm.ContentBlock) bool { return false })
}

func hasThinkingBlocks(msgs []llm.Message) bool {
	for _, m := range msgs {
		for _, b := range m.Content {
			if b.Type == llm.BlockThinking {
				return true
			}
		}
	}
	return false
}

// refusedThinking reports whether err is Claude refusing a replayed thinking block.
func refusedThinking(req llm.CompletionRequest, err error) bool {
	if err == nil || !hasThinkingBlocks(req.Messages) {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "status 400:") && strings.Contains(msg, "thinking") &&
		(strings.Contains(msg, "bound to a different conversation") ||
			strings.Contains(msg, "signature") || strings.Contains(msg, "cannot be modified"))
}

func (p *claudeThinkingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	req = p.prepare(req)
	msg, stop, usage, err := p.inner.Complete(ctx, req)
	if refusedThinking(req, err) {
		p.reject(req.Messages, err)
		req.Messages = withoutThinkingBlocks(req.Messages)
		msg, stop, usage, err = p.inner.Complete(ctx, req)
	}
	for i := range msg.Content {
		if b := &msg.Content[i]; b.Type == llm.BlockThinking && b.Thinking == "" && b.Signature != "" {
			b.Thinking = omittedThinking
		}
	}
	return msg, stop, usage, err
}

func (p *claudeThinkingProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	req = p.prepare(req)
	return func(yield func(llm.StreamEvent, error) bool) {
		emit := markOmittedThinking(yield)
		started := false
		for ev, err := range p.inner.Stream(ctx, req) {
			if !started && refusedThinking(req, err) {
				p.reject(req.Messages, err)
				retry := req
				retry.Messages = withoutThinkingBlocks(req.Messages)
				for ev, err := range p.inner.Stream(ctx, retry) {
					if !emit(ev, err) {
						return
					}
				}
				return
			}
			started = true
			if !emit(ev, err) {
				return
			}
		}
	}
}

// markOmittedThinking adds the placeholder text ahead of the signature of a block
// that had none, and closes each block with an empty text event: the SDK has no
// end-of-block event and would merge two blocks in a row into one.
func markOmittedThinking(yield func(llm.StreamEvent, error) bool) func(llm.StreamEvent, error) bool {
	hasText := false
	return func(ev llm.StreamEvent, err error) bool {
		if err != nil {
			return yield(ev, err)
		}
		switch ev.Type {
		case llm.SEThinkingDelta:
			hasText = hasText || ev.Text != ""
		case llm.SEThinkingSignature:
			if !hasText && !yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: omittedThinking}, nil) {
				return false
			}
			hasText = false
			return yield(ev, nil) && yield(llm.StreamEvent{Type: llm.SETextDelta}, nil)
		}
		return yield(ev, nil)
	}
}
