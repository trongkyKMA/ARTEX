package agent

import (
	"context"

	"github.com/Autumn-27/artex/promptlang"
)

// Lang is the language an agent is prompted in. Chinese (zh) is the original and
// default; English (en) is an alternative set of the same instructions. Both stay
// in the code: switching an agent's language never deletes the other one.
//
// What follows the language: the agent's prompt body (one version history per
// language in agent_prompts), the code-owned blocks appended to it, the built-in
// tool descriptions/schemas the model reads, and the text tools return to it.
// Strings that code parses back out of model output, log lines and UI/API errors
// are not model-facing and are not switched.
type Lang = promptlang.Lang

const (
	LangZH = promptlang.ZH
	LangEN = promptlang.EN
)

// ParseLang maps a stored/UI value to a Lang; anything unknown is zh, so a bad
// value can only fall back to the original behaviour.
func ParseLang(s string) Lang { return promptlang.Parse(s) }

// AgentLang, if set, returns the configured language of an agent key. The server
// wires it to agents.prompt_lang. nil → every agent runs in zh (old behaviour).
var AgentLang func(agentKey string) Lang

// LangOf returns the configured language of an agent key (zh when unset).
func LangOf(agentKey string) Lang {
	if AgentLang == nil {
		return LangZH
	}
	return ParseLang(string(AgentLang(agentKey)))
}

// WithLang attaches the run's language to ctx. Each agent run resolves its
// language once at start, so a mid-run switch in the UI applies from the next run.
func WithLang(ctx context.Context, l Lang) context.Context { return promptlang.With(ctx, l) }

// LangFrom reads the run's language (zh if none attached).
func LangFrom(ctx context.Context) Lang { return promptlang.From(ctx) }

// tr picks the text for the run language carried by ctx. Use it for text a tool
// returns to the model.
func tr(ctx context.Context, zh, en string) string { return promptlang.T(ctx, zh, en) }
