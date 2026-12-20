// Package promptlang holds the language an agent run is prompted in, so packages
// that agent/ cannot be imported from (traffic, server tools) can pick the text
// they return to the model. agent.Lang is an alias of Lang.
package promptlang

import (
	"context"
	"strings"
	"sync"
)

// Lang is a prompt language. zh is the original and default; en is the English
// alternative. Unknown values behave as zh.
type Lang string

const (
	ZH Lang = "zh"
	EN Lang = "en"
)

// Parse maps a stored/UI value to a Lang; anything unknown is zh.
func Parse(s string) Lang {
	if strings.EqualFold(strings.TrimSpace(s), string(EN)) {
		return EN
	}
	return ZH
}

// T picks the text for this language.
func (l Lang) T(zh, en string) string {
	if l == EN {
		return en
	}
	return zh
}

type ctxKey struct{}

// With attaches the run's language to ctx.
func With(ctx context.Context, l Lang) context.Context {
	return context.WithValue(ctx, ctxKey{}, l)
}

// From reads the run's language (zh if none attached).
func From(ctx context.Context) Lang {
	if ctx != nil {
		if v, ok := ctx.Value(ctxKey{}).(Lang); ok {
			return v
		}
	}
	return ZH
}

// T picks the text for the run language carried by ctx.
func T(ctx context.Context, zh, en string) string { return From(ctx).T(zh, en) }

// dict maps built-in zh tool text (descriptions, parameter descriptions) to its
// English version. Tool constructors register pairs with Dual while building; the
// tool resolver then swaps any text that is still the zh default for the English
// one on en runs. Text a user edited is not in dict and is left as written.
var dict sync.Map // zh string -> en string

// Dual registers zh→en and returns zh, so a constructor keeps producing (and
// seeding) the zh default while the English text stays available.
func Dual(zh, en string) string {
	if zh != "" && en != "" {
		dict.Store(zh, en)
	}
	return zh
}

// English returns the registered English text for a zh default.
func English(zh string) (string, bool) {
	v, ok := dict.Load(zh)
	if !ok {
		return "", false
	}
	return v.(string), true
}

// LocalizeSchema returns a copy of a JSON schema with every "description" that is
// a registered zh default replaced by its English text. Other values (types,
// defaults, enums, user-edited descriptions) are copied unchanged.
func LocalizeSchema(schema map[string]any) map[string]any {
	if schema == nil {
		return nil
	}
	return localizeValue(schema).(map[string]any)
}

func localizeValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if k == "description" {
				if s, ok := val.(string); ok {
					if en, ok := English(s); ok {
						out[k] = en
						continue
					}
				}
			}
			out[k] = localizeValue(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = localizeValue(val)
		}
		return out
	default:
		return v
	}
}

// RegisterPairs walks a zh and an en version of the same value (tool schema or
// description) in parallel and registers every differing string pair, so tools
// built twice (once per language) feed the same dictionary as Dual.
func RegisterPairs(zh, en any) {
	switch z := zh.(type) {
	case string:
		if e, ok := en.(string); ok && e != z {
			Dual(z, e)
		}
	case map[string]any:
		e, ok := en.(map[string]any)
		if !ok {
			return
		}
		for k, zv := range z {
			if ev, ok := e[k]; ok {
				RegisterPairs(zv, ev)
			}
		}
	case []any:
		e, ok := en.([]any)
		if !ok || len(e) != len(z) {
			return
		}
		for i := range z {
			RegisterPairs(z[i], e[i])
		}
	}
}
