package agent

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"
	"unicode"
)

// hasHan reports whether s holds Chinese characters: English agent text must not,
// or an en run would hand the model a mixed-language prompt.
func hasHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

// TestEnglishPromptsRender checks every English built-in prompt renders with its
// agent's variables (a typo in {{.Var}} would make renderSystem fall back) and is
// free of Chinese.
func TestEnglishPromptsRender(t *testing.T) {
	vars := map[string]any{
		"planner":   PlannerVars{Goal: "g", Scope: "s", AssetSummary: "a", DataDir: "/d", Now: "n"},
		"worker":    WorkerVars{ProxyAddr: "p", WorkerName: "w", DataDir: "/d", Now: "n"},
		"mainagent": MainVars{Goal: "g", AssetSummary: "a", FindingsSummary: "f", DataDir: "/d", Now: "n"},
		"goals":     GoalsVars{EngagementDescription: "e", DataDir: "/d", Now: "n"},
		"reporter":  chatVars{DataDir: "/d", Now: "n"},
		"retester":  chatVars{DataDir: "/d", Now: "n"},
	}
	en := builtinPromptsEN()
	zh := BuiltinPromptSeeds()
	// reporter / retester are seeded by the server from their own constants.
	zh["reporter"], zh["retester"] = ReporterDefaultPrompt, RetesterDefaultPrompt
	for key, tmpl := range en {
		v, ok := vars[key]
		if !ok {
			t.Errorf("%s: no test vars", key)
			continue
		}
		out, err := renderTmpl(tmpl, v)
		if err != nil {
			t.Errorf("%s: English prompt does not render: %v", key, err)
		}
		if hasHan(out) {
			t.Errorf("%s: English prompt contains Chinese", key)
		}
		if _, ok := zh[key]; !ok {
			t.Errorf("%s: English prompt has no Chinese counterpart", key)
		}
	}
}

// TestRenderSystemLang: with no stored override the English run uses the English
// code default, the Chinese run the Chinese one, and an override is per language.
func TestRenderSystemLang(t *testing.T) {
	t.Cleanup(func() { PromptOverride = nil })
	PromptOverride = nil
	v := PlannerVars{Goal: "g"}
	want, _ := renderTmpl(plannerDefaultTmplEN, v)
	if got := renderSystem(LangEN, "planner", plannerDefaultTmpl, v); got != want {
		t.Errorf("en planner did not use the English default")
	}
	if got := renderSystem(LangZH, "planner", "ZH {{.Goal}}", v); got != "ZH g" {
		t.Errorf("zh planner = %q", got)
	}
	PromptOverride = func(_ string, l Lang) (string, bool) {
		if l == LangEN {
			return "EN {{.Goal}}", true
		}
		return "", false
	}
	if got := renderSystem(LangEN, "planner", plannerDefaultTmpl, v); got != "EN g" {
		t.Errorf("en override = %q", got)
	}
	if got := renderSystem(LangZH, "planner", "ZH {{.Goal}}", v); got != "ZH g" {
		t.Errorf("zh run picked up the en override: %q", got)
	}
}

// TestToolSeedsLangParity: the English tool catalog is the same tools, bindings and
// parameters as the Chinese one, with English text only.
func TestToolSeedsLangParity(t *testing.T) {
	zh := BuiltinToolSeedsLang(LangZH)
	en := BuiltinToolSeedsLang(LangEN)
	if len(zh) != len(en) {
		t.Fatalf("zh %d tools, en %d tools", len(zh), len(en))
	}
	byKey := map[string]ToolSeed{}
	for _, s := range en {
		byKey[s.Key] = s
	}
	for _, z := range zh {
		e, ok := byKey[z.Key]
		if !ok {
			t.Errorf("%s: missing in en catalog", z.Key)
			continue
		}
		if !reflect.DeepEqual(z.Agents, e.Agents) {
			t.Errorf("%s: agents differ: %v vs %v", z.Key, z.Agents, e.Agents)
		}
		if zp, ep := schemaProps(z.Schema), schemaProps(e.Schema); !reflect.DeepEqual(zp, ep) {
			t.Errorf("%s: params differ: %v vs %v", z.Key, zp, ep)
		}
		if hasHan(e.Desc) {
			t.Errorf("%s: English description contains Chinese: %.80q", z.Key, e.Desc)
		}
		if b, _ := json.Marshal(e.Schema); hasHan(string(b)) {
			t.Errorf("%s: English schema contains Chinese", z.Key)
		}
	}
}

func schemaProps(s any) []string {
	b, _ := json.Marshal(s)
	var m struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	_ = json.Unmarshal(b, &m)
	out := make([]string, 0, len(m.Properties))
	for k := range m.Properties {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestEnglishInjectedText covers the code-owned blocks appended to or injected
// into an English run: wrap-ups, abort causes, terminal hints, skill guidance.
func TestEnglishInjectedText(t *testing.T) {
	for key := range wrapupDefaultsEN {
		if s := WrapupDefaultLang(key, LangEN); s == "" || hasHan(s) {
			t.Errorf("wrap-up %s (en) empty or Chinese", key)
		}
	}
	for _, key := range []string{"worker", "planner"} {
		if s := TaskTimeoutWrapupDefaultLang(key, LangEN); s == "" || hasHan(s) {
			t.Errorf("task-timeout wrap-up %s (en) empty or Chinese", key)
		}
	}
	for _, c := range []*AbortCause{AbortPausedByUser, AbortPausedByOrchestrator, AbortTaskDeleted} {
		if c.ShortEN == "" || hasHan(c.ShortEN+c.TextEN) {
			t.Errorf("abort cause %s has no English text", c.Code)
		}
	}
	for r, h := range reasonHintEN {
		if hasHan(h) {
			t.Errorf("terminal hint %v contains Chinese", r)
		}
	}
	for _, key := range []string{"planner", "worker", "pentest"} {
		if g := skillGuidance(LangEN, key); hasHan(g) {
			t.Errorf("skill guidance %s (en) contains Chinese", key)
		}
	}
	if s := constraintBlock(LangEN, nil); hasHan(s) {
		t.Errorf("constraint block (en) contains Chinese")
	}
}
