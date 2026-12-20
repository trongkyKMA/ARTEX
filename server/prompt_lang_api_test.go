package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func hasHanText(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return unicode.Is(unicode.Han, r) }) >= 0
}

// TestPromptLangSwitch drives the agent editor API for one built-in agent: the en
// history is seeded at startup, switching the run language reaches the runtime
// hooks, and saving / resetting in one language leaves the other untouched.
func TestPromptLangSwitch(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	s := &Server{ctx: context.Background(), m: m}
	wirePromptHooks(m.pg)
	wireTools(m.pg, buildDomainReg(m.Assets()))
	seedPromptsEN(m.pg)
	const key = "planner"

	call := func(h http.HandlerFunc, method, path, body string) map[string]any {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.SetPathValue("key", key)
		w := httptest.NewRecorder()
		h(w, r)
		if w.Code != 200 {
			t.Fatalf("%s %s = %d %s", method, path, w.Code, w.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	get := func(q string) map[string]any { return call(s.pgGetAgent, "GET", "/api/agents/planner"+q, "") }
	setLang := func(lang string) {
		call(s.pgSetPromptLang, "PUT", "/api/agents/planner/prompt-lang", `{"lang":"`+lang+`"}`)
	}
	defer setLang("zh")

	zh := get("?lang=zh")
	en := get("?lang=en")
	if p, _ := en["prompt"].(string); p == "" || hasHanText(p) {
		t.Fatalf("en prompt not seeded or not English: %.80q", p)
	}
	if p, _ := zh["prompt"].(string); !hasHanText(p) {
		t.Fatalf("zh prompt is not the Chinese one: %.80q", p)
	}
	if w, _ := en["wrapup_default"].(string); w == "" || hasHanText(w) {
		t.Errorf("en wrap-up default = %.80q", w)
	}

	setLang("zh")
	if agent.LangOf(key) != agent.LangZH {
		t.Fatalf("planner should run in zh")
	}
	setLang("en")
	if agent.LangOf(key) != agent.LangEN {
		t.Fatalf("switch to en did not reach the runtime")
	}
	if got, _ := get("")["lang"].(string); got != "en" {
		t.Errorf("detail without ?lang should open the run language, got %q", got)
	}

	// save an en version: the en override changes, the zh one does not.
	call(s.pgSavePrompt, "PUT", "/api/agents/planner/prompt?lang=en", `{"Template":"EN PLANNER {{.Goal}}","Note":"t"}`)
	if p, _ := agent.PromptOverride(key, agent.LangEN); p != "EN PLANNER {{.Goal}}" {
		t.Errorf("en override = %q", p)
	}
	if p, _ := agent.PromptOverride(key, agent.LangZH); p != zh["prompt"] {
		t.Errorf("saving en changed the zh prompt")
	}
	// wrap-up per language.
	call(s.pgSaveWrapup, "PUT", "/api/agents/planner/wrapup?lang=en", `{"prompt":"EN WRAP"}`)
	if w, ok := agent.WrapupOverride(key, agent.LangEN); !ok || w != "EN WRAP" {
		t.Errorf("en wrap-up override = %q %v", w, ok)
	}
	if w, _ := agent.WrapupOverride(key, agent.LangZH); w == "EN WRAP" {
		t.Errorf("en wrap-up leaked into zh")
	}
	call(s.pgResetWrapup, "POST", "/api/agents/planner/wrapup/reset?lang=en", "")
	// reset en restores the English default.
	call(s.pgResetPrompt, "POST", "/api/agents/planner/prompt/reset?lang=en", "")
	if p, _ := get("?lang=en")["prompt"].(string); p != en["prompt"] {
		t.Errorf("en reset did not restore the English default")
	}

	// a built-in tool keeps its seeded (zh) description in the DB, and resolves to
	// English in an en run and to Chinese in a zh run.
	desc := func(lang agent.Lang) string {
		ctx := agent.WithLang(context.Background(), lang)
		ts := agent.NewToolSet(nil, key)
		ts.SetLang(lang)
		for _, tl := range agent.ToolResolve(ctx, key, ts.PlannerTools()) {
			if tl.Name() == "add_task_scope" {
				return tl.Description()
			}
		}
		return ""
	}
	if d := desc(agent.LangEN); d == "" || hasHanText(d) {
		t.Errorf("add_task_scope in an en run is not English: %.80q", d)
	}
	if d := desc(agent.LangZH); !hasHanText(d) {
		t.Errorf("add_task_scope in a zh run is not Chinese: %.80q", d)
	}

	// Data the server writes for agents to read follows the planner's language
	// (still en here): the origin fact and the automatic asset provenance label.
	task, err := m.CreateTask("lang origin test", "find bugs", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	var origin string
	if err := m.pg.QueryRow(`SELECT n.payload->>'summary' FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id
		WHERE t.id=$1 AND n.state='origin'`, task.ID).Scan(&origin); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(origin, "Task origin: ") || hasHanText(origin) {
		t.Errorf("origin fact in an en run = %q", origin)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	aid, err := m.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: "lang-test.example", TaskID: tid})
	if err != nil {
		t.Fatal(err)
	}
	var label string
	if err := m.pg.QueryRow(`SELECT source_summary FROM task_asset_links WHERE task_id=$1 AND asset_id=$2`, tid, aid).Scan(&label); err != nil {
		t.Fatal(err)
	}
	if hasHanText(label) {
		t.Errorf("automatic asset link label in an en run = %q", label)
	}
}
