package promptlang

import (
	"context"
	"testing"
)

func TestParseAndT(t *testing.T) {
	if Parse("en") != EN || Parse("EN ") != EN {
		t.Error("en not parsed")
	}
	for _, s := range []string{"", "zh", "fr"} {
		if Parse(s) != ZH {
			t.Errorf("Parse(%q) should default to zh", s)
		}
	}
	if EN.T("中", "en") != "en" || ZH.T("中", "en") != "中" {
		t.Error("Lang.T picked the wrong text")
	}
	ctx := With(context.Background(), EN)
	if From(ctx) != EN || T(ctx, "中", "en") != "en" {
		t.Error("ctx language lost")
	}
	if From(context.Background()) != ZH {
		t.Error("ctx without language should be zh")
	}
}

func TestDualAndLocalizeSchema(t *testing.T) {
	zh := Dual("测试工具说明-独有", "test tool description")
	if zh != "测试工具说明-独有" {
		t.Fatalf("Dual must return the zh text, got %q", zh)
	}
	if en, ok := English(zh); !ok || en != "test tool description" {
		t.Fatalf("English(zh) = %q, %v", en, ok)
	}
	if _, ok := English("用户自己写的说明"); ok {
		t.Fatal("unregistered (user-edited) text must not be translated")
	}
	Dual("参数说明-独有", "param description")
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"a": map[string]any{"type": "string", "description": "参数说明-独有"},
			"b": map[string]any{"type": "string", "description": "用户改过的说明"},
		},
	}
	out := LocalizeSchema(schema)
	props := out["properties"].(map[string]any)
	if got := props["a"].(map[string]any)["description"]; got != "param description" {
		t.Errorf("registered param not translated: %v", got)
	}
	if got := props["b"].(map[string]any)["description"]; got != "用户改过的说明" {
		t.Errorf("user text changed: %v", got)
	}
	// the input schema itself is not mutated (it may be a shared seed).
	if schema["properties"].(map[string]any)["a"].(map[string]any)["description"] != "参数说明-独有" {
		t.Error("LocalizeSchema mutated its input")
	}
}
