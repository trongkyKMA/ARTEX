package agent

import (
	"strings"
	"testing"
)

func withSkillVisible(t *testing.T, visible map[string]bool) {
	t.Helper()
	prev := SkillVisible
	SkillVisible = func(agentKey, skillName string) bool { return visible[agentKey+"/"+skillName] }
	t.Cleanup(func() { SkillVisible = prev })
}

func TestSkillGuidanceCveVerify(t *testing.T) {
	withSkillVisible(t, map[string]bool{"worker/cve-verify": true, "pentest/cve-verify": true})

	// The planner has no skills of its own: its hint depends on the worker's.
	if g := skillGuidance(LangZH, "planner"); !strings.Contains(g, "cve-verify") || !strings.Contains(g, "不要凭记忆自选单个 CVE") {
		t.Fatalf("planner guidance missing cve-verify rule: %q", g)
	}
	if g := skillGuidance(LangZH, "worker"); !strings.Contains(g, "Skill 加载 cve-verify") || !strings.Contains(g, "inconclusive") {
		t.Fatalf("worker guidance missing load/verdict rule: %q", g)
	}
	if g := skillGuidance(LangZH, "pentest"); !strings.Contains(g, "具体产品 + 版本") {
		t.Fatalf("pentest guidance missing version trigger: %q", g)
	}
	// needs_approval (tier 3) must stay a human decision even when it travels
	// through the planner -> worker hand-off.
	for _, key := range []string{"planner", "worker", "pentest"} {
		if g := skillGuidance(LangZH, key); !strings.Contains(g, "needs_approval") || !strings.Contains(g, "只有人类能批准") {
			t.Fatalf("%s guidance missing the human-approval rule: %q", key, g)
		}
	}
	for _, key := range []string{"auto", "mainagent", "goals", "reporter", "custom-chat"} {
		if g := skillGuidance(LangZH, key); g != "" {
			t.Fatalf("%s should get no cve guidance, got %q", key, g)
		}
	}
}

func TestSkillGuidanceOffWhenSkillNotVisible(t *testing.T) {
	// Worker toggled off: neither the worker nor the planner may point at the skill.
	withSkillVisible(t, map[string]bool{"pentest/cve-verify": true})
	for _, key := range []string{"planner", "worker"} {
		if g := skillGuidance(LangZH, key); g != "" {
			t.Fatalf("%s got guidance for a skill the worker cannot load: %q", key, g)
		}
	}

	SkillVisible = nil
	if g := skillGuidance(LangZH, "planner"); g != "" {
		t.Fatalf("nil SkillVisible must add nothing, got %q", g)
	}
}

func TestDeferredSystemAppendsSkillGuidance(t *testing.T) {
	sys, _ := deferredSystem("BODY", DeferredInfo{FindingGuidance: "|F", SkillGuidance: "|S"})
	if len(sys) != 1 || sys[0] != "BODY|F|S" {
		t.Fatalf("unexpected system segments: %q", sys)
	}
}
