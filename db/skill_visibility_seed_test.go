package db

import (
	"slices"
	"testing"
)

// cve-verify ships visible to auto/pentest/worker on first start, and an
// operator's toggle-off survives the next start (the seed runs once per DB).
func TestSeedCveVerifySkillVisibilityOnce(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	ids := map[string]int64{}
	for _, key := range []string{"auto", "pentest", "worker"} {
		var id int64
		if err := d.QueryRow(`SELECT id FROM agents WHERE key=$1`, key).Scan(&id); err != nil {
			t.Fatalf("agent %s: %v", key, err)
		}
		ids[key] = id
	}
	agents, err := d.SkillAgents("cve-verify")
	if err != nil {
		t.Fatal(err)
	}
	for key, id := range ids {
		if !slices.Contains(agents, id) {
			t.Fatalf("cve-verify not visible to %s after first start: %v", key, agents)
		}
	}

	// Operator turns it off for the worker; the next start must not bring it back.
	if err := d.ToggleSkillVisibility(ids["worker"], "cve-verify", false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.ToggleSkillVisibility(ids["worker"], "cve-verify", true) })
	d.Close()
	d, err = Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	agents, err = d.SkillAgents("cve-verify")
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(agents, ids["worker"]) {
		t.Fatal("toggle-off for worker was undone by a restart")
	}
	if !slices.Contains(agents, ids["pentest"]) {
		t.Fatal("pentest lost cve-verify on restart")
	}
}
