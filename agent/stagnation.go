package agent

// Adapted from upstream artex agent/tools.go normalizeDirection/detectStagnation
// (AGPL-3.0).

import (
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// normalizeDirection fingerprints an intent summary for stagnation detection:
// case-folded, every digit run collapsed to '#', whitespace collapsed. Two
// intents aimed at the same thing with different IDs/counts/URL versions
// fingerprint the same.
func normalizeDirection(summary string) string {
	var b strings.Builder
	digit := false
	for _, r := range strings.ToLower(strings.Join(strings.Fields(summary), " ")) {
		if r >= '0' && r <= '9' {
			if !digit {
				b.WriteByte('#')
			}
			digit = true
			continue
		}
		digit = false
		b.WriteRune(r)
	}
	return b.String()
}

// stagnationMinRepeats: a direction repeated this many times among finished
// intents with no finding since its first attempt is flagged.
const stagnationMinRepeats = 3

// stagnationMaxDirections caps the flagged directions shown to the planner.
const stagnationMaxDirections = 3

// detectStagnation flags directions whose normalized summary repeats
// stagnationMinRepeats times among finished intents while no finding has been
// produced since the FIRST attempt at that direction: the planner is grinding
// the same shape of work without yield. Pure function over (finished intents,
// findings) so it is unit-testable without a store. Inherited intents (a
// related task's blackboard) are skipped: this planner did not dispatch them.
func detectStagnation(done, findings []*db.Node) []map[string]any {
	type dir struct {
		firstID int64
		repeats int
		summary string
	}
	dirs := map[string]*dir{}
	order := []string{}
	for _, n := range done {
		if n == nil || n.Inherited {
			continue
		}
		var payload map[string]any
		_ = json.Unmarshal(n.Payload, &payload)
		summ, _ := payload["summary"].(string)
		if strings.TrimSpace(summ) == "" {
			continue
		}
		fp := normalizeDirection(summ)
		if fp == "" {
			continue
		}
		d, ok := dirs[fp]
		if !ok {
			d = &dir{firstID: n.ID, summary: summ}
			dirs[fp] = d
			order = append(order, fp)
		}
		if n.ID < d.firstID {
			d.firstID = n.ID
			d.summary = summ
		}
		d.repeats++
	}
	var out []map[string]any
	for _, fp := range order {
		d := dirs[fp]
		if d.repeats < stagnationMinRepeats {
			continue
		}
		produced := false
		for _, f := range findings {
			if f != nil && f.ID > d.firstID {
				produced = true
				break
			}
		}
		if produced {
			continue
		}
		out = append(out, map[string]any{
			"direction": d.summary,
			"repeats":   d.repeats,
			"since":     d.firstID,
		})
		if len(out) >= stagnationMaxDirections {
			break
		}
	}
	return out
}

// stagnationViewers are the ToolSet owners that plan (and so may re-dispatch a
// direction): the planner, the main agent ("human") and the orchestrator.
// Worker ToolSets are named "work#N" and never get the stagnation block — a
// worker executes one intent and must not re-plan.
var stagnationViewers = map[string]bool{"planner": true, "human": true, "orchestrator": true}

// stagnationOverview builds the graph-overview "stagnation" block, or nil when
// nothing stagnates. The instruction ships with the data so the planner prompt
// needs no extra explanation.
func stagnationOverview(lang Lang, done, findings []*db.Node) map[string]any {
	stale := detectStagnation(done, findings)
	if len(stale) == 0 {
		return nil
	}
	return map[string]any{
		"directions": stale,
		"instruction": lang.T("以下方向已被反复派发（repeats 次，since=首次尝试的意图 id），且自首次尝试以来没有产出任何 finding。", "The directions below have been dispatched repeatedly (repeats times, since = id of the first intent that tried it) and have produced no finding since the first attempt. ") +
			lang.T("不要再换措辞重派同一方向：要么开一个本质不同的新方向，要么基于现有证据判定目标/声明穷尽。", "Do not re-dispatch the same direction in new words: either open a substantively different new direction, or judge the goals / declare exhaustion from the existing evidence."),
	}
}
