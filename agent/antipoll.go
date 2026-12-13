package agent

// Adapted from upstream artex agent/antipoll.go (AGPL-3.0); detection only — the
// run is nudged/guarded by loopguard.go instead of being aborted. Extended for
// norma v0.4.3: the wait tool is named "sleep", background jobs are polled with
// TaskOutput, and a streak of bare sleeps with nothing in between also counts.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

// ErrPollLoopDetected names a worker that repeats identical read-only polls
// interleaved with sleeps (or keeps sleeping with nothing in between) instead
// of moving on.
var ErrPollLoopDetected = errors.New("polling loop detected: repeated identical read-only polls with sleep")

const (
	// pollLoopRepeatThreshold: the same read-only poll returned the same
	// output this many times with a sleep before each repeat.
	pollLoopRepeatThreshold = 3
	// sleepStreakThreshold: this many bare sleeps in a row with no other tool
	// call in between.
	sleepStreakThreshold = 3
)

var (
	bashSleepRe      = regexp.MustCompile(`(?i)(?:^|[;&|\s(])sleep\s+[0-9]+`)
	bashOnlySleepRe  = regexp.MustCompile(`(?i)^\s*(?:sleep\s+[0-9]+[smhd]?(?:\s*[;&|]+\s*)?)+\s*$`)
	bashMutateHintRe = regexp.MustCompile(`(?i)(?:^|\s)(?:-X|--request)\s*=*\s*["']?(?:POST|PUT|PATCH|DELETE)\b|(?:-d|--data|--data-raw|--data-binary|-F|--form)(?:\s|=)`)
	// untrustedFenceRe strips per-call output fences (upstream wraps tool output in
	// nonce'd UNTRUSTED_OUTPUT markers); harmless when no fence is present.
	untrustedFenceRe = regexp.MustCompile(`(?m)^<<<(?:END_)?UNTRUSTED_OUTPUT [^\r\n]+>>>>\r?\n?`)
)

type pollKind int

const (
	pollKindReset     pollKind = iota // any other / mutating call: breaks the streak
	pollKindSleepOnly                 // a pure wait (sleep tool, `sleep N` alone)
	pollKindRead                      // a read-only poll with a stable signature
)

// classifyPollCall decides how a tool call participates in poll-loop detection.
// sig is the canonical signature of a read-only poll; sleeps reports whether
// the call itself waits (e.g. `sleep 30 && cat out.txt`, TaskOutput block=true).
func classifyPollCall(toolName, inputJSON string) (kind pollKind, sig string, sleeps bool) {
	switch {
	case strings.EqualFold(toolName, "sleep"):
		return pollKindSleepOnly, "", true
	case toolName == "Bash":
		var in struct {
			Command         string `json:"command"`
			RunInBackground bool   `json:"run_in_background"`
		}
		_ = json.Unmarshal([]byte(inputJSON), &in)
		cmd := strings.TrimSpace(in.Command)
		if cmd == "" || in.RunInBackground {
			return pollKindReset, "", false // starting a background job is action, not a poll
		}
		if bashSleepRe.MatchString(cmd) {
			sleeps = true
			if bashOnlySleepRe.MatchString(cmd) {
				return pollKindSleepOnly, "", true
			}
		}
		if bashMutateHintRe.MatchString(cmd) {
			return pollKindReset, "", false
		}
		return pollKindRead, "Bash:" + strings.Join(strings.Fields(cmd), " "), sleeps
	case toolName == "WebFetch":
		var in struct {
			URL    string `json:"url"`
			Method string `json:"method"`
		}
		_ = json.Unmarshal([]byte(inputJSON), &in)
		m := strings.ToUpper(strings.TrimSpace(in.Method))
		if m != "" && m != "GET" && m != "HEAD" {
			return pollKindReset, "", false
		}
		return pollKindRead, "WebFetch:" + strings.TrimSpace(in.URL), false
	case toolName == "TaskOutput":
		var in struct {
			TaskID string `json:"task_id"`
			Block  bool   `json:"block"`
		}
		_ = json.Unmarshal([]byte(inputJSON), &in)
		return pollKindRead, "TaskOutput:" + strings.TrimSpace(in.TaskID), in.Block
	case toolName == "Read" || toolName == "LS":
		return pollKindRead, toolName + ":" + canonicalToolInput(inputJSON), false
	}
	return pollKindReset, "", false
}

const sleepPendingSig = "\x00sleep"

type pollLoopDetector struct {
	pending      map[string]string // toolUseID -> canonical read-only poll signature
	lastSig      string
	lastRespHash string
	sawSleep     bool
	repeats      int
	sleepStreak  int // consecutive bare sleeps with nothing else in between
}

func newPollLoopDetector() *pollLoopDetector {
	return &pollLoopDetector{pending: map[string]string{}}
}

func (d *pollLoopDetector) onToolUse(toolUseID, toolName, inputJSON string) {
	if d == nil {
		return
	}
	kind, sig, sleeps := classifyPollCall(toolName, inputJSON)
	switch kind {
	case pollKindSleepOnly:
		d.sawSleep = true
		d.sleepStreak++
		d.pending[toolUseID] = sleepPendingSig
	case pollKindRead:
		d.sleepStreak = 0
		if sleeps {
			d.sawSleep = true
		}
		d.pending[toolUseID] = sig
	default:
		// Other tools (record_fact, a POST, a new background job, …) are
		// progress or a change of approach: the polling streak is over.
		d.reset()
	}
}

// onToolResult returns true when the result completes a polling loop: the
// pollLoopRepeatThreshold-th identical read-only response with a sleep before
// each repeat, or the sleepStreakThreshold-th bare sleep in a row. Error
// results (including the loop guard's own refusals) never change the state.
func (d *pollLoopDetector) onToolResult(toolUseID, output string, isError bool) bool {
	if d == nil {
		return false
	}
	sig, ok := d.pending[toolUseID]
	delete(d.pending, toolUseID)
	if !ok || isError {
		return false
	}
	if sig == sleepPendingSig {
		return d.sleepStreak >= sleepStreakThreshold
	}
	normOut := strings.TrimSpace(untrustedFenceRe.ReplaceAllString(output, ""))
	h := sha256.Sum256([]byte(normOut))
	respHash := hex.EncodeToString(h[:])
	if sig == d.lastSig && respHash == d.lastRespHash {
		if d.sawSleep {
			d.repeats++
			d.sawSleep = false
			if d.repeats >= pollLoopRepeatThreshold {
				return true
			}
		}
		return false
	}
	d.lastSig = sig
	d.lastRespHash = respHash
	d.repeats = 1
	d.sawSleep = false
	return false
}

// shouldRefuse reports whether a call about to run would just continue a
// detected polling loop: a further sleep, or the very poll that keeps
// returning the same output.
func (d *pollLoopDetector) shouldRefuse(toolName, inputJSON string) bool {
	if d == nil {
		return false
	}
	pollArmed := d.repeats >= pollLoopRepeatThreshold
	if !pollArmed && d.sleepStreak < sleepStreakThreshold {
		return false
	}
	kind, sig, _ := classifyPollCall(toolName, inputJSON)
	switch kind {
	case pollKindSleepOnly:
		return true
	case pollKindRead:
		return pollArmed && sig == d.lastSig
	}
	return false
}

func (d *pollLoopDetector) reset() {
	d.lastSig = ""
	d.lastRespHash = ""
	d.repeats = 0
	d.sawSleep = false
	d.sleepStreak = 0
}
