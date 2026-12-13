package agent

// Adapted from upstream artex agent/failloop.go (AGPL-3.0); detection only — the
// run is nudged/guarded by loopguard.go instead of being aborted.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ErrFailLoopDetected is the sentinel for a repeated deterministic tool
// failure: the agent called the same tool with the same input
// failLoopRepeatThreshold times and every call returned the same error result.
// It matches a *FailLoopError through errors.Is.
var ErrFailLoopDetected = errors.New("failure loop detected")

// FailLoopError carries which tool failed repeatedly (and with which canonical
// input) and how many times, so the loop guard can refuse the next identical
// call and name it in the activity trace.
type FailLoopError struct {
	Tool  string
	Input string // canonicalToolInput of the failing call
	Count int
}

func (e *FailLoopError) Error() string {
	return fmt.Sprintf("%v: %s returned the same error %d times for identical input",
		ErrFailLoopDetected, e.Tool, e.Count)
}

func (e *FailLoopError) Is(target error) bool { return target == ErrFailLoopDetected }

// failLoopRepeatThreshold mirrors pollLoopRepeatThreshold: three identical
// deterministic failures mean retrying again cannot change the outcome.
const failLoopRepeatThreshold = 3

// Outputs that are not a tool failure: the call never ran. Hook denials
// (intercept rules, approval waits, planner steering) and permission denials
// are produced before the tool executes — an approval wait in particular is
// expected to be retried verbatim once a human approves it — so they neither
// count toward the threshold nor clear an existing count (upstream's analogue
// is the WorkerBudgetWrapup refusal).
var failLoopIgnoredPrefixes = []string{"Blocked by hook:", "Tool call was not permitted:"}

type failCall struct {
	tool  string
	input string
}

// failLoopDetector watches for the same tool call failing with the same error
// result over and over. Unlike the poll loop it does not require an
// interleaved sleep and it only counts error results: a call that keeps
// succeeding is progress, a call that keeps failing identically is a loop.
// The count is per (tool, input, error) signature, so interleaved calls to
// other tools do not hide the loop, and a later success on the same call
// clears its count (the failure was intermittent, not deterministic).
type failLoopDetector struct {
	pending map[string]failCall // toolUseID -> call signature
	fails   map[string]int      // tool+input+error signature -> failure count
}

func newFailLoopDetector() *failLoopDetector {
	return &failLoopDetector{pending: map[string]failCall{}, fails: map[string]int{}}
}

func (d *failLoopDetector) onToolUse(toolUseID, toolName, inputJSON string) {
	if d == nil {
		return
	}
	d.pending[toolUseID] = failCall{tool: toolName, input: canonicalToolInput(inputJSON)}
}

// onToolResult records the outcome of a pending call and returns a
// *FailLoopError once one signature has failed failLoopRepeatThreshold
// times. The error output is fence-stripped and trimmed before hashing so a
// per-call output nonce does not hide identical failures.
func (d *failLoopDetector) onToolResult(toolUseID, output string, isError bool) *FailLoopError {
	if d == nil {
		return nil
	}
	call, ok := d.pending[toolUseID]
	delete(d.pending, toolUseID)
	if !ok {
		return nil
	}
	if isError {
		trimmed := strings.TrimSpace(output)
		for _, p := range failLoopIgnoredPrefixes {
			if strings.HasPrefix(trimmed, p) {
				return nil
			}
		}
	}
	if !isError {
		// Progress on the same call: drop its failure counts so an
		// intermittent failure cannot accumulate across a long run.
		prefix := call.tool + "\x00" + call.input + "\x00"
		for k := range d.fails {
			if strings.HasPrefix(k, prefix) {
				delete(d.fails, k)
			}
		}
		return nil
	}
	h := sha256.Sum256([]byte(strings.TrimSpace(untrustedFenceRe.ReplaceAllString(output, ""))))
	key := call.tool + "\x00" + call.input + "\x00" + hex.EncodeToString(h[:])
	d.fails[key]++
	if d.fails[key] >= failLoopRepeatThreshold {
		return &FailLoopError{Tool: call.tool, Input: call.input, Count: d.fails[key]}
	}
	return nil
}

// canonicalToolInput renders a tool input as a stable signature: JSON is
// re-marshalled (sorted keys, no incidental whitespace) so two calls that
// differ only in formatting still count as the same call. Non-JSON input is
// whitespace-normalised.
func canonicalToolInput(inputJSON string) string {
	var v any
	if err := json.Unmarshal([]byte(inputJSON), &v); err == nil {
		if b, err := json.Marshal(v); err == nil {
			return string(b)
		}
	}
	return strings.Join(strings.Fields(inputJSON), " ")
}
