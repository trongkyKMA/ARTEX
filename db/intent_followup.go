package db

import (
	"encoding/json"
	"fmt"
)

// An intent that ended "exhausted" (step/time budget) or "blocked" (model or
// network failure) was cut short: part of its direction was never tested. The
// followup recorded on it says what became of that remainder, so a task cannot be
// closed while a cut-short direction is silently forgotten.
const (
	FollowupContinuedBy = "continued_by" // a later intent carries on the remainder
	FollowupNotNeeded   = "not_needed"   // the remainder does not matter for the goal
	FollowupNeedsHuman  = "needs_human"  // left to a person (authorization, access, ...)
)

// IntentFollowup is stored under payload.followup of a cut-short intent.
type IntentFollowup struct {
	Resolution string `json:"resolution"`
	By         int64  `json:"by,omitempty"` // continuing intent, for continued_by
	Note       string `json:"note,omitempty"`
}

// unresolvedCutShort matches cut-short intents (alias n) with nothing accounting
// for their remainder. A continuation that was deleted or stopped does not count;
// one that was itself cut short does, because it is then listed in its own right.
const unresolvedCutShort = `n.kind='intent' AND n.state IN ('exhausted','blocked') AND (
	n.payload->'followup' IS NULL
	OR (n.payload->'followup'->>'resolution'='continued_by' AND NOT EXISTS (
		SELECT 1 FROM exploration_nodes c
		WHERE c.exploration_id=n.exploration_id AND c.kind='intent'
		  AND c.id::text=n.payload->'followup'->>'by'
		  AND c.state NOT IN ('deleted','stopped'))))`

// UnresolvedCutShortIntents returns this task's cut-short intents whose remainder
// is unaccounted for, newest first, plus their total (limit only caps the list).
func (s *ExplorationStore) UnresolvedCutShortIntents(limit int) ([]*Node, int, error) {
	var total int
	if err := s.db.QueryRow(`SELECT count(*) FROM exploration_nodes n
WHERE n.exploration_id=$1 AND `+unresolvedCutShort, s.expID).Scan(&total); err != nil {
		return nil, 0, err
	}
	if total == 0 {
		return nil, 0, nil
	}
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes n
WHERE n.exploration_id=$1 AND `+unresolvedCutShort+` ORDER BY n.id DESC LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	nodes, err := scanNodes(rows)
	return nodes, total, err
}

// ActiveAgentIntents returns open/running intents that closing the task would
// cancel. Human-dispatched ones are excluded: the engine already waits for those.
func (s *ExplorationStore) ActiveAgentIntents() ([]*Node, error) {
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running') AND COALESCE(origin,'')<>'human'
ORDER BY id DESC`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

// IntentsLeftUnfinished returns cut-short intents that were deliberately not
// continued (not_needed / needs_human), oldest first, for the closing record.
func (s *ExplorationStore) IntentsLeftUnfinished() ([]*Node, error) {
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state IN ('exhausted','blocked')
  AND payload->'followup'->>'resolution' IN ('not_needed','needs_human')
ORDER BY id`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

// SetIntentFollowup records what became of a cut-short intent's remainder. The
// state check is part of the UPDATE, so an intent resumed meanwhile is not marked.
func (s *ExplorationStore) SetIntentFollowup(id int64, f IntentFollowup) error {
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(`UPDATE exploration_nodes
SET payload=jsonb_set(payload,'{followup}',$1::jsonb), content_version=content_version+1
WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state IN ('exhausted','blocked')`, string(raw), id, s.expID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("intent %d is not a cut-short intent of this task", id)
	}
	return nil
}
