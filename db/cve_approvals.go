package db

import (
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// CVEApprovalFact is a fact the cve-verify skill recorded with the
// needs_approval verdict: "[CVE] CVE-YYYY-NNNNN ... needs_approval on <asset>:
// <planned tier-3 step and why>". Such a step has impact (command execution,
// file writes, ...) and only a human may approve it.
type CVEApprovalFact struct {
	FactID    int64
	CVE       string
	Text      string
	Anchors   []int64 // assets the fact is about
	CreatedAt time.Time
}

var (
	cveFactPrefix = regexp.MustCompile(`^\s*\[CVE\]\s*(CVE-\d{4}-\d{4,})\b`)
	// The verdict word; a following "=0" / ": 2" means a count in a summary table.
	needsApprovalWord = regexp.MustCompile(`\bneeds_approval\b(\s*[=:：]\s*\d)?`)
)

// ApprovalTag starts the text of the constraint that records a human decision on
// needs_approval fact factID.
func ApprovalTag(factID int64) string { return fmt.Sprintf("[approval:fact#%d]", factID) }

// ParseCVEApproval reports whether text is a cve-verify needs_approval verdict
// and returns its CVE id. It needs the skill's "[CVE] CVE-…" prefix, so run
// summaries ("needs_approval=0", "zero needs_approval items") do not match.
func ParseCVEApproval(text string) (string, bool) {
	m := cveFactPrefix.FindStringSubmatch(text)
	if m == nil {
		return "", false
	}
	for _, loc := range needsApprovalWord.FindAllStringSubmatchIndex(text, -1) {
		if loc[2] < 0 { // no count after the word: it is the verdict
			return m[1], true
		}
	}
	return "", false
}

// CVEApprovalFacts lists this exploration's needs_approval facts, oldest first.
func (s *ExplorationStore) CVEApprovalFacts() ([]CVEApprovalFact, error) {
	rows, err := s.db.Query(`
SELECT id, COALESCE(payload->>'summary',''), COALESCE(payload->>'detail',''), created_at
FROM exploration_nodes
WHERE exploration_id=$1 AND kind='fact' AND state<>'deleted'
  AND (payload->>'summary' ILIKE '%needs\_approval%' OR payload->>'detail' ILIKE '%needs\_approval%')
ORDER BY id`, s.expID)
	if err != nil {
		return nil, err
	}
	var out []CVEApprovalFact
	for rows.Next() {
		var f CVEApprovalFact
		var summary, detail string
		if err := rows.Scan(&f.FactID, &summary, &detail, &f.CreatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		for _, text := range []string{summary, detail} {
			if cve, ok := ParseCVEApproval(text); ok {
				f.CVE, f.Text = cve, text
				break
			}
		}
		if f.CVE != "" {
			out = append(out, f)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Anchors, err = s.nodeAnchors(out[i].FactID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// NeedsApprovalText returns the text of confirmed fact factID of this exploration when
// it records a needs_approval verdict, with or without a CVE; "" when it does not.
func (s *ExplorationStore) NeedsApprovalText(factID int64) (string, error) {
	var summary, detail string
	err := s.db.QueryRow(`
SELECT COALESCE(payload->>'summary',''), COALESCE(payload->>'detail','')
FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 AND kind='fact' AND state<>'deleted'`, factID, s.expID).Scan(&summary, &detail)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	for _, text := range []string{summary, detail} {
		for _, loc := range needsApprovalWord.FindAllStringSubmatchIndex(text, -1) {
			if loc[2] < 0 { // not a count such as "needs_approval=0"
				return text, nil
			}
		}
	}
	return "", nil
}

// CVEApprovalFact returns one needs_approval fact of this exploration, or
// (nil, nil) when the id is not such a fact here.
func (s *ExplorationStore) CVEApprovalFact(factID int64) (*CVEApprovalFact, error) {
	facts, err := s.CVEApprovalFacts()
	if err != nil {
		return nil, err
	}
	for i := range facts {
		if facts[i].FactID == factID {
			return &facts[i], nil
		}
	}
	return nil, nil
}

func (s *ExplorationStore) nodeAnchors(nodeID int64) ([]int64, error) {
	rows, err := s.db.Query(`SELECT asset_id FROM exploration_anchors WHERE node_id=$1 ORDER BY asset_id`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
