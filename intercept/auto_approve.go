package intercept

import (
	"log"
	"strings"
)

// settingAutoApprove is the operator's switch for unattended runs. While it is on,
// every call that would wait for a person ("ask", from a rule or the model judge) runs
// at once and is recorded as auto-approved. Deny rules are not affected. Off by default.
const settingAutoApprove = "auto_approve"

const autoApproveNote = "Auto-approved: the auto-approve switch is on, no person reviewed this."

// AutoApprove reports whether the switch is on. It is read on every held call, so
// turning it off takes effect at once; an unreadable setting counts as off.
func (i *Interceptor) AutoApprove() bool { return i.db.GetBool(settingAutoApprove, false) }

// SetAutoApprove stores the switch. Turning it on also releases the calls waiting now.
func (i *Interceptor) SetAutoApprove(on bool) error {
	if err := i.db.SetBool(settingAutoApprove, on); err != nil {
		return err
	}
	log.Printf("[approval] auto-approve switched on=%v", on)
	if !on {
		return nil
	}
	// Only calls a live worker waits for: a leftover record has nothing to run.
	for _, id := range i.pending.ids() {
		if err := i.decide(id, true, autoApproveNote); err != nil && err != ErrAlreadyDecided {
			return err
		}
	}
	return nil
}

// autoApproved is the decision as recorded for an auto-approved call. The note goes
// first, where the approvals table shows it, but after the "[模型]" prefix that marks
// the model as the source of the verdict.
func autoApproved(dec Decision) Decision {
	const model = "[模型]"
	msg, byModel := strings.CutPrefix(dec.Message, model)
	msg = strings.TrimSpace(autoApproveNote + " " + strings.TrimSpace(msg))
	if byModel {
		msg = model + " " + msg
	}
	dec.Message = msg
	return dec
}

func (p *pendingManager) ids() []int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]int64, 0, len(p.ch))
	for id := range p.ch {
		out = append(out, id)
	}
	return out
}
