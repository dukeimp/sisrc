package intercept

import "strings"

// DecideAssistant resolves a pending request through the same atomic settlement
// and waiter notification path as a human decision, while preserving the actual
// assistant source and policy reason in the approval audit. It never executes a
// tool itself: allowing only releases the original guarded tool call.
func (i *Interceptor) DecideAssistant(pendingID int64, allowed bool, reason string) error {
	status, action := "denied", "deny"
	if allowed {
		status, action = "allowed", "allow"
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "SISRC 值守助手裁决"
	}
	resolved, err := i.resolvePending(pendingID, status, action, reason)
	if err != nil {
		return err
	}
	if !resolved {
		return ErrAlreadyDecided
	}
	i.pending.resolve(pendingID, allowed)
	return nil
}
