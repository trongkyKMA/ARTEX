package intercept

import "context"

type approvedStepKey struct{}

// WithApprovedStep marks ctx as running the intent a human dispatched by approving a
// needs_approval step. check is asked on every held call, so withdrawing the approval
// (deleting its constraint) takes effect at once; it returns the approval's text.
func WithApprovedStep(ctx context.Context, check func() (string, bool)) context.Context {
	return context.WithValue(ctx, approvedStepKey{}, check)
}

// ApprovedStep reports whether this run is a human-approved step, and which one.
func ApprovedStep(ctx context.Context) (string, bool) {
	check, _ := ctx.Value(approvedStepKey{}).(func() (string, bool))
	if check == nil {
		return "", false
	}
	return check()
}
