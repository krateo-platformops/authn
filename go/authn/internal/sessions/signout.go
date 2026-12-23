package sessions

import (
	"context"
	"slices"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/plumbing/endpoints"
)

// SignOutRequest is a person's request to end all of their own sign-ins,
// proven by a token of theirs (authn#192).
type SignOutRequest struct {
	Username string
	// IssuedAt is that token's iat, the zero time when it has none.
	IssuedAt time.Time
}

// SignOut ends every sign-in of the person, on every device, without a block:
// End, asked by the person. Two differences:
//
//   - A token older than the person's valid-after was already signed out. It
//     finishes what was issued before that moment (a call that failed part of the
//     way is repeated with the same token) and never ends a newer sign-in.
//   - Ended is false when such a repeat found nothing left to take out.
//
// IssuedBefore is the moment from which a new sign-in is accepted.
func SignOut(ctx context.Context, o Options, req SignOutRequest) (EndResult, error) {
	found, err := o.find(ctx, req.Username, nil)
	if err != nil {
		return EndResult{}, err
	}
	end := EndRequest{Username: req.Username}
	if limit := latestLimit(found); req.IssuedAt.Before(limit) {
		end.Before = limit
	}
	res, err := End(ctx, o, end)
	if !end.Before.IsZero() {
		res.Ended = res.CredentialsRemoved > 0
	}
	return res, err
}

// latestLimit is the latest valid-after on found, the zero time for none. One
// that can't be read is none: End replaces it.
func latestLimit(found []owned) time.Time {
	var latest time.Time
	for _, f := range found {
		t, err := time.Parse(time.RFC3339, f.sec.GetAnnotations()[endpoints.ValidAfterAnnotation])
		if err == nil && t.After(latest) {
			latest = t
		}
	}
	return latest
}

// Claims are the identities the person's own Secrets carry (storage.EncodeClaim),
// each once: who the provider's sign-ins of this username belong to.
func Claims(ctx context.Context, o Options, username string) ([]string, error) {
	found, err := o.find(ctx, username, nil)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range found {
		if c := f.sec.GetAnnotations()[storage.ClaimAnnotation]; c != "" && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out, nil
}
