package usernames

import (
	"errors"
	"net/http"

	sav1alpha1 "github.com/krateo-platformops/authn/apis/authn/serviceaccount/v1alpha1"
	"github.com/krateo-platformops/authn/internal/helpers/encode"
	"github.com/krateo-platformops/authn/internal/helpers/kube/resolvers"
	"github.com/krateo-platformops/authn/internal/routes/auth/serviceaccount"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"k8s.io/client-go/rest"
)

// authenticateCaller authenticates the in-cluster caller of one of this
// package's routes: its ServiceAccount token, sent as a Bearer, verified by a
// TokenReview for audience and mapped to a ServiceAccount mapping (the
// allowlist). It answers the refusal itself and returns false when the caller
// isn't one. what names the route in the log line. A caller the TokenReview
// verified is passed to unmapped however it was refused or failed at its
// mapping, for the route's audit record (authn#132).
func authenticateCaller(wri http.ResponseWriter, req *http.Request, rc *rest.Config, index *resolvers.MappingIndex, audience string, unmapped func(serviceaccount.Verified), what string) (*sav1alpha1.ServiceAccount, bool) {
	token, ok := serviceaccount.BearerToken(req)
	if !ok {
		wri.Header().Set("WWW-Authenticate", `Bearer realm="krateo"`)
		err := errors.New("the caller's ServiceAccount token must be sent as Authorization: Bearer")
		encode.Failure(wri, status.New(http.StatusUnauthorized, err).
			WithCause(serviceaccount.CauseMissingBearer, err.Error()))
		return nil, false
	}
	caller, verified, err := serviceaccount.Authenticate(req.Context(), rc, index, audience, token)
	if err != nil {
		unmapped(verified)
		failRequest(wri, req, err, what+" caller not authenticated")
		return nil, false
	}
	return caller, true
}

// failRequest logs err and answers it.
func failRequest(wri http.ResponseWriter, req *http.Request, err error, msg string) {
	log := zerolog.Ctx(req.Context())
	status.LogFailure(*log, err).Msg(msg)
	encode.Failure(wri, status.FromError(err))
}
