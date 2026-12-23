package delegate

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/krateo-platformops/audit"
	sav1alpha1 "github.com/krateo-platformops/authn/apis/authn/serviceaccount/v1alpha1"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/helpers/encode"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/rs/zerolog"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// scopedRequest is a request for the identity of one namespace: RFC 8693's
// token exchange with no subject token, because there is no person to act
// for. policy and namespace are the request's own parameters; ttl is optional.
type scopedRequest struct {
	policy    string
	namespace string
	ttl       time.Duration
	ttlSet    bool
}

// readScoped reads a scoped request's parameters. It is called only when the
// form names a policy: an ordinary exchange that sends a ttl or namespace of
// its own is not a scoped request. A malformed one is refused
// here, before the actor is authenticated, like any malformed exchange.
func readScoped(f url.Values) (*scopedRequest, error) {
	bad := func(msg string) error {
		return status.BadRequest(status.CauseInvalidRequestBody, errors.New(msg))
	}
	for _, p := range []string{"subject_token", "subject_token_type", "actor_token", "audience", "resource", "scope"} {
		if f.Has(p) {
			return nil, bad("a request for a namespace's identity takes only policy, namespace and ttl, not " + p)
		}
	}
	for _, p := range []string{"policy", "namespace", "ttl"} {
		if len(f[p]) > 1 {
			return nil, bad(p + " may be sent once")
		}
	}
	sc := &scopedRequest{policy: f.Get("policy"), namespace: f.Get("namespace")}
	if sc.policy == "" || sc.namespace == "" {
		return nil, bad("policy and namespace are both required")
	}
	if len(validation.IsDNS1123Label(sc.policy)) > 0 {
		return nil, bad("policy is not a policy name")
	}
	if len(validation.IsDNS1123Label(sc.namespace)) > 0 {
		return nil, bad("namespace is not a namespace name")
	}
	if f.Has("ttl") {
		d, err := time.ParseDuration(f.Get("ttl"))
		if err != nil || d <= 0 {
			return nil, bad("ttl must be a positive Go duration, such as 5m")
		}
		sc.ttl, sc.ttlSet = d, true
	}
	return sc, nil
}

// NamespaceRefusedText is the whole text answered when a namespace is refused,
// whether the policy doesn't allow it or it isn't there.
const NamespaceRefusedText = "the namespace is not available through this policy"

// NamespaceChecker says whether a namespace exists and isn't being deleted.
type NamespaceChecker interface {
	Active(ctx context.Context, name string) (bool, error)
}

// clusterNamespaces reads the namespace from the cluster (get on namespaces,
// which the chart grants only when a policy is declared).
type clusterNamespaces struct{ rc *rest.Config }

func (c clusterNamespaces) Active(ctx context.Context, name string) (bool, error) {
	cs, err := kubernetes.NewForConfig(c.rc)
	if err != nil {
		return false, err
	}
	ns, err := cs.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return false, nil
	case err != nil:
		return false, err
	}
	return ns.DeletionTimestamp == nil && ns.Status.Phase != "Terminating", nil
}

func (r *route) limiter() *limiter {
	r.limitOnce.Do(func() {
		var rl RateLimit
		if r.opts.Policies != nil {
			rl = r.opts.Policies.RateLimit
		}
		r.rate = newLimiter(rl, r.opts.Now)
	})
	return r.rate
}

func (r *route) namespaces() NamespaceChecker {
	if r.opts.Namespaces != nil {
		return r.opts.Namespaces
	}
	return clusterNamespaces{r.rc}
}

// scopedGrant answers a request for a namespace's identity. The caller (the
// ServiceAccount mapping actor) is authenticated. The checks run in this order,
// so a caller a policy doesn't name learns nothing about which namespaces
// exist: the policy and its callers, the namespace's pattern, the ttl, and
// last, the namespace's existence.
//
// The identity is a delegated user whose username is
// userinfo.ScopedUsername(policy, namespace) and whose only group is the
// policy's prefix plus the namespace. It carries nothing of the caller's, which
// is recorded as the token's actor. Every grant and refusal is audited with the
// caller, the policy and the namespace (the record's on-behalf-of user is the
// identity, which names both); the log line, which names no caller, carries
// the policy, the namespace and the expiry.
func (r *route) scopedGrant(wri http.ResponseWriter, req *http.Request, log zerolog.Logger, actor *sav1alpha1.ServiceAccount, principal jwtutil.Principal, sc *scopedRequest) {
	username := userinfo.ScopedUsername(sc.policy, sc.namespace)
	subject := &jwtutil.UserInfo{Username: username, Principal: jwtutil.PrincipalService}
	act := &jwtutil.Actor{Sub: actor.Name, Principal: principal}
	log = log.With().Str("policy", sc.policy).Str("namespace", sc.namespace).Logger()

	fail := func(err error, msg string) {
		status.LogFailure(log, err).Msg(msg)
		encode.Failure(wri, status.FromError(err))
	}
	deny := func(why auditlog.DelegationDenial, cause status.CauseType, reason string) {
		r.opts.Audit.Delegation(req, actor, principal, subject, act, audit.OutcomeDenied, why, "")
		fail(status.Refused(cause, errors.New(reason)), "namespace-scoped delegation refused")
	}
	failed := func(err error, msg string) {
		r.opts.Audit.Delegation(req, actor, principal, subject, act, audit.OutcomeFailure, auditlog.NoDelegationDenial, "")
		fail(err, msg)
	}

	var policy *Policy
	if r.opts.Policies != nil {
		policy = r.opts.Policies.Find(sc.policy)
	}
	if policy == nil || !policy.AllowsCaller(actor.Name) {
		// One answer for "no such policy" and "not your policy".
		deny(auditlog.DelegationNotAllowed, CausePolicyNotAllowed, "the caller may not use this delegation policy")
		return
	}
	// Per caller, before anything else is spent on the request: each grant
	// costs a certificate signing request.
	if ok, wait := r.limiter().allow(actor.Name); !ok {
		r.opts.Audit.Delegation(req, actor, principal, subject, act, audit.OutcomeDenied, auditlog.InvalidRequest, "")
		err := status.RateLimited(CauseRateLimited, wait, errors.New("too many namespace-scoped token requests from this caller"))
		status.LogFailure(log, err).Msg("namespace-scoped delegation rate limited")
		if secs, ok := status.RetryAfter(err); ok {
			wri.Header().Set("Retry-After", strconv.Itoa(secs))
		}
		encode.Failure(wri, status.FromError(err))
		return
	}
	// A namespace the policy doesn't allow and one that doesn't exist (or is
	// being deleted) get the SAME answer, so a caller can't probe which
	// namespaces exist. Only the audit record and the log tell them apart.
	denyNamespace := func(why string, reason auditlog.DelegationDenial) {
		log.Info().Str("reason", why).Msg("namespace-scoped delegation: namespace refused")
		r.opts.Audit.Delegation(req, actor, principal, subject, act, audit.OutcomeDenied, reason, "")
		encode.Failure(wri, status.FromError(status.Refused(CauseNamespaceNotAllowed, errors.New(NamespaceRefusedText))))
	}
	if !policy.AllowsNamespace(sc.namespace) {
		denyNamespace("not_allowed", auditlog.NamespaceNotAllowed)
		return
	}
	ttl := policy.MaxTTL()
	if sc.ttlSet {
		if sc.ttl > policy.MaxTTL() {
			deny(auditlog.TtlExceedsPolicy, CauseTTLExceedsPolicy,
				fmt.Sprintf("the requested ttl is longer than the policy's longest, %s", policy.MaxTTL()))
			return
		}
		ttl = sc.ttl
	}
	active, err := r.namespaces().Active(req.Context(), sc.namespace)
	if err != nil {
		failed(status.Failed(CauseIssuanceFailed, fmt.Errorf("checking that the namespace exists: %w", err)), "namespace-scoped delegation failed checking the namespace")
		return
	}
	if !active {
		denyNamespace("unavailable", auditlog.NamespaceUnavailable)
		return
	}

	// The identity: one group, no inherited ones, nothing of the caller's.
	group := policy.Group(sc.namespace)
	// The one group, and authn's delegated marker.
	groups := userinfo.WithDelegatedGroup([]string{group})
	person := &userinfo.DefaultUser{Name: username, Groups: groups}
	if r.opts.Generator == nil {
		failed(status.Failed(CauseIssuanceFailed, errors.New("no credential generator is configured for delegated tokens")), "namespace-scoped delegation failed")
		return
	}
	// The strategy is the service's: never a person's sign-in. No claim: the
	// username is nobody's to claim (no identity source or mapping can take
	// it), and the name guard isn't consulted.
	issued, err := r.opts.Generator.GenerateDelegated(storage.StrategyServiceAccount, person, actor.Name, "", ttl,
		kubeconfig.Logger(log), kubeconfig.ScopedDelegation(group), kubeconfig.AnswerTo(req.Context()))
	r.opts.Audit.Issuance(req, auditlog.ActionDelegateCredential, person, jwtutil.PrincipalService, issued, err)
	if err != nil {
		if why := kubeconfig.RefusalOf(err); why != "" {
			r.opts.Audit.Delegation(req, actor, principal, subject, act, audit.OutcomeDenied, auditlog.DelegationRefusal(why), "")
			fail(err, "namespace-scoped delegation refused")
			return
		}
		failed(status.IssueFailure("delegated credential", err), "namespace-scoped delegation failed issuing its credential")
		return
	}
	// The token never outlives its credential: the signer may grant less, and
	// an earlier, longer certificate may be kept (authn#181).
	ttl = min(ttl, time.Until(issued.NotAfter))
	if ttl <= 0 {
		// Issued and recorded, but granted no life: no token for it, and
		// CreateToken is not asked for a duration it refuses.
		failed(status.Failed(CauseIssuanceFailed, errors.New("the delegated credential has no life left")), "namespace-scoped delegation failed")
		return
	}

	tok, err := jwtutil.CreateToken(jwtutil.CreateTokenOptions{
		Username:   username,
		Groups:     groups,
		Duration:   ttl,
		KeyID:      r.opts.KeyID,
		PrivateKey: r.opts.PrivateKey,
		Act:        act,
		Principal:  jwtutil.PrincipalService,
		// The policy's audience: the one hop that may accept the token. The
		// request can't choose it.
		Audience: []string{policy.Audience},
	})
	if err != nil {
		failed(status.Failed(CauseIssuanceFailed, fmt.Errorf("signing the delegated token: %w", err)), "namespace-scoped delegation failed")
		return
	}
	r.opts.Audit.Delegation(req, actor, principal, subject, act, audit.OutcomeSuccess, auditlog.NoDelegationDenial, "")
	log.Info().Str("outcome", "granted").Time("expires", time.Now().Add(ttl).UTC()).
		Msg("namespace-scoped delegated token issued")
	writeIssued(wri, tok, ttl)
}
