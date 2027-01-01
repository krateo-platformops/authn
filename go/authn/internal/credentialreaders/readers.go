// Package credentialreaders keeps the names of persons' credential Secrets in
// the Roles of the chart's credentialReaders: accounts that may read single
// credential Secrets by name.
//
// The chart creates a fixed number of Roles without rules and binds the accounts
// to all of them. authn writes the names: one rule, get on exactly the listed
// Secrets. A person's names are all in one Role, chosen by the username, so that
// no Role gets too large and few sign-ins write the same one.
//
// A name goes in right after its Secret is stored, before the sign-in is
// answered (Stored), and the leader compares the Roles with the Secrets every
// few minutes (Run). Only a person's credential that authn wrote gets in: its
// name must be the one computed from the username on it, and it must carry the
// marks authn writes (owner).
//
// Nothing here may fail a sign-in, and no error or log line names anybody.
package credentialreaders

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"
)

// EnvRoles holds the names of the Roles: a JSON array of strings, which the
// chart renders from the same list it creates the Roles from, so that authn and
// the chart can't differ on how many there are. Empty or unset: nothing is read
// or written.
const EnvRoles = "AUTHN_CREDENTIAL_READER_ROLES"

const (
	// Deadline is the most Stored takes of a request.
	Deadline = 2 * time.Second

	// LeavingAnnotation is on a Role only while the leader takes names out: a
	// JSON array of those names. A sign-in that finds its name there writes the
	// Role, and the leader's write is then a conflict (Readers.remove).
	LeavingAnnotation = "authn.krateo.io/credential-names-leaving"

	// maxRoleBytes is how large authn lets a Role get. etcd refuses an object
	// of about 1.5 MB.
	maxRoleBytes = 1_000_000

	// maxAttempts bounds the writes of one change that meet a conflict.
	maxAttempts = 10

	// requestTimeout bounds one request of the leader.
	requestTimeout = 10 * time.Second

	// warnEvery is how often a failure is logged at most.
	warnEvery = time.Minute
)

// The results of authn.credential_readers.writes.
const (
	resultWritten = "written"
	resultFailed  = "failed"
	resultFull    = "full"
)

var (
	errFull          = errors.New("the Role of the credential readers is full: no name was added")
	errNotCredential = errors.New("the Secret is not a person's credential that authn wrote: its name was not added")
)

// LoadRoles reads the value of EnvRoles. "" is no Role.
func LoadRoles(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var names []string
	if err := json.Unmarshal([]byte(raw), &names); err != nil {
		return nil, fmt.Errorf("%s must be a JSON array of strings: %w", EnvRoles, err)
	}
	seen := map[string]bool{}
	for i, n := range names {
		if len(validation.IsDNS1123Subdomain(n)) > 0 || seen[n] {
			return nil, fmt.Errorf("%s: entry %d is not the name of a Role, or is there twice", EnvRoles, i+1)
		}
		seen[n] = true
	}
	return names, nil
}

// Readers writes the names. A nil *Readers does nothing.
type Readers struct {
	client    kubernetes.Interface
	namespace string
	roles     []string
	self      string
	// own are the names authn's own credential may have: never listed.
	own    map[string]bool
	log    zerolog.Logger
	writes metric.Int64Counter
	// maxBytes is maxRoleBytes; tests lower it.
	maxBytes int

	mu     sync.Mutex
	warned time.Time
	// unreported are the failures since the last line.
	unreported int
}

// New returns the Readers of the Roles named roles in namespace, where the
// credential Secrets are too; nil without roles. self is authn's own username.
// Call it after telemetry.Setup.
func New(client kubernetes.Interface, namespace string, roles []string, self string, log zerolog.Logger) *Readers {
	if len(roles) == 0 {
		return nil
	}
	r := &Readers{client: client, namespace: namespace, roles: roles, self: self, log: log, own: map[string]bool{}, maxBytes: maxRoleBytes}
	for _, n := range []storage.Naming{{}, {Exact: true}} {
		r.own[n.SessionName(self)], r.own[n.StepUpName(self)] = true, true
	}
	r.writes, _ = otel.Meter("github.com/krateo-platformops/authn").Int64Counter(
		"authn.credential_readers.writes",
		metric.WithDescription("Total number of writes of the credential readers' Roles, by result."),
		metric.WithUnit("{write}"),
	)
	for _, res := range []string{resultWritten, resultFailed, resultFull} {
		r.count(res, 0)
	}
	return r
}

func (r *Readers) count(result string, n int64) {
	r.writes.Add(context.Background(), n, metric.WithAttributes(attribute.String("result", result)))
}

// roleOf is the index of the Role that holds username's names.
func (r *Readers) roleOf(username string) int {
	sum := sha256.Sum256([]byte(username))
	return int(binary.BigEndian.Uint64(sum[:8]) % uint64(len(r.roles)))
}

// Stored puts the name of the Secret just stored for username, a person, into
// their Role; for a session Secret the name of the step-up Secret as well, so
// that a step-up finds it there. It takes at most Deadline. A failure is logged
// and counted, and left to the leader's next pass.
func (r *Readers) Stored(username, secret string) {
	if r == nil {
		return
	}
	names := []string{secret}
	if storage.IsSessionSecretName(secret) {
		names = append(names, stepUpOf(secret))
	}
	ctx, cancel := context.WithTimeout(context.Background(), Deadline)
	defer cancel()
	if err := r.Grant(ctx, username, names...); err != nil {
		r.failed(err)
	}
}

// failed counts err, and logs it once a minute with how many it stands for.
func (r *Readers) failed(err error) {
	if errors.Is(err, errFull) {
		r.count(resultFull, 1)
	} else {
		r.count(resultFailed, 1)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.unreported++
	if now := time.Now(); r.warned.IsZero() || now.Sub(r.warned) >= warnEvery {
		r.log.Warn().Err(err).Int("count", r.unreported).Msg("credential readers: a Role was not brought up to date")
		r.warned, r.unreported = now, 0
	}
}

// Grant makes sure that names, credential Secrets of username, are in username's
// Role. It writes only when one is missing, and reads the Secrets only then: a
// name whose Secret is not username's credential is left out, and when that is
// the first one, the error says so. A conflict is another sign-in, or the
// leader: the Role is read again.
func (r *Readers) Grant(ctx context.Context, username string, names ...string) error {
	if r == nil || len(names) == 0 {
		return nil
	}
	i := r.roleOf(username)
	checked := map[string]bool{}
	for attempt := 0; ; attempt++ {
		role, err := r.getRole(ctx, i)
		if err != nil {
			return err
		}
		have, _ := listed(role)
		leaving := leavingOf(role)
		var missing []string
		added := false
		for _, n := range names {
			if have[n] && !leaving[n] {
				continue
			}
			ok, done := checked[n]
			if !done {
				owner, v, err := r.look(ctx, n)
				if err != nil {
					return err
				}
				ok = v == persons && owner == username
				checked[n] = ok
			}
			if !ok {
				continue
			}
			missing = append(missing, n)
			added = added || !have[n]
		}
		if len(missing) == 0 {
			if ok, done := checked[names[0]]; done && !ok {
				return errNotCredential
			}
			return nil
		}
		for _, n := range missing {
			have[n] = true
			delete(leaving, n)
		}
		next := withNames(role, have, leaving)
		if added && sizeOf(next) > r.maxBytes {
			return errFull
		}
		_, err = r.putRole(ctx, next)
		if !apierrors.IsConflict(err) || attempt+1 >= maxAttempts {
			return err
		}
		if err := pause(ctx, attempt); err != nil {
			return err
		}
	}
}

// pause waits a random moment before the next attempt, longer each time.
func pause(ctx context.Context, attempt int) error {
	t := time.NewTimer(rand.N(10 * time.Millisecond << min(attempt, 4)))
	defer t.Stop()
	select {
	case <-ctx.Done():
		return kerr.Wrap("writing a Role of the credential readers", ctx.Err())
	case <-t.C:
		return nil
	}
}

// verdict is what a Secret is to the readers.
type verdict int

const (
	// notPersons: no Secret, or not a person's credential that authn wrote.
	notPersons verdict = iota
	// unclear: the name of a person's credential, and the Secret doesn't say
	// whose, or contradicts itself. Not added, and not taken out.
	unclear
	// persons: a person's credential that authn wrote.
	persons
)

// owner says whose credential sec is, by the marks authn writes on it, and only
// if sec has exactly the name authn gives that credential of that username. The
// username alone proves nothing: two can share a legacy name, and no username
// may bring another Secret of the namespace into a Role.
func (r *Readers) owner(sec *corev1.Secret) (string, verdict) {
	if r.own[sec.Name] || !isCredentialName(sec.Name) {
		return "", notPersons
	}
	ann := sec.GetAnnotations()
	strategy := storage.Strategy(ann[storage.StrategyAnnotation])
	if strategy == storage.StrategyUnknown {
		return "", unclear
	}
	if p, ok := storage.PrincipalFor(strategy, ""); !ok || p != "human" {
		return "", notPersons
	}
	username := storage.IssuedTo(sec)
	if username == "" || !endpoints.OwnsSecret(sec, username) {
		return "", unclear
	}
	if _, reserved := userinfo.ReservedUsername(username); reserved || username == r.self {
		return "", notPersons
	}

	groups := storage.SplitGroups(ann[storage.GroupsAnnotation])
	legacy, exact := storage.Naming{}, storage.Naming{Exact: true}
	marker := userinfo.HumanGroup
	var its bool
	switch {
	case storage.IsDelegatedSecretName(sec.Name):
		actor := ann[endpoints.ActorAnnotation]
		its = actor != "" && sec.Name == storage.DelegatedSecretName(username, actor, groups)
		marker = userinfo.DelegatedGroup
	case storage.IsStepUpSecretName(sec.Name):
		its = sec.Name == legacy.StepUpName(username) || sec.Name == exact.StepUpName(username)
	default:
		its = sec.Name == legacy.SessionName(username) || sec.Name == exact.SessionName(username)
	}
	switch {
	case !its:
		return "", notPersons
	case !slices.Contains(groups, marker):
		return "", unclear
	}
	return username, persons
}

// look reads the Secret name now and says whose credential it is (owner). A
// step-up Secret that isn't there belongs to whom the session Secret does: its
// name stays as long as that one.
func (r *Readers) look(ctx context.Context, name string) (string, verdict, error) {
	if !isCredentialName(name) {
		return "", notPersons, nil
	}
	sec, err := r.getSecret(ctx, name)
	if apierrors.IsNotFound(err) && storage.IsStepUpSecretName(name) {
		sec, err = r.getSecret(ctx, sessionOf(name))
	}
	if apierrors.IsNotFound(err) {
		return "", notPersons, nil
	}
	if err != nil {
		return "", notPersons, kerr.Wrap("reading a credential Secret for its readers", err)
	}
	username, v := r.owner(sec)
	return username, v, nil
}

// isCredentialName reports whether name is shaped like a credential Secret's.
func isCredentialName(name string) bool {
	return storage.IsSessionSecretName(name) || storage.IsStepUpSecretName(name) || storage.IsDelegatedSecretName(name)
}

// stepUpOf is the step-up Secret's name next to the session Secret's, and
// sessionOf the other way round: with both namings one is the other and an
// ending.
func stepUpOf(session string) string {
	return strings.TrimSuffix(session, endpoints.ClientConfigSuffix) + endpoints.StepUpSuffix
}

func sessionOf(stepUp string) string {
	return strings.TrimSuffix(stepUp, endpoints.StepUpSuffix) + endpoints.ClientConfigSuffix
}

// RulesFor is the whole content of a Role with names: get on exactly these
// Secrets. No name is no rule: a rule without resourceNames would be every
// Secret.
func RulesFor(names map[string]bool) []rbacv1.PolicyRule {
	if len(names) == 0 {
		return nil
	}
	return []rbacv1.PolicyRule{{
		APIGroups:     []string{""},
		Resources:     []string{"secrets"},
		ResourceNames: slices.Sorted(maps.Keys(names)),
		Verbs:         []string{"get"},
	}}
}

// listed are the names role holds, and whether its rules are exactly RulesFor
// them. Only names shaped like a credential Secret's, in a rule like authn's own,
// count: the next write drops everything else.
func listed(role *rbacv1.Role) (names map[string]bool, asWritten bool) {
	names = map[string]bool{}
	for _, rule := range role.Rules {
		if !slices.Equal(rule.APIGroups, []string{""}) || !slices.Equal(rule.Resources, []string{"secrets"}) ||
			!slices.Equal(rule.Verbs, []string{"get"}) {
			continue
		}
		for _, n := range rule.ResourceNames {
			if isCredentialName(n) {
				names[n] = true
			}
		}
	}
	return names, equality.Semantic.DeepEqual(role.Rules, RulesFor(names))
}

// leavingOf are the names of LeavingAnnotation. One that can't be read holds
// none: the write it belonged to doesn't come, or conflicts with the next.
func leavingOf(role *rbacv1.Role) map[string]bool {
	out := map[string]bool{}
	var names []string
	if json.Unmarshal([]byte(role.Annotations[LeavingAnnotation]), &names) == nil {
		for _, n := range names {
			out[n] = true
		}
	}
	return out
}

// withNames is a copy of role with exactly names, and leaving as the names on
// their way out.
func withNames(role *rbacv1.Role, names, leaving map[string]bool) *rbacv1.Role {
	next := role.DeepCopy()
	next.Rules = RulesFor(names)
	delete(next.Annotations, LeavingAnnotation)
	if len(leaving) > 0 {
		if next.Annotations == nil {
			next.Annotations = map[string]string{}
		}
		b, _ := json.Marshal(slices.Sorted(maps.Keys(leaving)))
		next.Annotations[LeavingAnnotation] = string(b)
	}
	return next
}

func sizeOf(role *rbacv1.Role) int {
	b, _ := json.Marshal(role)
	return len(b)
}

func (r *Readers) getRole(ctx context.Context, i int) (*rbacv1.Role, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	role, err := r.client.RbacV1().Roles(r.namespace).Get(ctx, r.roles[i], metav1.GetOptions{})
	return role, kerr.Wrap("reading a Role of the credential readers", err)
}

// putRole writes role with the resourceVersion it was read with.
func (r *Readers) putRole(ctx context.Context, role *rbacv1.Role) (*rbacv1.Role, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	stored, err := r.client.RbacV1().Roles(r.namespace).Update(ctx, role, metav1.UpdateOptions{})
	if err == nil {
		r.count(resultWritten, 1)
	}
	return stored, kerr.Wrap("writing a Role of the credential readers", err)
}

func (r *Readers) getSecret(ctx context.Context, name string) (*corev1.Secret, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	return r.client.CoreV1().Secrets(r.namespace).Get(ctx, name, metav1.GetOptions{})
}
