package people

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/rs/zerolog"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// DefaultInterval is how often the leader reconciles.
const DefaultInterval = 5 * time.Minute

// writeTimeout bounds one object's write inside a pass.
const writeTimeout = 10 * time.Second

// ReconcileOptions are what a pass reads and writes.
type ReconcileOptions struct {
	Client kubernetes.Interface
	// Namespaces hold the session Secrets (the operator's and the storage one);
	// duplicates and empty entries are ignored.
	Namespaces []string
	Store      Store
	// IncludeGroups is the Recorder's: with it off a recorded value is removed.
	IncludeGroups bool
	// Naming says how a session Secret's username is found when it carries no
	// username annotation (legacy naming: the name minus its suffix).
	Naming   storage.Naming
	Interval time.Duration
	// PageSize is the Secret list's page; 0 is 500.
	PageSize int64
	Log      zerolog.Logger
}

// ReconcileResult counts what a pass did, for the log line and for tests.
type ReconcileResult struct {
	Sessions     int // a person's session Secrets seen
	Reservations int // reservations seen
	Written      int // objects created or corrected
	Deleted      int // Reserved objects whose reservation is gone
	Failed       int // writes that failed (logged once)
}

// session is what a person's session Secret says, from its annotations: no
// certificate is needed, and a stripped Secret says the same.
type session struct {
	username, strategy, principal string
	until                         time.Time
	groups                        []string
}

func isSessionName(name string) bool {
	return strings.HasSuffix(name, endpoints.ClientConfigSuffix) && len(name) > len(endpoints.ClientConfigSuffix) &&
		!storage.IsStepUpSecretName(name) && !storage.IsDelegatedSecretName(name)
}

func usernameOf(sec *corev1.Secret, naming storage.Naming) string {
	if u := sec.GetAnnotations()[storage.UsernameAnnotation]; u != "" {
		return u
	}
	if naming.Exact {
		return ""
	}
	return strings.TrimSuffix(sec.Name, endpoints.ClientConfigSuffix)
}

// personStrategy: the strategies whose credential is a person's.
func personStrategy(s storage.Strategy) bool {
	principal, ok := storage.PrincipalFor(s, "")
	return ok && principal == "human"
}

// readSession reads sec as a person's session, or reports that it is not one: a
// service identity's, authn's own and one that doesn't carry the human marker
// (an issuance from before the marker) are not.
func readSession(sec *corev1.Secret, naming storage.Naming) (session, bool) {
	ann := sec.GetAnnotations()
	strategy := storage.Strategy(ann[storage.StrategyAnnotation])
	if !isSessionName(sec.Name) || !personStrategy(strategy) {
		return session{}, false
	}
	groups := storage.SplitGroups(ann[storage.GroupsAnnotation])
	if !slices.Contains(groups, userinfo.HumanGroup) {
		return session{}, false
	}
	username := usernameOf(sec, naming)
	if username == "" {
		return session{}, false
	}
	principal, _ := storage.PrincipalFor(strategy, "")
	s := session{username: username, strategy: string(strategy), principal: principal, groups: groups}
	if t, err := time.Parse(time.RFC3339, ann[storage.NotAfterAnnotation]); err == nil {
		s.until = t
	} else if crt, err := kube.ParseCertificateBase64(string(sec.Data[storage.ClientCertLabel])); err == nil {
		s.until = crt.NotAfter
	}
	return s, true
}

// sameContent reports whether a and b record the same thing.
func sameContent(a, b *Person) bool {
	return a.State == b.State && a.Strategy == b.Strategy && a.Principal == b.Principal &&
		a.CredentialUntil == b.CredentialUntil && a.StepUpUntil == b.StepUpUntil && a.ValidAfter == b.ValidAfter &&
		slices.Equal(a.IssuedGroups, b.IssuedGroups)
}

// applySession is what a session Secret makes of an object. It never touches
// a Blocked state or validAfter, never moves credentialUntil back (a Secret
// older than the object is a stale read), and writes nothing when nothing
// differs.
func applySession(s session, includeGroups bool) func(cur *Person) *Person {
	return func(cur *Person) *Person {
		var next Person
		if cur != nil {
			next = *cur
		}
		if next.State == "" || next.State == Reserved {
			next.State = Active
		}
		stale := false
		if cur != nil && cur.CredentialUntil != "" && !s.until.IsZero() {
			if t, err := time.Parse(time.RFC3339, cur.CredentialUntil); err == nil && s.until.Before(t) {
				stale = true
			}
		}
		if !stale {
			next.Strategy, next.Principal = s.strategy, s.principal
			if !s.until.IsZero() {
				next.CredentialUntil = Stamp(s.until)
			}
			next.IssuedGroups = IssuedGroups(s.groups)
		}
		if !includeGroups {
			next.IssuedGroups = nil
		}
		if cur != nil && sameContent(cur, &next) {
			return nil
		}
		return &next
	}
}

// applyReservation creates the object of a reservation when there is none.
func applyReservation(cur *Person) *Person {
	if cur != nil {
		return nil
	}
	return &Person{State: Reserved}
}

// Reconcile makes one pass from the truth, which is the session Secrets: for
// each person's session it creates or corrects the object, for each
// reservation it creates the missing one, and it deletes a Reserved object
// whose reservation is gone. It writes only a real difference, never touches a
// Blocked state or validAfter, and deletes nothing else. It reads the Reserved
// objects BEFORE the Secrets, so a reservation made meanwhile (its Secret
// first, its object after) is never taken for a gone one.
func Reconcile(ctx context.Context, o ReconcileOptions) (ReconcileResult, error) {
	var res ReconcileResult
	reserved, err := o.Store.ListReserved(ctx)
	if err != nil {
		return res, err
	}
	page := o.PageSize
	if page <= 0 {
		page = 500
	}
	held := map[string]bool{}
	write := func(username string, apply func(*Person) *Person) {
		wctx, cancel := context.WithTimeout(ctx, writeTimeout)
		defer cancel()
		wrote := false
		err := o.Store.Upsert(wctx, username, func(cur *Person) *Person {
			n := apply(cur)
			wrote = n != nil
			return n
		})
		switch {
		case err != nil:
			res.Failed++
			if res.Failed == 1 {
				o.Log.Warn().Err(err).Msg("people reconcile: a write failed; the next pass tries again")
			}
		case wrote:
			res.Written++
		}
	}

	seen := map[string]bool{}
	for _, ns := range o.Namespaces {
		if ns == "" || seen[ns] {
			continue
		}
		seen[ns] = true
		opts := metav1.ListOptions{Limit: page}
		for {
			list, err := o.Client.CoreV1().Secrets(ns).List(ctx, opts)
			if err != nil {
				return res, kerr.Wrap("listing the session Secrets", err)
			}
			for i := range list.Items {
				sec := &list.Items[i]
				if s, ok := readSession(sec, o.Naming); ok {
					res.Sessions++
					held[s.username] = true
					write(s.username, applySession(s, o.IncludeGroups))
					continue
				}
				if storage.IsReservation(sec) && isSessionName(sec.Name) {
					if u := usernameOf(sec, o.Naming); u != "" {
						res.Reservations++
						held[u] = true
						write(u, applyReservation)
					}
				}
			}
			if list.Continue == "" {
				break
			}
			opts.Continue = list.Continue
		}
	}

	// A Secret that is a session of any kind also holds the name: a person who
	// signed in before the marker has no object here, but their reservation
	// object, if any, is not gone.
	for _, p := range reserved {
		if held[p.Username] {
			continue
		}
		dctx, cancel := context.WithTimeout(ctx, writeTimeout)
		deleted, err := o.Store.DeleteReserved(dctx, p.Username)
		cancel()
		switch {
		case err != nil:
			res.Failed++
		case deleted:
			res.Deleted++
		}
	}
	return res, nil
}

// RunReconcile reconciles at once and then every Interval, until ctx is done.
// A failed pass is logged and tried again at the next tick.
func RunReconcile(ctx context.Context, o ReconcileOptions) {
	interval := o.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	first := true
	for {
		res, err := Reconcile(ctx, o)
		switch {
		case err != nil:
			o.Log.Warn().Err(err).Msg("people reconcile failed; the next pass tries again")
		case first || res.Written > 0 || res.Deleted > 0 || res.Failed > 0:
			o.Log.Info().Int("sessions", res.Sessions).Int("reservations", res.Reservations).
				Int("written", res.Written).Int("deleted", res.Deleted).Int("failed", res.Failed).
				Msg("people reconcile done")
		}
		first = false
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
