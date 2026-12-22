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
	// Naming is how session Secrets are named.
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
	Unnamed      int // session Secrets whose username can't be told, skipped (never guessed from the Secret's name)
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

// usernameOf is the username a session Secret was issued to: its annotation,
// else its certificate's CommonName (the identity backfill reads it the same
// way), else "". Never the Secret's name: that is a lossy rewrite (john.doe's
// is johndoe-clientconfig).
func usernameOf(sec *corev1.Secret) string {
	if u := sec.GetAnnotations()[storage.UsernameAnnotation]; u != "" {
		return u
	}
	if crt, err := kube.ParseCertificateBase64(string(sec.Data[storage.ClientCertLabel])); err == nil {
		return crt.Subject.CommonName
	}
	return ""
}

// personStrategy: the strategies whose credential is a person's.
func personStrategy(s storage.Strategy) bool {
	principal, ok := storage.PrincipalFor(s, "")
	return ok && principal == "human"
}

// readSession reads sec as a person's session. isPerson is false for a Secret
// that is not one (a service identity's, authn's own, one without the human
// marker); named is false for a person's whose username can't be told.
func readSession(sec *corev1.Secret) (s session, isPerson, named bool) {
	ann := sec.GetAnnotations()
	strategy := storage.Strategy(ann[storage.StrategyAnnotation])
	if !isSessionName(sec.Name) || !personStrategy(strategy) {
		return session{}, false, false
	}
	groups := storage.SplitGroups(ann[storage.GroupsAnnotation])
	if !slices.Contains(groups, userinfo.HumanGroup) {
		return session{}, false, false
	}
	username := usernameOf(sec)
	if username == "" {
		return session{}, true, false
	}
	principal, _ := storage.PrincipalFor(strategy, "")
	s = session{username: username, strategy: string(strategy), principal: principal, groups: groups}
	if t, err := time.Parse(time.RFC3339, ann[storage.NotAfterAnnotation]); err == nil {
		s.until = t
	} else if crt, err := kube.ParseCertificateBase64(string(sec.Data[storage.ClientCertLabel])); err == nil {
		s.until = crt.NotAfter
	}
	return s, true, true
}

// sameContent reports whether a and b record the same thing.
func sameContent(a, b *Person) bool {
	return a.State == b.State && a.Strategy == b.Strategy && a.Principal == b.Principal &&
		a.CredentialUntil == b.CredentialUntil && a.StepUpUntil == b.StepUpUntil && a.ValidAfter == b.ValidAfter &&
		slices.Equal(a.IssuedGroups, b.IssuedGroups)
}

// applySession is what a session Secret makes of an object. It never touches
// a Blocked state or validAfter, never moves credentialUntil back (a Secret
// older than the object is a stale read), and returns nil when nothing differs.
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
// whose reservation is gone. It lists the objects ONCE, page by page, and
// compares in memory: only what differs goes through Upsert (which reads it
// fresh), so a pass over unchanged people reads and writes nothing. It never
// touches a Blocked state or validAfter, and deletes nothing else.
//
// The objects are listed BEFORE the Secrets, so a reservation made meanwhile
// (its Secret first, its object after) is never taken for a gone one. An
// object without a Secret is not taken for stale: it stays, unless it is
// Reserved and its reservation is gone.
func Reconcile(ctx context.Context, o ReconcileOptions) (ReconcileResult, error) {
	var res ReconcileResult
	all, err := o.Store.List(ctx)
	if err != nil {
		return res, err
	}
	objects := make(map[string]*Person, len(all))
	for i := range all {
		objects[all[i].Username] = &all[i]
	}
	page := o.PageSize
	if page <= 0 {
		page = 500
	}
	held := map[string]bool{}
	write := func(username string, apply func(*Person) *Person) {
		// Only a difference from the listed object is written; Upsert then reads
		// the object fresh and applies the same rule to it.
		if apply(objects[username]) == nil {
			return
		}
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
				s, isPerson, named := readSession(sec)
				switch {
				case isPerson && named:
					res.Sessions++
					held[s.username] = true
					write(s.username, applySession(s, o.IncludeGroups))
				case isPerson:
					res.Unnamed++
				case storage.IsReservation(sec) && isSessionName(sec.Name):
					// A reservation has no certificate: its username is the annotation's.
					if u := sec.GetAnnotations()[storage.UsernameAnnotation]; u != "" {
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

	for _, p := range all {
		if p.State != Reserved || held[p.Username] {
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
			o.Log.Info().Int("sessions", res.Sessions).Int("reservations", res.Reservations).Int("unnamed", res.Unnamed).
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
