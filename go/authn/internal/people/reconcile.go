package people

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/rs/zerolog"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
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
	// BlockedList is compared with the objects after each pass; nil when it is off.
	BlockedList *BlockedList
	// IncludeGroups is the Recorder's: with it off a recorded value is removed.
	IncludeGroups bool
	// IncludeAccount is the Recorder's: with it off a recorded value is removed.
	IncludeAccount bool
	// KeepOwner is the Recorder's: where status.ownerHash is missing it is written
	// from the Secret's claim, and where the two differ that is counted.
	KeepOwner bool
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
	Annotated    int // Secrets given the block their Blocked object had and they lacked
	OwnerDiffers int // names whose Secret and object don't say the same owner; neither is changed
	// OwnerDropped: an owner was written and isn't on the object, so the Person
	// kind installed doesn't know the field. The rest of the pass writes none.
	OwnerDropped bool
}

// session is what a person's session Secret says, from its annotations: no
// certificate is needed, and a stripped Secret says the same.
type session struct {
	username, strategy, principal string
	until, issuedAt               time.Time // zero: the Secret doesn't say
	groups                        []string
	account                       Account
	claim                         string
	// validAfter is the Secret's authn.krateo.io/valid-after, as stored ("" for none).
	validAfter string
	// blocked is the Secret's authn.krateo.io/blocked, as stored ("" for none).
	blocked string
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
	if !storage.IsSessionSecretName(sec.Name) || !personStrategy(strategy) {
		return session{}, false, false
	}
	groups := storage.SplitGroups(ann[storage.GroupsAnnotation])
	if !slices.Contains(groups, userinfo.HumanGroup) {
		return session{}, false, false
	}
	username := storage.IssuedTo(sec)
	if username == "" {
		return session{}, true, false
	}
	principal, _ := storage.PrincipalFor(strategy, "")
	s = session{username: username, strategy: string(strategy), principal: principal, groups: groups, account: AccountOf(ann[storage.ClaimAnnotation]), issuedAt: storage.IssuedAtOf(sec)}
	s.claim = ann[storage.ClaimAnnotation]
	s.blocked = ann[storage.BlockedAnnotation]
	if v := ann[endpoints.ValidAfterAnnotation]; v != "" {
		if _, err := time.Parse(time.RFC3339, v); err == nil {
			s.validAfter = v
		}
	}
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
		a.SignInEnded == b.SignInEnded &&
		a.Account == b.Account && a.OwnerHash == b.OwnerHash && sameGroups(a, b)
}

// applySession is what a session Secret makes of an object. It never touches
// a Blocked state, moves validAfter forward only, never moves credentialUntil back (a Secret
// older than the object is a stale read), and returns nil when nothing differs.
func applySession(s session, includeGroups, includeAccount bool) func(cur *Person) *Person {
	return func(cur *Person) *Person {
		var next Person
		if cur != nil {
			next = *cur
		}
		if next.State == "" || next.State == Reserved {
			next.State = Active
		}
		// The Secret's block makes the object Blocked, whatever it said: in doubt,
		// blocked wins, and only an unblock lifts it.
		if s.blocked != "" {
			next.State = Blocked
		}
		stale := false
		if cur != nil && cur.CredentialUntil != "" && !s.until.IsZero() {
			if t, err := time.Parse(time.RFC3339, cur.CredentialUntil); err == nil && s.until.Before(t) {
				stale = true
			}
		}
		if !stale {
			next.Strategy, next.Principal = s.strategy, s.principal
			next.Account = s.account
			// A Secret that doesn't say when its credential ends, and whose
			// certificate can't be read, doesn't say which sign-in its groups are
			// of: the object keeps what it says, and says nothing if it has none.
			if !s.until.IsZero() {
				next.CredentialUntil = Stamp(s.until)
				next.IssuedGroups, next.GroupsIncomplete = IssuedGroups(s.groups)
			}
		}
		if !includeGroups {
			next.forgetGroups()
		}
		if !includeAccount {
			next.Account = Account{}
		}
		next.bare()
		// valid-after is a copy of the Secret's: it moves forward only, whatever
		// the object says, and a Secret without one never removes it.
		if s.validAfter != "" {
			if later, err := endpoints.LaterValidAfter(next.ValidAfter, s.validAfter); err == nil {
				next.ValidAfter = later
			}
		}
		if !stale {
			next.SignInEnded = endedAt(s.issuedAt, next.ValidAfter)
		}
		if cur != nil && sameContent(cur, &next) {
			return nil
		}
		return &next
	}
}

// applyBlocked is what a blocked Secret that is no person's session (a blocked
// reservation) makes of an object: Blocked, created if there is none.
func applyBlocked(cur *Person) *Person {
	if cur != nil && cur.State == Blocked {
		return nil
	}
	next := Person{}
	if cur != nil {
		next = *cur
	}
	next.State = Blocked
	next.bare()
	return &next
}

// applyReservation creates the object of a reservation when there is none.
func applyReservation(cur *Person) *Person {
	if cur != nil {
		return nil
	}
	return &Person{State: Reserved}
}

// applyOwner is apply, and notes that username is claim's where nothing is noted.
func applyOwner(username, claim string, apply func(*Person) *Person) func(*Person) *Person {
	return func(cur *Person) *Person {
		next := apply(cur)
		if next == nil {
			if cur == nil {
				return nil
			}
			c := *cur
			next = &c
		}
		if next.OwnerHash == "" {
			next.OwnerHash = storage.OwnerHash(username, claim)
		}
		if cur != nil && sameContent(cur, next) {
			return nil
		}
		return next
	}
}

// Reconcile makes one pass from the truth, which is the session Secrets: for
// each person's session it creates or corrects the object, for each
// reservation it creates the missing one, and it deletes a Reserved object
// whose reservation is gone. It lists the objects ONCE, page by page, and
// compares in memory: only what differs goes through Upsert (which reads it
// fresh), so a pass over unchanged people reads and writes nothing. It never
// touches a Blocked state, and moves validAfter forward only; it deletes
// nothing else. A retired object is left as it is.
//
// The objects are listed BEFORE the Secrets, so a reservation made meanwhile
// (its Secret first, its object after) is never taken for a gone one. An
// object without a Secret is not taken for stale: it stays, unless it is
// Reserved, its reservation is gone and it doesn't say whose the name is. One that
// does holds the name until it is released.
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
	differs := map[string]bool{}
	keepOwner, ownerRead := o.KeepOwner, false
	// ownerKept reads back the first owner a pass writes: a Person kind that doesn't
	// know the field drops it, and no write says so.
	ownerKept := func(username string) bool {
		rctx, cancel := context.WithTimeout(ctx, writeTimeout)
		defer cancel()
		now, err := o.Store.Get(rctx, username)
		if err != nil || now == nil || now.Retired() {
			return true // not known: the next write is read instead
		}
		ownerRead = true
		return now.OwnerHash != ""
	}
	write := func(username, claim string, apply func(*Person) *Person) {
		if objects[username].Retired() {
			return // whatever Secret turned up
		}
		if keepOwner {
			apply = applyOwner(username, claim, apply)
			if h := storage.OwnerHash(username, claim); h != "" && !differs[username] && ownerDiffers(ctx, o.Store, objects[username], h) {
				differs[username] = true
				res.OwnerDiffers++
			}
		}
		// Only a difference from the listed object is written; Upsert then reads
		// the object fresh and applies the same rule to it.
		if apply(objects[username]) == nil {
			return
		}
		wctx, cancel := context.WithTimeout(ctx, writeTimeout)
		defer cancel()
		wrote, noted := false, false
		err := o.Store.Upsert(wctx, username, func(cur *Person) *Person {
			n := apply(cur)
			wrote = n != nil
			noted = wrote && n.OwnerHash != ""
			return n
		})
		switch {
		case errors.Is(err, ErrRetired): // since the list
		case err != nil:
			res.Failed++
			if res.Failed == 1 {
				o.Log.Warn().Err(err).Msg("people reconcile: a write failed; the next pass tries again")
			}
		case wrote:
			res.Written++
			if keepOwner && noted && !ownerRead && !ownerKept(username) {
				keepOwner, res.OwnerDropped = false, true
				o.Log.Warn().Msg("people reconcile: the owner of a username isn't kept: the Person kind installed doesn't know status.ownerHash; upgrade the authn-crds chart")
			}
		}
	}

	// unreserve takes back an object just written for a reservation that isn't
	// there any more: with its owner on it, it would hold the released name.
	unreserve := func(sec *corev1.Secret, username string) {
		rctx, cancel := context.WithTimeout(ctx, writeTimeout)
		defer cancel()
		claim := sec.GetAnnotations()[storage.ClaimAnnotation]
		now, err := o.Client.CoreV1().Secrets(sec.Namespace).Get(rctx, sec.Name, metav1.GetOptions{})
		if err == nil && storage.SameClaim(now.GetAnnotations()[storage.ClaimAnnotation], claim) {
			return
		}
		if err == nil || apierrors.IsNotFound(err) {
			_, err = o.Store.DeleteReserved(rctx, username, storage.OwnerHash(username, claim))
		}
		if err != nil {
			res.Failed++
		}
	}

	// stillBlocked reads the Secret now: does it still carry the block? The list
	// may be older than an unblock. A read that fails is no, and
	// counted: the next pass decides, and the sign-in reads the Secret itself.
	stillBlocked := func(sec *corev1.Secret) bool {
		rctx, cancel := context.WithTimeout(ctx, writeTimeout)
		defer cancel()
		now, err := o.Client.CoreV1().Secrets(sec.Namespace).Get(rctx, sec.Name, metav1.GetOptions{})
		if err != nil && !apierrors.IsNotFound(err) {
			res.Failed++
		}
		return err == nil && now.GetAnnotations()[storage.BlockedAnnotation] != ""
	}
	// blockFrom is apply for a Secret with the block's annotation, asked again
	// where it would turn an object Blocked: inside Upsert, after the object was
	// read, so an unblock in between (the Secrets first, then the object) is
	// either seen on the Secret or a conflict on the object.
	blockFrom := func(sec *corev1.Secret, apply func(*Person) *Person) func(*Person) *Person {
		return func(cur *Person) *Person {
			next := apply(cur)
			if next != nil && next.State == Blocked && (cur == nil || cur.State != Blocked) && !stillBlocked(sec) {
				return nil
			}
			return next
		}
	}

	// annotate gives sec the block its person's object has. A session's Secret gets
	// a valid-after with it, as at POST /sessions/end: a consumer that reads only
	// that annotation stops serving the person too.
	annotate := func(sec *corev1.Secret, username string, isSession bool) {
		if p := objects[username]; p == nil || p.State != Blocked {
			return
		}
		// Both read now, the Secret first: an unblock changes every Secret before
		// the object, so one that ran since the lists shows on the object, and
		// one that runs now makes the update below a conflict.
		rctx, rcancel := context.WithTimeout(ctx, writeTimeout)
		defer rcancel()
		live, err := o.Client.CoreV1().Secrets(sec.Namespace).Get(rctx, sec.Name, metav1.GetOptions{})
		if err != nil || live.UID != sec.UID || live.GetAnnotations()[storage.BlockedAnnotation] != "" {
			return
		}
		if p, err := o.Store.Get(rctx, username); err != nil || p == nil || p.State != Blocked {
			return
		}
		c := live.DeepCopy()
		if c.Annotations == nil {
			c.Annotations = map[string]string{}
		}
		now := time.Now()
		c.Annotations[storage.BlockedAnnotation] = now.UTC().Format(time.RFC3339)
		if isSession {
			// A second ahead, for a token being signed right now. One that is later,
			// or that can't be read (it refuses every token), stays.
			c.Annotations[endpoints.ValidAfterAnnotation] = laterOf(c.Annotations[endpoints.ValidAfterAnnotation],
				endpoints.FormatValidAfter(now.Add(time.Second)))
		}
		wctx, cancel := context.WithTimeout(ctx, writeTimeout)
		defer cancel()
		// The resourceVersion just read: a conflict means the Secret changed, and
		// the next pass reads it again.
		if _, err := o.Client.CoreV1().Secrets(sec.Namespace).Update(wctx, c, metav1.UpdateOptions{}); err != nil {
			if !apierrors.IsConflict(err) {
				res.Failed++
				if res.Failed == 1 {
					o.Log.Warn().Err(err).Msg("people reconcile: a Secret couldn't be given its person's block; the next pass tries again")
				}
			}
			return
		}
		res.Annotated++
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
					write(s.username, s.claim, blockFrom(sec, applySession(s, o.IncludeGroups, o.IncludeAccount)))
					// An object Blocked on a Secret that doesn't say so: the Secret
					// is told, never the other way round.
					if s.blocked == "" {
						annotate(sec, s.username, true)
					}
				case !isPerson && storage.IsSessionSecretName(sec.Name) && sec.GetAnnotations()[storage.BlockedAnnotation] != "" &&
					sec.GetAnnotations()[storage.UsernameAnnotation] != "":
					// A blocked reservation: no longer a plain one, and a block.
					u := sec.GetAnnotations()[storage.UsernameAnnotation]
					res.Reservations++
					held[u] = true
					write(u, sec.GetAnnotations()[storage.ClaimAnnotation], blockFrom(sec, applyBlocked))
				case isPerson:
					res.Unnamed++
				case storage.IsReservation(sec) && storage.IsSessionSecretName(sec.Name):
					// A reservation has no certificate: its username is the annotation's.
					if u := sec.GetAnnotations()[storage.UsernameAnnotation]; u != "" {
						res.Reservations++
						held[u] = true
						written := res.Written
						write(u, sec.GetAnnotations()[storage.ClaimAnnotation], applyReservation)
						if o.KeepOwner && res.Written > written {
							unreserve(sec, u)
						}
						annotate(sec, u, false)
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
		if p.State != Reserved || held[p.Username] || p.OwnerHash != "" {
			continue
		}
		dctx, cancel := context.WithTimeout(ctx, writeTimeout)
		deleted, err := o.Store.DeleteReserved(dctx, p.Username, "")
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

// ownerDiffers reports whether the object says another owner than hash, the
// Secret's. listed is from before the Secrets were: where it differs it is read
// again, since a name may have been moved meanwhile.
func ownerDiffers(ctx context.Context, s Store, listed *Person, hash string) bool {
	if listed == nil || listed.OwnerHash == "" || listed.OwnerHash == hash {
		return false
	}
	rctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	now, err := s.Get(rctx, listed.Username)
	return err != nil || now != nil && now.OwnerHash != "" && now.OwnerHash != hash
}

// RunReconcile reconciles at once and then every Interval, until ctx is done,
// and compares the list of blocked people after each pass.
// A failed pass is logged and tried again at the next tick.
func RunReconcile(ctx context.Context, o ReconcileOptions) {
	interval := o.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	first := true
	differs := 0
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
		// Once, until the number changes: nothing here puts it right.
		if err == nil && res.OwnerDiffers != differs {
			if differs = res.OwnerDiffers; differs > 0 {
				o.Log.Warn().Int("names", differs).
					Msg("people reconcile: the session Secret and the Person object of some names don't say the same owner; the Secret decides, and neither is changed")
			}
		}
		if o.BlockedList != nil {
			o.BlockedList.compareAfter(ctx, err == nil && res.Failed == 0)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
