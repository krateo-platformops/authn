package credentialreaders

import (
	"context"
	"slices"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// DefaultInterval is how often the leader compares.
	DefaultInterval = 5 * time.Minute
	// pageSize is the Secret list's page.
	pageSize = 500
	// leaveAtOnce bounds the names one write takes out: LeavingAnnotation
	// holds them, and an object's annotations may have 256 KiB.
	leaveAtOnce = 200
)

// Result counts what a pass did, for the log line and for tests.
type Result struct {
	Credentials int // persons' credential Secrets seen
	Unclear     int // Secrets left out because they don't say whose they are
	Added       int // names
	Removed     int // names
	Failed      int // Roles that couldn't be read or brought up to date
}

// entry is a name in a Role.
type entry struct {
	role int
	name string
}

// Pass compares the Roles with the Secrets once: it adds the names of persons'
// credentials that are missing, and takes a name out when its Secret was gone,
// or no longer a person's, at the pass before too (gone, which that pass
// returned) and still is when it is read right before the write. What is the
// same is not written. The Roles are read before the Secrets are listed: a name
// that was added with its Secret before then is in the list.
func (r *Readers) Pass(ctx context.Context, gone map[entry]bool) (Result, map[entry]bool, error) {
	var res Result
	failed := func(err error) {
		res.Failed++
		r.failed(err)
	}

	current := make([]*rbacv1.Role, len(r.roles))
	for i := range r.roles {
		role, err := r.getRole(ctx, i)
		if err != nil {
			failed(err)
			continue
		}
		current[i] = role
	}

	type holder struct {
		v    verdict
		role int
	}
	seen := map[string]holder{}
	for opts := (metav1.ListOptions{Limit: pageSize}); ; {
		list, err := r.client.CoreV1().Secrets(r.namespace).List(ctx, opts)
		if err != nil {
			return res, gone, kerr.Wrap("listing the credential Secrets for their readers", err)
		}
		for i := range list.Items {
			sec := &list.Items[i]
			if !isCredentialName(sec.Name) {
				continue
			}
			username, v := r.owner(sec)
			h := holder{v: v}
			switch v {
			case persons:
				res.Credentials++
				h.role = r.roleOf(username)
			case unclear:
				res.Unclear++
			}
			seen[sec.Name] = h
		}
		if list.Continue == "" {
			break
		}
		opts.Continue = list.Continue
	}

	// holderOf is look, from the list.
	holderOf := func(name string) holder {
		h, ok := seen[name]
		if !ok && storage.IsStepUpSecretName(name) {
			h = seen[sessionOf(name)]
		}
		return h
	}
	want := make([][]string, len(r.roles))
	for name, h := range seen {
		if h.v != persons {
			continue
		}
		want[h.role] = append(want[h.role], name)
		if _, there := seen[stepUpOf(name)]; !there && storage.IsSessionSecretName(name) {
			want[h.role] = append(want[h.role], stepUpOf(name))
		}
	}

	next := map[entry]bool{}
	for i, role := range current {
		if role == nil {
			for e := range gone {
				if e.role == i {
					next[e] = true
				}
			}
			continue
		}
		have, asWritten := listed(role)
		var add, leave []string
		for _, n := range want[i] {
			if !have[n] {
				add = append(add, n)
			}
		}
		for n := range have {
			if h := holderOf(n); h.v == unclear || h.v == persons && h.role == i {
				continue
			}
			if e := (entry{i, n}); gone[e] {
				leave = append(leave, n)
			} else {
				next[e] = true
			}
		}
		_, marked := role.Annotations[LeavingAnnotation]
		if len(add) > 0 || !asWritten || marked {
			n, err := r.add(ctx, i, add)
			res.Added += n
			if err != nil {
				failed(err)
			}
		}
		slices.Sort(leave)
		for some := range slices.Chunk(leave, leaveAtOnce) {
			n, err := r.remove(ctx, i, some)
			res.Removed += n
			if err != nil {
				failed(err)
				for _, n := range some {
					next[entry{i, n}] = true // still gone at two passes, for the next one
				}
			}
		}
	}
	return res, next, nil
}

// add puts names into Role i, as many as fit, and makes the Role what authn
// writes. It returns how many it added.
func (r *Readers) add(ctx context.Context, i int, names []string) (int, error) {
	slices.Sort(names)
	for attempt := 0; ; attempt++ {
		role, err := r.getRole(ctx, i)
		if err != nil {
			return 0, err
		}
		have, asWritten := listed(role)
		_, marked := role.Annotations[LeavingAnnotation]
		added, full := 0, false
		size := sizeOf(withNames(role, have, nil))
		for _, n := range names {
			if have[n] {
				continue
			}
			// A name takes its quotes and a comma; the first one the rule too.
			cost := len(n) + 3
			if len(have) == 0 {
				cost = sizeOf(withNames(role, map[string]bool{n: true}, nil)) - size
			}
			if size+cost > r.maxBytes {
				full = true
				break
			}
			size += cost
			have[n] = true
			added++
		}
		if added > 0 || !asWritten || marked {
			_, err = r.putRole(ctx, withNames(role, have, nil))
			if apierrors.IsConflict(err) && attempt+1 < maxAttempts {
				if err := pause(ctx, attempt); err != nil {
					return 0, err
				}
				continue
			}
			if err != nil {
				return 0, err
			}
		}
		if full {
			return added, errFull
		}
		return added, nil
	}
}

// remove takes out of Role i those of names whose Secret is still gone, and
// returns how many.
//
// A sign-in may store one of these Secrets right now. It then reads the Role,
// finds its name, and would write nothing, while this is about to take the name
// out. So the Role says first which names are leaving, and only then are their
// Secrets read. A sign-in that read the Role before had stored its Secret before,
// and the read finds it. One that reads the Role after finds its name leaving
// and writes the Role (Grant): the write here is a conflict, and everything is
// read and decided again.
func (r *Readers) remove(ctx context.Context, i int, names []string) (int, error) {
	for attempt := 0; ; attempt++ {
		n, err := r.removeOnce(ctx, i, names)
		if !apierrors.IsConflict(err) || attempt+1 >= maxAttempts {
			return n, err
		}
		if err := pause(ctx, attempt); err != nil {
			return 0, err
		}
	}
}

func (r *Readers) removeOnce(ctx context.Context, i int, names []string) (int, error) {
	role, err := r.getRole(ctx, i)
	if err != nil {
		return 0, err
	}
	have, _ := listed(role)
	leaving := map[string]bool{}
	for _, n := range names {
		if have[n] {
			leaving[n] = true
		}
	}
	if len(leaving) == 0 {
		return 0, nil
	}
	role, err = r.putRole(ctx, withNames(role, have, leaving))
	if err != nil {
		return 0, err
	}
	removed := 0
	var unread error
	for n := range leaving {
		username, v, err := r.look(ctx, n)
		switch {
		case err != nil:
			unread = err // it stays
		case v == unclear, v == persons && r.roleOf(username) == i:
		default:
			delete(have, n)
			removed++
		}
	}
	if _, err := r.putRole(ctx, withNames(role, have, nil)); err != nil {
		return 0, err
	}
	return removed, unread
}

// Run makes a pass at once and then every interval (0: DefaultInterval), until
// ctx is done. A pass that failed is no pass: the next one tries again.
func (r *Readers) Run(ctx context.Context, interval time.Duration) {
	if r == nil {
		return
	}
	if interval <= 0 {
		interval = DefaultInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	var gone map[entry]bool
	last := Result{Unclear: -1}
	for {
		res, next, err := r.Pass(ctx, gone)
		gone = next
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			r.failed(err)
		case res.Added > 0 || res.Removed > 0 || res.Failed > 0 || res.Unclear != last.Unclear:
			r.log.Info().Int("credentials", res.Credentials).Int("unclear", res.Unclear).
				Int("added", res.Added).Int("removed", res.Removed).Int("failed", res.Failed).
				Msg("credential readers compared")
			last = res
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
