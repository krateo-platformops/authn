package config

import (
	"context"
	"slices"
	"strings"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// IdentityName is one username an identity has.
type IdentityName struct {
	Username string `json:"username"`
	// SignedIn is false when the name is only reserved for the identity.
	SignedIn bool `json:"signedIn"`
}

// IdentityNames is what NamesOf found.
type IdentityNames struct {
	// Names are the identity's usernames, sorted, each once; never nil.
	Names []IdentityName
	// Incomplete: some Secret may be the identity's and doesn't say so. It
	// records no identity (written before claims), or it is the identity's and
	// records no username. No names then doesn't mean that there are none.
	Incomplete bool
	// Unassigned are the usernames, sorted, of the Secrets that record no
	// identity and could be this one's.
	Unassigned []string
}

// namesPage is how many Secrets one list request reads.
const namesPage = 500

// NamesOf reads which usernames belong to who (authn#279), from the claim on the session Secrets in ns, which
// outlives the credential. An identity can have more than one: a rename at the
// provider leaves the old one. It says nothing about who has any other name,
// except that a Secret older than claims could be this identity's too
// (Unassigned): the strategy that wrote it is the one asked about, or isn't
// recorded.
//
// A username without any session Secret is who's when its Person object says so,
// read through owners; nil (people.keepOwner is off) reads none.
//
// An error is a read that failed: the caller can't know, and must not take it
// for "none".
func NamesOf(ctx context.Context, cli kubernetes.Interface, ns string, owners storage.OwnersReader, who Claimant) (IdentityNames, error) {
	want := who.Claim()
	signedIn := map[string]bool{}
	unassigned := map[string]bool{}
	held := map[string]bool{} // usernames with a Secret, which decides
	res := IdentityNames{Names: []IdentityName{}}

	opts := metav1.ListOptions{Limit: namesPage}
	for {
		list, err := cli.CoreV1().Secrets(ns).List(ctx, opts)
		if err != nil {
			return IdentityNames{}, kerr.Wrap("listing the session Secrets", err)
		}
		for i := range list.Items {
			sec := &list.Items[i]
			if !storage.IsSessionSecretName(sec.Name) {
				continue
			}
			if owners != nil {
				held[storage.IssuedTo(sec)] = true
			}
			ann := sec.GetAnnotations()
			wrote := storage.Strategy(ann[storage.StrategyAnnotation])
			claim := ann[storage.ClaimAnnotation]
			if _, ok := storage.ParseClaim(claim); ok {
				if !storage.SameClaim(claim, want) {
					continue
				}
				username := storage.IssuedTo(sec)
				if username == "" {
					res.Incomplete = true
					continue
				}
				// A reservation records no strategy and holds no credential.
				signedIn[username] = signedIn[username] || wrote != "" || storage.HasCredential(sec)
				continue
			}
			// No identity, or none that can be read.
			if wrote != "" && wrote != storage.StrategyUnknown && wrote != who.Strategy {
				continue
			}
			res.Incomplete = true
			if username := storage.IssuedTo(sec); username != "" {
				unassigned[username] = true
			}
		}
		if list.Continue == "" {
			break
		}
		opts.Continue = list.Continue
	}

	if owners != nil {
		noted, err := owners.Owned(ctx, want)
		if err != nil {
			return IdentityNames{}, err
		}
		for _, o := range noted {
			if !held[o.Username] {
				signedIn[o.Username] = o.SignedIn
			}
		}
	}

	for username, in := range signedIn {
		res.Names = append(res.Names, IdentityName{Username: username, SignedIn: in})
	}
	slices.SortFunc(res.Names, func(a, b IdentityName) int { return strings.Compare(a.Username, b.Username) })
	for username := range unassigned {
		res.Unassigned = append(res.Unassigned, username)
	}
	slices.Sort(res.Unassigned)
	return res, nil
}
