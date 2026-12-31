package config

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"strings"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/rs/zerolog"
	corev1 "k8s.io/api/core/v1"
)

// storedDelegated looks at the delegated credential stored under name before a
// certificate is asked for (authn#321). With ok, it is the credential of a token
// that lives ttl from now: nothing is minted or written. It is used only when
// all of these are true, and in every other case, a read that fails included, a
// new certificate is issued:
//   - it is what a reader would serve the token by, valid now
//     (endpoints.CheckDelegatedCredential: username, actor, groups as a set,
//     authn's marker among them, and the certificate's validity);
//   - its key is its certificate's;
//   - it says when it was issued, and the person's sign-in was not ended since:
//     no valid-after on their session Secrets is later;
//   - the strategy, claim, CA, server and proxy are the ones a new one would
//     be stored with;
//   - its certificate lasts at least as long as the token. Not as long as a new
//     certificate would: one is asked for at least MinCertDuration. With
//     EndWithStored it may end before the token would, with at least the time
//     given there left: NotAfter then bounds the token.
//
// The groups' order says nothing: a certificate's Organizations are a DER SET,
// which the encoding sorts.
//
// unusable names the version read when no token may be served by it whatever
// else is true (the first three rules): the write of the new certificate must
// not keep it, however long it lasts. A credential that only differs or ends too
// early is left to the write's own rule (never shorten, authn#181).
//
// A namespace-scoped identity's is never used: a policy grants it at each
// request. Nor is one whose strategy proves no kind of identity, for which
// nothing says whether a sign-in can be ended.
func (g *kubeconfigGenerator) storedDelegated(strategy storage.Strategy, user userinfo.Info, name, actor, claim string, ttl time.Duration, o IssueOptions, log zerolog.Logger) (issued Issued, unusable *storage.SecretVersion, ok bool) {
	if _, known := storage.PrincipalFor(strategy, ""); !known || o.ScopedGroup != "" || g.lookup == nil {
		return Issued{}, nil, false
	}
	ctx := context.Background()
	sec, err := g.lookup.Secret(ctx, name)
	if err != nil {
		log.Warn().Err(err).Msg("the stored delegated credential couldn't be read: a new one is issued")
		return Issued{}, nil, false
	}
	if sec == nil || sec.DeletionTimestamp != nil {
		return Issued{}, nil, false
	}
	ann := sec.GetAnnotations()
	if ann[storage.UsernameAnnotation] != user.GetUserName() || ann[endpoints.ActorAnnotation] != actor {
		// Another's: the write refuses it.
		return Issued{}, nil, false
	}

	version := &storage.SecretVersion{UID: string(sec.UID), ResourceVersion: sec.ResourceVersion}
	now := time.Now()
	issuedAt := storage.IssuedAtOf(sec)
	if _, stripped := ann[storage.CredentialStrippedAtAnnotation]; stripped || issuedAt.IsZero() ||
		endpoints.CheckDelegatedCredential(sec, user.GetUserName(), actor, user.GetGroups(), now) != endpoints.DelegatedCredentialHeld ||
		!keyMatches(sec) {
		return Issued{}, version, false
	}

	own, err := ownSessionSecrets(ctx, g.lookup, g.naming, user.GetUserName())
	if err != nil {
		log.Warn().Err(err).Msg("the person's session couldn't be read: a new delegated credential is issued")
		return Issued{}, nil, false
	}
	if len(own) == 0 {
		// Nothing says whether the sign-in was ended.
		return Issued{}, nil, false
	}
	if checkHeld(own, issuedAt) != nil {
		return Issued{}, version, false
	}

	// How long it must still last: the token's life, or less when the token may
	// end with it. Never more than the token's life.
	atLeast := ttl
	if o.MinRemaining > 0 {
		atLeast = min(ttl, o.MinRemaining)
	}
	crt, err := kube.ParseCertificateBase64(string(sec.Data[storage.ClientCertLabel]))
	if err != nil || issuedAt.After(now) || crt.NotAfter.Before(now.Add(atLeast)) || !g.sameStored(sec, strategy, claim) {
		return Issued{}, nil, false
	}
	return Issued{NotAfter: crt.NotAfter, Reused: true, Secret: storage.Written{
		Namespace: sec.Namespace, Name: name, UID: string(sec.UID), ResourceVersion: sec.ResourceVersion,
		Verb: storage.VerbKept, NotAfter: crt.NotAfter, IssuedAt: issuedAt,
	}}, nil, true
}

// sameStored reports whether sec carries, besides its certificate and key, what
// a new delegated credential would be stored with.
func (g *kubeconfigGenerator) sameStored(sec *corev1.Secret, strategy storage.Strategy, claim string) bool {
	identity, err := storage.IdentityAnnotations(strategy, string(sec.Data[storage.ClientCertLabel]))
	if err != nil {
		return false
	}
	ann := sec.GetAnnotations()
	for k, v := range identity {
		if ann[k] != v {
			return false
		}
	}
	cluster, err := g.clusterInfo()
	return err == nil && ann[storage.ClaimAnnotation] == claim &&
		string(sec.Data[storage.CALabel]) == cluster.CertificateAuthorityData &&
		string(sec.Data[storage.ServerUrlLabel]) == cluster.Server &&
		string(sec.Data[storage.ProxyUrlLabel]) == cluster.ProxyURL
}

// keyMatches reports whether sec's private key is its certificate's.
func keyMatches(sec *corev1.Secret) bool {
	var pair [2][]byte
	for i, k := range []string{storage.ClientCertLabel, storage.ClientKeyLabel} {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sec.Data[k])))
		if err != nil {
			return false
		}
		pair[i] = raw
	}
	_, err := tls.X509KeyPair(pair[0], pair[1])
	return err == nil
}
