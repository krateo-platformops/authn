package storage

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"

	corev1 "k8s.io/api/core/v1"
)

// OwnerHash says whose username is without naming the identity: the SHA-256, in
// lowercase hex, of the username and the claim's three parts (strategy, issuer,
// id), each with its length in bytes in front (8 bytes, big-endian), so that no
// two identities give the same input. "" for a claim that isn't one
// (ParseClaim).
func OwnerHash(username, claim string) string {
	parts, ok := ParseClaim(claim)
	if !ok {
		return ""
	}
	h := sha256.New()
	for _, s := range append([]string{username}, parts[:]...) {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(s))))
		h.Write([]byte(s))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Owner is whose a username is, as its Person object says. The zero value: it
// doesn't say.
type Owner struct {
	// Username is the one that was asked about.
	Username string
	// Hash is the identity's OwnerHash, or whatever else the object has there.
	Hash string
	// Reserved: nobody has signed in yet.
	Reserved bool
	// SignedIn: somebody has.
	SignedIn bool
	// ValidAfter is the object's, RFC 3339, or "".
	ValidAfter string
}

// Known is whether the object says whose the username is.
func (o Owner) Known() bool { return o.Hash != "" }

// Is is whether the username is claim's.
func (o Owner) Is(claim string) bool {
	return o.Known() && o.Hash == OwnerHash(o.Username, claim)
}

// OwnerReader reads whose a username is from its Person object
// (internal/people.Blocker). A read that fails is an error: nobody can tell.
type OwnerReader interface {
	Owner(ctx context.Context, username string) (Owner, error)
}

// OwnersReader also reads the usernames that are an identity's.
type OwnersReader interface {
	OwnerReader
	Owned(ctx context.Context, claim string) ([]Owner, error)
}

// OwnerWithout is whose username is when none of secs, the session Secrets found
// under its names (nil where there is none), says it: the Person object's answer.
// It is the one rule of when the object is asked: a Secret of the username
// decides, and so does one that doesn't say whose it is; one issued to another
// username (a lossy name is shared) says nothing about this one. A nil r
// (people.keepOwner is off) never knows.
func OwnerWithout(ctx context.Context, r OwnerReader, username string, secs ...*corev1.Secret) (Owner, error) {
	if r == nil {
		return Owner{}, nil
	}
	for _, sec := range secs {
		if sec == nil {
			continue
		}
		if to := IssuedTo(sec); to == "" || to == username {
			return Owner{}, nil
		}
	}
	return r.Owner(ctx, username)
}
