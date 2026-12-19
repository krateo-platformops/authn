package pam

import (
	"context"
	"fmt"
	"time"

	"github.com/krateo-platformops/authn/internal/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
)

// GrantGVR is the break-glass Grant: cluster-scoped.
var GrantGVR = schema.GroupVersionResource{Group: "breakglass.krateo.io", Version: "v1alpha1", Resource: "grants"}

// The Grant's phases (status.phase).
const (
	PhaseActive  = "Active"
	PhaseExpired = "Expired"
	PhaseRevoked = "Revoked"
)

// Grant is the part of a Grant the exchange reads, from a live read.
type Grant struct {
	Name string
	UID  string

	Requester  string // spec.requester
	Phase      string // status.phase
	ApprovedBy string // status.approvedBy
	RevokedBy  string // status.revokedBy
	// ExpiresAt is status.expiresAt (RFC 3339 UTC); zero when unset or
	// unparsable.
	ExpiresAt time.Time
	Deleting  bool
}

// grantFrom reads the fields out of the object. Absent ones stay zero: every
// check below then refuses, none passes on a missing field.
func grantFrom(u *unstructured.Unstructured) *Grant {
	str := func(path ...string) string {
		s, _, _ := unstructured.NestedString(u.Object, path...)
		return s
	}
	g := &Grant{
		Name:       u.GetName(),
		UID:        string(u.GetUID()),
		Requester:  str("spec", "requester"),
		Phase:      str("status", "phase"),
		ApprovedBy: str("status", "approvedBy"),
		RevokedBy:  str("status", "revokedBy"),
		Deleting:   u.GetDeletionTimestamp() != nil,
	}
	if t, err := time.Parse(time.RFC3339, str("status", "expiresAt")); err == nil {
		g.ExpiresAt = t.UTC()
	}
	return g
}

// Check decides whether requester may be issued g's credential at now: the
// re-check from a live read, which trusts no single field. The
// order is part of the behaviour: who asks, then how the Grant's
// life ended, then whether it is active, then the four-eyes rule. It returns
// the cause and the refusal's text, or "" when nothing refuses.
func (g *Grant) Check(requester string, now time.Time) (status.CauseType, string) {
	switch {
	case g.UID == "":
		return CauseGrantNotFound, "no such grant"
	case g.Requester == "" || g.Requester != requester:
		return CauseRequesterMismatch, "the grant is not this person's"
	case g.RevokedBy != "" || g.Phase == PhaseRevoked:
		return CauseGrantRevoked, "the grant was revoked"
	case g.Phase == PhaseExpired || (!g.ExpiresAt.IsZero() && !now.Before(g.ExpiresAt)):
		return CauseGrantExpired, "the grant has expired"
	case g.Phase != PhaseActive || g.Deleting || g.ExpiresAt.IsZero():
		return CauseGrantNotActive, fmt.Sprintf("the grant is not active (phase %q)", g.Phase)
	case g.ApprovedBy == "" || g.ApprovedBy == g.Requester:
		return CauseGrantNotApproved, "the grant has not been approved by a second person"
	}
	return "", ""
}

// ClusterGrants reads Grants live from the apiserver.
type ClusterGrants struct{ client dynamic.Interface }

// NewClusterGrants builds a reader on rc.
func NewClusterGrants(rc *rest.Config) (*ClusterGrants, error) {
	c, err := dynamic.NewForConfig(rc)
	if err != nil {
		return nil, err
	}
	return &ClusterGrants{client: c}, nil
}

// GrantsOn reads Grants through client (tests, and callers holding one).
func GrantsOn(client dynamic.Interface) *ClusterGrants { return &ClusterGrants{client: client} }

func (c *ClusterGrants) Get(ctx context.Context, name string) (*Grant, error) {
	u, err := c.client.Resource(GrantGVR).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	return grantFrom(u), nil
}

// ClusterStore is the credentials namespace on a real apiserver. Annotations
// are read with the metadata client, so the Secret's data is never read.
type ClusterStore struct {
	namespace string
	meta      metadata.Interface
	kube      kubernetes.Interface
}

// NewClusterStore builds a store of namespace on rc.
func NewClusterStore(rc *rest.Config, namespace string) (*ClusterStore, error) {
	m, err := metadata.NewForConfig(rc)
	if err != nil {
		return nil, err
	}
	k, err := kubernetes.NewForConfig(rc)
	if err != nil {
		return nil, err
	}
	return &ClusterStore{namespace: namespace, meta: m, kube: k}, nil
}

var secretsGVR = schema.GroupVersionResource{Version: "v1", Resource: "secrets"}

func (s *ClusterStore) Annotations(ctx context.Context, name string) (map[string]string, error) {
	m, err := s.meta.Resource(secretsGVR).Namespace(s.namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	return m.Annotations, nil
}

func (s *ClusterStore) Create(ctx context.Context, sec *corev1.Secret) (*corev1.Secret, error) {
	return s.kube.CoreV1().Secrets(s.namespace).Create(ctx, sec, metav1.CreateOptions{})
}
