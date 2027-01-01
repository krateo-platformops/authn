package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// State is what authn knows about a person's name.
type State string

const (
	// StateReserved: the name is held for an identity, and nobody has signed in.
	StateReserved State = "Reserved"
	// StateActive: the person has signed in at least once.
	StateActive State = "Active"
	// StateBlocked: no new sign-in is accepted until it is lifted.
	StateBlocked State = "Blocked"
)

// PersonSpec names the person.
type PersonSpec struct {
	// Username is the person's exact username, the one their credential is
	// issued to. It never changes: the object's name is derived from it.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="username is immutable"
	Username string `json:"username"`
}

// PersonStatus is what authn last recorded. It is written together with the
// labels in one update, and only by authn.
type PersonStatus struct {
	// State is Reserved (the name is held, nobody has signed in), Active (has
	// signed in at least once) or Blocked.
	// +kubebuilder:validation:Enum=Reserved;Active;Blocked
	State State `json:"state"`

	// Strategy is the sign-in method of the last sign-in (oidc, ldap, oauth,
	// basic).
	//+optional
	Strategy string `json:"strategy,omitempty"`

	// Principal is the kind of identity of the last sign-in (human).
	//+optional
	Principal string `json:"principal,omitempty"`

	// CredentialUntil is when the last issued session credential ends.
	//+optional
	CredentialUntil *metav1.Time `json:"credentialUntil,omitempty"`

	// StepUpUntil is when the last issued step-up credential ends.
	//+optional
	StepUpUntil *metav1.Time `json:"stepUpUntil,omitempty"`

	// ValidAfter is the moment before which a credential or token issued to
	// this person no longer counts.
	//+optional
	ValidAfter *metav1.Time `json:"validAfter,omitempty"`

	// SignInEnded is true when the last sign-in was ended (a sign-out, or
	// POST /sessions/end) and nobody has signed in with this name since, false
	// when it was not. credentialUntil stays as it is, because the certificate
	// is accepted until then. Missing means unknown.
	//+optional
	SignInEnded *bool `json:"signInEnded,omitempty"`

	// IssuedGroups are the groups issued with the last session credential, as
	// authn issued them (after onlyAllowedGroups and every check, without
	// authn's own marks). They are valid at most until credentialUntil and are
	// NOT what the identity provider says today: only a sign-in renews them.
	// An empty list means that there was no group (or none that fits, when
	// issuedGroupsIncomplete is true). Missing means unknown.
	// Written only when the chart's people.includeGroups is true; with it off an
	// existing value is removed at the next write. At most 256 groups of at most
	// 256 characters each: a longer group is left out, and the 257th and later
	// are cut, and issuedGroupsIncomplete says so.
	//+optional
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MaxLength=256
	IssuedGroups []string `json:"issuedGroups,omitzero"` // not omitempty: an empty list is written

	// IssuedGroupsIncomplete is true when a group is not in issuedGroups, because
	// it is too long or the list is full. It is never false: missing beside
	// issuedGroups means that the list is complete, except on an object that an
	// older authn wrote last.
	//+optional
	IssuedGroupsIncomplete bool `json:"issuedGroupsIncomplete,omitempty"`

	// Account is the account at the identity provider that last signed in with
	// this name. Written only when the chart's people.includeAccount is true and
	// the sign-in was an oidc one; removed at the next write otherwise.
	//+optional
	Account *Account `json:"account,omitempty"`

	// OwnerHash says whose the username is: the SHA-256, in lowercase hex, of the
	// username and the identity it belongs to (sign-in method, issuer, id). authn
	// uses it when the username has no session Secret. It hides the identity from
	// a casual reader only: who knows a likely identity can compute it and
	// compare. Written only when the chart's people.keepOwner is true; with it off
	// an existing one stays, and follows a move.
	//+optional
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	OwnerHash string `json:"ownerHash,omitempty"`

	// RetiredAt is when the username was retired: only the name is kept, and it
	// isn't given to anybody again. The state of a retired one is Blocked, and it
	// has no other status field. The labels authn.krateo.io/username-label and
	// authn.krateo.io/state stay, so that a rule can find what belongs to the name.
	//+optional
	RetiredAt *metav1.Time `json:"retiredAt,omitempty"`
}

// Account names an account at an OpenID Connect provider. The two together are
// what tells two accounts apart: a username can pass from one to another.
type Account struct {
	// Issuer is the provider's issuer, as in the verified id token.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	Issuer string `json:"issuer"`

	// ID is the account's id at that issuer (the id token's sub).
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=255
	ID string `json:"id"`
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Namespaced,categories={krateo,authn}
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"

// Person is what authn knows about one person's name: held for them, signed
// in, or blocked. It is a copy, written by authn alone, so a rule may act on it
// (prepare something for a new person, say); it is no answer to whether somebody
// may do something now: the token and the certificate are. A missing object
// means "unknown", never "has not signed in".
// It carries no credential and no address, and the groups and the account at the
// identity provider only when the chart asks for them.
//
// The status is an ordinary field and not a subresource: only authn writes the
// object, and writing the labels and the status in one update leaves no object
// with a state label and no state.
type Person struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec PersonSpec `json:"spec"`
	//+optional
	Status PersonStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// PersonList contains a list of Person.
type PersonList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Person `json:"items"`
}

// BlockedPeopleSpec lists the blocked people.
type BlockedPeopleSpec struct {
	// Usernames has one entry for each blocked person: the exact username, and
	// when the block was recorded (RFC 3339).
	// +mapType=atomic
	Usernames map[string]string `json:"usernames"`
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:path=blockedpeople,scope=Namespaced,categories={krateo,authn}
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"

// BlockedPeople lists the usernames of the blocked people in one object, so that
// an admission policy can read it by a fixed name: there is one, named "blocked".
// It is a copy, written by authn alone: the Person objects say who is blocked.
type BlockedPeople struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec BlockedPeopleSpec `json:"spec"`
}

// +kubebuilder:object:root=true

// BlockedPeopleList contains a list of BlockedPeople.
type BlockedPeopleList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []BlockedPeople `json:"items"`
}
