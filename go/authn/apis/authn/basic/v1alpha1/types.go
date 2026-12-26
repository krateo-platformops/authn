package v1alpha1

import (
	"github.com/krateo-platformops/authn/apis/core"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type UserSpec struct {
	// Password is the reference to the secret with the user password.
	PasswordRef *core.SecretKeySelector `json:"passwordRef"`

	// DisplayName is the user full name.
	DisplayName string `json:"displayName"`

	// AvatarURL is the user avatar image url.
	AvatarURL string `json:"avatarURL"`

	// Groups the groups user belongs to.
	Groups []string `json:"groups,omitempty"`

	// Disabled, while true, makes /basic/login refuse the user's new
	// sign-ins (403 UserDisabled, once the right password is given). The
	// password Secret is kept, and setting it back to false (or removing it)
	// restores sign-in. Credentials already issued stay valid until they
	// expire.
	// +optional
	Disabled bool `json:"disabled,omitempty"`
}

// ConditionNameAvailable is the condition that says whether the User's name is
// its own to sign in with. False: the name belongs to somebody else, or the
// installation refuses it, so every sign-in of this User is refused.
const ConditionNameAvailable = "NameAvailable"

// The reasons of ConditionNameAvailable.
const (
	// ReasonNameAvailable: nobody else holds the name.
	ReasonNameAvailable = "Available"
	// ReasonNameHeldByAnother: another identity holds the name.
	ReasonNameHeldByAnother = "HeldByAnotherIdentity"
	// ReasonNameHeldByEarlierCredential: a credential from before names were
	// tied to an identity holds the name, and it isn't this User's.
	ReasonNameHeldByEarlierCredential = "HeldByEarlierCredential"
	// ReasonNameReserved: nobody holds the name, and the installation gives
	// names of this form to nobody new (usernames.refusedPrefixes,
	// usernames.refusedParts).
	ReasonNameReserved = "Reserved"
)

// UserStatus is what authn found out about the User.
type UserStatus struct {
	// Conditions: NameAvailable, written by authn within about a minute. It is
	// for people to read: a sign-in decides for itself. Absent means unknown.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,categories={krateo,authn,user}
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"
// +kubebuilder:printcolumn:name="NameAvailable",type=string,JSONPath=`.status.conditions[?(@.type=="NameAvailable")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="NameAvailable")].reason`,priority=1
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// User is a AuthN Service user configuration.
type User struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec UserSpec `json:"spec"`
	// +optional
	Status UserStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// UserList contains a list of User
type UserList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []User `json:"items"`
}
