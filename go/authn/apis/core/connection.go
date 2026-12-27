package core

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// ConditionConnectionEncrypted is the condition of an OIDCConfig, OAuthConfig
// or LDAPConfig that says whether the addresses in its spec that authn itself
// calls are encrypted. It is information only: no sign-in depends on it.
const ConditionConnectionEncrypted = "ConnectionEncrypted"

// The reasons of ConditionConnectionEncrypted.
const (
	// ReasonEncrypted: every address in the object that authn calls uses TLS.
	ReasonEncrypted = "Encrypted"
	// ReasonNotEncrypted: authn calls at least one address without TLS.
	ReasonNotEncrypted = "NotEncrypted"
	// ReasonAddressNotRecognized: an address isn't one authn can tell this from.
	ReasonAddressNotRecognized = "AddressNotRecognized"
	// ReasonNoAddress: the object holds no address that authn calls.
	ReasonNoAddress = "NoAddress"
)

// ConnectionStatus is what authn found out about the connection to the server.
type ConnectionStatus struct {
	// Conditions: ConnectionEncrypted, written by authn within about a minute.
	// It is for people to read: nothing is refused because of it. Absent means
	// unknown.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// DeepCopyInto copy the receiver, writes into out. in must be non-nil.
func (in *ConnectionStatus) DeepCopyInto(out *ConnectionStatus) {
	*out = *in
	if in.Conditions != nil {
		out.Conditions = make([]metav1.Condition, len(in.Conditions))
		for i := range in.Conditions {
			in.Conditions[i].DeepCopyInto(&out.Conditions[i])
		}
	}
}

// DeepCopy copy the receiver, creates a new ConnectionStatus.
func (in *ConnectionStatus) DeepCopy() *ConnectionStatus {
	if in == nil {
		return nil
	}
	out := new(ConnectionStatus)
	in.DeepCopyInto(out)
	return out
}
