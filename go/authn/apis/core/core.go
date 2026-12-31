package core

import "maps"

// An object that contains the description of the frontend elements of this login method
type Graphics struct {
	// Icon of the login button
	Icon string `json:"icon"`

	// Text on the login button
	DisplayName string `json:"displayName"`

	// A key the portal resolves from its message catalog for the button text, so the label can be localized. displayName is the literal fallback. authn doesn't interpret it.
	// +optional
	DisplayNameKey string `json:"displayNameKey,omitempty"`

	// Texts for the placeholders in displayNameKey's message, by the placeholder's name, such as name: Keycloak. At most 10, a name of 1 to 63 characters and a text of at most 200. authn doesn't interpret them.
	// +optional
	// +kubebuilder:validation:MaxProperties=10
	// +kubebuilder:validation:XValidation:rule="self.all(k, size(k) > 0 && size(k) <= 63)",message="the name of a parameter has 1 to 63 characters"
	DisplayNameParams map[string]DisplayNameParam `json:"displayNameParams,omitempty"`

	// Background color of the login button
	BackgroundColor string `json:"backgroundColor"`

	// Text color of the login button
	TextColor string `json:"textColor"`
}

// A DisplayNameParam is the text for one placeholder.
// +kubebuilder:validation:MaxLength=200
type DisplayNameParam string

// DeepCopy copy the receiver, creates a new Graphics.
func (in *Graphics) DeepCopy() *Graphics {
	if in == nil {
		return nil
	}
	out := new(Graphics)
	in.DeepCopyInto(out)
	return out
}

// DeepCopyInto copy the receiver, writes into out. in must be non-nil.
func (in *Graphics) DeepCopyInto(out *Graphics) {
	*out = *in
	out.DisplayNameParams = maps.Clone(in.DisplayNameParams)
}

// An ObjectRef is a reference to an object with a known type in an arbitrary namespace.
type ObjectRef struct {
	// Name of the referenced object.
	Name string `json:"name"`

	// Namespace of the referenced object.
	Namespace string `json:"namespace"`
}

// A SecretKeySelector is a reference to a secret key in an arbitrary namespace.
type SecretKeySelector struct {
	// Name of the referenced object.
	Name string `json:"name"`

	// Namespace of the referenced object.
	Namespace string `json:"namespace"`

	// The key to select.
	Key string `json:"key"`
}

// DeepCopy copy the receiver, creates a new SecretKeySelector.
func (in *SecretKeySelector) DeepCopy() *SecretKeySelector {
	if in == nil {
		return nil
	}
	out := new(SecretKeySelector)
	in.DeepCopyInto(out)
	return out
}

// DeepCopyInto copy the receiver, writes into out. in must be non-nil.
func (in *SecretKeySelector) DeepCopyInto(out *SecretKeySelector) {
	*out = *in
}
