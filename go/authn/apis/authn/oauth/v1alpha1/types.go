package v1alpha1

import (
	authnoauth "github.com/krateo-platformops/authn/apis/authn/oauth"
	"github.com/krateo-platformops/authn/apis/core"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type OAuthConfigSpec struct {
	authnoauth.ConfigSpec `json:",inline"`
	RESTActionRef         *core.ObjectRef `json:"restActionRef,omitempty"`
	//+optional
	Graphics *core.Graphics `json:"graphics,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,categories={krateo,authn,oauth}
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"
// +kubebuilder:printcolumn:name="ConnectionEncrypted",type=string,JSONPath=`.status.conditions[?(@.type=="ConnectionEncrypted")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="ConnectionEncrypted")].reason`,priority=1
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// OAuthConfig is a AuthN Service OAuth configuration.
type OAuthConfig struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec OAuthConfigSpec `json:"spec"`
	// +optional
	Status core.ConnectionStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// OAuthConfigList contains a list of OAuthConfig
type OAuthConfigList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []OAuthConfig `json:"items"`
}
