// +kubebuilder:object:generate=true
// +groupName=person.authn.krateo.io
// +versionName=v1alpha1
package v1alpha1

import (
	"reflect"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/scheme"
)

// Package type metadata.
const (
	Group   = "person.authn.krateo.io"
	Version = "v1alpha1"
)

var (
	// SchemeGroupVersion is group version used to register these objects
	SchemeGroupVersion = schema.GroupVersion{Group: Group, Version: Version}

	// SchemeBuilder is used to add go types to the GroupVersionKind scheme
	SchemeBuilder = &scheme.Builder{GroupVersion: SchemeGroupVersion}
)

// Person type metadata.
var (
	PersonKind             = reflect.TypeOf(Person{}).Name()
	PersonGroupKind        = schema.GroupKind{Group: Group, Kind: PersonKind}.String()
	PersonKindAPIVersion   = PersonKind + "." + SchemeGroupVersion.String()
	PersonGroupVersionKind = SchemeGroupVersion.WithKind(PersonKind)
)

// BlockedPeople type metadata.
var (
	BlockedPeopleKind             = reflect.TypeOf(BlockedPeople{}).Name()
	BlockedPeopleGroupKind        = schema.GroupKind{Group: Group, Kind: BlockedPeopleKind}.String()
	BlockedPeopleKindAPIVersion   = BlockedPeopleKind + "." + SchemeGroupVersion.String()
	BlockedPeopleGroupVersionKind = SchemeGroupVersion.WithKind(BlockedPeopleKind)
)

func init() {
	SchemeBuilder.Register(&Person{}, &PersonList{}, &BlockedPeople{}, &BlockedPeopleList{})
}
