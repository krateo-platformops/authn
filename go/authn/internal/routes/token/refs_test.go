package token

import "github.com/krateo-platformops/authn/apis/core"

func coreSecretRef() core.SecretKeySelector {
	return core.SecretKeySelector{Name: "ci-client", Namespace: "krateo-system", Key: DefaultSecretKey}
}

func coreObjectRef(name string) core.ObjectRef {
	return core.ObjectRef{Name: name, Namespace: "krateo-system"}
}
