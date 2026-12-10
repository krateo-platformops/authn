package config

import (
	"errors"
	"net/http"
	"regexp"

	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/status"
)

// declaredMarker is how a policy author declares a refusal's user-facing
// meaning: [krateo:<code>] anywhere in the policy's message. <code> is a DNS
// label.
var declaredMarker = regexp.MustCompile(`\[krateo:([a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?)\]`)

// DeclaredCode returns the code in the first well-formed [krateo:<code>]
// marker of msg, or "". Nothing else of msg is ever kept.
func DeclaredCode(msg string) string {
	if m := declaredMarker.FindStringSubmatch(msg); m != nil {
		return m[1]
	}
	return ""
}

// policyRefusal turns the apiserver's 400, 403 or 422 answer to the write of
// the credential Secret (create or update) into a CredentialRefused (403): a
// cluster admission policy refused it, and retrying never helps. An RBAC gap
// in authn's own permissions answers 403 too and lands here; the log line
// keeps the class (kerr's text, "Bad Request (400)") to tell them apart. Any
// other error is returned as it is. The declared code is read from the
// apiserver's Status, never from the error's (identity-free) text.
func policyRefusal(err error, written storage.Written) error {
	var st apierrors.APIStatus
	if !errors.As(err, &st) {
		return err
	}
	// Only the write's own answer: a failed read of the Secret, or a failure
	// before any write, has no status code of the write's.
	if written.StatusCode == 0 || (written.Verb != "create" && written.Verb != "update") {
		return err
	}
	code := int(st.Status().Code)
	if code != written.StatusCode {
		return err
	}
	switch code {
	case http.StatusBadRequest, http.StatusForbidden, http.StatusUnprocessableEntity:
		return status.PolicyRefused(DeclaredCode(st.Status().Message), err)
	}
	return err
}
