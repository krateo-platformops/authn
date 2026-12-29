package core

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// A copy of a Graphics doesn't share its parameters with the original.
func TestGraphicsDeepCopy(t *testing.T) {
	in := &Graphics{DisplayName: "Sign in", DisplayNameParams: map[string]DisplayNameParam{"name": "Keycloak"}}
	out := in.DeepCopy()
	assert.Equal(t, in, out)
	out.DisplayNameParams["name"] = "other"
	assert.Equal(t, DisplayNameParam("Keycloak"), in.DisplayNameParams["name"])
	assert.Nil(t, (&Graphics{}).DeepCopy().DisplayNameParams)
	assert.Nil(t, (*Graphics)(nil).DeepCopy())
}
