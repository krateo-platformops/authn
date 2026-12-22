package serviceaccount

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// A serviceaccount login is never a person's: the marker is not added, and a
// mapping's spec.groups asserting it is dropped, so it is in neither the
// identity handed to the generator nor the token.
func TestLoginNeverMarksAServiceHuman(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	mapping := strings.Replace(mappingCdc, `"groups":["krateo:cdc"]`, `"groups":["krateo:cdc","krateo:principal:human"]`, 1)
	srv := fakeAPIServer(t, apiReplies{tokenReviewCode: 200, tokenReview: reviewOK, mappingsCode: 200, mappings: mappingList(mapping)})
	defer srv.Close()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	gen := &fakeGenerator{}
	route := Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: gen, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})
	req := httptest.NewRequest(http.MethodPost, Path, nil)
	req.Header.Set("Authorization", "Bearer projected-sa-token")
	rec := httptest.NewRecorder()
	route.Handler().ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	assert.Equal(t, [][]string{{"krateo:cdc"}}, gen.groups, "the platform group is kept, the marker dropped")
	var out map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	assert.JSONEq(t, `["krateo:cdc"]`, string(out["groups"]))
	assert.NotContains(t, rec.Body.String(), "krateo:principal:human")
}

// A mapping asserting the delegated marker doesn't get it: it is authn's, and
// only a delegated credential carries it.
func TestLoginNeverCarriesTheDelegatedMarker(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	mapping := strings.Replace(mappingCdc, `"groups":["krateo:cdc"]`, `"groups":["krateo:cdc","krateo:principal:delegated"]`, 1)
	srv := fakeAPIServer(t, apiReplies{tokenReviewCode: 200, tokenReview: reviewOK, mappingsCode: 200, mappings: mappingList(mapping)})
	defer srv.Close()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	gen := &fakeGenerator{}
	route := Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: gen, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})
	req := httptest.NewRequest(http.MethodPost, Path, nil)
	req.Header.Set("Authorization", "Bearer projected-sa-token")
	rec := httptest.NewRecorder()
	route.Handler().ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	assert.Equal(t, [][]string{{"krateo:cdc"}}, gen.groups)
	assert.NotContains(t, rec.Body.String(), "krateo:principal:delegated")
}
