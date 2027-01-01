package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/resolvers"
	"github.com/krateo-platformops/authn/internal/helpers/kube/resolvers/mappingtest"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// The index main runs reaches the ServiceAccount login: once it is filled, a
// login no longer lists the mappings.
//
// okf-feature: service-account-sign-in
func TestServiceAccountLoginUsesTheMappingIndex(t *testing.T) {
	api := mappingtest.New(t, map[string]string{"bot": "sa"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/tokenreviews") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"apiVersion":"authentication.k8s.io/v1","kind":"TokenReview",`+
				`"status":{"authenticated":true,"audiences":["authn"],"user":{"username":"system:serviceaccount:`+mappingtest.SANamespace+`:sa"}}}`)
			return
		}
		api.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	rc := &rest.Config{Host: srv.URL}
	index := resolvers.NewMappingIndex(testLogger())
	healthy := int32(1)
	all, err := buildRoutes(routeOptions{
		RestConfig:             rc,
		Generator:              &mintCounter{},
		PrivateKey:             key,
		KeyID:                  "k",
		JwtDuration:            time.Hour,
		ServiceAccountAudience: "authn",
		MappingIndex:           index,
		SelfUsername:           "authn",
		SnowplowURL:            "http://127.0.0.1:1",
		Healthy:                &healthy,
		Version:                "test",
		ServiceName:            "authn",
	})
	require.NoError(t, err)
	handler := routes.Serve(all, testLogger())
	// login reports whether it listed the mappings.
	login := func() bool {
		before := api.LoginLists()
		req := httptest.NewRequest(http.MethodPost, "/serviceaccount/login", nil)
		req.Header.Set("Authorization", "Bearer projected-sa-token")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		return api.LoginLists() > before
	}
	require.True(t, login(), "a login doesn't wait for the index")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		index.Run(ctx, rc)
	}()
	t.Cleanup(func() { cancel(); <-done })

	listed := true
	for limit := time.Now().Add(30 * time.Second); listed && time.Now().Before(limit); {
		listed = login()
	}
	require.False(t, listed, "the logins still list the mappings")
}
