package outbound

import (
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/krateo-platformops/plumbing/dialguard"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A redirect is never followed: whatever the status, the destination receives
// no request at all, so neither the Authorization header nor the body (which
// a 307/308 would resend) reaches it. Asserted on the destination, not on
// CheckRedirect being set: a set CheckRedirect can still permit.
func TestClientRefusesEveryRedirect(t *testing.T) {
	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			reached := 0
			dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached++ }))
			t.Cleanup(dest.Close)
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, dest.URL+"/steal", code)
			}))
			t.Cleanup(origin.Close)

			req, err := http.NewRequest(http.MethodPost, origin.URL, strings.NewReader("client_secret=s3cret"))
			require.NoError(t, err)
			req.Header.Set("Authorization", "Bearer user-token")
			resp, err := Client().Do(req)
			if resp != nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrRedirectRefused), "%v", err)
			assert.Zero(t, reached, "the redirect target was never contacted")
		})
	}
}

func TestClientLeavesDefaultClientAlone(t *testing.T) {
	_ = Client()
	assert.Nil(t, http.DefaultClient.CheckRedirect)
}

func caOf(srv *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

// The CA is trusted and nothing else is: a server it didn't sign, and one with
// a certificate for another host, are refused.
func TestTrustingVerifiesTheServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})) // for example.com and 127.0.0.1
	t.Cleanup(srv.Close)
	get := func(c *http.Client, url string) error {
		resp, err := c.Get(url)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	require.Error(t, get(Client(), srv.URL), "the system roots don't hold it")

	c, err := Trusting(caOf(srv))
	require.NoError(t, err)
	require.NoError(t, get(c, srv.URL))
	assert.ErrorContains(t, get(c, strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)), "certificate is valid for", "another host")

	again, err := Trusting(caOf(srv))
	require.NoError(t, err)
	assert.Same(t, c, again, "one client per CA")

	for _, bad := range [][]byte{nil, []byte("not a certificate")} {
		_, err = Trusting(bad)
		assert.ErrorIs(t, err, ErrNoCertificate)
	}
}

func TestTrustingRefusesRedirectsAndLinkLocalAddresses(t *testing.T) {
	reached := false
	dest := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	t.Cleanup(dest.Close)
	srv := httptest.NewTLSServer(http.RedirectHandler(dest.URL, http.StatusTemporaryRedirect))
	t.Cleanup(srv.Close)
	c, err := Trusting(caOf(srv))
	require.NoError(t, err)

	resp, err := c.Get(srv.URL)
	if resp != nil {
		_ = resp.Body.Close()
	}
	assert.ErrorIs(t, err, ErrRedirectRefused)
	assert.False(t, reached)

	resp, err = c.Get("https://169.254.169.254/")
	if resp != nil {
		_ = resp.Body.Close()
	}
	var denied *dialguard.ErrDenied
	assert.ErrorAs(t, err, &denied)
}
