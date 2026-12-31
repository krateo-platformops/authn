package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxBody = 1 << 20

// hints is the "caller should" column of docs/api.md for the causes of
// /pam/exchange, /exchange and /oidc/stepup. A cause not listed is shown without a hint.
var hints = map[string]string{
	"token_invalid":             "sign in again",
	"stepup_missing":            "do the step-up again",
	"stepup_stale":              "do the step-up again",
	"grant_not_found":           "check the grant name",
	"requester_mismatch":        "it is another person's grant",
	"grant_revoked":             "request a new grant",
	"grant_expired":             "request a new grant",
	"grant_not_active":          "wait for approval, or request a grant",
	"grant_not_approved":        "ask another administrator to approve",
	"credential_grant_mismatch": "tell an administrator: the break-glass controller removes it",
	"exchange_failed":           "retry later",
	"invalid_request":           "this is a bug of the client: report it",
	"StaleAuthentication":       "do the step-up again",
	"InsufficientAssurance":     "the identity provider did not grant the required level (acr)",
	"StepUpNotEnabled":          "the OIDCConfig has no spec.stepUp",
	"GroupNotAllowed":           "the person is not in an allowed group",
	"SecondFactorRequired":      "sign in again and give the second factor",
	"SessionEnded":              "sign in again: the sign-in was ended",
	"audience_not_allowed":      "tell an administrator: authn's audienceExchange.audiences does not name this audience",
}

// grantEnded are the causes after which renewing can never succeed.
var grantEnded = map[string]bool{"grant_expired": true, "grant_revoked": true, "grant_not_active": true}

// AuthnError is a refusal or failure answered by authn as a Status.
type AuthnError struct {
	HTTP    int
	Reason  string
	Message string
}

func (e *AuthnError) Error() string {
	s := fmt.Sprintf("authn refused (HTTP %d): %s", e.HTTP, e.Reason)
	if e.Message != "" && e.Message != e.Reason {
		s += ": " + e.Message
	}
	if h, ok := hints[e.Reason]; ok {
		s += " (caller should: " + h + ")"
	}
	return s
}

// GrantEnded reports a cause after which the session stops renewing.
func (e *AuthnError) GrantEnded() bool { return grantEnded[e.Reason] }

// statusBody is the part of a Kubernetes-style Status the plugin reads.
type statusBody struct {
	Message string `json:"message"`
	Details struct {
		Causes []struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"causes"`
	} `json:"details"`
}

func parseFailure(code int, body []byte) error {
	var st statusBody
	if json.Unmarshal(body, &st) == nil && len(st.Details.Causes) > 0 && st.Details.Causes[0].Reason != "" {
		c := st.Details.Causes[0]
		msg := c.Message
		if msg == "" {
			msg = st.Message
		}
		return &AuthnError{HTTP: code, Reason: c.Reason, Message: msg}
	}
	return fmt.Errorf("authn answered HTTP %d with no cause", code)
}

// Client talks to authn. No method logs or returns a token in an error.
type Client struct {
	Base string
	HTTP *http.Client
}

func newClient(base string, roots *x509.CertPool) *Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if roots != nil {
		tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	return &Client{Base: base, HTTP: &http.Client{
		Timeout:   30 * time.Second,
		Transport: tr,
		// A redirect would carry the request to somewhere nobody configured.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (c *Client) do(req *http.Request) (int, []byte, error) {
	resp, err := c.HTTP.Do(req)
	if err != nil {
		// The URL is in the error, and it carries no secret (the code is a header).
		return 0, nil, fmt.Errorf("%s %s: %w", req.Method, req.URL.Path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return resp.StatusCode, b, err
}

// StepUp trades the authorization code for a step-up token (POST /oidc/stepup).
func (c *Client) StepUp(ctx context.Context, oidcConfig, code, verifier string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base+"/oidc/stepup?name="+url.QueryEscape(oidcConfig), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Auth-Code", code)
	req.Header.Set("X-Code-Verifier", verifier)
	st, b, err := c.do(req)
	if err != nil {
		return "", err
	}
	if st != http.StatusOK {
		return "", parseFailure(st, b)
	}
	var out struct {
		AccessToken string `json:"accessToken"`
	}
	if json.Unmarshal(b, &out) != nil || out.AccessToken == "" {
		return "", fmt.Errorf("authn's step-up answer has no accessToken")
	}
	return out.AccessToken, nil
}

// PAMToken is the answer of /pam/exchange.
type PAMToken struct {
	AccessToken string
	Expiry      time.Time
	// Lifetime is the token's life as authn answered it (expires_in), not
	// measured on the local clock.
	Lifetime time.Duration
}

// Exchange trades a step-up token and a grant name for a krateo-pam token.
func (c *Client) Exchange(ctx context.Context, stepUpToken, grant string, now time.Time) (*PAMToken, error) {
	body, _ := json.Marshal(map[string]string{"grant": grant})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base+"/pam/exchange", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+stepUpToken)
	st, b, err := c.do(req)
	if err != nil {
		return nil, err
	}
	if st != http.StatusOK {
		return nil, parseFailure(st, b)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if json.Unmarshal(b, &out) != nil || out.AccessToken == "" || out.ExpiresIn <= 0 {
		return nil, fmt.Errorf("authn's exchange answer has no access_token or expires_in")
	}
	life := time.Duration(out.ExpiresIn) * time.Second
	return &PAMToken{AccessToken: out.AccessToken, Expiry: now.Add(life), Lifetime: life}, nil
}

// ExchangeAudience trades a step-up token for a token addressed to one
// audience (POST /exchange).
func (c *Client) ExchangeAudience(ctx context.Context, stepUpToken, audience string) (string, error) {
	body, _ := json.Marshal(map[string]string{"audience": audience})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base+"/exchange", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+stepUpToken)
	st, b, err := c.do(req)
	if err != nil {
		return "", err
	}
	if st != http.StatusOK {
		err := parseFailure(st, b)
		var ae *AuthnError
		if st == http.StatusNotFound && !errors.As(err, &ae) {
			return "", errors.New("authn has no audience exchange (HTTP 404): an administrator turns it on with audienceExchange.audiences")
		}
		return "", err
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(b, &out) != nil || out.AccessToken == "" {
		return "", errors.New("authn's exchange answer has no access_token")
	}
	return out.AccessToken, nil
}

// discoverAuthorizationEndpoint reads the issuer's OIDC discovery document.
func discoverAuthorizationEndpoint(ctx context.Context, hc *http.Client, issuer string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return "", err
	}
	c := &Client{HTTP: hc}
	st, b, err := c.do(req)
	if err != nil {
		return "", err
	}
	if st != http.StatusOK {
		return "", fmt.Errorf("OIDC discovery answered HTTP %d", st)
	}
	var doc struct {
		Issuer string `json:"issuer"`
		AuthZ  string `json:"authorization_endpoint"`
	}
	if err := json.Unmarshal(b, &doc); err != nil || doc.AuthZ == "" {
		return "", fmt.Errorf("OIDC discovery document has no authorization_endpoint")
	}
	if strings.TrimRight(doc.Issuer, "/") != issuer {
		return "", fmt.Errorf("OIDC discovery document is for issuer %q, not %q", doc.Issuer, issuer)
	}
	if err := checkURL("authorization_endpoint", doc.AuthZ); err != nil {
		return "", err
	}
	return doc.AuthZ, nil
}
