package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

func randomString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// pkceChallenge is the S256 challenge of a verifier.
func pkceChallenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func redirectURI(port int) string {
	return "http://127.0.0.1:" + strconv.Itoa(port) + "/callback"
}

// listenLoopback binds 127.0.0.1 only, never another address.
func listenLoopback(port int) (net.Listener, error) {
	return net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
}

// authorizationURL is the authorization request of the step-up.
func authorizationURL(endpoint string, c *config, state, challenge string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", c.ClientID)
	q.Set("redirect_uri", redirectURI(c.CallbackPort))
	q.Set("scope", c.Scope)
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("acr_values", c.ACR)
	q.Set("max_age", strconv.Itoa(int(c.MaxAge/time.Second)))
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// awaitCallback serves GET /callback on ln and returns the code of the first
// callback that carries the expected state. A request with another state is
// refused (400) and does not end the wait, so a stray local request cannot
// abort a sign-in; but it cannot complete one either. Once a callback has
// been accepted the answer to any later one is 400, and the listener closes
// on return. It gives up after timeout.
func awaitCallback(ctx context.Context, ln net.Listener, state string, timeout time.Duration) (string, error) {
	type result struct {
		code string
		err  error
	}
	done := make(chan result, 1)
	var mu sync.Mutex
	accepted := false
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if accepted || r.Method != http.MethodGet {
			http.Error(w, "refused", http.StatusBadRequest)
			return
		}
		got := r.URL.Query().Get("state")
		if subtle.ConstantTimeCompare([]byte(got), []byte(state)) != 1 {
			http.Error(w, "refused: unexpected state", http.StatusBadRequest)
			return
		}
		accepted = true
		if e := r.URL.Query().Get("error"); e != "" {
			http.Error(w, "sign-in failed; return to the terminal", http.StatusBadRequest)
			done <- result{err: fmt.Errorf("the identity provider refused the sign-in: %s", sanitize(e))}
			return
		}
		code := r.URL.Query().Get("code")
		if code == "" {
			http.Error(w, "refused: no code", http.StatusBadRequest)
			done <- result{err: errors.New("the callback carried no code")}
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprintln(w, "krateo-pam: sign-in complete; you can close this tab and return to the terminal.")
		done <- result{code: code}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
		_ = srv.Close()
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-done:
		return r.code, r.err
	case <-timer.C:
		return "", fmt.Errorf("no sign-in callback within %s", timeout)
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// sanitize keeps an IdP-supplied value printable and short.
func sanitize(s string) string {
	if len(s) > 80 {
		s = s[:80]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

// openBrowser opens the URL with the configured command (it receives the URL
// as its only argument) or with the operating system's opener. The URL holds
// no token: a state and a PKCE challenge.
func openBrowser(ctx context.Context, command, rawURL string) error {
	name := command
	if name == "" {
		switch runtime.GOOS {
		case "darwin":
			name = "open"
		default:
			name = "xdg-open"
		}
	}
	cmd := exec.CommandContext(ctx, name, rawURL)
	if command != "" {
		// A test hook drives the sign-in itself and may run for a while.
		return cmd.Start()
	}
	return cmd.Run()
}

// stepUpResult is a step-up token and when the person authenticated.
type stepUpResult struct {
	Token    string
	AuthTime time.Time
}

// authTimeOf reads auth_time from a JWT's payload without verifying it: the
// value only schedules a renewal, and authn verifies the token itself.
func authTimeOf(jwt string) time.Time {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}
	}
	var claims struct {
		AuthTime json.Number `json:"auth_time"`
	}
	if json.Unmarshal(b, &claims) != nil {
		return time.Time{}
	}
	sec, err := claims.AuthTime.Int64()
	if err != nil || sec <= 0 {
		return time.Time{}
	}
	return time.Unix(sec, 0)
}

// stepUp runs one browser sign-in and the /oidc/stepup call.
func (s *session) stepUp(ctx context.Context) (*stepUpResult, error) {
	if s.stepUpFn != nil {
		return s.stepUpFn(ctx)
	}
	if s.authzEndpoint == "" {
		ep, err := discoverAuthorizationEndpoint(ctx, s.client.HTTP, s.cfg.Issuer)
		if err != nil {
			return nil, err
		}
		s.authzEndpoint = ep
	}
	state, err := randomString(32)
	if err != nil {
		return nil, err
	}
	verifier, err := randomString(32)
	if err != nil {
		return nil, err
	}
	authURL, err := authorizationURL(s.authzEndpoint, s.cfg, state, pkceChallenge(verifier))
	if err != nil {
		return nil, err
	}
	ln, err := listenLoopback(s.cfg.CallbackPort)
	if err != nil {
		return nil, fmt.Errorf("cannot listen on 127.0.0.1:%d for the sign-in callback: %w", s.cfg.CallbackPort, err)
	}
	s.logf("opening the browser for a step-up sign-in (OTP)...")
	if err := openBrowser(ctx, s.cfg.BrowserCommand, authURL); err != nil {
		s.logf("could not open a browser (%v); open this URL yourself:", err)
	}
	s.logf("%s", authURL)
	code, err := awaitCallback(ctx, ln, state, s.timeout)
	if err != nil {
		return nil, err
	}
	tok, err := s.client.StepUp(ctx, s.cfg.OIDCConfig, code, verifier)
	if err != nil {
		return nil, err
	}
	return &stepUpResult{Token: tok, AuthTime: authTimeOf(tok)}, nil
}
