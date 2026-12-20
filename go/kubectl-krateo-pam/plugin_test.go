package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fakeJWT(authTime int64) string {
	p, _ := json.Marshal(map[string]any{"auth_time": authTime})
	return "h." + base64.RawURLEncoding.EncodeToString(p) + ".s"
}

func TestCredentialStdoutIsOnlyExecCredential(t *testing.T) {
	var out, errb bytes.Buffer
	exp := time.Date(2026, 12, 20, 15, 42, 0, 0, time.UTC)
	code := runCredential(&out, &errb, func(string) string { return "/x/socket" },
		func(string) (string, time.Time, error) { return "tok-123", exp, nil })
	if code != 0 || errb.Len() != 0 {
		t.Fatalf("code %d stderr %q", code, errb.String())
	}
	var got map[string]any
	dec := json.NewDecoder(&out)
	if err := dec.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if dec.More() {
		t.Fatal("more than one JSON value on stdout")
	}
	if got["apiVersion"] != "client.authentication.k8s.io/v1" || got["kind"] != "ExecCredential" {
		t.Fatalf("%v", got)
	}
	st := got["status"].(map[string]any)
	if st["token"] != "tok-123" || st["expirationTimestamp"] != "2026-12-20T15:42:00Z" || len(st) != 2 {
		t.Fatalf("%v", st)
	}
}

func TestCredentialOutsideSessionAndRefusal(t *testing.T) {
	var out, errb bytes.Buffer
	code := runCredential(&out, &errb, func(string) string { return "" }, nil)
	if code == 0 || out.Len() != 0 || !strings.Contains(errb.String(), "kubectl krateo-pam session") {
		t.Fatalf("%d %q %q", code, out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	code = runCredential(&out, &errb, func(string) string { return "/s" },
		func(string) (string, time.Time, error) {
			return "", time.Time{}, errors.New("the session has no valid token: grant_revoked")
		})
	if code == 0 || out.Len() != 0 || !strings.Contains(errb.String(), "grant_revoked") {
		t.Fatalf("%d %q %q", code, out.String(), errb.String())
	}
}

func TestListenLoopbackOnly(t *testing.T) {
	ln, err := listenLoopback(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ip := ln.Addr().(*net.TCPAddr).IP
	if !ip.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("bound %v", ip)
	}
}

func get(t *testing.T, url string) int {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestCallbackWrongStateThenRightThenSecond(t *testing.T) {
	ln, _ := listenLoopback(0)
	base := "http://" + ln.Addr().String() + "/callback"
	type res struct {
		code string
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := awaitCallback(context.Background(), ln, "good", time.Minute)
		ch <- res{c, err}
	}()
	if got := get(t, base+"?state=evil&code=x"); got != 400 {
		t.Fatalf("wrong state: %d", got)
	}
	select {
	case <-ch:
		t.Fatal("a wrong state ended the wait")
	case <-time.After(50 * time.Millisecond):
	}
	if got := get(t, base+"?state=good&code=abc"); got != 200 {
		t.Fatalf("right state: %d", got)
	}
	r := <-ch
	if r.err != nil || r.code != "abc" {
		t.Fatalf("%v", r)
	}
	// The listener is closed after the wait ends: a second callback is refused.
	if resp, err := http.Get(base + "?state=good&code=again"); err == nil {
		resp.Body.Close()
		t.Fatal("a second callback was served")
	}
}

func TestCallbackSecondRefused(t *testing.T) {
	// A second valid callback right after the first is never accepted: it gets
	// 400 or finds the listener closed, and the wait returns the first code.
	ln, _ := listenLoopback(0)
	base := "http://" + ln.Addr().String() + "/callback?state=s&code="
	ch := make(chan string, 1)
	go func() { c, _ := awaitCallback(context.Background(), ln, "s", time.Minute); ch <- c }()
	if got := get(t, base+"first"); got != 200 {
		t.Fatalf("first: %d", got)
	}
	if resp, err := http.Get(base + "second"); err == nil {
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Fatalf("second callback answered %d", resp.StatusCode)
		}
	}
	if c := <-ch; c != "first" {
		t.Fatal(c)
	}
}

func TestCallbackTimeoutAndProviderError(t *testing.T) {
	ln, _ := listenLoopback(0)
	if _, err := awaitCallback(context.Background(), ln, "s", 50*time.Millisecond); err == nil || !strings.Contains(err.Error(), "no sign-in callback") {
		t.Fatalf("%v", err)
	}
	ln2, _ := listenLoopback(0)
	ch := make(chan error, 1)
	go func() { _, err := awaitCallback(context.Background(), ln2, "s", time.Minute); ch <- err }()
	get(t, "http://"+ln2.Addr().String()+"/callback?state=s&error=access_denied")
	if err := <-ch; err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Fatalf("%v", err)
	}
}

func TestAuthorizationURL(t *testing.T) {
	c := &config{ClientID: "krateo-pam-cli", ACR: "gold", MaxAge: 240 * time.Second, Scope: "openid", CallbackPort: 8250}
	u, err := authorizationURL("https://kc.example/realms/r/protocol/openid-connect/auth", c, "st", pkceChallenge("v"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"client_id=krateo-pam-cli", "acr_values=gold", "max_age=240", "code_challenge_method=S256", "state=st",
		"redirect_uri=http%3A%2F%2F127.0.0.1%3A8250%2Fcallback", "response_type=code"} {
		if !strings.Contains(u, want) {
			t.Errorf("missing %s in %s", want, u)
		}
	}
	// RFC 7636 appendix B.
	if got := pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatal(got)
	}
}

func TestConfigURLRules(t *testing.T) {
	ok := []string{"https://authn.example", "http://127.0.0.1:8080", "http://localhost", "http://[::1]:1"}
	bad := []string{"", "http://authn.example", "ftp://x", "https://u:p@x", "https://x?q=1", "authn"}
	for _, u := range ok {
		if err := checkURL("--authn", u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range bad {
		if err := checkURL("--authn", u); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
}

func TestPlanRenewal(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(10 * time.Minute)
	// Renew 60s early, re-exchange while step-up (auth 4 min ago) is fresh enough: at = +9m, limit = auth+270s.
	at, act := planRenewal(now, exp, now.Add(-30*time.Second), 5*time.Minute)
	if !at.Equal(now.Add(9*time.Minute)) || act != newStepUp {
		t.Fatalf("%v %v", at, act)
	}
	// An authentication 9 minutes in the future is not realistic; use a fresh token: expires in 2m.
	at, act = planRenewal(now, now.Add(2*time.Minute), now, 5*time.Minute)
	if !at.Equal(now.Add(time.Minute)) || act != reExchange {
		t.Fatalf("%v %v", at, act)
	}
	// Just past the limit (auth + 270s) a new step-up is needed.
	at, act = planRenewal(now, now.Add(2*time.Minute), now.Add(-211*time.Second), 5*time.Minute)
	if act != newStepUp {
		t.Fatalf("%v %v", at, act)
	}
	_, act = planRenewal(now, now.Add(2*time.Minute), now.Add(-210*time.Second), 5*time.Minute)
	if act != reExchange {
		t.Fatal(act)
	}
	// Overdue: renew now. Unknown auth_time: always a new step-up.
	at, _ = planRenewal(now, now.Add(-time.Hour), now, 5*time.Minute)
	if !at.Equal(now) {
		t.Fatal(at)
	}
	if _, act = planRenewal(now, now.Add(2*time.Minute), time.Time{}, 5*time.Minute); act != newStepUp {
		t.Fatal(act)
	}
}

func TestAuthTimeOf(t *testing.T) {
	if got := authTimeOf(fakeJWT(1700000000)); got.Unix() != 1700000000 {
		t.Fatal(got)
	}
	for _, bad := range []string{"", "a.b", "a.!!.c", fakeJWT(0)} {
		if !authTimeOf(bad).IsZero() {
			t.Errorf("%q", bad)
		}
	}
}

func TestClientStepUpAndExchange(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/oidc/stepup", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Query().Get("name") != "cli" || r.Header.Get("X-Auth-Code") != "code1" || r.Header.Get("X-Code-Verifier") != "ver1" {
			http.Error(w, "bad", 400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"accessToken": "step-tok", "user": map[string]any{}, "groups": []string{"a"}})
	})
	mux.HandleFunc("/pam/exchange", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.Header.Get("Authorization") != "Bearer step-tok" || body["grant"] != "g1" {
			w.WriteHeader(400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "pam-tok", "issued_token_type": "x", "token_type": "Bearer", "expires_in": 600})
	})
	mux.HandleFunc("/pam/exchange-refused", func(w http.ResponseWriter, r *http.Request) {})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := newClient(srv.URL, nil)
	ctx := context.Background()
	tok, err := c.StepUp(ctx, "cli", "code1", "ver1")
	if err != nil || tok != "step-tok" {
		t.Fatal(tok, err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	p, err := c.Exchange(ctx, tok, "g1", now)
	if err != nil || p.AccessToken != "pam-tok" || !p.Expiry.Equal(now.Add(10*time.Minute)) {
		t.Fatal(p, err)
	}
}

func TestClientStatusRefusals(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","message":"refused","reason":"Forbidden","code":403,"details":{"causes":[{"reason":"grant_not_active","message":"the grant is Requested"}]}}`))
	}))
	defer srv.Close()
	_, err := newClient(srv.URL, nil).Exchange(context.Background(), "t", "g", time.Now())
	var ae *AuthnError
	if !errors.As(err, &ae) || ae.Reason != "grant_not_active" || ae.HTTP != 403 || !ae.GrantEnded() {
		t.Fatalf("%v", err)
	}
	if !strings.Contains(err.Error(), "wait for approval") || !strings.Contains(err.Error(), "grant_not_active") {
		t.Fatal(err)
	}
	if strings.Contains(err.Error(), "Bearer") {
		t.Fatal("token in error")
	}
	// A non-Status answer.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502) }))
	defer bad.Close()
	if _, err := newClient(bad.URL, nil).StepUp(context.Background(), "c", "x", "y"); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatal(err)
	}
	// stale is not a grant end.
	if (&AuthnError{Reason: "stepup_stale"}).GrantEnded() {
		t.Fatal("stale ends the grant")
	}
}

func TestDiscovery(t *testing.T) {
	var issuer string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/realms/r/.well-known/openid-configuration" {
			w.WriteHeader(404)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "authorization_endpoint": issuer + "/auth"})
	}))
	defer srv.Close()
	issuer = srv.URL + "/realms/r"
	ep, err := discoverAuthorizationEndpoint(context.Background(), srv.Client(), issuer)
	if err != nil || ep != issuer+"/auth" {
		t.Fatal(ep, err)
	}
	if _, err := discoverAuthorizationEndpoint(context.Background(), srv.Client(), srv.URL+"/realms/other"); err == nil {
		t.Fatal("wrong issuer accepted")
	}
}

func TestKubeconfigHasNoSecret(t *testing.T) {
	kc := kubeconfigFor("https://gw.example/pam/k8s", "/usr/bin/kubectl-krateo-pam", "g1", nil)
	for _, want := range []string{"client.authentication.k8s.io/v1", `["credential"]`, "interactiveMode: Never", `"https://gw.example/pam/k8s"`} {
		if !strings.Contains(kc, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, bad := range []string{"token:", "certificate-authority-data", "client-key", "password", "KRATEO_PAM_SOCKET"} {
		if strings.Contains(kc, bad) {
			t.Errorf("kubeconfig has %s", bad)
		}
	}
}

func TestSessionDirIs0700(t *testing.T) {
	dir, err := sessionDir()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	fi, _ := os.Stat(dir)
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("%v", fi.Mode())
	}
	ln, err := listenSocket(filepath.Join(dir, "socket"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	si, _ := os.Stat(filepath.Join(dir, "socket"))
	if si.Mode().Perm() != 0o600 {
		t.Fatalf("%v", si.Mode())
	}
}

func TestChildEnvHasNoToken(t *testing.T) {
	env := childEnv([]string{"A=1", "KUBECONFIG=/old", "KRATEO_PAM_SOCKET=/old", "KUBECACHEDIR=/old"}, "/d/kubeconfig", "/d/socket", "g")
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "/old") || !strings.Contains(joined, "KUBECONFIG=/d/kubeconfig") || !strings.Contains(joined, "KRATEO_PAM_SOCKET=/d/socket") ||
		!strings.Contains(joined, "KUBECACHEDIR=/d/cache") || strings.Count(joined, "KUBECACHEDIR=") != 1 {
		t.Fatal(joined)
	}
}

type fixedSource struct {
	tok string
	exp time.Time
	err error
}

func (f fixedSource) get(time.Time) (string, time.Time, error) { return f.tok, f.exp, f.err }

func startSocket(t *testing.T, src tokenSource, own uint32) string {
	t.Helper()
	dir, err := sessionDir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	p := filepath.Join(dir, "socket")
	ln, err := listenSocket(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go (&socketServer{ln: ln, src: src, ownUID: own, peerUID: peerUID, now: time.Now}).serve()
	return p
}

func TestSocketSameUIDServedDifferentUIDRefused(t *testing.T) {
	exp := time.Now().Add(time.Minute).Truncate(time.Second)
	p := startSocket(t, fixedSource{tok: "tok", exp: exp}, uint32(os.Getuid()))
	tok, got, err := fetchToken(p)
	if err != nil || tok != "tok" || !got.Equal(exp) {
		t.Fatal(tok, got, err)
	}
	// The server believes its own uid is another one: this peer is a stranger.
	p2 := startSocket(t, fixedSource{tok: "tok", exp: exp}, uint32(os.Getuid())+1)
	if tok, _, err := fetchToken(p2); err == nil || tok != "" {
		t.Fatalf("different uid served: %q %v", tok, err)
	}
	if err := checkPeer(1, 2); err == nil {
		t.Fatal("checkPeer accepted a different uid")
	}
	if err := checkPeer(7, 7); err != nil {
		t.Fatal(err)
	}
}

func TestSocketCarriesRefusal(t *testing.T) {
	p := startSocket(t, fixedSource{err: errors.New("the session has no valid token: grant_revoked")}, uint32(os.Getuid()))
	if _, _, err := fetchToken(p); err == nil || !strings.Contains(err.Error(), "grant_revoked") {
		t.Fatal(err)
	}
	if _, _, err := fetchToken(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Fatal("no error for a missing socket")
	}
}

func TestHolder(t *testing.T) {
	var h holder
	now := time.Now()
	if _, _, err := h.get(now); err == nil {
		t.Fatal("empty holder served")
	}
	h.set("a", now.Add(time.Minute))
	if tok, _, err := h.get(now); err != nil || tok != "a" {
		t.Fatal(tok, err)
	}
	h.fail("grant_revoked")
	if _, _, err := h.get(now.Add(2 * time.Minute)); err == nil || !strings.Contains(err.Error(), "grant_revoked") {
		t.Fatal(err)
	}
	h.wipe()
	if _, _, err := h.get(now); err == nil {
		t.Fatal("wiped holder served")
	}
}

func TestSessionStepUpEndToEnd(t *testing.T) {
	// Fake IdP discovery + authn; the browser command is a script that calls the callback.
	var issuer string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "authorization_endpoint": issuer + "/auth"})
	}))
	defer idp.Close()
	issuer = idp.URL
	authn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oidc/stepup":
			if r.Header.Get("X-Auth-Code") != "the-code" || r.Header.Get("X-Code-Verifier") == "" {
				w.WriteHeader(400)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"accessToken": fakeJWT(time.Now().Unix())})
		case "/pam/exchange":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "pam", "expires_in": 600})
		}
	}))
	defer authn.Close()

	script := filepath.Join(t.TempDir(), "browser.sh")
	// The "browser" reads state and redirect_uri from the URL and calls back.
	body := `#!/bin/sh
url="$1"
state=$(printf '%s' "$url" | sed -n 's/.*[?&]state=\([^&]*\).*/\1/p')
port=$(printf '%s' "$url" | sed -n 's/.*127.0.0.1%3A\([0-9]*\)%2F.*/\1/p')
curl -s "http://127.0.0.1:$port/callback?state=$state&code=the-code" >/dev/null &
`
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	probe, _ := listenLoopback(0)
	port := probe.Addr().(*net.TCPAddr).Port
	probe.Close()
	cfg := &config{Grant: "g", Authn: authn.URL, Issuer: issuer, Server: "https://gw.example/pam/k8s", ClientID: "c", OIDCConfig: "cli",
		ACR: "gold", MaxAge: 240 * time.Second, Scope: "openid", CallbackPort: port, BrowserCommand: script}
	var logs bytes.Buffer
	s := &session{cfg: cfg, client: newClient(authn.URL, nil), timeout: 10 * time.Second, now: time.Now,
		stderr: func(f string, a ...any) { logs.WriteString(strings.TrimSpace(f)) }}
	r, err := s.stepUp(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	s.setStep(r)
	if err := s.exchange(context.Background()); err != nil {
		t.Fatal(err)
	}
	tok, _, err := s.hold.get(time.Now())
	if err != nil || tok != "pam" {
		t.Fatal(tok, err)
	}
	if strings.Contains(logs.String(), "pam") && strings.Contains(logs.String(), fakeJWT(0)) {
		t.Fatal("token in log")
	}
	if time.Since(s.authTime) > time.Minute {
		t.Fatal("auth_time not read")
	}
}

func TestCustomCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "pam", "expires_in": 60})
	}))
	defer srv.Close()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	// Without the CA the server is not trusted.
	if _, err := newClient(srv.URL, nil).Exchange(context.Background(), "t", "g", time.Now()); err == nil {
		t.Fatal("an unknown CA was trusted")
	}
	pool, _, err := poolWith(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newClient(srv.URL, pool).Exchange(context.Background(), "t", "g", time.Now()); err != nil {
		t.Fatal(err)
	}
	// The file path: loaded by validate, carried into the kubeconfig as data.
	f := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(f, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	c := &config{CAFile: f}
	if err := c.loadCA(); err != nil || c.CAPool == nil {
		t.Fatal(err)
	}
	kc := kubeconfigFor("https://gw.example/pam/k8s", "/x", "g", c.CAPEM)
	if !strings.Contains(kc, "certificate-authority-data: "+base64.StdEncoding.EncodeToString(caPEM)) {
		t.Fatal(kc)
	}
}

func TestCustomCARefusesNonPEM(t *testing.T) {
	f := filepath.Join(t.TempDir(), "ca.pem")
	_ = os.WriteFile(f, []byte("not a certificate"), 0o600)
	c := &config{CAFile: f}
	if err := c.loadCA(); err == nil {
		t.Fatal("non-PEM accepted")
	}
	c = &config{CAFile: filepath.Join(t.TempDir(), "missing")}
	if err := c.loadCA(); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestStepUpMaxAgeValidation(t *testing.T) {
	base := func() *config {
		return &config{Grant: "g", OIDCConfig: "o", Authn: "https://a", Issuer: "https://i", Server: "https://s",
			CallbackPort: 8250, MaxAge: 240 * time.Second, StepUpMaxAge: 5 * time.Minute}
	}
	if err := base().validate(); err != nil {
		t.Fatal(err)
	}
	c := base()
	c.StepUpMaxAge = 30 * time.Second
	if c.validate() == nil {
		t.Fatal("30s accepted")
	}
	c = base()
	c.StepUpMaxAge, c.MaxAge = 2*time.Minute, 240*time.Second
	if c.validate() == nil {
		t.Fatal("max-age above the limit accepted")
	}
	c.MaxAge = 90 * time.Second
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
}

func TestPlanRenewalUsesGivenLimit(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(2 * time.Minute) // renewal at now+1m
	// Authenticated now: with a 2m limit the budget is 90s, so re-exchange at +1m; with 80s it is 50s, so a new step-up.
	if _, a := planRenewal(now, exp, now, 2*time.Minute); a != reExchange {
		t.Fatal(a)
	}
	if _, a := planRenewal(now, exp, now, 80*time.Second); a != newStepUp {
		t.Fatal(a)
	}
}

func TestCustomCADropsPrivateKey(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("secret-key-bytes")})
	f := filepath.Join(t.TempDir(), "combined.pem")
	if err := os.WriteFile(f, append(append([]byte("junk\n"), key...), certPEM...), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &config{CAFile: f}
	if err := c.loadCA(); err != nil {
		t.Fatal(err)
	}
	kc := kubeconfigFor("https://gw.example/pam/k8s", "/x", "g", c.CAPEM)
	if strings.Contains(kc, "PRIVATE KEY") || strings.Contains(string(c.CAPEM), "PRIVATE KEY") {
		t.Fatal("private key reached the kubeconfig")
	}
	if !strings.Contains(kc, "certificate-authority-data: "+base64.StdEncoding.EncodeToString(certPEM)) {
		t.Fatal("certificate missing")
	}
	data := strings.SplitAfter(kc, "certificate-authority-data: ")[1]
	raw, _ := base64.StdEncoding.DecodeString(strings.SplitN(data, "\n", 2)[0])
	if strings.Contains(string(raw), "PRIVATE") || strings.Contains(string(raw), "secret-key-bytes") {
		t.Fatal("key in the decoded data")
	}
}
