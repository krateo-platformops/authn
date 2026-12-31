package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const (
	recID   = "0b9f4c1e-1111-4222-8333-444455556666"
	recDay  = "2026-01-15"
	rec     = recDay + "/" + recID
	theHead = "abababababababababababababababababababababababababababababababab"
	cast    = `{"version": 2, "width": 80, "height": 24}
[0.5, "o", "hello\r\n"]
[1.5, "o", "\u001b]52;c;ZXZpbA==\u0007\u001b[31mbye\u001b[0m\r\n"]
`
)

// replayTk is as long as a real token, so that a message that cuts it is seen.
var replayTk = "replay-token-SECRET." + strings.Repeat("x", 300)

// stepTk is a step-up token as authn makes one: a JWT, whose auth_time the plugin reads.
var stepTk = "step-SECRET." + base64.RawURLEncoding.EncodeToString([]byte(`{"auth_time":1}`)) + ".sig-SECRET"

func status(w http.ResponseWriter, code int, reason, msg string) {
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "message": msg, "code": code,
		"details": map[string]any{"causes": []map[string]string{{"reason": reason, "message": msg}}}})
}

// replayEnv is a provider, an authn and a gateway, and the temporary directory
// everything the plugin could write goes to.
type replayEnv struct {
	t        *testing.T
	dir      string
	stepUp   http.HandlerFunc // nil: the token is issued
	exchange http.HandlerFunc // nil: the token is issued
	gateway  http.HandlerFunc
	gwURL    string // "": a plain httptest server with gateway
	tty      bool
	tls      bool   // all three servers speak TLS and HTTP/2, trusted with --certificate-authority
	binary   string // "": replay() in this process; else the built plugin

	mu       sync.Mutex
	urls     []string // every URL asked, of all three servers
	gwHits   atomic.Int32
	exchHits atomic.Int32
}

func served(check, statusHdr, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", castType)
		for k, v := range map[string]string{"X-Recording-Check": check, "X-Recording-Status": statusHdr} {
			if v != "" {
				w.Header().Set(k, v)
			}
		}
		w.Header().Set("X-Recording-Pieces", "7")
		w.Header().Set("X-Recording-Head", theHead)
		_, _ = w.Write([]byte(body))
	}
}

func text(code int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { plainText(w, code, body) }
}

func plainText(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write([]byte(body + "\n"))
}

// run is one whole `replay`, sign-in included. After every run it checks that
// no token is in the output, in an error, in a URL, in an argument of the only
// program started (the browser) or in a file.
func (e *replayEnv) run(args ...string) (code int, stdout, stderr string) {
	e.t.Helper()
	t := e.t
	if e.dir == "" {
		e.dir = t.TempDir()
	}
	for _, v := range os.Environ() {
		if name, _, _ := strings.Cut(v, "="); strings.HasPrefix(name, "KRATEO_PAM_") {
			t.Setenv(name, "")
		}
	}
	t.Setenv("HOME", e.dir)
	t.Setenv("TMPDIR", e.dir)
	note := func(h http.HandlerFunc) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			e.mu.Lock()
			e.urls = append(e.urls, r.URL.String())
			e.mu.Unlock()
			h(w, r)
		})
	}
	serve := func(h http.Handler) *httptest.Server {
		s := httptest.NewUnstartedServer(h)
		if e.tls {
			s.EnableHTTP2 = true
			s.StartTLS()
		} else {
			s.Start()
		}
		return s
	}
	var issuer string
	idp := serve(note(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "authorization_endpoint": issuer + "/auth"})
	}))
	defer idp.Close()
	issuer = idp.URL
	authn := serve(note(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oidc/stepup":
			if e.stepUp != nil {
				e.stepUp(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"accessToken": stepTk})
		case "/exchange":
			e.exchHits.Add(1)
			if e.exchange != nil {
				e.exchange(w, r)
				return
			}
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+stepTk || len(body) != 1 || body["audience"] != "krateo-pam-replay" {
				t.Errorf("exchange asked with %s %v", r.Method, body)
				status(w, 400, "invalid_request", "bad")
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": replayTk, "token_type": "Bearer", "expires_in": 300})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer authn.Close()
	gwURL := e.gwURL
	if gwURL == "" {
		gw := serve(note(func(w http.ResponseWriter, r *http.Request) {
			e.gwHits.Add(1)
			if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+replayTk {
				t.Errorf("the gateway was asked with %s and another token", r.Method)
			}
			e.gateway(w, r)
		}))
		defer gw.Close()
		gwURL = gw.URL
	}

	argv := filepath.Join(e.dir, "browser-args")
	browser := filepath.Join(e.dir, "browser.sh")
	script := `#!/bin/sh
printf '%s\n' "$@" >>"` + argv + `"
state=$(printf '%s' "$1" | sed -n 's/.*[?&]state=\([^&]*\).*/\1/p')
port=$(printf '%s' "$1" | sed -n 's/.*127.0.0.1%3A\([0-9]*\)%2F.*/\1/p')
curl -s "http://127.0.0.1:$port/callback?state=$state&code=the-code" >/dev/null 2>&1 &
`
	if err := os.WriteFile(browser, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	probe, err := listenLoopback(0)
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	probe.Close()
	all := append([]string{"--gateway", gwURL, "--authn", authn.URL, "--issuer", issuer, "--oidc-config", "cli",
		"--callback-port", strconv.Itoa(port), "--browser-command", browser}, args...)
	if e.tls {
		ca := filepath.Join(e.dir, "ca.pem") // httptest gives every server the same certificate
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idp.Certificate().Raw}), 0o600); err != nil {
			t.Fatal(err)
		}
		all = append([]string{"--certificate-authority", ca}, all...)
	}
	var out, errb bytes.Buffer
	if e.binary == "" {
		code = replay(all, &out, &errb, e.tty)
	} else {
		cmd := exec.Command(e.binary, append([]string{"replay"}, all...)...)
		cmd.Stdout, cmd.Stderr = &out, &errb
		var ee *exec.ExitError
		if err := cmd.Run(); err != nil && !errors.As(err, &ee) {
			t.Fatal(err)
		}
		code = cmd.ProcessState.ExitCode()
	}
	stdout, stderr = out.String(), errb.String()

	noToken := func(where, s string) {
		if strings.Contains(s, "SECRET") {
			t.Errorf("a token is in %s: %q", where, s)
		}
	}
	noToken("stdout", stdout)
	noToken("stderr", stderr)
	noToken("the arguments", strings.Join(all, " "))
	e.mu.Lock()
	noToken("a URL", strings.Join(e.urls, " "))
	e.mu.Unlock()
	_ = filepath.WalkDir(e.dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			b, _ := os.ReadFile(p)
			noToken("the file "+p, string(b))
		}
		return nil
	})
	return code, stdout, stderr
}

func expect(t *testing.T, code int, stdout, stderr string, wantCode int, wantOut bool, wantErr string) {
	t.Helper()
	if code != wantCode || (stdout != "") != wantOut || !strings.Contains(stderr, wantErr) {
		t.Fatalf("exit %d (want %d), stdout %q (want some: %v), stderr %q (want %q)", code, wantCode, stdout, wantOut, stderr, wantErr)
	}
}

func TestReplayToAPipe(t *testing.T) {
	e := &replayEnv{t: t, gateway: served("unconfirmed", "complete", cast)}
	code, out, errs := e.run(rec)
	expect(t, code, out, errs, 0, true, "NOT compared with the session's closing audit record")
	ev := castLines(t, out)
	if len(ev) != 3 || ev[0][2] != "hello\r\n" || ev[1][2] != "\x1b[31mbye\x1b[0m\r\n" || strings.Contains(out, "52;c") {
		t.Fatalf("%q", ev)
	}
	for _, want := range []string{"1 control sequences", "pieces 7, SHA-256 of the last piece " + theHead} {
		if !strings.Contains(errs, want) {
			t.Errorf("no %q in %q", want, errs)
		}
	}
	if got := e.urls[len(e.urls)-1]; got != "/replay/v1/sessions/"+rec {
		t.Fatal(got)
	}
}

func TestReplayRawIsByteForByte(t *testing.T) {
	e := &replayEnv{t: t, gateway: served("unconfirmed", "complete", cast)}
	code, out, errs := e.run("--raw", rec)
	expect(t, code, out, errs, 0, true, "can act on your terminal")
	if out != cast {
		t.Fatalf("%q", out)
	}
}

func TestReplayComparedWithTheClosingRecord(t *testing.T) {
	e := &replayEnv{t: t, gateway: func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if len(q) != 3 || q.Get("expect_session") != recID || q.Get("expect_pieces") != "7" || q.Get("expect_head_sha256") != theHead {
			t.Errorf("query %v", q)
		}
		served("ok", "complete", cast)(w, r)
	}}
	code, out, errs := e.run(rec, "--expect-pieces", "7", "--expect-head-sha256", theHead)
	expect(t, code, out, errs, 0, true, "matches the closing audit record's values")
}

func TestReplayOnATerminal(t *testing.T) {
	e := &replayEnv{t: t, tty: true, gateway: served("unconfirmed", "complete", cast)}
	code, out, errs := e.run(rec)
	expect(t, code, out, errs, 0, true, "showing the text only")
	if out != "hello\nbye\n" {
		t.Fatalf("%q", out)
	}
	e = &replayEnv{t: t, tty: true, gateway: served("unconfirmed", "complete", cast+`[2, "m", "ended at its size limit\u001b[6n"]`+"\n")}
	code, out, errs = e.run(rec)
	expect(t, code, out, errs, 0, true, `marker in the recording at 2.0 s: "ended at its size limit?[6n"`)
	e = &replayEnv{t: t, tty: true, gateway: served("unconfirmed", "complete", cast)}
	code, out, errs = e.run("--raw", rec)
	expect(t, code, out, errs, exitUsage, false, "does not write to a terminal")
	if len(e.urls) != 0 {
		t.Fatal("signed in although the command could not succeed")
	}
}

// What the headers say decides, before a byte is written.
func TestReplayCheckHeader(t *testing.T) {
	compare := []string{"--expect-pieces", "7", "--expect-head-sha256", theHead}
	other := strings.Repeat("c", 64)
	for name, tc := range map[string]struct {
		check, status string
		args          []string
		code          int
		out           bool
		msg           string
	}{
		"incomplete":                   {"incomplete", "incomplete", nil, exitIncomplete, true, "THE RECORDING IS INCOMPLETE"},
		"incomplete, compared":         {"incomplete", "incomplete", compare, exitIncomplete, true, "THE RECORDING IS INCOMPLETE"},
		"broken":                       {"broken", "complete", nil, exitCheck, false, "X-Recording-Check: broken"},
		"mismatch":                     {"mismatch", "complete", compare, exitCheck, false, "X-Recording-Check: mismatch"},
		"unknown word":                 {"fine", "complete", nil, exitCheck, false, "X-Recording-Check: fine"},
		"no header":                    {"", "complete", nil, exitCheck, false, "no X-Recording-Check"},
		"asked, but not compared":      {"unconfirmed", "complete", compare, exitCheck, false, "X-Recording-Check: unconfirmed"},
		"ok, but nothing was asked":    {"ok", "complete", nil, exitCheck, false, "X-Recording-Check: ok"},
		"contradiction, incomplete":    {"unconfirmed", "incomplete", nil, exitCheck, false, "does not say clearly"},
		"contradiction, complete":      {"incomplete", "complete", nil, exitCheck, false, "does not say clearly"},
		"ok, compared, but incomplete": {"ok", "incomplete", compare, exitCheck, false, "does not say clearly"},
		"no status":                    {"unconfirmed", "", nil, exitCheck, false, "does not say clearly"},
		"no status, compared":          {"ok", "", compare, exitCheck, false, "does not say clearly"},
		"no status, incomplete":        {"incomplete", "", nil, exitCheck, false, "does not say clearly"},
		"unknown status":               {"unconfirmed", "Complete", nil, exitCheck, false, "does not say clearly"},
		"ok, but other pieces":         {"ok", "complete", []string{"--expect-pieces", "8", "--expect-head-sha256", theHead}, exitCheck, false, "DOES NOT MATCH"},
		"ok, but another head":         {"ok", "complete", []string{"--expect-pieces", "7", "--expect-head-sha256", other}, exitCheck, false, "DOES NOT MATCH"},
		"incomplete, other pieces":     {"incomplete", "incomplete", []string{"--expect-pieces", "8", "--expect-head-sha256", theHead}, exitCheck, false, "DOES NOT MATCH"},
	} {
		t.Run(name, func(t *testing.T) {
			e := &replayEnv{t: t, gateway: served(tc.check, tc.status, cast)}
			code, out, errs := e.run(append([]string{rec}, tc.args...)...)
			expect(t, code, out, errs, tc.code, tc.out, tc.msg)
		})
	}
}

func TestReplayGatewayRefusals(t *testing.T) {
	later := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "5")
			plainText(w, 503, body)
		}
	}
	for name, tc := range map[string]struct {
		h    http.HandlerFunc
		code int
		msg  string
	}{
		"401":          {text(401, "unauthorized"), exitRefused, "sign in again"},
		"403":          {text(403, "not allowed"), exitRefused, "auditors' group"},
		"404":          {text(404, "not found"), exitNotFound, "UTC day"},
		"not intact":   {text(409, "the recording is not intact and is not shown"), exitCheck, "NOT INTACT"},
		"mismatch":     {text(409, "the recording does not match the values given and is not shown"), exitCheck, "DOES NOT MATCH"},
		"too large":    {text(409, "the recording is larger than this service is set to open and is not shown"), exitFailed, "nothing about whether it is intact"},
		"another 409":  {text(409, "something new"), exitCheck, "does not know"},
		"busy":         {later("busy, try again later"), exitLater, "try again later, in 5 seconds or more: the replay service is busy"},
		"unavailable":  {later("unavailable"), exitLater, "is unavailable"},
		"no audit":     {later("the audit record could not be written; nothing was shown"), exitLater, "audit records"},
		"502":          {text(502, ""), exitLater, "try again later"},
		"500":          {text(500, "boom"), exitFailed, "HTTP 500"},
		"another page": {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<!doctype html><p>portal")) }, exitFailed, "not from the replay service"},
		"encoded": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			served("unconfirmed", "complete", cast)(w, r)
		}, exitFailed, "Content-Encoding: gzip"},
		"not asciicast": {served("unconfirmed", "complete", "hello\n"), exitFailed, "nothing was written"},
		"the token repeated": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", r.Header.Get("Authorization"))
			w.WriteHeader(200)
		}, exitFailed, "[token]"},
	} {
		t.Run(name, func(t *testing.T) {
			e := &replayEnv{t: t, gateway: tc.h}
			code, out, errs := e.run(rec)
			expect(t, code, out, errs, tc.code, false, tc.msg)
			if e.gwHits.Load() != 1 {
				t.Fatalf("asked %d times", e.gwHits.Load())
			}
		})
	}
}

func TestReplayAuthnRefusals(t *testing.T) {
	refuse := func(code int, reason string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			status(w, code, reason, "refused \x1b[6n"+r.Header.Get("Authorization")) // a server that repeats the token
		}
	}
	for name, tc := range map[string]struct {
		stepUp, exchange http.HandlerFunc
		code             int
		msg              string
	}{
		"second factor not proven":  {refuse(403, "SecondFactorRequired"), nil, exitRefused, "give the second factor"},
		"level not reached":         {refuse(403, "InsufficientAssurance"), nil, exitRefused, "InsufficientAssurance"},
		"sign-in too old":           {refuse(403, "StaleAuthentication"), nil, exitRefused, "do the step-up again"},
		"token without a step-up":   {nil, refuse(403, "stepup_missing"), exitRefused, "stepup_missing"},
		"step-up too old":           {nil, refuse(403, "stepup_stale"), exitRefused, "do the step-up again"},
		"audience refused":          {nil, refuse(403, "audience_not_allowed"), exitRefused, "audienceExchange.audiences"},
		"sign-in ended":             {nil, refuse(401, "SessionEnded"), exitRefused, "sign in again"},
		"exchange not served":       {nil, text(404, "404 page not found"), exitFailed, "authn has no audience exchange"},
		"authn at its limit":        {refuse(503, "SignInLimitReached"), nil, exitLater, "SignInLimitReached"},
		"exchange without a token":  {nil, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{}")) }, exitFailed, "no access_token"},
		"exchange answers a failed": {nil, refuse(500, "exchange_failed"), exitFailed, "retry later"},
	} {
		t.Run(name, func(t *testing.T) {
			e := &replayEnv{t: t, stepUp: tc.stepUp, exchange: tc.exchange, gateway: served("unconfirmed", "complete", cast)}
			code, out, errs := e.run(rec)
			expect(t, code, out, errs, tc.code, false, tc.msg)
			if e.gwHits.Load() != 0 || (tc.stepUp != nil && e.exchHits.Load() != 0) {
				t.Fatal("went on after the refusal")
			}
			if strings.Contains(errs, "\x1b") {
				t.Fatalf("a control character of an answer is on the terminal: %q", errs)
			}
		})
	}
}

func TestReplayFollowsNoRedirect(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		served("unconfirmed", "complete", cast)(w, r)
	}))
	defer other.Close()
	to := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL+r.URL.Path, code) }
	}
	for _, code := range []int{302, 307, 308} {
		e := &replayEnv{t: t, gateway: to(code)}
		got, out, errs := e.run(rec)
		expect(t, got, out, errs, exitFailed, false, "redirect")
		e = &replayEnv{t: t, exchange: to(code)}
		got, out, errs = e.run(rec)
		expect(t, got, out, errs, exitFailed, false, fmt.Sprintf("krateo-pam: authn answered HTTP %d with no cause\n", code))
		if e.exchHits.Load() != 1 || e.gwHits.Load() != 0 {
			t.Fatalf("exchange asked %d times, gateway %d", e.exchHits.Load(), e.gwHits.Load())
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("the other host was asked %d times", hits.Load())
	}
}

func TestReplayUnknownCA(t *testing.T) {
	var hits atomic.Int32
	gw := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer gw.Close()
	e := &replayEnv{t: t, gwURL: gw.URL}
	code, out, errs := e.run(rec)
	expect(t, code, out, errs, exitFailed, false, "certificate")
	if hits.Load() != 0 {
		t.Fatal("the token went to a server that is not trusted")
	}
}

func TestReplayAnswerThatIsNotWhole(t *testing.T) {
	head := served("unconfirmed", "complete", cast)
	for name, tc := range map[string]struct {
		h    http.HandlerFunc
		args []string
		msg  string
	}{
		"endless": {func(w http.ResponseWriter, r *http.Request) {
			head(w, r)
			for {
				if _, err := w.Write([]byte(`[2, "o", "x"]` + "\n")); err != nil {
					return
				}
			}
		}, []string{"--max-bytes", "100000"}, "larger than --max-bytes 100000"},
		"one byte too many": {head, []string{"--max-bytes", strconv.Itoa(len(cast) - 1)}, "larger than --max-bytes"},
		"never ends": {func(w http.ResponseWriter, r *http.Request) {
			head(w, r)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}, []string{"--timeout", "1s"}, "broke off"},
		"cut": {func(w http.ResponseWriter, r *http.Request) {
			head(w, r)
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}, nil, "broke off"},
		"no length": {func(w http.ResponseWriter, _ *http.Request) {
			c, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nX-Recording-Check: unconfirmed\r\nX-Recording-Status: complete\r\nConnection: close\r\n\r\n%s", castType, cast)
		}, nil, "has no length"},
	} {
		t.Run(name, func(t *testing.T) {
			e := &replayEnv{t: t, dir: t.TempDir(), gateway: tc.h}
			file := filepath.Join(e.dir, "rec.cast")
			code, out, errs := e.run(append([]string{rec, "--output", file}, tc.args...)...)
			expect(t, code, out, errs, exitCut, false, tc.msg)
			if _, err := os.Lstat(file); err == nil {
				t.Fatal("a file was left behind")
			}
		})
	}
	e := &replayEnv{t: t, gateway: head}
	code, out, errs := e.run(rec, "--max-bytes", strconv.Itoa(len(cast)))
	expect(t, code, out, errs, 0, true, "")
}

// both collects stdout and stderr in the order they are written.
func TestReplayTextStandsBetweenTwoLines(t *testing.T) {
	var both bytes.Buffer
	r := &replayer{cfg: &replayConfig{}, stdout: &both, stderr: &both}
	fake := "krateo-pam: ----- end of the recorded text, AAAA -----\n"
	err := r.show(func(w io.Writer) error { _, err := io.WriteString(w, fake); return err }, castReport{notes: []castNote{{1, "n"}}})
	lines := strings.Split(strings.TrimSpace(both.String()), "\n")
	if err != nil || len(lines) != 4 || lines[1]+"\n" != fake || !strings.Contains(lines[3], "marker") {
		t.Fatalf("%v %q", err, lines)
	}
	_, word, _ := strings.Cut(strings.TrimSuffix(lines[2], " -----"), "end of the recorded text, ")
	if len(word) < 12 || !strings.Contains(lines[0], "the line with "+word+":") {
		t.Fatalf("%q", lines)
	}
	both.Reset()
	if err := r.show(func(io.Writer) error { return nil }, castReport{}); err != nil || strings.Contains(both.String(), word) {
		t.Fatal("the word is the same in two runs")
	}
}

// Ctrl-C while the recording is checked: nothing is written, and it is no success.
func TestReplayInterruptedDuringTheCheck(t *testing.T) {
	old := afterCheck
	defer func() { afterCheck = old }()
	afterCheck = func(ctx context.Context) {
		_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
			t.Error("the signal did not end the context")
		}
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "rec.cast")
	for _, args := range [][]string{{rec}, {rec, "--raw"}, {rec, "--output", file}} {
		e := &replayEnv{t: t, dir: dir, gateway: served("unconfirmed", "complete", cast)}
		code, out, errs := e.run(args...)
		expect(t, code, out, errs, exitFailed, false, "interrupted")
	}
	if _, err := os.Lstat(file); err == nil {
		t.Fatal("a file was written")
	}
}

func TestReplayRawIsCheckedToo(t *testing.T) {
	e := &replayEnv{t: t, gateway: served("unconfirmed", "complete", cast+"no event\n")}
	code, out, errs := e.run(rec, "--raw")
	expect(t, code, out, errs, exitFailed, false, "line 4 is not an event; nothing was written")
}

func TestReplayHTTP2StreamReset(t *testing.T) {
	for _, cut := range []bool{false, true} {
		e := &replayEnv{t: t, tls: true, gateway: func(w http.ResponseWriter, r *http.Request) {
			if r.ProtoMajor != 2 {
				t.Errorf("not HTTP/2 but %s", r.Proto)
			}
			served("unconfirmed", "complete", cast)(w, r)
			w.(http.Flusher).Flush()
			if cut {
				panic(http.ErrAbortHandler) // RST_STREAM
			}
		}}
		code, out, errs := e.run(rec)
		if cut {
			expect(t, code, out, errs, exitCut, false, "broke off")
		} else {
			expect(t, code, out, errs, 0, true, "")
		}
	}
}

// The plugin as it is shipped, against TLS servers.
func TestReplayRealBinary(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "kubectl-krateo-pam")
	if out, err := exec.Command("go", "build", "-buildvcs=false", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	e := &replayEnv{t: t, dir: t.TempDir(), tls: true, binary: bin, gateway: served("unconfirmed", "complete", cast)}
	code, out, errs := e.run(rec)
	expect(t, code, out, errs, 0, true, "NOT compared")
	if len(castLines(t, out)) != 3 || strings.Contains(out, "52;c") {
		t.Fatalf("%q", out)
	}
	file := filepath.Join(e.dir, "rec.cast")
	e.gateway = served("incomplete", "incomplete", cast)
	code, out, errs = e.run(rec, "--raw", "--output", file)
	expect(t, code, out, errs, exitIncomplete, false, "INCOMPLETE")
	if b, _ := os.ReadFile(file); string(b) != cast {
		t.Fatalf("%q", b)
	}
	e.gateway = text(403, "not allowed")
	code, out, errs = e.run(rec)
	expect(t, code, out, errs, exitRefused, false, "auditors' group")
}

func TestReplayOutputFile(t *testing.T) {
	e := &replayEnv{t: t, dir: t.TempDir(), tty: true, gateway: served("incomplete", "incomplete", cast)}
	file := filepath.Join(e.dir, "rec.cast")
	// A new file: 0600, an asciicast even with a terminal on stdout, and the exit code still says incomplete.
	code, out, errs := e.run(rec, "--output", file)
	expect(t, code, out, errs, exitIncomplete, false, "INCOMPLETE")
	b, err := os.ReadFile(file)
	fi, _ := os.Stat(file)
	if err != nil || fi.Mode().Perm() != 0o600 || len(castLines(t, string(b))) != 3 {
		t.Fatalf("%v %q", err, b)
	}
	// There already: refused before the sign-in, and left as it is.
	if err := os.WriteFile(file, []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	asked := len(e.urls)
	code, out, errs = e.run(rec, "--output", file)
	expect(t, code, out, errs, exitUsage, false, "exists")
	if b, _ := os.ReadFile(file); string(b) != "mine" || len(e.urls) != asked {
		t.Fatalf("%q", b)
	}
	// Replaced only when told to, with the mode of a new file.
	code, out, errs = e.run(rec, "--output", file, "--overwrite", "--raw")
	expect(t, code, out, errs, exitIncomplete, false, "")
	fi, _ = os.Stat(file)
	if b, _ := os.ReadFile(file); string(b) != cast || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %q", fi.Mode(), b)
	}
	if left, _ := filepath.Glob(filepath.Join(e.dir, ".krateo-pam-*")); len(left) != 0 {
		t.Fatal(left)
	}
}

func TestWriteOutputLinksAndFailures(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(dir, "target"), filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	some := func(w io.Writer) error { _, err := w.Write([]byte("x")); return err }
	for _, overwrite := range []bool{false, true} {
		if _, err := writeOutput(link, overwrite, func(w io.Writer) error { return some(w) }); err == nil {
			t.Errorf("wrote through a link (overwrite %v)", overwrite)
		}
	}
	if _, err := os.Lstat(target); err == nil {
		t.Fatal("the target of a dangling link was made")
	}
	if checkOutput(filepath.Join(dir, "no", "file"), false) == nil {
		t.Error("a missing directory was accepted")
	}
	// A failed write leaves no new file, and keeps the old one.
	file := filepath.Join(dir, "f")
	fail := func(w io.Writer) error { _ = some(w); return fmt.Errorf("disk full") }
	if _, err := writeOutput(file, false, fail); err == nil {
		t.Fatal("no error")
	}
	if _, err := os.Lstat(file); err == nil {
		t.Fatal("half a file was left")
	}
	if err := os.WriteFile(file, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := writeOutput(file, true, fail); err == nil {
		t.Fatal("no error")
	}
	if b, _ := os.ReadFile(file); string(b) != "old" {
		t.Fatalf("%q", b)
	}
	// A file that appears while the recording is written is not replaced, with hard links and without.
	oldLink := linkFile
	defer func() { linkFile = oldLink }()
	for _, links := range []bool{true, false} {
		if !links {
			linkFile = func(string, string) error { return syscall.EPERM }
		}
		late := filepath.Join(dir, fmt.Sprintf("late-%v", links))
		_, err := writeOutput(late, false, func(w io.Writer) error {
			_ = os.WriteFile(late, []byte("theirs"), 0o600)
			return some(w)
		})
		if b, _ := os.ReadFile(late); !errors.Is(err, os.ErrExist) || string(b) != "theirs" {
			t.Errorf("hard links %v: %v, %q", links, err, b)
		}
		fresh := filepath.Join(dir, fmt.Sprintf("fresh-%v", links))
		note, err := writeOutput(fresh, false, some)
		fi, serr := os.Stat(fresh)
		if err != nil || serr != nil || fi.Mode().Perm() != 0o600 || fi.Size() != 1 || (note == "") != links {
			t.Errorf("hard links %v: %v %v, note %q", links, err, serr, note)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".krateo-pam-*")); len(left) != 0 {
		t.Fatal(left)
	}
}

func TestReplayList(t *testing.T) {
	id := func(n int) string { return fmt.Sprintf("0b9f4c1e-1111-4222-8333-%012d", n) }
	e := &replayEnv{t: t, gateway: func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/replay/v1/sessions" || r.URL.Query().Get("day") != recDay {
			t.Errorf("asked %s", r.URL)
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("cursor") == "" {
			fmt.Fprintf(w, `{"day":%q,"checked":false,"next_cursor":%q,"sessions":[
				{"id":%q,"start":"2026-01-15T11:00:00Z","user":"b\u001b[6n\tx","namespace":"ns","pod":"p","duration_seconds":null,"state":"open/incomplete","readable":true}]}`, recDay, id(1), id(1))
			return
		}
		if r.URL.Query().Get("cursor") != id(1) {
			t.Errorf("cursor %s", r.URL)
		}
		fmt.Fprintf(w, `{"day":%q,"checked":false,"sessions":[
			{"id":%q,"start":"2026-01-15T09:00:00Z","user":"a","namespace":"ns","pod":"p","duration_seconds":90,"state":"complete","own":true,"readable":true},
			{"id":%q,"duration_seconds":null,"state":"open/incomplete","readable":false,"anomaly":"gap"}]}`, recDay, id(2), id(3))
	}}
	code, out, errs := e.run("--list", recDay)
	expect(t, code, out, errs, 0, true, "3 recordings")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 4 || strings.ContainsAny(out, "\x1b\t") {
		t.Fatalf("%q", out)
	}
	for i, want := range [][]string{{"RECORDING"}, {id(3), "cannot be read", "gap"}, {recDay + "/" + id(2), "1m30s", "another auditor"}, {id(1), "b?[6n?x"}} {
		for _, w := range want {
			if !strings.Contains(lines[i], w) {
				t.Errorf("line %d %q has no %q", i, lines[i], w)
			}
		}
	}
	if e.exchHits.Load() != 1 {
		t.Error("more than one sign-in for one list")
	}
}

func TestReplayListThatIsNotWhole(t *testing.T) {
	first := func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"next_cursor":%q,"sessions":[{"id":%q,"state":"complete","readable":true}]}`, recID, recID)
	}
	e := &replayEnv{t: t, gateway: func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("cursor") == "" {
			first(w)
			return
		}
		plainText(w, 401, "unauthorized")
	}}
	code, out, errs := e.run("--list", recDay)
	expect(t, code, out, errs, exitRefused, true, "THE LIST IS NOT WHOLE")
	// A cursor that does not move on.
	e = &replayEnv{t: t, gateway: func(w http.ResponseWriter, _ *http.Request) { first(w) }}
	code, out, errs = e.run("--list", recDay)
	expect(t, code, out, errs, exitFailed, true, "does not go on")
	if e.gwHits.Load() != 2 {
		t.Fatalf("asked %d times", e.gwHits.Load())
	}
}

// The limits hold for all pages together, and each says what it is.
func TestReplayListLimits(t *testing.T) {
	pages := func(user string, wait time.Duration) http.HandlerFunc {
		var n atomic.Int32
		return func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(wait)
			id := fmt.Sprintf("0b9f4c1e-1111-4222-8333-%012d", n.Add(1))
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"next_cursor":%q,"sessions":[{"id":%q,"user":%q,"readable":true}]}`, id, id, user)
		}
	}
	for name, tc := range map[string]struct {
		h    http.HandlerFunc
		args []string
		msg  string
		hits int32 // 0: not looked at
	}{
		"pages": {pages("u", 0), nil, "more than 200 pages", maxListPages},
		"bytes": {pages(strings.Repeat("u", 3<<20), 0), nil, "larger than 16777216 bytes, all pages together", 6},
		"time":  {pages("u", 300*time.Millisecond), []string{"--timeout", "2s"}, "within --timeout 2s", 0},
	} {
		t.Run(name, func(t *testing.T) {
			e := &replayEnv{t: t, gateway: tc.h}
			code, out, errs := e.run(append([]string{"--list", recDay}, tc.args...)...)
			if len(out) > 1000 {
				out = out[:1000]
			}
			expect(t, code, out, errs, exitCut, true, tc.msg)
			if !strings.Contains(errs, "THE LIST IS NOT WHOLE") || (tc.hits != 0 && e.gwHits.Load() != tc.hits) {
				t.Fatalf("asked %d times, %q", e.gwHits.Load(), errs)
			}
		})
	}
}

func TestReplayFlags(t *testing.T) {
	good := []string{"--gateway", "https://gw.example", "--authn", "https://a.example", "--issuer", "https://i.example", "--oidc-config", "cli"}
	parse := func(args ...string) error {
		_, err := parseReplayFlags(append(append([]string{}, good...), args...), &bytes.Buffer{})
		return err
	}
	for _, args := range [][]string{{rec}, {rec, "--raw"}, {"--raw", rec, "--output", "f"}, {"--list", recDay},
		{rec, "--expect-pieces", "7", "--expect-head-sha256", theHead}} {
		if err := parse(args...); err != nil {
			t.Errorf("%q: %v", args, err)
		}
	}
	for _, args := range [][]string{{}, {rec, rec}, {recID}, {"2026-13-01/" + recID}, {recDay + "/../x"}, {rec + "/x"}, {rec + "?a=b"}, {rec + "\n"},
		{recDay + "/" + strings.ToUpper(recID)}, {"--list", "yesterday"}, {"--list", recDay, rec}, {"--list", recDay, "--raw"}, {rec, "--overwrite"},
		{rec, "--expect-pieces", "7"}, {rec, "--expect-head-sha256", theHead}, {rec, "--expect-pieces", "-1", "--expect-head-sha256", theHead},
		{rec, "--expect-pieces", "7", "--expect-head-sha256", "AB"}, {rec, "--timeout", "0s"}, {rec, "--max-bytes", "0"},
		{rec, "--gateway", "https://gw.example/pam/k8s"}, {rec, "--gateway", "http://gw.example"}, {rec, "--gateway", ""}, {rec, "--authn", ""},
		{rec, "--max-age", (5 * time.Minute).String()}} {
		if err := parse(args...); err == nil {
			t.Errorf("%q accepted", args)
		}
	}
}
