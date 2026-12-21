package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// session is the process that holds the tokens, in memory only.
type session struct {
	cfg           *config
	client        *Client
	hold          holder
	authzEndpoint string
	timeout       time.Duration
	now           func() time.Time
	// after returns a channel that fires after d; nil means time.After.
	after func(time.Duration) <-chan time.Time
	// stepUpFn replaces the browser sign-in; nil means the real one.
	stepUpFn func(context.Context) (*stepUpResult, error)

	stderr func(format string, a ...any)

	// the held step-up token, never served on the socket
	stepToken []byte
	authTime  time.Time

	// longest is the longest lifetime authn has answered; a shorter one,
	// or one that does not move the expiry later, means the token is
	// capped at the grant's end.
	longest      time.Duration
	capped       bool
	lastExchange time.Time
}

// minExchangeGap is the least time between two exchanges started by the
// renewal loop, whatever authn answers: it keeps a short token from
// becoming a busy loop.
const minExchangeGap = 10 * time.Second

func (s *session) wait(d time.Duration) <-chan time.Time {
	if s.after != nil {
		return s.after(d)
	}
	return time.After(d)
}

func (s *session) logf(format string, a ...any) { s.stderr("krateo-pam: "+format+"\n", a...) }

func (s *session) setStep(r *stepUpResult) {
	zero(s.stepToken)
	s.stepToken = []byte(r.Token)
	s.authTime = r.AuthTime
}

func (s *session) wipe() {
	zero(s.stepToken)
	s.stepToken = nil
	s.hold.wipe()
}

// exchange trades the held step-up token for a krateo-pam token.
func (s *session) exchange(ctx context.Context) error {
	t, err := s.client.Exchange(ctx, string(s.stepToken), s.cfg.Grant, s.now())
	if err != nil {
		return err
	}
	prev := s.hold.expires()
	s.lastExchange = s.now()
	// Tokens not cut by the grant all live exactly the server's tokenTTL, so
	// an exact comparison tells a capped one. A first token already capped
	// (a grant shorter than the TTL) is only seen at the next exchange.
	s.capped = (s.longest > 0 && t.Lifetime < s.longest) || (!prev.IsZero() && !t.Expiry.After(prev))
	if t.Lifetime > s.longest {
		s.longest = t.Lifetime
	}
	s.hold.set(t.AccessToken, t.Expiry)
	if s.capped {
		s.hold.noteEnd("the grant ended at " + t.Expiry.UTC().Format("15:04Z"))
	}
	return nil
}

// renew runs one renewal; a stale or missing step-up on a re-exchange falls
// back to a new step-up.
func (s *session) renew(ctx context.Context, action renewAction) error {
	if action == reExchange {
		err := s.exchange(ctx)
		var ae *AuthnError
		if err == nil || !errors.As(err, &ae) || (ae.Reason != "stepup_stale" && ae.Reason != "stepup_missing") {
			return err
		}
	}
	r, err := s.stepUp(ctx)
	if err != nil {
		return &stepUpError{err}
	}
	s.setStep(r)
	return s.exchange(ctx)
}

// stepUpError marks a failed browser sign-in during a renewal: it is not
// retried on its own, because the person has to be at the browser.
type stepUpError struct{ error }

func (e *stepUpError) Unwrap() error { return e.error }

func (s *session) renewLoop(ctx context.Context) {
	for {
		at, action := planRenewal(s.now(), s.hold.expires(), s.authTime, s.cfg.StepUpMaxAge)
		if floor := s.lastExchange.Add(minExchangeGap); !s.lastExchange.IsZero() && at.Before(floor) {
			at = floor
		}
		select {
		case <-ctx.Done():
			return
		case <-s.wait(at.Sub(s.now())):
		}
		err := s.renew(ctx, action)
		if err == nil && s.capped {
			s.logf("the grant ends at %s; the access token is not renewed past it", s.hold.expires().UTC().Format("15:04Z"))
			return
		}
		if err == nil {
			s.logf("access token renewed, valid until %s", s.hold.expires().UTC().Format("15:04Z"))
			continue
		}
		var ae *AuthnError
		var se *stepUpError
		switch {
		case ctx.Err() != nil:
			return
		case errors.As(err, &ae) && ae.GrantEnded():
			s.hold.fail(err.Error())
			s.logf("the grant has ended (%s); the token is not renewed and works until it expires at %s", ae.Reason, s.hold.expires().UTC().Format("15:04Z"))
			return
		case errors.As(err, &se):
			s.hold.fail(err.Error())
			s.logf("the renewal sign-in failed: %v; type 'exit' and start a new session", se.error)
			return
		}
		s.logf("renewal failed: %v; retrying in 10s", err)
		select {
		case <-ctx.Done():
			return
		case <-s.wait(minExchangeGap):
		}
	}
}

// sessionDir makes a fresh 0700 directory, short enough for a Unix socket path.
func sessionDir() (string, error) {
	base := os.TempDir()
	if len(filepath.Join(base, "kpam-0000000000", "socket")) > 100 {
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, "kpam-")
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

func runSession(args []string) int {
	cfg, err := parseSessionFlags(args, os.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(os.Stderr, "krateo-pam: %v\n", err)
		return 2
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "krateo-pam: cannot find this program's own path: %v\n", err)
		return 1
	}
	s := &session{
		cfg: cfg, client: newClient(cfg.Authn, cfg.CAPool), timeout: callbackTimeout, now: time.Now,
		stderr: func(f string, a ...any) { fmt.Fprintf(os.Stderr, f, a...) },
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	var child *os.Process
	sigc := make(chan os.Signal, 4)
	signal.Notify(sigc, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigc)
	go func() {
		for sg := range sigc {
			mu.Lock()
			p := child
			mu.Unlock()
			switch {
			case p == nil:
				cancel() // before the shell: abandon the sign-in
			case sg == syscall.SIGINT:
				// The terminal sent it to the shell too; the session stays.
			default:
				_ = p.Signal(sg)
				go func() {
					time.Sleep(5 * time.Second)
					_ = p.Kill()
				}()
			}
		}
	}()

	dir, err := sessionDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "krateo-pam: cannot make the session directory: %v\n", err)
		return 1
	}
	defer os.RemoveAll(dir)
	defer s.wipe()
	kc := filepath.Join(dir, "kubeconfig")
	if err := os.WriteFile(kc, []byte(kubeconfigFor(cfg.Server, exe, cfg.Grant, cfg.CAPEM)), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "krateo-pam: %v\n", err)
		return 1
	}
	sockPath := filepath.Join(dir, "socket")
	ln, err := listenSocket(sockPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "krateo-pam: cannot listen on the session socket: %v\n", err)
		return 1
	}
	defer ln.Close()

	r, err := s.stepUp(ctx)
	if err == nil {
		s.setStep(r)
		err = s.exchange(ctx)
	}
	if err != nil {
		s.logf("%v", err)
		return 1
	}
	srv := &socketServer{ln: ln, src: &s.hold, ownUID: uint32(os.Getuid()), peerUID: peerUID, now: s.now}
	go srv.serve()
	go s.renewLoop(ctx)
	s.logf("grant %s active; the access token is valid until %s and renews in the background", cfg.Grant, s.hold.expires().UTC().Format("15:04Z"))
	s.logf("this shell uses an access-only kubeconfig; type 'exit' to end the session")

	cmd := exec.Command(cfg.Shell)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = childEnv(os.Environ(), kc, sockPath, cfg.Grant)
	if err := cmd.Start(); err != nil {
		s.logf("cannot start %s: %v", cfg.Shell, err)
		return 1
	}
	mu.Lock()
	child = cmd.Process
	mu.Unlock()
	werr := cmd.Wait()
	cancel()
	code := 0
	var ee *exec.ExitError
	if errors.As(werr, &ee) {
		code = ee.ExitCode()
		if code < 0 {
			if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				code = 128 + int(ws.Signal())
			} else {
				code = 1
			}
		}
	} else if werr != nil {
		code = 1
	}
	ln.Close()
	s.wipe()
	s.logf("session ended; the tokens were held in memory only and are gone")
	return code
}

// childEnv is the shell's environment: the caller's, with KUBECONFIG, the
// socket path and KUBECACHEDIR set. None is a secret.
func childEnv(env []string, kubeconfig, socket, grant string) []string {
	drop := map[string]bool{"KUBECONFIG": true, socketEnv: true, "KRATEO_PAM_GRANT": true, "KUBECACHEDIR": true}
	out := make([]string, 0, len(env)+3)
	for _, e := range env {
		name := e
		for i := 0; i < len(e); i++ {
			if e[i] == '=' {
				name = e[:i]
				break
			}
		}
		if !drop[name] {
			out = append(out, e)
		}
	}
	return append(out, "KUBECONFIG="+kubeconfig, socketEnv+"="+socket, "KRATEO_PAM_GRANT="+grant,
		// kubectl (1.25 and later) keeps its discovery and HTTP cache here: it goes with the directory.
		"KUBECACHEDIR="+filepath.Join(filepath.Dir(kubeconfig), "cache"))
}
