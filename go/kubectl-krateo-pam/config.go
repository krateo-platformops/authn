package main

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// Defaults of the session flags.
const (
	defaultClientID     = "krateo-pam-cli"
	defaultACR          = "gold"
	defaultMaxAge       = 240 * time.Second
	defaultCallbackPort = 8250
	defaultStepUpMaxAge = 5 * time.Minute
	callbackTimeout     = 5 * time.Minute
)

// config is everything `session` needs, and the sign-in of `replay`; none of it
// is secret.
type config struct {
	Grant          string
	Authn          string
	Issuer         string
	Server         string
	ClientID       string
	OIDCConfig     string
	ACR            string
	MaxAge         time.Duration
	Scope          string
	CallbackPort   int
	BrowserCommand string
	Shell          string
	CAFile         string
	StepUpMaxAge   time.Duration
	// CAPool is the system pool plus CAFile, nil without CAFile; CAPEM is the file's PEM.
	CAPool *x509.CertPool
	CAPEM  []byte
}

func envDuration(name string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(os.Getenv(name)); err == nil {
		return d
	}
	return def
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// parseSessionFlags reads the flags of `session`; each has a KRATEO_PAM_*
// environment fallback (none of them holds a secret).
func parseSessionFlags(args []string, stderr *os.File) (*config, error) {
	c := &config{}
	fs := flag.NewFlagSet("session", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&c.Grant, "grant", "", "name of the approved Grant to open a session for (required)")
	fs.StringVar(&c.Server, "server", envOr("KRATEO_PAM_SERVER", ""), "the PAM gateway's /pam/k8s URL, https (env KRATEO_PAM_SERVER)")
	fs.StringVar(&c.Shell, "shell", os.Getenv("SHELL"), "the shell to start (default $SHELL)")
	c.signInFlags(fs)
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() != 0 {
		return nil, fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	return c, c.validate()
}

// signInFlags are the flags of the step-up sign-in, the same for every
// command that signs the person in.
func (c *config) signInFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.Authn, "authn", envOr("KRATEO_PAM_AUTHN", ""), "authn's public base URL, https (env KRATEO_PAM_AUTHN)")
	fs.StringVar(&c.Issuer, "issuer", envOr("KRATEO_PAM_ISSUER", ""), "the OIDC issuer URL, https (env KRATEO_PAM_ISSUER)")
	fs.StringVar(&c.ClientID, "client-id", envOr("KRATEO_PAM_CLIENT_ID", defaultClientID), "the OIDC client id")
	fs.StringVar(&c.OIDCConfig, "oidc-config", envOr("KRATEO_PAM_OIDC_CONFIG", ""), "name of authn's OIDCConfig for this client (env KRATEO_PAM_OIDC_CONFIG)")
	fs.StringVar(&c.ACR, "acr", envOr("KRATEO_PAM_ACR", defaultACR), "the acr_values to request")
	fs.DurationVar(&c.MaxAge, "max-age", defaultMaxAge, "max_age of the step-up request")
	fs.StringVar(&c.Scope, "scope", envOr("KRATEO_PAM_SCOPE", "openid profile email"), "the OIDC scopes to request")
	fs.IntVar(&c.CallbackPort, "callback-port", defaultCallbackPort, "loopback port of the callback (127.0.0.1 only)")
	fs.StringVar(&c.BrowserCommand, "browser-command", "", "command that receives the authorization URL as its only argument (default: the OS browser)")
	fs.StringVar(&c.CAFile, "certificate-authority", envOr("KRATEO_PAM_CA", ""), "PEM file of an extra CA to trust for authn, the issuer and the gateway (env KRATEO_PAM_CA)")
	fs.DurationVar(&c.StepUpMaxAge, "step-up-max-age", envDuration("KRATEO_PAM_STEP_UP_MAX_AGE", defaultStepUpMaxAge), "authn's limit on the age of the sign-in: pam.stepUpMaxAge, or stepUpMaxAge of the replay audience (env KRATEO_PAM_STEP_UP_MAX_AGE)")
}

func (c *config) validate() error {
	if c.Grant == "" {
		return errors.New("--grant is required")
	}
	if err := c.validateSignIn(); err != nil {
		return err
	}
	if err := checkURL("--server", c.Server); err != nil {
		return err
	}
	c.Server = strings.TrimRight(c.Server, "/")
	if c.Shell == "" {
		c.Shell = "/bin/sh"
	}
	return nil
}

// validateSignIn checks what signInFlags read, and loads the extra CA.
func (c *config) validateSignIn() error {
	if c.OIDCConfig == "" {
		return errors.New("--oidc-config is required")
	}
	for name, v := range map[string]string{"--authn": c.Authn, "--issuer": c.Issuer} {
		if err := checkURL(name, v); err != nil {
			return err
		}
	}
	if c.CallbackPort < 1 || c.CallbackPort > 65535 {
		return fmt.Errorf("--callback-port %d is not a port", c.CallbackPort)
	}
	if c.StepUpMaxAge <= stepUpSafety {
		return fmt.Errorf("--step-up-max-age %s must be greater than %s", c.StepUpMaxAge, stepUpSafety)
	}
	if c.MaxAge < time.Second || c.MaxAge >= c.StepUpMaxAge {
		return fmt.Errorf("--max-age %s must be at least 1s and under --step-up-max-age %s", c.MaxAge, c.StepUpMaxAge)
	}
	if c.CAFile != "" {
		if err := c.loadCA(); err != nil {
			return err
		}
	}
	c.Authn = strings.TrimRight(c.Authn, "/")
	c.Issuer = strings.TrimRight(c.Issuer, "/")
	return nil
}

// checkURL requires https, and allows http only for a loopback host (tests).
func checkURL(name, raw string) error {
	if raw == "" {
		return fmt.Errorf("%s is required", name)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%s %q is not a URL", name, raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%s must have no credentials, query or fragment", name)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
	}
	return fmt.Errorf("%s must be an https URL (http is allowed for 127.0.0.1 and localhost only)", name)
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// loadCA reads --certificate-authority and builds the pool: the system roots
// plus the file. A file with no PEM certificate is refused.
func (c *config) loadCA() error {
	b, err := os.ReadFile(c.CAFile)
	if err != nil {
		return fmt.Errorf("--certificate-authority: %w", err)
	}
	pool, clean, err := poolWith(b)
	if err != nil {
		return fmt.Errorf("--certificate-authority %s: %w", c.CAFile, err)
	}
	c.CAPool, c.CAPEM = pool, clean
	return nil
}

// poolWith keeps only the CERTIFICATE blocks of b that parse (a combined PEM
// may hold a private key, which must never reach the kubeconfig), appends them
// to a copy of the system pool, and returns the pool and the re-encoded PEM.
func poolWith(b []byte) (*x509.CertPool, []byte, error) {
	var clean []byte
	for rest := b; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(blk.Bytes); err == nil {
			clean = append(clean, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: blk.Bytes})...)
		}
	}
	if len(clean) == 0 {
		return nil, nil, errors.New("no PEM certificate found")
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	pool.AppendCertsFromPEM(clean)
	return pool, clean, nil
}
