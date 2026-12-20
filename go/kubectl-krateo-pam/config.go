package main

import (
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
	callbackTimeout     = 5 * time.Minute
)

// config is everything `session` needs; none of it is secret.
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
	fs.StringVar(&c.Authn, "authn", envOr("KRATEO_PAM_AUTHN", ""), "authn's public base URL, https (env KRATEO_PAM_AUTHN)")
	fs.StringVar(&c.Issuer, "issuer", envOr("KRATEO_PAM_ISSUER", ""), "the OIDC issuer URL, https (env KRATEO_PAM_ISSUER)")
	fs.StringVar(&c.Server, "server", envOr("KRATEO_PAM_SERVER", ""), "the PAM gateway's /pam/k8s URL, https (env KRATEO_PAM_SERVER)")
	fs.StringVar(&c.ClientID, "client-id", envOr("KRATEO_PAM_CLIENT_ID", defaultClientID), "the OIDC client id")
	fs.StringVar(&c.OIDCConfig, "oidc-config", envOr("KRATEO_PAM_OIDC_CONFIG", ""), "name of authn's OIDCConfig for this client (env KRATEO_PAM_OIDC_CONFIG)")
	fs.StringVar(&c.ACR, "acr", envOr("KRATEO_PAM_ACR", defaultACR), "the acr_values to request")
	fs.DurationVar(&c.MaxAge, "max-age", defaultMaxAge, "max_age of the step-up request")
	fs.StringVar(&c.Scope, "scope", envOr("KRATEO_PAM_SCOPE", "openid profile email"), "the OIDC scopes to request")
	fs.IntVar(&c.CallbackPort, "callback-port", defaultCallbackPort, "loopback port of the callback (127.0.0.1 only)")
	fs.StringVar(&c.BrowserCommand, "browser-command", "", "command that receives the authorization URL as its only argument (default: the OS browser)")
	fs.StringVar(&c.Shell, "shell", os.Getenv("SHELL"), "the shell to start (default $SHELL)")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() != 0 {
		return nil, fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	return c, c.validate()
}

func (c *config) validate() error {
	if c.Grant == "" {
		return errors.New("--grant is required")
	}
	if c.OIDCConfig == "" {
		return errors.New("--oidc-config is required")
	}
	for name, v := range map[string]string{"--authn": c.Authn, "--issuer": c.Issuer, "--server": c.Server} {
		if err := checkURL(name, v); err != nil {
			return err
		}
	}
	if c.CallbackPort < 1 || c.CallbackPort > 65535 {
		return fmt.Errorf("--callback-port %d is not a port", c.CallbackPort)
	}
	if c.MaxAge < time.Second || c.MaxAge >= stepUpMaxAge {
		return fmt.Errorf("--max-age %s must be at least 1s and under authn's %s step-up limit", c.MaxAge, stepUpMaxAge)
	}
	c.Authn = strings.TrimRight(c.Authn, "/")
	c.Issuer = strings.TrimRight(c.Issuer, "/")
	c.Server = strings.TrimRight(c.Server, "/")
	if c.Shell == "" {
		c.Shell = "/bin/sh"
	}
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
