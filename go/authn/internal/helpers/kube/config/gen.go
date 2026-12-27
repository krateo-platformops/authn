package config

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"encoding/base64"

	"github.com/krateo-platformops/authn/internal/answerby"
	"github.com/krateo-platformops/authn/internal/helpers/kube"
	"github.com/krateo-platformops/authn/internal/issuance"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/util/keyutil"
)

type generateClientCertAndKeyOpts struct {
	duration time.Duration
	userID   string
	username string
	groups   []string
	// until is when the wait for the certificate ends (answerby.WaitUntil);
	// zero: answerby.Default from now.
	until time.Time
	// listener took the request the certificate is for (answerby.ListenerOf);
	// "" when no request waits for it, which isn't counted.
	listener answerby.Listener
}

// generateClientCertAndKey mints a client certificate through the Kubernetes CSR
// API and returns it base64-PEM encoded together with its key and the PARSED
// leaf, whose NotAfter is the only trustworthy expiry: the signer may grant less
// than o.duration (see internal/helpers/kube/certinfo.go).
func generateClientCertAndKey(client kubernetes.Interface, l zerolog.Logger, o generateClientCertAndKeyOpts) (string, string, *x509.Certificate, error) {
	if o.until.IsZero() {
		o.until = answerby.WaitUntil(context.Background())
	}
	if !time.Now().Before(o.until) {
		// Nothing is asked of the cluster that no answer could follow. It isn't
		// the signer's timeout: the signer was never asked.
		return "", "", nil, errors.New("no time left to wait for a certificate: the request took too long before it")
	}

	key, err := kube.NewPrivateKey()
	if err != nil {
		return "", "", nil, err
	}

	keyPEM, err := keyutil.MarshalPrivateKeyToPEM(key)
	if err != nil {
		return "", "", nil, fmt.Errorf("encoding private key: %w", err)
	}

	req, err := kube.NewCertificateRequest(key, o.username, o.groups)
	if err != nil {
		return "", "", nil, err
	}

	// csr object from csr bytes
	csr := kube.NewCertificateSigningRequest(req, o.duration, o.userID, o.username)

	// create kubernetes csr object; its name is generated, so it can't clash
	// with another issuance for the same user.
	csr, err = kube.CreateCertificateSigningRequest(client, csr)
	if err != nil {
		return "", "", nil, err
	}
	// The CSR's name starts with the username, and the apiserver truncates a
	// long one before it adds its suffix: the log lines name the CSR by its
	// UID, which tells one issuance from another and names no one.
	l = l.With().Str("csr.uid", string(csr.UID)).Logger()
	l.Debug().Msg("created certificate signing request")

	// The CSR is single-use: once the certificate is read, delete it rather
	// than leave it for the apiserver's hourly garbage collection.
	defer func() {
		if err := kube.DeleteCertificateSigningRequest(client, csr.Name); err != nil {
			l.Warn().Err(err).Msg("deleting used certificate signing request")
		}
	}()

	// approve the csr
	err = kube.ApproveCertificateSigningRequest(client, csr)
	if err != nil {
		return "", "", nil, err
	}
	l.Debug().Msg("approved certificate signing request")

	// wait for certificate
	l.Debug().Msg("waiting for certificate...")
	began := time.Now()
	crt, err := kube.WaitForCertificate(client, csr.Name, csr.UID, o.until)
	if err != nil {
		if _, ok := status.AsSignerTimeout(err); ok {
			issuance.Current().TimedOut(o.listener, time.Since(began))
		}
		return "", "", nil, err
	}

	issuance.Current().Issued(o.listener)

	leaf, err := kube.ParseCertificatePEM(crt)
	if err != nil {
		return "", "", nil, fmt.Errorf("parsing issued certificate: %w", err)
	}

	granted := kube.Lifetime(leaf)
	l.Debug().
		Dur("requested", o.duration).
		Dur("granted", granted).
		Time("notAfter", leaf.NotAfter).
		Msg("certificate acquired")

	// A capped signer is invisible unless it is called out: the request
	// succeeds, only shorter. Warn at issue time when the shortfall is material,
	// so the cause is in the log the first time a session dies early.
	if kube.MateriallyShorter(granted, o.duration) {
		l.Warn().
			Dur("requested", o.duration).
			Dur("granted", granted).
			Time("notAfter", leaf.NotAfter).
			Msg("signer granted a materially shorter certificate than requested")
	}

	crtStr := base64.StdEncoding.EncodeToString(crt)
	return crtStr, base64.StdEncoding.EncodeToString(keyPEM), leaf, nil
}

// ClientCertificate mints a client certificate through the Kubernetes CSR API
// for username and groups, valid for duration, and returns it with its key
// both PEM-encoded, and the parsed leaf, whose NotAfter is the granted expiry
// (the signer may grant less). It stores nothing: the caller decides where the
// credential goes. until ends the wait for the signer (answerby.WaitUntil), and
// listener took the request (answerby.ListenerOf).
// Neither the key nor the certificate is logged.
func ClientCertificate(client kubernetes.Interface, l zerolog.Logger, userID, username string, groups []string, duration time.Duration, until time.Time, listener answerby.Listener) (certPEM, keyPEM []byte, leaf *x509.Certificate, err error) {
	crtB64, keyB64, leaf, err := generateClientCertAndKey(client, l, generateClientCertAndKeyOpts{
		duration: duration, userID: userID, username: username, groups: groups, until: until, listener: listener,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	// generateClientCertAndKey returns both base64-encoded, as a kubeconfig
	// holds them; a kubernetes.io/tls Secret holds the PEM itself.
	if certPEM, err = base64.StdEncoding.DecodeString(crtB64); err != nil {
		return nil, nil, nil, fmt.Errorf("decoding the issued certificate: %w", err)
	}
	if keyPEM, err = base64.StdEncoding.DecodeString(keyB64); err != nil {
		return nil, nil, nil, fmt.Errorf("decoding the issued key: %w", err)
	}
	return certPEM, keyPEM, leaf, nil
}
