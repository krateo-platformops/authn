package kube

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/status"
	"k8s.io/client-go/kubernetes"

	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	csrutil "k8s.io/client-go/util/certificate/csr"
)

const (
	resourceAnnotationKey = "krateo.user.id"
	customSignerName      = "kubernetes.io/kube-apiserver-client"
)

// NewPrivateKey makes the key of a client certificate. Every sign-in needs a
// new one: a P-256 key takes 0.15 ms of CPU, an RSA key of 2048 bits 68 ms.
func NewPrivateKey() (*ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating private key: %w", err)
	}

	return key, nil
}

func NewCertificateRequest(key *ecdsa.PrivateKey, username string, groups []string) ([]byte, error) {
	req := x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   username,
			Organization: groups,
		},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}

	dat, err := x509.CreateCertificateRequest(rand.Reader, &req, key)
	if err != nil {
		return nil, fmt.Errorf("creating certificate request: %w", err)
	}

	enc := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: dat})

	return enc, nil
}

// A CSR is named after its user (NewCertificateSigningRequest), and so are the
// apiserver's errors about it: each one returned is wrapped to name neither
// (kerr).

// DeleteCertificateSigningRequest deletes a used CSR. CSR names are never
// reused (see NewCertificateSigningRequest), so there is nothing to wait for.
func DeleteCertificateSigningRequest(client kubernetes.Interface, name string) error {
	err := client.CertificatesV1().CertificateSigningRequests().
		Delete(context.Background(), name, metav1.DeleteOptions{})
	if errors.IsNotFound(err) {
		return nil
	}
	return kerr.Wrap("deleting the CertificateSigningRequest", err)
}

// CreateCertificateSigningRequest creates csr and returns the stored object,
// whose Name the apiserver generated (see NewCertificateSigningRequest).
func CreateCertificateSigningRequest(client kubernetes.Interface, csr *certv1.CertificateSigningRequest) (*certv1.CertificateSigningRequest, error) {
	created, err := client.CertificatesV1().CertificateSigningRequests().
		Create(context.Background(), csr, metav1.CreateOptions{})
	return created, kerr.Wrap("creating the CertificateSigningRequest", err)
}

func ApproveCertificateSigningRequest(client kubernetes.Interface, csr *certv1.CertificateSigningRequest) error {
	/*
		cfg, err := rest.InClusterConfig()
		if err != nil {
			return err
		}

		fmt.Println("rest.Config.Username: ", cfg.Username)

		client, err := kubernetes.NewForConfig(cfg)
		if err != nil {
			return err
		}
	*/
	cond := certv1.CertificateSigningRequestCondition{
		Type:           certv1.CertificateApproved,
		Status:         corev1.ConditionTrue,
		Reason:         "CertificateApproved",
		Message:        "Certificate was approved by authn-service",
		LastUpdateTime: metav1.Now(),
	}

	csr.Status.Conditions = append(csr.Status.Conditions, cond)

	ctx := context.Background()
	_, err := client.CertificatesV1().CertificateSigningRequests().
		UpdateApproval(ctx, csr.Name, csr, metav1.UpdateOptions{})
	if err != nil {
		return kerr.Wrap("approving the CertificateSigningRequest", err)
	}
	return nil
}

// WaitForCertificate waits for the signer to issue the CSR, and returns the
// certificate. It watches the CSR, so it returns as soon as the certificate
// exists rather than on a poll tick, and a denied or failed CSR ends it at once.
// A certificate issued before the watch starts isn't missed: client-go lists
// the CSR first. until ends the wait: the request that needs the certificate
// must still be answered after it (answerby). When it ends and the CSR still
// waits for its signer, the error is a status.SignerTimedOut.
func WaitForCertificate(client kubernetes.Interface, name string, uid types.UID, until time.Time) ([]byte, error) {
	ctx, cancel := context.WithDeadline(context.Background(), until)
	defer cancel()

	crt, err := csrutil.WaitForCertificate(ctx, client, name, uid)
	if err == nil {
		return crt, nil
	}
	const waiting = "waiting for the CSR's certificate: "
	if ctx.Err() == nil {
		// client-go's errors name the CSR and quote the approver's message:
		// the error is described from the CSR's state instead.
		return nil, kerr.Described(waiting+waitFailure(client, name, uid, err), err)
	}
	// client-go repeats a list or a watch the apiserver refuses until the time is
	// up, so only the CSR tells a signer that is behind from any other failure.
	state, crt := csrState(client, name, uid, lastLook)
	switch {
	case len(crt) > 0:
		return crt, nil
	case state == csrPending:
		return nil, status.SignerTimedOut(kerr.Described(waiting+"timed out", err))
	}
	return nil, kerr.Described(waiting+"timed out: "+state, err)
}

// lastLook bounds the read of a CSR whose wait's time is up: it takes from what
// is kept for storing the credential and answering (answerby.Reserve).
const lastLook = 2 * time.Second

// waitFailure says why a wait for name's certificate ended without one before
// its time was up, from the CSR's own state, with the wait error's class
// (kerr.Class) when it has one: never from an error's text.
func waitFailure(client kubernetes.Interface, name string, uid types.UID, err error) string {
	state, _ := csrState(client, name, uid, 10*time.Second)
	if class := kerr.Class(err); class != "" {
		return state + " (the wait: " + class + ")"
	}
	return state
}

// csrPending is csrState of a CSR that is there, and neither denied nor failed.
const csrPending = "the wait ended without a certificate"

// csrState describes name's CSR as it stands: deleted, replaced, denied,
// failed, unreadable (within the time given), or none of these (csrPending),
// then with its certificate if it has one by now.
func csrState(client kubernetes.Interface, name string, uid types.UID, within time.Duration) (string, []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	csr, err := client.CertificatesV1().CertificateSigningRequests().Get(ctx, name, metav1.GetOptions{})
	switch {
	case errors.IsNotFound(err):
		return "the CSR was deleted", nil
	case err != nil:
		return "the wait failed, and the CSR's state can't be read (" + kerr.Wrap("reading it", err).Error() + ")", nil
	case csr.UID != uid:
		return "the CSR was replaced", nil
	}
	for _, c := range csr.Status.Conditions {
		switch c.Type {
		case certv1.CertificateDenied:
			return "the CSR was denied", nil
		case certv1.CertificateFailed:
			return "the signer failed the CSR", nil
		}
	}
	return csrPending, csr.Status.Certificate
}

// NewCertificateSigningRequest builds a CSR whose name the apiserver
// generates from the username plus a random suffix. Every issuance gets its
// own CSR, so concurrent logins of one user (a normal login and a step-up, or
// two browser tabs) never touch each other's request.
func NewCertificateSigningRequest(csr []byte, dur time.Duration, userID, username string) *certv1.CertificateSigningRequest {
	durationSeconds := int32(dur.Seconds())
	csrObject := &certv1.CertificateSigningRequest{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: username + "-",
			Annotations: map[string]string{
				resourceAnnotationKey: userID,
			},
		},
		Spec: certv1.CertificateSigningRequestSpec{
			Request:           csr,
			SignerName:        customSignerName,
			Usages:            []certv1.KeyUsage{certv1.UsageClientAuth},
			ExpirationSeconds: &durationSeconds,
		},
	}
	return csrObject
}
