package kube

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/status"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	certv1 "k8s.io/api/certificates/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const testCSRName = "alice-00001"

var testCSRUID = types.UID("c5a1")

func pendingCSR() *certv1.CertificateSigningRequest {
	return &certv1.CertificateSigningRequest{
		ObjectMeta: metav1.ObjectMeta{Name: testCSRName, UID: testCSRUID},
		Status: certv1.CertificateSigningRequestStatus{
			Conditions: []certv1.CertificateSigningRequestCondition{
				{Type: certv1.CertificateApproved, Status: "True"},
			},
		},
	}
}

// A login waits on this, so it must end when the certificate exists. It used
// to sit out a fixed 3s before its first look.
//
// okf-feature: client-certificate
func TestWaitForCertificateReturnsWhenIssued(t *testing.T) {
	cli := fake.NewClientset(pendingCSR())

	go func() {
		time.Sleep(100 * time.Millisecond)
		issued := pendingCSR()
		issued.Status.Certificate = []byte("cert")
		if _, err := cli.CertificatesV1().CertificateSigningRequests().
			UpdateStatus(context.Background(), issued, metav1.UpdateOptions{}); err != nil {
			t.Errorf("issuing: %v", err)
		}
	}()

	start := time.Now()
	crt, err := WaitForCertificate(cli, testCSRName, testCSRUID, time.Now().Add(10*time.Second))
	if err != nil {
		t.Fatalf("WaitForCertificate: %v", err)
	}
	if string(crt) != "cert" {
		t.Fatalf("certificate = %q, want %q", crt, "cert")
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("took %s after the certificate was issued at 100ms", took)
	}
}

// The signer can win the race with the wait.
func TestWaitForCertificateAlreadyIssued(t *testing.T) {
	issued := pendingCSR()
	issued.Status.Certificate = []byte("cert")

	crt, err := WaitForCertificate(fake.NewClientset(issued), testCSRName, testCSRUID, time.Now().Add(10*time.Second))
	if err != nil {
		t.Fatalf("WaitForCertificate: %v", err)
	}
	if string(crt) != "cert" {
		t.Fatalf("certificate = %q, want %q", crt, "cert")
	}
}

// A CSR that will never be issued ends the wait at once, not at the timeout.
//
// okf-feature: client-certificate
func TestWaitForCertificateRefused(t *testing.T) {
	for _, tc := range []struct {
		cond certv1.RequestConditionType
		want string
	}{
		{certv1.CertificateDenied, "denied"},
		{certv1.CertificateFailed, "failed"},
	} {
		t.Run(string(tc.cond), func(t *testing.T) {
			csr := pendingCSR()
			csr.Status.Conditions = append(csr.Status.Conditions,
				certv1.CertificateSigningRequestCondition{Type: tc.cond, Status: "True", Reason: "Test"})

			_, err := WaitForCertificate(fake.NewClientset(csr), testCSRName, testCSRUID, time.Now().Add(10*time.Second))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want one saying %q", err, tc.want)
			}
		})
	}
}

// When the wait's time is up, the CSR says what happened. Only one that still
// waits for its signer is a SignerTimeout: client-go repeats what the apiserver
// refuses until the time is up, so a refusal ends the same way.
func TestWaitForCertificateWhenTheTimeIsUp(t *testing.T) {
	refuse := func(verbs ...string) func(*fake.Clientset) {
		return func(cli *fake.Clientset) {
			for _, v := range verbs {
				cli.PrependReactor(v, "certificatesigningrequests", func(k8stesting.Action) (bool, runtime.Object, error) {
					return true, nil, apierrors.NewForbidden(csrs, testCSRName, errors.New("not allowed"))
				})
			}
		}
	}
	denied := pendingCSR()
	denied.Status.Conditions = append(denied.Status.Conditions, certv1.CertificateSigningRequestCondition{Type: certv1.CertificateDenied, Status: "True"})
	replaced := pendingCSR()
	replaced.UID = "another"
	issued := pendingCSR()
	issued.Status.Certificate = []byte("cert")

	for _, tc := range []struct {
		name    string
		csr     *certv1.CertificateSigningRequest // nil: deleted
		api     func(*fake.Clientset)
		timeout bool
		want    string // in the error; "" when the certificate is returned
	}{
		{"the signer never signs", pendingCSR(), refuse(), true, "try again"},
		{"the apiserver refuses every read", pendingCSR(), refuse("list", "watch", "get"), false, "can't be read (reading it: Forbidden (403))"},
		{"denied, unseen", denied, refuse("list", "watch"), false, "denied"},
		{"replaced, unseen", replaced, refuse("list", "watch"), false, "replaced"},
		{"deleted, unseen", nil, refuse("list", "watch"), false, "deleted"},
		{"issued, unseen", issued, refuse("list", "watch"), false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cli := fake.NewClientset()
			if tc.csr != nil {
				cli = fake.NewClientset(tc.csr)
			}
			tc.api(cli)
			crt, err := WaitForCertificate(cli, testCSRName, testCSRUID, time.Now().Add(200*time.Millisecond))
			if tc.want == "" {
				require.NoError(t, err)
				assert.Equal(t, "cert", string(crt))
				return
			}
			require.ErrorContains(t, err, tc.want)
			assert.NotContains(t, err.Error(), testCSRName)
			ce, ok := status.AsSignerTimeout(err)
			assert.Equal(t, tc.timeout, ok)
			if ok {
				assert.Equal(t, "waiting for the CSR's certificate: timed out", ce.Private.Error(), "for the log")
			}
		})
	}
}
