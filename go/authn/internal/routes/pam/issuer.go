package pam

import (
	"context"
	"time"

	"github.com/krateo-platformops/authn/internal/answerby"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/rs/zerolog"
	"k8s.io/client-go/kubernetes"
)

// CSRIssuer mints a Grant's certificate through the Kubernetes CSR API, as the
// session credentials are minted.
type CSRIssuer struct{ Client kubernetes.Interface }

func (i CSRIssuer) Issue(ctx context.Context, log zerolog.Logger, grantUID, username string, groups []string, life time.Duration) ([]byte, []byte, time.Time, error) {
	crt, key, leaf, err := kubeconfig.ClientCertificate(i.Client, log, grantUID, username, groups, life, answerby.WaitUntil(ctx), answerby.ListenerOf(ctx))
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	return crt, key, leaf.NotAfter, nil
}
