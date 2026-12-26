package main

import (
	"context"

	"github.com/krateo-platformops/authn/internal/connectionstatus"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/rs/zerolog"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

// runConnectionStatus starts the leader's pass over the OIDCConfigs,
// OAuthConfigs and LDAPConfigs, until ctx is done. Without it only the condition
// is missing. Its client keeps client-go's request limit, as runUserStatus's.
func runConnectionStatus(ctx context.Context, cfg *rest.Config, namespace string, log zerolog.Logger) {
	cli, err := dynamic.NewForConfig(cfg)
	if err != nil {
		log.Warn().Err(kerr.Wrap("building the sign-in configurations' client", err)).Msg("sign-in configurations are not checked for encryption")
		return
	}
	go connectionstatus.Run(ctx, connectionstatus.Options{Client: cli, Namespace: namespace, Log: log})
}
