package main

import (
	"context"

	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/userstatus"
	"github.com/rs/zerolog"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

// runUserStatus starts the leader's pass over the basic Users, until ctx is
// done. Without it only the condition is missing: sign-ins decide for
// themselves. Its client keeps client-go's request limit: the pass must not take
// the API server's time from the sign-ins.
func runUserStatus(ctx context.Context, cfg *rest.Config, namespace string, naming storage.Naming, names kubeconfig.RefusedNames, owners storage.OwnersReader, log zerolog.Logger) {
	cli, err := dynamic.NewForConfig(cfg)
	if err != nil {
		log.Warn().Err(kerr.Wrap("building the basic User client", err)).Msg("basic User names are not checked")
		return
	}
	lookup, err := kubeconfig.NewNameLookup(cfg, owners)
	if err != nil {
		log.Warn().Err(kerr.Wrap("building the name lookup", err)).Msg("basic User names are not checked")
		return
	}
	go userstatus.Run(ctx, userstatus.Options{Client: cli, Namespace: namespace, Lookup: lookup, Naming: naming, RefusedNames: names, Log: log})
}
