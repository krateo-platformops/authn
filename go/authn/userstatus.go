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
// themselves. Its client is its own: it must not use up the rate limit the
// sign-ins write with.
func runUserStatus(ctx context.Context, cfg *rest.Config, namespace string, naming storage.Naming, log zerolog.Logger) {
	rc := rest.CopyConfig(cfg)
	cli, err := dynamic.NewForConfig(rc)
	if err != nil {
		log.Warn().Err(kerr.Wrap("building the basic User client", err)).Msg("basic User names are not checked")
		return
	}
	lookup, err := kubeconfig.NewNameLookup(rc)
	if err != nil {
		log.Warn().Err(kerr.Wrap("building the name lookup", err)).Msg("basic User names are not checked")
		return
	}
	go userstatus.Run(ctx, userstatus.Options{Client: cli, Namespace: namespace, Lookup: lookup, Naming: naming, Log: log})
}
