package main

import (
	"context"

	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/installations"
	"github.com/rs/zerolog"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// envOneInstallation holds oneInstallation.mode: off, report or refuse.
const envOneInstallation = "AUTHN_ONE_INSTALLATION_MODE"

// startOneInstallation checks whether this is the first authn installation on
// the cluster, before authn issues anything. An error means that authn must not
// start: the mode isn't one, or it is refuse and another installation is the
// first. The Guard returned checks again while authn runs.
func startOneInstallation(ctx context.Context, cfg *rest.Config, mode string, log zerolog.Logger) (*installations.Guard, error) {
	m, err := installations.ParseMode(mode)
	if err != nil {
		return nil, err
	}
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	// Without a namespace the check finds no binding of its own: it says so, and
	// authn starts.
	ns, _ := util.GetOperatorNamespace()
	g := installations.New(installations.Options{Client: client, Namespace: ns, Mode: m, Log: log})
	return g, g.Start(ctx)
}
