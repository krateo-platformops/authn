package main

import (
	"errors"
	"time"

	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/certrenewal"
	"github.com/krateo-platformops/authn/internal/credentialreaders"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/identitybackfill"
	"github.com/krateo-platformops/authn/internal/logintimes"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/authn/internal/routes/usernames"
	"github.com/krateo-platformops/authn/internal/signinmetrics"
	"github.com/rs/zerolog"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// componentConfig is what main builds the components that write or read
// session Secrets from.
type componentConfig struct {
	RestConfig *rest.Config
	// Naming is how session Secrets are named (sessionNaming): every
	// component below gets it, so none can name or read a Secret otherwise.
	Naming storage.Naming
	Log    zerolog.Logger
	Audit  *auditlog.Controller

	// The login generator's.
	KubernetesURL string
	ClusterName   string
	CertDuration  time.Duration

	// ReservedPrefixes are the delegation policies' group prefixes: no
	// credential is issued to an identity with a group under one
	// (kubeconfig.ReservedGroupPrefixes). None by default.
	ReservedPrefixes []string

	// GroupNames is the operator's rule about group names
	// (kubeconfig.WithGroupNames): reserved names, and full paths.
	GroupNames kubeconfig.GroupNames

	// RefusedNames is the operator's rule about usernames nobody holds
	// (kubeconfig.WithRefusedNames).
	RefusedNames kubeconfig.RefusedNames

	// LoginTimesNamespace is where each person's sign-in times are recorded
	// (internal/logintimes); empty records none.
	LoginTimesNamespace string

	// PeopleNamespace is where each person's Person object is written
	// (internal/people); empty writes none.
	PeopleNamespace string
	// PeopleIncludeGroups writes status.issuedGroups on the Person object.
	PeopleIncludeGroups bool
	// PeopleIncludeAccount writes status.account on the Person object.
	PeopleIncludeAccount bool
	// PeopleKeepOwner keeps whose a username is on the Person object, and uses it
	// when there is no session Secret (checkKeepOwner).
	PeopleKeepOwner bool
	// BlockedList is what is done with the list of blocked people, in PeopleNamespace.
	BlockedList people.ListMode

	// ReaderRoles are the Roles that hold the names of persons'
	// credential Secrets (internal/credentialreaders); none writes nothing.
	ReaderRoles []string

	// authn's own identity's, for the renewer and the backfill.
	SelfUsername        string
	StorageNamespace    string
	ServiceCertDuration time.Duration
	RenewalThreshold    float64
}

// components are the session-Secret components main runs: the login
// generator, and the options of the renewer and the backfill, which the
// leader builds from them (the backfill's namespaces are resolved when it
// runs).
type components struct {
	Generator kubeconfig.Generator
	// RequestConfig is what everything that serves a request builds its
	// Kubernetes clients from (requestConfig).
	RequestConfig *rest.Config
	// People writes the Person objects: the generator's sign-ins and step-ups,
	// and the reserve and release routes. Nil when people.namespace is empty.
	People *people.Recorder
	// Blocks reads whether a person is blocked (authn#260); nil when
	// people.namespace is empty, which blocks nobody.
	Blocks kubeconfig.BlockReader
	// Persons reads whether a username is blocked, and retired, for the check and
	// the reserve routes; nil when people.namespace is empty.
	Persons usernames.PersonReader
	// Owners reads whose a username is from the Person objects, for everything
	// that decides about a name; nil when people.keepOwner is off.
	Owners storage.OwnersReader
	// PeopleReconcileStore is the leader's reconcile's own Store, on its own
	// client; nil when people.namespace is empty.
	PeopleReconcileStore people.Store
	// BlockedList is written by the end and unblock routes, ReconcileBlockedList
	// by the leader, on its own client; nil when the list is off.
	BlockedList          *people.BlockedList
	ReconcileBlockedList *people.BlockedList
	// ReconcileReaders is the leader's, on its own client; nil without
	// credentialReaders.
	ReconcileReaders *credentialreaders.Readers
	Renewer          certrenewal.Options
	Backfill         identitybackfill.Options
}

// checkKeepOwner refuses to keep the owner without the namespace of the Person
// objects, where it is kept.
func checkKeepOwner(keep bool, peopleNamespace string) error {
	if keep && peopleNamespace == "" {
		return errors.New("AUTHN_PEOPLE_KEEP_OWNER (people.keepOwner) needs people.namespace (AUTHN_PEOPLE_NAMESPACE)")
	}
	return nil
}

// requestConfig is a copy of rc without client-go's own limit of 5 requests a
// second. A client that serves requests is shared by all of them, and a sign-in
// sends several: with the limit, a few people signing in at the same moment wait
// for each other until the reads of the block run out of time, and are refused.
// The API server limits its callers itself (API Priority and Fairness). Work in
// the background keeps rc, and with it the limit.
func requestConfig(rc *rest.Config) *rest.Config {
	out := rest.CopyConfig(rc)
	out.QPS = -1
	return out
}

// newComponents builds them, each with c.Naming. main calls only this, so
// TestNewComponentsGiveEveryComponentTheNaming pins the wiring. Call it after
// telemetry.Setup: the generator's counter is made here.
func newComponents(c componentConfig) components {
	forRequests := requestConfig(c.RestConfig)
	genOpts := []kubeconfig.GeneratorOption{
		kubeconfig.Naming(c.Naming),
		kubeconfig.KubernetesURL(c.KubernetesURL),
		kubeconfig.CertDuration(c.CertDuration),
		kubeconfig.ClusterName(c.ClusterName),
		kubeconfig.Log(c.Log),
		kubeconfig.ReservedGroupPrefixes(c.ReservedPrefixes...),
		kubeconfig.WithGroupNames(c.GroupNames),
		kubeconfig.WithRefusedNames(c.RefusedNames),
		kubeconfig.SignIns(signinmetrics.New()),
	}
	if c.LoginTimesNamespace != "" {
		if cli, err := kubernetes.NewForConfig(forRequests); err != nil {
			c.Log.Warn().Err(kerr.Wrap("building the sign-in times client", err)).Msg("sign-in times are not recorded")
		} else {
			genOpts = append(genOpts, kubeconfig.LoginTimes(&logintimes.Recorder{Client: cli, Namespace: c.LoginTimesNamespace, Log: c.Log}))
		}
	}
	readers, reconcileReaders := newCredentialReaders(c, forRequests)
	if readers != nil {
		genOpts = append(genOpts, kubeconfig.Readers(readers))
	}
	var recorder *people.Recorder
	var blocks kubeconfig.BlockReader
	var persons usernames.PersonReader
	var reconcileStore people.Store
	var blockedList, reconcileBlockedList *people.BlockedList
	var owners storage.OwnersReader
	if c.PeopleKeepOwner {
		owners = &people.Blocker{} // without a client nobody can tell, and nobody gets a name without a Secret
	}
	if c.PeopleNamespace != "" {
		if cli, err := dynamic.NewForConfig(forRequests); err != nil {
			c.Log.Warn().Err(kerr.Wrap("building the Person client", err)).Msg("people are not recorded")
		} else {
			recorder = &people.Recorder{Store: people.NewStore(cli, c.PeopleNamespace), Log: c.Log, IncludeGroups: c.PeopleIncludeGroups, IncludeAccount: c.PeopleIncludeAccount, KeepOwner: c.PeopleKeepOwner}
			blocker := &people.Blocker{Store: people.NewStore(cli, c.PeopleNamespace), Log: c.Log}
			blocks, persons = blocker, blocker
			if c.PeopleKeepOwner {
				owners = blocker
			}
			blockedList = people.NewBlockedList(c.BlockedList, cli, c.PeopleNamespace, recorder.Store, c.Log)
			genOpts = append(genOpts, kubeconfig.People(recorder), kubeconfig.Blocks(blocker), kubeconfig.Retired(blocker))
		}
		// The leader's reconcile has a client of its own: a pass over many
		// people must not take the API server's time from the sign-ins.
		if cli, err := dynamic.NewForConfig(c.RestConfig); err != nil {
			c.Log.Warn().Err(kerr.Wrap("building the Person reconcile client", err)).Msg("people are not reconciled")
		} else {
			reconcileStore = people.NewStore(cli, c.PeopleNamespace)
			reconcileBlockedList = people.NewBlockedList(c.BlockedList, cli, c.PeopleNamespace, reconcileStore, c.Log)
		}
	}
	if owners != nil {
		genOpts = append(genOpts, kubeconfig.Owners(owners))
	}
	return components{
		People:               recorder,
		Blocks:               blocks,
		Persons:              persons,
		Owners:               owners,
		PeopleReconcileStore: reconcileStore,
		BlockedList:          blockedList,
		ReconcileBlockedList: reconcileBlockedList,
		ReconcileReaders:     reconcileReaders,
		Generator:            kubeconfig.NewGenerator(forRequests, genOpts...),
		RequestConfig:        forRequests,
		Renewer: certrenewal.Options{
			RestConfig: c.RestConfig,
			Namespace:  c.StorageNamespace,
			CAData:     string(c.RestConfig.CAData),
			ServerURL:  c.KubernetesURL,
			Username:   c.SelfUsername,
			Groups:     []string{kubeconfig.SelfGroup},
			Duration:   c.ServiceCertDuration,
			Threshold:  c.RenewalThreshold,
			Log:        c.Log,
			Audit:      c.Audit,
			Naming:     c.Naming,
		},
		Backfill: identitybackfill.Options{
			RestConfig:   c.RestConfig,
			SelfUsername: c.SelfUsername,
			Log:          c.Log,
			Audit:        c.Audit,
			Naming:       c.Naming,
		},
	}
}

// newCredentialReaders is what writes the credential readers' Roles: one for the
// requests, and one for the leader, whose passes keep client-go's limit. Both are
// nil without Roles.
func newCredentialReaders(c componentConfig, forRequests *rest.Config) (requests, leader *credentialreaders.Readers) {
	if len(c.ReaderRoles) == 0 {
		return nil, nil
	}
	// The Roles are where the credential Secrets are stored.
	ns, err := util.GetOperatorNamespace()
	if err != nil {
		c.Log.Warn().Err(err).Msg("credential readers get no names")
		return nil, nil
	}
	build := func(rc *rest.Config) *credentialreaders.Readers {
		cli, err := kubernetes.NewForConfig(rc)
		if err != nil {
			c.Log.Warn().Err(kerr.Wrap("building the client for the credential readers' Roles", err)).Msg("credential readers get no names")
			return nil
		}
		return credentialreaders.New(cli, ns, c.ReaderRoles, c.SelfUsername, c.Log)
	}
	return build(forRequests), build(c.RestConfig)
}
