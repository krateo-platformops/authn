package main

import (
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/people"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// okf-feature: blocked-people-policy
func TestBlockedListMode(t *testing.T) {
	for value, want := range map[string]people.ListMode{"": people.ListOff, "off": people.ListOff, "report": people.ListReport, "refuse": people.ListRefuse} {
		got, err := blockedListMode(value, "people")
		require.NoError(t, err, value)
		assert.Equal(t, want, got, value)
	}
	_, err := blockedListMode("on", "people")
	require.ErrorContains(t, err, envBlockedList+": the mode must be off, report or refuse")
	_, err = blockedListMode("off", "")
	require.NoError(t, err)
	for _, mode := range []string{"report", "refuse"} {
		_, err = blockedListMode(mode, "")
		require.ErrorContains(t, err, "needs people.namespace", mode)
	}
}

// Off, nothing can read or write the list. On, the routes and the leader have it.
func TestNewComponentsHaveTheBlockedListOnlyWhenItIsOn(t *testing.T) {
	build := func(mode people.ListMode) components {
		return newComponents(componentConfig{RestConfig: &rest.Config{Host: "http://127.0.0.1:1"}, Log: zerolog.Nop(),
			CertDuration: time.Hour, PeopleNamespace: "people", BlockedList: mode})
	}
	for _, mode := range []people.ListMode{"", people.ListOff} {
		c := build(mode)
		assert.Nil(t, c.BlockedList, mode)
		assert.Nil(t, c.ReconcileBlockedList, mode)
		assert.Nil(t, sessionsOptions(routeOptions{People: c.People, BlockedList: c.BlockedList}).BlockedList)
	}
	c := build(people.ListRefuse)
	require.NotNil(t, c.BlockedList)
	require.NotNil(t, c.ReconcileBlockedList)
	assert.Equal(t, people.ListRefuse, c.BlockedList.Mode)
	assert.Same(t, c.BlockedList, sessionsOptions(routeOptions{People: c.People, BlockedList: c.BlockedList}).BlockedList)
}
