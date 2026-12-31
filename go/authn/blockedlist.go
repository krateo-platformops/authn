package main

import (
	"errors"
	"fmt"

	"github.com/krateo-platformops/authn/internal/people"
)

// envBlockedList holds what is done with the list of blocked people: off,
// report or refuse.
const envBlockedList = "AUTHN_PEOPLE_BLOCKED_LIST"

// blockedListMode reads envBlockedList. The list is written where the Person
// objects are, so it needs their namespace.
func blockedListMode(value, peopleNamespace string) (people.ListMode, error) {
	mode, err := people.ParseListMode(value)
	if err != nil {
		return mode, fmt.Errorf("%s: %w", envBlockedList, err)
	}
	if mode != people.ListOff && peopleNamespace == "" {
		return mode, errors.New(envBlockedList + " needs people.namespace (AUTHN_PEOPLE_NAMESPACE)")
	}
	return mode, nil
}
