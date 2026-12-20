package main

import (
	"errors"
	"sync"
	"time"
)

// holder keeps the current krateo-pam token in memory. It never holds the
// step-up token.
type holder struct {
	mu      sync.Mutex
	token   []byte
	expiry  time.Time
	failure string
}

func (h *holder) set(token string, expiry time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	zero(h.token)
	h.token = []byte(token)
	h.expiry = expiry
	h.failure = ""
}

// fail records why the token will not be renewed.
func (h *holder) fail(msg string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.failure = msg
}

func (h *holder) expires() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.expiry
}

// get returns the token while it is unexpired, else why there is none.
func (h *holder) get(now time.Time) (string, time.Time, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.token) == 0 || !now.Before(h.expiry) {
		if h.failure != "" {
			return "", time.Time{}, errors.New("the session has no valid token: " + h.failure)
		}
		return "", time.Time{}, errors.New("the session has no valid token: it expired and was not renewed")
	}
	return string(h.token), h.expiry, nil
}

func (h *holder) wipe() {
	h.mu.Lock()
	defer h.mu.Unlock()
	zero(h.token)
	h.token = nil
	h.expiry = time.Time{}
}

// zero overwrites b, as far as Go allows (strings made from it earlier are
// copies the runtime may still hold until they are collected).
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
