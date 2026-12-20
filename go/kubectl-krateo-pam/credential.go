package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// execCredential is the part of client.authentication.k8s.io/v1 the plugin
// prints.
type execCredential struct {
	APIVersion string               `json:"apiVersion"`
	Kind       string               `json:"kind"`
	Status     execCredentialStatus `json:"status"`
}

type execCredentialStatus struct {
	Token               string `json:"token"`
	ExpirationTimestamp string `json:"expirationTimestamp"`
}

func newExecCredential(token string, expiry time.Time) execCredential {
	return execCredential{
		APIVersion: "client.authentication.k8s.io/v1",
		Kind:       "ExecCredential",
		Status:     execCredentialStatus{Token: token, ExpirationTimestamp: expiry.UTC().Format(time.RFC3339)},
	}
}

// runCredential is `credential`: stdout carries exactly one ExecCredential or
// nothing; everything else goes to stderr.
func runCredential(stdout, stderr io.Writer, getenv func(string) string, fetch func(string) (string, time.Time, error)) int {
	path := getenv(socketEnv)
	if path == "" {
		fmt.Fprintln(stderr, "krateo-pam: not inside a session; run 'kubectl krateo-pam session --grant <grant>' and use kubectl in that shell")
		return 1
	}
	tok, exp, err := fetch(path)
	if err != nil {
		fmt.Fprintf(stderr, "krateo-pam: %v\n", err)
		return 1
	}
	if err := json.NewEncoder(stdout).Encode(newExecCredential(tok, exp)); err != nil {
		fmt.Fprintf(stderr, "krateo-pam: %v\n", errors.New("cannot write the credential"))
		return 1
	}
	return 0
}
