package main

import (
	"encoding/json"
	"fmt"
)

// kubeconfigFor is the static kubeconfig of a session. It holds the server
// URL, the system CA (no certificate-authority-data) and the exec entry that
// runs this binary; nothing secret. Values are JSON strings, which YAML reads.
func kubeconfigFor(server, exe, grant string) string {
	q := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	return fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: krateo-pam
  cluster:
    server: %s
users:
- name: krateo-pam
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: %s
      args: ["credential"]
      interactiveMode: Never
contexts:
- name: %s
  context:
    cluster: krateo-pam
    user: krateo-pam
current-context: %s
`, q(server), q(exe), q("krateo-pam:"+grant), q("krateo-pam:"+grant))
}
