package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
)

// kubeconfigFor is the static kubeconfig of a session. It holds the server
// URL, the system CA, or --certificate-authority's PEM as certificate-authority-data (a CA is not a secret) and the exec entry that
// runs this binary; nothing secret. Values are JSON strings, which YAML reads.
func kubeconfigFor(server, exe, grant string, caPEM []byte) string {
	ca := ""
	if len(caPEM) > 0 {
		ca = "    certificate-authority-data: " + base64.StdEncoding.EncodeToString(caPEM) + "\n"
	}
	q := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	return fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: krateo-pam
  cluster:
    server: %s
%susers:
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
`, q(server), ca, q(exe), q("krateo-pam:"+grant), q("krateo-pam:"+grant))
}
