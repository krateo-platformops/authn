// Command kubectl-krateo-pam is a kubectl exec credential plugin for authn's
// break-glass exchange (POST /pam/exchange). `session` signs the person in
// with a step-up, exchanges for a grant-bound token and starts a shell whose
// kubeconfig gets that token from the session through a Unix socket;
// `credential` is the exec plugin kubectl runs. `replay` opens a recorded
// session for an auditor, with a token of its own from POST /exchange.
package main

import (
	"fmt"
	"os"
	"time"
)

const usage = `usage:
  kubectl krateo-pam session --grant <name> --authn <url> --issuer <url> --server <url> --oidc-config <name>
  kubectl krateo-pam replay <day>/<session id> --gateway <url> --authn <url> --issuer <url> --oidc-config <name>
                            [--output <file> [--overwrite]] [--raw] [--expect-pieces <n> --expect-head-sha256 <hash>]
  kubectl krateo-pam replay --list <day> --gateway <url> --authn <url> --issuer <url> --oidc-config <name>
  kubectl krateo-pam credential     (run by kubectl inside a session; not for direct use)
  kubectl krateo-pam version
`

// version is set at build time (-ldflags "-X main.version=<tag>").
var version = "dev"

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	switch args[0] {
	case "session":
		return runSession(args[1:])
	case "replay":
		return runReplay(args[1:])
	case "credential":
		return runCredential(os.Stdout, os.Stderr, os.Getenv, func(p string) (string, time.Time, error) { return fetchToken(p) })
	case "version", "--version":
		fmt.Println("kubectl-krateo-pam", version)
		return 0
	case "-h", "--help", "help":
		fmt.Fprint(os.Stderr, usage)
		return 0
	}
	fmt.Fprintf(os.Stderr, "krateo-pam: unknown command %q\n%s", args[0], usage)
	return 2
}
