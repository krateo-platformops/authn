# kubectl-krateo-pam

A `kubectl` exec credential plugin for authn's break-glass exchange (`POST /pam/exchange`). It is the client
for privileged access through the PAM gateway: one **session** per grant, in a shell whose `kubectl` uses an
access-only kubeconfig. It changes nothing on the authn server or the gateway.

For auditors it has [`replay`](#replay-a-recorded-session), which opens a recorded session.

## Install

Each authn release carries, as assets of its GitHub Release (`<tag>` is the release tag):

- `kubectl-krateo-pam_<tag>_<os>_<arch>.tar.gz` for `darwin` and `linux`, `amd64` and `arm64` (the binary, `LICENSE`, this README);
- `kubectl-krateo-pam_<tag>_checksums.txt` (sha256);
- a `<file>.sigstore.json` cosign bundle for every archive and for the checksums file.

```console
$ TAG=<tag>; OS=linux; ARCH=amd64     # os: darwin|linux, arch: amd64|arm64
$ gh release download "$TAG" -R krateo-platformops/authn -p "kubectl-krateo-pam_${TAG}_${OS}_${ARCH}.tar.gz*" -p "kubectl-krateo-pam_${TAG}_checksums.txt*"
$ tar -xzf "kubectl-krateo-pam_${TAG}_${OS}_${ARCH}.tar.gz"
$ install "kubectl-krateo-pam_${TAG}_${OS}_${ARCH}/kubectl-krateo-pam" /usr/local/bin/   # any directory on PATH
$ kubectl krateo-pam version
```

With the binary on `PATH`, `kubectl krateo-pam ...` works as a kubectl plugin.

### Verify

The archives are signed keyless (Sigstore, through the release workflow's GitHub OIDC identity), and have a
GitHub build-provenance attestation. Check the signature and the checksum:

```console
$ cosign verify-blob \
    --bundle "kubectl-krateo-pam_${TAG}_${OS}_${ARCH}.tar.gz.sigstore.json" \
    --certificate-identity-regexp '^https://github.com/krateo-platformops/authn/.github/workflows/release-tag.yaml@refs/tags/' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "kubectl-krateo-pam_${TAG}_${OS}_${ARCH}.tar.gz"
$ cosign verify-blob --bundle "kubectl-krateo-pam_${TAG}_checksums.txt.sigstore.json" \
    --certificate-identity-regexp '^https://github.com/krateo-platformops/authn/.github/workflows/release-tag.yaml@refs/tags/' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "kubectl-krateo-pam_${TAG}_checksums.txt"
$ sha256sum --ignore-missing -c "kubectl-krateo-pam_${TAG}_checksums.txt"     # shasum -a 256 -c on macOS
$ gh attestation verify "kubectl-krateo-pam_${TAG}_${OS}_${ARCH}.tar.gz" -R krateo-platformops/authn
```

To build from source instead: `cd go/kubectl-krateo-pam && go build -trimpath -o kubectl-krateo-pam .`

## Use

```console
$ kubectl krateo-pam session --grant <grant> \
    --authn https://<authn host> \
    --issuer https://<keycloak host>/realms/<realm> \
    --server https://<gateway host>/pam/k8s \
    --oidc-config <OIDCConfig name of the CLI client>
krateo-pam: opening the browser for a step-up sign-in (OTP)...
krateo-pam: grant <grant> active; the access token is valid until 15:42Z and renews in the background
krateo-pam: this shell uses an access-only kubeconfig; type 'exit' to end the session
$ kubectl get pods -A
$ exit
krateo-pam: session ended; the tokens were held in memory only and are gone
```

| Flag (env) | Default | Meaning |
|---|---|---|
| `--grant` | required | The approved Grant to open a session for |
| `--authn` (`KRATEO_PAM_AUTHN`) | required | authn's public base URL |
| `--issuer` (`KRATEO_PAM_ISSUER`) | required | The OIDC issuer; the plugin reads its discovery document for the authorization endpoint (`/strategies` leaves out an OIDCConfig with `listed: false`) |
| `--server` (`KRATEO_PAM_SERVER`) | required | The gateway's `/pam/k8s` URL, written into the session's kubeconfig |
| `--oidc-config` (`KRATEO_PAM_OIDC_CONFIG`) | required | authn's OIDCConfig for the CLI client (`/oidc/stepup?name=`) |
| `--client-id` (`KRATEO_PAM_CLIENT_ID`) | `krateo-pam-cli` | The public OIDC client, with PKCE S256 and the redirect URI `http://127.0.0.1:8250/callback` |
| `--acr` | `gold` | `acr_values` of the step-up request (must be one of the OIDCConfig's `stepUp.acrValues`) |
| `--max-age` | `240s` | `max_age` of the request; must be under `--step-up-max-age`, so a fresh token keeps a margin |
| `--step-up-max-age` (`KRATEO_PAM_STEP_UP_MAX_AGE`) | `5m` | Mirrors authn's `pam.stepUpMaxAge`; set it if the operator changed that value. Must be over 30s. It decides whether a renewal reuses the step-up token |
| `--certificate-authority` (`KRATEO_PAM_CA`) | system roots | A PEM file of an extra CA (an internal CA): trusted, with the system roots, for discovery, authn and the gateway. Its PEM is written into the session kubeconfig as `certificate-authority-data` (a CA is not a secret). A file with no PEM certificate is refused |
| `--scope` | `openid profile email` | The scopes requested |
| `--callback-port` | `8250` | The loopback port of the callback |
| `--browser-command` | OS browser | A command that receives the authorization URL as its only argument (used by tests) |
| `--shell` | `$SHELL` | The shell to start |

`--authn`, `--issuer` and `--server` must be `https`; `http` is accepted only for `127.0.0.1` and `localhost`.

## The session

1. `session` makes a fresh `0700` directory with a static kubeconfig (server URL, the system CA or `--certificate-authority`, an exec entry
   running this binary as `credential`) and a Unix socket, `0600`.
2. It signs the person in: authorization request with PKCE S256, a random `state`, `acr_values` and `max_age`;
   a callback listener on `127.0.0.1` only that accepts one callback within 5 minutes; then `POST /oidc/stepup`
   (the step-up token) and `POST /pam/exchange` (the grant-bound `krateo-pam` token).
3. It starts the shell with `KUBECONFIG=<dir>/kubeconfig`, `KRATEO_PAM_SOCKET=<dir>/socket` and `KUBECACHEDIR=<dir>/cache` (any inherited `KUBECACHEDIR` is replaced), so kubectl's discovery and HTTP cache for the gateway host go into the session directory instead of `~/.kube/cache`.
4. Each `kubectl` command runs `kubectl-krateo-pam credential`, which asks the socket for the current token and
   prints one `ExecCredential` on stdout. Outside a session it exits non-zero and points to `session`.
5. About 60 seconds before the token expires the session renews it: if the step-up token is still young enough
   (`--step-up-max-age`, less a 30 second margin) it exchanges again with no browser; otherwise it runs the
   browser step-up again. With the default 10 minute token that is a renewal about every 9 minutes, usually with a
   new OTP. authn never issues a token that outlives the Grant, so a token that comes back shorter than the
   longest seen, or that does not end later than the previous one, is capped at the Grant's end: the session
   logs `the grant ends at HH:MMZ; the access token is not renewed past it` once and renews no more. Access ends
   at the Grant's end; the shell stays open, and `exit` ends the session. If the first token is already capped
   (the Grant is shorter than the token's life), this is seen at the first renewal, which may cost one OTP.
   When authn answers that the grant has ended (`grant_expired`, `grant_revoked`, `grant_not_active`) it also
   stops renewing and says so on stderr; the token works until its own expiry. Renewals are never started less
   than 10 seconds apart.
6. When the shell exits (or the session gets SIGTERM/SIGHUP, which it passes to the shell) it overwrites the
   tokens in memory, removes the directory and exits with the shell's status.

A refusal by authn is shown with its cause (`details.causes[0].reason`) and what the caller should do, and
`credential` exits non-zero so `kubectl` prints it. The gateway's own answers to `kubectl` are unchanged.

## Replay a recorded session

An auditor opens the recording of a session. The command signs the person in with the second factor, exchanges that sign-in at authn
(`POST /exchange`) for a token addressed to `krateo-pam-replay`, and gets the recording from the gateway.

```console
$ export KRATEO_PAM_GATEWAY=https://<gateway host> KRATEO_PAM_AUTHN=https://<authn host>
$ export KRATEO_PAM_ISSUER=https://<keycloak host>/realms/<realm> KRATEO_PAM_OIDC_CONFIG=<OIDCConfig name of the CLI client>
$ kubectl krateo-pam replay --list 2026-01-15
RECORDING                                        START                 USER   NAMESPACE/POD  DURATION  STATE     NOTE
2026-01-15/0b9f4c1e-1111-4222-8333-444455556666  2026-01-15T09:00:00Z  alice  shop/api-0     1m30s     complete
$ kubectl krateo-pam replay 2026-01-15/0b9f4c1e-1111-4222-8333-444455556666                          # the text, on the terminal
$ kubectl krateo-pam replay 2026-01-15/0b9f4c1e-1111-4222-8333-444455556666 | asciinema play -s 2 -  # as it looked
$ kubectl krateo-pam replay 2026-01-15/0b9f4c1e-1111-4222-8333-444455556666 --output session.cast    # into a file
```

**The name** of a recording is `<day>/<session id>`: the UTC day the session **started**, and the session's id. Both are in the session's
audit records, and `--list <day>` prints the names of a day. Every run signs the person in, and the gateway keeps an audit record of every
list and every opening. A list checks no recording; opening one does.

**What is written.** A recording holds whatever a terminal showed, also control sequences that could act on the terminal of the person who
plays it (write the clipboard, make the terminal type, print, clear the scrollback). So:

- On a terminal: the text only, with no control sequence at all. A full-screen program is hard to read this way.
  A line before the recorded text and one after it carry the same random word: nothing between them is a message of the command. The
  recording's markers, such as the one that says why it ended, follow on stderr.
- To a pipe or with `--output`: an asciicast v2 recording that keeps the text, the colours, the cursor movements and the alternate screen,
  and leaves out every other sequence. A size above 1000x1000 is cut to that. A message says how much was taken out or changed.
- With `--raw`: the recording byte for byte. Playing it can act on your terminal. It is refused when standard output is a terminal.

The recording is received whole, in memory, before anything is written: one that breaks off is never written, and the messages (on stderr)
come before a player starts to draw. `--output` makes a new file with mode `0600`, and refuses a file that exists unless `--overwrite` is given.
The file gets its name only when it is whole; on a file system without hard links it is written directly, and a message says so.
A recording can hold secrets that were on the screen: prefer the pipe to a file, and never upload it.

**Was it checked?** The gateway checks that a recording is intact, and shows none that is not. To compare it with the session's
closing audit record, give its two numbers with `--expect-pieces` and `--expect-head-sha256`. Without them the command says that the recording was not compared.

| Exit code | Meaning | Written |
|---|---|---|
| `0` | The recording is whole. stderr says whether it was compared with the closing audit record | yes |
| `1` | Another failure: the sign-in, the network, TLS, a wrong `--gateway`, the output file | no |
| `2` | A wrong command line, or the `--output` file exists. Nobody was asked to sign in | no |
| `3` | The recording is **incomplete**: it has no end, because the session still runs or its recording was cut short | yes |
| `4` | authn or the gateway refused: no second factor, a sign-in that is too old, the audience, not in the auditors' group, one's own session | no |
| `5` | No such recording | no |
| `6` | The recording is **not intact**, does not match the `--expect-*` values, or the answer does not say clearly how the check went or whether it is complete | no |
| `7` | Try again later: the service is busy or unavailable, or could not write its audit record | no |
| `8` | The answer broke off, or passed `--max-bytes`, `--timeout` or the limits of a list (200 pages, 16 MiB) | no |

With a pipe the shell shows the player's exit code; `set -o pipefail` shows a failure of this command. A list that breaks off after its
first page prints what it has, says that it is not whole, and exits with the code of the failure.

| Flag (env) | Default | Meaning |
|---|---|---|
| `--gateway` (`KRATEO_PAM_GATEWAY`) | required | The gateway's base URL, without a path |
| `--list` | | List the recordings of this UTC day instead of opening one |
| `--output`, `--overwrite` | standard output | Write to this new file; replace it if it exists |
| `--raw` | off | Byte for byte, see above |
| `--expect-pieces`, `--expect-head-sha256` | | The numbers of the closing audit record; only together |
| `--timeout` | `21m` | The longest the gateway may take for its whole answer: a recording, or all pages of a list |
| `--max-bytes` | `536870912` | The largest recording accepted. It is held in memory |

The sign-in flags of `session` (`--authn`, `--issuer`, `--oidc-config`, `--client-id`, `--acr`, `--max-age`, `--step-up-max-age`,
`--certificate-authority`, `--scope`, `--callback-port`, `--browser-command`) are the same here.

It needs, on the servers: `krateo-pam-replay` in authn's `audienceExchange.audiences` (`ttl: 5m`, `stepUpMaxAge: 5m`), the gateway's replay
service (`sessionReplay` of agentgateway-policies) with its auditors' group, and an auditor whose groups are let in by the CLI client's
OIDCConfig (`allowedGroups`).

## Security properties

- No token on disk, in argv, in the environment or in logs. Tokens live in the `session` process's memory.
  The environment carries only `KUBECONFIG`, the socket path and `KUBECACHEDIR`. Nothing of the session is left behind: the kubectl cache (which holds no credential) is removed with the directory. `KUBECACHEDIR` is honoured by kubectl 1.25 and later (cli-runtime `genericclioptions/config_flags.go`, `getDefaultCacheDir`); an older kubectl ignores it and writes `~/.kube/cache`, which holds no credential either.
- The socket sits in a `0700` directory, and the session checks the peer's uid (`SO_PEERCRED` on linux,
  `LOCAL_PEERCRED` on darwin) against its own. It serves only the `krateo-pam` token, never the step-up token.
- The callback listener binds `127.0.0.1` only, checks `state`, accepts one callback, and ends after 5 minutes.
- `credential` writes only the `ExecCredential` to stdout; every message goes to stderr.
- `replay` holds its two tokens in memory for one run. They go to authn and to `--gateway` in a header, never into a URL, an argument, a file or
  a message, also when a server's answer repeats one. A redirect is not followed.
- The plugin cannot widen a grant: authn and the gateway re-read the Grant on every exchange and request.
- Go cannot guarantee that every copy of a token leaves memory (strings are immutable and the runtime may copy
  them); the plugin overwrites the buffers it holds and relies on the process ending.

## Limits

- Browser sign-in needs a browser on the machine that runs `session`. Over SSH, forward the callback port:
  `ssh -L 8250:127.0.0.1:8250 <host>`, and open the printed URL locally. Keycloak's device grant returns
  tokens, not the authorization code that `/oidc/stepup` takes.
- One session targets one grant; start another shell for another grant.
- Same-uid processes can reach the socket: a process that runs as you can ask for the token, as it could read
  the memory of your other processes. Use a separate user for stronger separation.
- A renewal that needs a new step-up opens the browser while you work; if the sign-in fails, the session stops
  renewing and the token ends at its expiry.
- Needs, outside this module: a public Keycloak client (`krateo-pam-cli`) and a second OIDCConfig with
  `listed: false` and a `stepUp` block.
