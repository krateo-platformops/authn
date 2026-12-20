#!/usr/bin/env bash
# The --browser-command of kubectl-krateo-pam in pam-plugin.sh: takes the authorization URL the plugin built, signs
# the test user in on Keycloak with curl (password form, then the OTP form, as lib.sh's authorize does), and GETs the
# redirect to the plugin's loopback callback, as a browser would. If anything fails it sends the callback an error
# (state kept), so the plugin stops at once instead of waiting 5 minutes.
#
# Env (set by pam-plugin.sh): PAM_E2E_USER, TEST_PASSWORD, TOTP_SEED, PAM_E2E_STATE (a directory that outlives
# the call: Keycloak refuses an OTP code reused in its 30s window, so the last window used per user is kept there).
# Test users and the seed come only from the e2e's own realm setup.
# shellcheck disable=SC2034 # the variables below are read by lib.sh
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
URL=${1:?usage: pam-browser.sh <authorization URL>}
: "${PAM_E2E_USER:?}" "${TEST_PASSWORD:?}" "${TOTP_SEED:?}" "${PAM_E2E_STATE:?}"
TEST_USER=$PAM_E2E_USER
exec >> "$PAM_E2E_STATE/browser.log" 2>&1 # the plugin starts this with no output: keep what it says
W=$(mktemp -d "$PAM_E2E_STATE/browser.XXXXXX")
trap 'rm -rf "$W"' EXIT
CURL_X=()
FAILS=()
URL_HAS_PKCE=1 # the plugin's URL carries its own code_challenge
# shellcheck source=lib.sh
. "$HERE/lib.sh"

STATE=$(qparam "$URL" state)
REDIRECT_URI=$(qparam "$URL" redirect_uri | sed -E 's/%3A/:/g; s/%2F/\//g')
[[ -n "$STATE" && -n "$REDIRECT_URI" ]] || { echo "pam-browser: no state or redirect_uri in the URL" >&2; exit 2; }

fail_callback() {
  echo "pam-browser: $*" >&2
  curl -sS -o /dev/null "$REDIRECT_URI?error=e2e_browser_failed&state=$STATE" || true
  exit 1
}

STATE_FILE=$PAM_E2E_STATE/otp-last-step-$TEST_USER
[[ -f "$STATE_FILE" ]] && LAST_STEP=$(cat "$STATE_FILE")
authorize "$W/jar" "$URL" || fail_callback "Keycloak sign-in failed for $TEST_USER"
echo "$LAST_STEP" > "$STATE_FILE"
[[ -n "$CODE" ]] || fail_callback "no code"
echo "pam-browser: $TEST_USER signed in (forms: $PAGES), calling back" >&2
curl -sS -o /dev/null -w 'pam-browser: callback answered HTTP %{http_code}\n' "$REDIRECT_URI?code=$CODE&state=$STATE" >&2
