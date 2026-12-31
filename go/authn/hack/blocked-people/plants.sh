# shellcheck shell=bash
# The mistakes blocked-people.sh can plant into the rendered chart, to prove that its checks notice them. Sourced.
#
# plant <name>: the rendered blocked-people.yaml on stdin, the same with the mistake on stdout.
# expected <name>: the check that must be the first to fail (a part of "<section>: <what>").

# In this order all-plants runs them: the last two leave the most to clean up.
# shellcheck disable=SC2034 # used by blocked-people.sh
PLANTS=(wrong-field not-found-deny not-found-deny-fail human-only no-subresources no-connect warn-in-refuse part-of-name
  any-case no-has no-match-conditions guard-no-delete fail-closed guard-no-namespace)

plant() {
  local names='request.userInfo.username in params.spec.usernames'
  case $1 in
    # A field the kind doesn't have: the API server accepts the policy, and it never refuses anybody.
    wrong-field) sed 's/params\.spec\.usernames/params.spec.names/g' ;;
    # Without effect of its own, because failurePolicy Ignore covers it: only the stored binding shows it.
    not-found-deny) sed 's/parameterNotFoundAction: Allow/parameterNotFoundAction: Deny/' ;;
    not-found-deny-fail) sed 's/parameterNotFoundAction: Allow/parameterNotFoundAction: Deny/; s/failurePolicy: Ignore/failurePolicy: Fail/' ;;
    human-only) sed "s/ || 'krateo:principal:delegated' in request.userInfo.groups//" ;;
    no-subresources) sed 's#resources: \["\*/\*"\]#resources: ["*"]#' ;;
    no-connect) sed 's/, "CONNECT"\]/]/' ;;
    # The last binding of the file is the one that refuses people; the guard's stays.
    warn-in-refuse) sed '/parameterNotFoundAction:/,$ s/validationActions: \["Deny"\]/validationActions: ["Warn"]/' ;;
    part-of-name) sed "s/$names/params.spec.usernames.exists(n, request.userInfo.username.contains(n))/" ;;
    any-case) sed "s/$names/params.spec.usernames.exists(n, n.lowerAscii() == request.userInfo.username.lowerAscii())/" ;;
    # An error in the expression where the list has no names: failurePolicy Ignore hides it, the metrics don't.
    no-has) sed 's/has(params\.spec) \&\& has(params\.spec\.usernames) \&\& //' ;;
    no-match-conditions) awk '/^  matchConditions:/ {skip=1} /^  validations:/ {skip=0} !skip' ;;
    guard-no-delete) sed 's/\["CREATE", "UPDATE", "DELETE"\]/["CREATE", "UPDATE"]/' ;;
    fail-closed) sed 's/failurePolicy: Ignore/failurePolicy: Fail/' ;;
    guard-no-namespace) sed "s/request.userInfo.username == 'system:serviceaccount:kube-system:namespace-controller'/false/" ;;
    *) return 1 ;;
  esac
}

expected() {
  case $1 in
    wrong-field) echo "accepted: no type warnings" ;;
    not-found-deny) echo "similar: the stored binding" ;;
    not-found-deny-fail) echo "similar: no object at all" ;;
    human-only) echo "delegated: " ;;
    no-subresources) echo "listed: on the list: a ServiceAccount token" ;;
    no-connect) echo "listed: on the list: exec" ;;
    warn-in-refuse) echo "listed: on the list: create" ;;
    part-of-name) echo "similar: alice2" ;;
    any-case) echo "similar: Alice" ;;
    no-has) echo "similar: evaluation errors" ;;
    no-match-conditions) echo "by hand: authn's ServiceAccount" ;;
    guard-no-delete) echo "guard: the administrator deletes" ;;
    fail-closed) echo "kind missing: " ;;
    guard-no-namespace) echo "namespace: the namespace" ;;
  esac
}
