# shellcheck shell=bash
# The mistakes last-refused.sh can plant into the policy that records, to prove that its checks notice them. Sourced.
#
# plant <name>: the rendered MutatingAdmissionPolicies on stdin, the same with the mistake on stdout.
# expected <name>: the check that must be the first to fail (a part of "<section>: <what>").

# shellcheck disable=SC2034 # used by last-refused.sh
PLANTS=(every-write other-expression takes-nothing takes-all generated-name lost-at-replace writer-creates writer-changes restless not-idle never no-limit fail-closed)

plant() {
  case $1 in
    every-write) sed 's/^      variables\.allowed ? variables\.stored :$/      false ? variables.stored :/' ;;
    # Another decision than the validating policy's: the groups the object had before don't count.
    other-expression) sed 's/(variables\.groups + (variables\.takesAway ? \[\] : variables\.before))\.filter/(variables.groups).filter/' ;;
    # Nobody owns an object, or everybody does.
    takes-nothing) sed "s/'mayTakeAway' in w/false/" ;;
    takes-all) sed "s/'mayTakeAway' in w/true/" ;;
    # As the validating policy has it, which runs when the name is there.
    generated-name) sed "s/(has(object\.metadata\.generateName) ? object\.metadata\.generateName : '') + '?'/''/" ;;
    # Put back only where the writer sends the annotation, too.
    lost-at-replace) sed 's/filter(k, k in variables\.wanted \&\& !(/filter(k, k in variables.wanted \&\& (!variables.allowed || k in variables.sent) \&\& !(/; s/(!has(object\.metadata\.annotations) \&\& variables\.keys\.exists(k, k in variables\.wanted) ?$/(!has(object.metadata.annotations) \&\& !variables.allowed ?/' ;;
    # What a writer sends stays where nothing is stored.
    writer-creates) sed 's/k in variables\.sent \&\& !(k in variables\.wanted)/false/; s/size(variables\.sent) > 0 \&\& /false \&\& /' ;;
    # What a writer sends stays where something is stored.
    writer-changes) sed 's/variables\.sent\[k\] == variables\.wanted\[k\]/(variables.allowed || variables.sent[k] == variables.wanted[k])/' ;;
    # Every write by an account that isn't listed counts, also one that changes nothing.
    restless) sed '/^  - name: unchanged$/{n;s/expression: .*/expression: "false"/;}' ;;
    # Something new at every write of an object with a record.
    not-idle) sed "s#\\[JSONPatch{op: 'remove', path: '/metadata/annotations'}\\] : \\[\\])#& + (variables.keys[0] in variables.stored ? [JSONPatch{op: 'add', path: '/metadata/annotations/seen', value: oldObject.metadata.resourceVersion}] : [])#" ;;
    never) sed 's/reinvocationPolicy: IfNeeded/reinvocationPolicy: Never/' ;;
    no-limit) sed 's/> 512 ?/> 99999 ?/' ;;
    # Without effect until an expression fails, which only the section "broken" brings about.
    fail-closed) sed 's/failurePolicy: Ignore/failurePolicy: Fail/' ;;
    *) return 1 ;;
  esac
}

expected() {
  case $1 in
    every-write) echo "allowed: user: a listed writer creates" ;;
    other-expression) echo "refused: user: a group taken away" ;;
    takes-nothing) echo "repair: user: the owner takes it away" ;;
    takes-all) echo "refused: user: a group taken away" ;;
    generated-name) echo "allowed: user: a generated name" ;;
    lost-at-replace) echo "kept: user: a replace without the annotations" ;;
    writer-creates) echo "own: user: a listed writer creates one with both annotations" ;;
    writer-changes) echo "own: user: another value" ;;
    restless) echo "allowed: user: a label by an account that isn't listed" ;;
    not-idle) echo "idle: user: the same apply: " ;;
    never) echo "again: " ;;
    no-limit) echo "long: " ;;
    fail-closed) echo "broken: " ;;
  esac
}
