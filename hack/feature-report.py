#!/usr/bin/env python3
"""Run the tests tagged with a feature of docs/features.yaml and write `go test -json` results for the feature report.

A test is tagged by a comment, the last line of the comment directly above it:

    // okf-feature: <id>
    func TestSomething(t *testing.T) {

Usage: feature-report.py OUT_DIR, or feature-report.py --check to compare the tags and ids without running a test.

It runs exactly the tagged tests, as the unit tests run in CI (go test -race, no build tags), writes OUT_DIR/unit.json
and appends for each tagged test the "attr" event the report tool reads a feature from.

It prints counts only, never a test name or a test's output, and OUT_DIR must not be uploaded or printed. To see
which test failed, look at the normal test checks, which run the same tests.

A failing or skipped test does not fail this script: the report shows it. It exits 1 when the report would be
incomplete: helm is missing, a package didn't compile, a tagged test didn't run, or a tag counts toward nothing
because its id isn't in docs/features.yaml or it isn't written directly above a Test function.
"""
import json, os, re, shutil, subprocess, sys

MODULE = os.path.join("go", "authn")
TAG = re.compile(r"// okf-feature: ([a-z0-9-]+)\s*")
FUNC = re.compile(r"func (Test(?![a-z])\w*)\(\w+ \*testing\.T\)")
INTEGRATION = re.compile(r"^//go:build .*(?<![!\w])integration\b", re.M)


def features():
    """The ids of docs/features.yaml. Read without a YAML library: each feature starts with `- id:`."""
    ids = re.findall(r"^\s*- id:\s*[\"']?([\w-]+)", open("docs/features.yaml", encoding="utf-8").read(), re.M)
    if not ids:
        sys.exit("::error::docs/features.yaml lists no feature")
    return set(ids)


def problem(path, line, text):
    print(f"::error file={path},line={line}::{text}")
    return False


def tagged(known):
    """(every tag is good, {package dir in the module: {test name: feature id}})."""
    good, found = True, {}
    for root, dirs, files in os.walk(MODULE):
        dirs[:] = [d for d in dirs if d not in ("vendor", "testdata")]
        for f in sorted(files):
            if not f.endswith("_test.go"):
                continue
            path = os.path.join(root, f)
            src = open(path, encoding="utf-8").read()
            lines = src.split("\n")
            for i, line in enumerate(lines):
                if "okf-feature" not in line:
                    continue
                tag = TAG.fullmatch(line)
                if not tag:
                    good = problem(path, i + 1, "write the tag as a line of its own: // okf-feature: <id>")
                    continue
                func = FUNC.match(lines[i + 1]) if i + 1 < len(lines) else None
                if not func:
                    good = problem(path, i + 1, "this tag isn't the last comment line directly above a Test function")
                    continue
                if tag[1] not in known:
                    good = problem(path, i + 1, f'"{tag[1]}" isn\'t an id of docs/features.yaml')
                if INTEGRATION.search(src):
                    good = problem(path, i + 1, "a plain go test doesn't build this file: it has the integration tag")
                found.setdefault(os.path.relpath(root, MODULE), {})[func[1]] = tag[1]
    tags = sum(len(t) for t in found.values())
    used = {i for t in found.values() for i in t.values()}
    print(f"{tags} tagged tests, {len(used & known)} of {len(known)} features have at least one")
    return good, found


def run(found, out):
    """One `go test -json` per package, for exactly its tagged tests. True when every one of them ran."""
    root = re.search(r"^module (\S+)", open(os.path.join(MODULE, "go.mod"), encoding="utf-8").read(), re.M)[1]
    path = os.path.join(out, "unit.json")
    with open(path, "w", encoding="utf-8") as f:
        for pkg, tests in sorted(found.items()):
            cmd = ["go", "test", "-json", "-race", "-count=1", "-timeout", "20m",
                   "-run", "^(" + "|".join(sorted(tests)) + ")$", "./" + pkg]
            subprocess.run(cmd, cwd=MODULE, stdout=f, stderr=subprocess.DEVNULL, check=False)
            f.flush()
    ended, broken = {}, set()
    for line in open(path, encoding="utf-8"):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("Action") == "build-fail":
            broken.add(e.get("ImportPath", "?").split(" ")[0])
        if e.get("Test") and e.get("Action") in ("pass", "fail", "skip"):
            ended[(e["Package"], e["Test"])] = e["Action"]
    # Only the tagged test itself gets the event, never a subtest, so that it is counted once.
    want, got = 0, []
    with open(path, "a", encoding="utf-8") as f:
        for pkg, tests in sorted(found.items()):
            package = root if pkg == "." else root + "/" + pkg.replace(os.sep, "/")
            for name, feature in sorted(tests.items()):
                want += 1
                if (package, name) in ended:
                    got.append(ended[(package, name)])
                    f.write(json.dumps({"Action": "attr", "Package": package, "Test": name,
                                        "Key": "okf-feature", "Value": feature}) + "\n")
    print(f"{want} tagged tests: {got.count('pass')} passed, {got.count('fail')} failed, "
          f"{got.count('skip')} skipped, {want - len(got)} not run", flush=True)
    for p in sorted(broken):
        print(f"::error::{p} doesn't compile")
    return not broken and len(got) == want


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: feature-report.py OUT_DIR | --check")
    good, found = tagged(features())
    if sys.argv[1] == "--check" or not good:
        return 0 if good else 1
    # Without helm the chart tests skip, which would read as "no test".
    if not shutil.which("helm"):
        print("::error::helm isn't in the PATH")
        return 1
    out = os.path.abspath(sys.argv[1])
    os.makedirs(out, exist_ok=True)
    if not run(found, out):
        print("::error::the report would be incomplete. The normal test checks show the details.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
