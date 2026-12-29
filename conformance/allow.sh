#!/bin/sh
# Run from the package or module root. Only approve the exact synthetic
# author fixture. No files or history from the caller enter the test.
set -eu
case "${1:?usage: sh conformance/allow.sh ./ehbom}" in
  /*) cli=$1 ;;
  *) cli=$PWD/$1 ;;
esac
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export HOME="$work/home" XDG_CONFIG_HOME="$work/config"
src=testdata/author.json
mkdir "$HOME" "$work/testdata"
cp "$src" testdata/spdx-valid.json testdata/spdx-invalid.json "$work/testdata/"
cd "$work"

check_source() {
  if command -v sha256sum >/dev/null; then
    sum=$(sha256sum "$src")
  else
    sum=$(shasum -a 256 "$src")
  fi
  test "${sum%% *}" = 96c82d4c201623d90e31e0c64ae4521bb39deb1ebf4cd40efa23800ba67edc1e
}
expect() {
  expected=$1
  shift
  rc=0
  "$cli" "$@" >log || rc=$?
  if [ "$rc" -ne "$expected" ]; then
    echo "$1 exited $rc (expected $expected)" >&2
    exit 1
  fi
}
match() {
  expect 0 compare "$1" "$2"
  grep -Fq MATCH log
}

# Run the documented SPDX examples from the checkout or extracted archive.
expect 0 validate testdata/spdx-valid.json
grep -Fq ALLOW log
expect 1 validate testdata/spdx-invalid.json
grep -Fq BLOCK log
grep -Fq /creationInfo/created log

check_source
expect 0 inspect "$src"
grep -Fq 'Revision 1' log
grep -Fq 'sample@1.0.0' log
expect 1 validate "$src" --profile all --details before.json
grep -Fq '"gate": "BLOCK"' before.json
grep -Fq 'REVIEW_REQUIRED  CRA-003' log
grep -Fq 'REVIEW_REQUIRED  CRA-005' log

# The sample product has MIT as both the original and distribution license.
# The first y confirms the direct dependency list. The second approves
# all nine repairs together after a single preview.
check_source
expect 0 fix "$src" --interactive --profile all <<'ANSWERS'
1,3-8,10,13
HP
2.4.0
2026-01-01T00:00:00Z
build
Sample Labs
MIT
sbom@example.invalid
component@example.invalid
application
demo-app
1.0.0
app
pkg:generic/demo-app@1.0.0
Sample Labs
product@example.invalid
MIT
MIT
sample
complete
y
y
ANSWERS
awk '{ previews += gsub(/Change preview/, "")
       prompts += gsub(/Apply these changes/, "") }
     END { exit (previews != 1 || prompts != 1) }' log
sed -n '/Change preview/,/Apply these changes/p' log >preview
for value in /metadata/component pkg:generic/demo-app@1.0.0 product@example.invalid /dependencies sample /compositions complete; do
  grep -Fq "$value" preview
done
grep -q 'CRA-003 .*REVIEW_REQUIRED -> PASSED' log
grep -q 'CRA-005 .*REVIEW_REQUIRED -> PASSED' log
grep -Fq 'Overall decision  ALLOW' log
check_source
expect 0 inspect author.fixed.json
grep -Eq 'Revision 2[[:space:]]*$' log
expect 0 history --json
test "$(grep -Fc '"id":' log)" -eq 1
grep -Fq '"state": "ACTIVE"' log
grep -Fq '"batchSize": 9' log
bundle=$(find "$work" -type d -name bundle)
test -d "$bundle"
cmp author.fixed.json "$bundle/revised.json"
match before.json "$bundle/before.json"

expect 0 reassess "$src" --bundle "$bundle" --details reassessed.json
expect 0 validate author.fixed.json --profile all --details independent.json
grep -Fq '"gate": "ALLOW"' independent.json
grep -Fq '"binding": "EXPLICIT"' independent.json
grep -Fq '"dependencies": "DIRECT_DEPENDENCIES_DECLARED"' independent.json
grep -Fq '"dependencyCount": 1' independent.json
expect 0 validate author.fixed.json --lock "$bundle/after.lock.json" --details locked.json
for report in reassessed.json independent.json locked.json; do
  match "$bundle/after.json" "$report"
done

expect 0 undo --last
grep -Fq RESTORED log
check_source
restored="$bundle/../restored"
cmp "$src" "$restored/working.json"
cmp author.fixed.json "$bundle/revised.json"
expect 1 validate "$restored/working.json" --profile all --details restored.json
grep -Fq '"gate": "BLOCK"' restored.json
match before.json "$restored/after.json"
match before.json restored.json
expect 0 history --json
test "$(grep -Fc '"id":' log)" -eq 1
grep -Fq '"state": "RESTORED"' log
expect 5 undo --last --json
grep -Fq NO_ACTIVE_FIX log
echo 'PASS  author BLOCK -> ALLOW -> BLOCK, CRA-003 and CRA-005 passed, reports matched and bytes restored'
