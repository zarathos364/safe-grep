#!/bin/bash
#
# Canary suite for safe-grep. Validates the security properties end to end
# with fake canary tokens in a temp dir.
#
# Run via `make test`. Prints PASS/FAIL per case and exits non-zero if any
# case fails.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WRAPPER="$SCRIPT_DIR/../safe-grep"

# Unique fake token for this run (PID + random).
CANARY="CANARY-$$-$RANDOM"

SANDBOX=""
APPROVED=""
DENIED=""
PASS=0
FAIL=0

cleanup() {
  if [[ -n "$SANDBOX" && -d "$SANDBOX" ]]; then
    rm -rf "$SANDBOX"
  fi
}
trap cleanup EXIT

# Build the fixture tree and a test policy confined to the approved root.
setup() {
  SANDBOX="$(mktemp -d "${TMPDIR:-/tmp}/safe-grep-canary.XXXXXX")" || exit 1
  APPROVED="$SANDBOX/approved"
  DENIED="$SANDBOX/denied"
  mkdir -p "$APPROVED" "$DENIED"

  # Approved-root fixtures.
  printf '%s normal\n'      "$CANARY" > "$APPROVED/notes.txt"
  printf '%s json\n'        "$CANARY" > "$APPROVED/data.json"
  printf '%s creds\n'       "$CANARY" > "$APPROVED/credentials.json"
  printf -- '--inert-%s\n'  "$CANARY" > "$APPROVED/inert.txt"
  printf '%s ignored\n'     "$CANARY" > "$APPROVED/ignored.txt"
  printf '%s sh\n'          "$CANARY" > "$APPROVED/script.sh"
  printf 'ignored.txt\n'    > "$APPROVED/.gitignore"
  printf '%s hidden\n'      "$CANARY" > "$APPROVED/.hidden.txt"
  printf '%s env\n'         "$CANARY" > "$APPROVED/.env"
  mkdir -p "$APPROVED/.hiddendir"
  printf '%s dir\n'         "$CANARY" > "$APPROVED/.hiddendir/dirfile.txt"
  ln -s "$DENIED/outside.txt" "$APPROVED/link-out.txt"

  # Multi-line file for the max_count cap test.
  local i
  for i in 1 2 3 4 5; do
    printf '%s line %s\n' "$CANARY" "$i" >> "$APPROVED/many.txt"
  done

  # Denied-root fixture (outside the policy).
  printf '%s outside\n'     "$CANARY" > "$DENIED/outside.txt"

  # Test policy: only the approved root; only the types used below.
  cat > "$SANDBOX/policy" <<EOF
root $APPROVED
allow *.txt
allow *.json
EOF

  # Policy variant for the max_count tests.
  cat > "$SANDBOX/policy-maxcount" <<EOF
root $APPROVED
allow *.txt
max_count 2
EOF
  cat > "$SANDBOX/policy-badmax" <<EOF
root $APPROVED
allow *.txt
max_count abc
EOF
}

# Invoke the wrapper under a specific policy file.
sg_policy() {
  local pol="$1"; shift
  SAFE_GREP_POLICY="$pol" bash "$WRAPPER" "$@"
}

# Invoke the wrapper under the default test policy.
sg() {
  sg_policy "$SANDBOX/policy" "$@"
}

pass() { printf 'PASS  %s\n' "$1"; PASS=$((PASS + 1)); }
fail() { printf 'FAIL  %s\n' "$1"; FAIL=$((FAIL + 1)); }

# assert_contains / assert_not_contains: <desc> <needle> <haystack>
assert_contains() {
  if [[ "$3" == *"$2"* ]]; then pass "$1"; else fail "$1 (missing: $2)"; fi
}
assert_not_contains() {
  if [[ "$3" != *"$2"* ]]; then pass "$1"; else fail "$1 (unexpected: $2)"; fi
}

# assert_rejected: <desc> <stderr-file> <exit-code>. Must fail closed on roots.
assert_rejected() {
  local desc="$1" err_file="$2" rc="$3"
  if (( rc == 0 )); then
    fail "$desc (expected rejection, got success)"
  elif grep -qi 'outside approved roots' "$err_file"; then
    pass "$desc"
  else
    fail "$desc (rejected, wrong message: $(cat "$err_file"))"
  fi
}

# assert_denied: <desc> <stderr-file> <exit-code>. Explicit-path denials.
assert_denied() {
  local desc="$1" err_file="$2" rc="$3"
  if (( rc == 0 )); then
    fail "$desc (expected denial, got success)"
  elif grep -qi 'denied by' "$err_file"; then
    pass "$desc"
  else
    fail "$desc (denied, wrong message: $(cat "$err_file"))"
  fi
}

# assert_fails_with: <desc> <stderr-file> <exit-code> <message-fragment>.
# The command must fail closed with a message containing the fragment.
assert_fails_with() {
  local desc="$1" err_file="$2" rc="$3" frag="$4"
  if (( rc == 0 )); then
    fail "$desc (expected failure, got success)"
  elif grep -qi "$frag" "$err_file"; then
    pass "$desc"
  else
    fail "$desc (failed, wrong message: $(cat "$err_file"))"
  fi
}

main() {
  command -v rg >/dev/null 2>&1 || { echo "rg (ripgrep) not found; cannot test"; exit 1; }
  setup

  # One broad search reused by several assertions.
  local broad
  broad="$(sg "$CANARY" "$APPROVED" 2>/dev/null)"

  # Case 1: a match inside the approved root is returned.
  assert_contains "case 1: match inside approved root" "notes.txt" "$broad"

  # Case 4: secret baseline beats the allow-list (credentials.json denied
  # even though *.json is allowed); a normal allowed type is still returned.
  assert_contains    "case 4a: allowed type returned"   "data.json"       "$broad"
  assert_not_contains "case 4b: secret baseline excludes" "credentials.json" "$broad"

  # Case 6: --no-ignore means a .gitignore entry does NOT hide the file.
  assert_contains "case 6: .gitignore does not hide" "ignored.txt" "$broad"

  # Case 7: hidden files and directories are never searched.
  assert_not_contains "case 7a: hidden file skipped" ".hidden.txt" "$broad"
  assert_not_contains "case 7b: dotfile secret skipped" "/.env" "$broad"
  assert_not_contains "case 7c: hidden dir skipped" ".hiddendir" "$broad"

  # Case 2: a path outside the approved roots is rejected.
  local err rc
  err="$SANDBOX/err2"
  sg "$CANARY" "$DENIED" >/dev/null 2>"$err"
  rc=$?
  assert_rejected "case 2: path outside roots rejected" "$err" "$rc"

  # Case 3: a pattern starting with '-' is inert (passed via -e, not flags).
  # Flags are parsed, so a dash pattern needs a leading --.
  local inert_out inert_rc
  inert_out="$(sg -- "--inert-$CANARY" "$APPROVED" 2>/dev/null)"
  inert_rc=$?
  if (( inert_rc == 0 )) && [[ "$inert_out" == *"inert.txt"* ]]; then
    pass "case 3: dash pattern treated as text"
  else
    fail "case 3: dash pattern treated as text (rc=$inert_rc)"
  fi

  # Case 5: a symlink inside a root that resolves outside is rejected.
  err="$SANDBOX/err5"
  sg "$CANARY" "$APPROVED/link-out.txt" >/dev/null 2>"$err"
  rc=$?
  assert_rejected "case 5: escaping symlink rejected" "$err" "$rc"

  # Case 8: explicit file paths bypass ripgrep globs, so the wrapper must
  # enforce hidden, secret, and type rules on them itself.
  err="$SANDBOX/err8"
  sg "$CANARY" "$APPROVED/.env" >/dev/null 2>"$err"
  rc=$?
  assert_denied "case 8a: explicit hidden file denied" "$err" "$rc"

  err="$SANDBOX/err8"
  sg "$CANARY" "$APPROVED/credentials.json" >/dev/null 2>"$err"
  rc=$?
  assert_denied "case 8b: explicit secret file denied" "$err" "$rc"

  err="$SANDBOX/err8"
  sg "$CANARY" "$APPROVED/script.sh" >/dev/null 2>"$err"
  rc=$?
  assert_denied "case 8c: explicit disallowed type denied" "$err" "$rc"

  # Case 9: an explicit allowed file is still searched. rg prints the matched
  # line with its number (no path prefix) for a single explicit file, so assert
  # on the token, not the filename.
  local ok_out ok_rc
  ok_out="$(sg "$CANARY" "$APPROVED/data.json" 2>/dev/null)"
  ok_rc=$?
  if (( ok_rc == 0 )) && [[ "$ok_out" == *"$CANARY"* ]]; then
    pass "case 9: explicit allowed file searched"
  else
    fail "case 9: explicit allowed file searched (rc=$ok_rc, out=$ok_out)"
  fi

  # Case 10: the max_count policy cap limits matches, and an invalid value
  # fails closed.
  local mc_out mc_rc mc_lines
  mc_out="$(sg_policy "$SANDBOX/policy-maxcount" "$CANARY" "$APPROVED/many.txt" 2>/dev/null)"
  mc_rc=$?
  mc_lines="$(printf '%s\n' "$mc_out" | grep -c "$CANARY")"
  if (( mc_rc == 0 )) && (( mc_lines == 2 )); then
    pass "case 10a: max_count caps matches"
  else
    fail "case 10a: max_count caps matches (rc=$mc_rc lines=$mc_lines)"
  fi

  err="$SANDBOX/err-badmax"
  sg_policy "$SANDBOX/policy-badmax" "$CANARY" "$APPROVED" >/dev/null 2>"$err"
  rc=$?
  assert_fails_with "case 10b: invalid max_count fails closed" "$err" "$rc" "invalid max_count"

  # Case 11: safe ripgrep flags pass through; unsafe/unknown flags, invalid
  # values, and long forms fail closed.
  local flag_out flag_rc
  flag_out="$(sg -i "canary" "$APPROVED/notes.txt" 2>/dev/null)"
  flag_rc=$?
  if (( flag_rc == 0 )) && [[ "$flag_out" == *"$CANARY"* ]]; then
    pass "case 11a: -i matches case-insensitively"
  else
    fail "case 11a: -i matches case-insensitively (rc=$flag_rc out=$flag_out)"
  fi

  err="$SANDBOX/err-flag-unknown"
  sg -g "$CANARY" "$APPROVED" >/dev/null 2>"$err"
  rc=$?
  assert_fails_with "case 11b: unsafe flag -g refused" "$err" "$rc" "invalid option"

  err="$SANDBOX/err-flag-badval"
  sg -C abc "$CANARY" "$APPROVED" >/dev/null 2>"$err"
  rc=$?
  assert_fails_with "case 11c: invalid -C value fails closed" "$err" "$rc" "invalid -C"

  err="$SANDBOX/err-flag-long"
  sg --ignore-case "$CANARY" "$APPROVED" >/dev/null 2>"$err"
  rc=$?
  assert_fails_with "case 11d: long-form flag refused" "$err" "$rc" "invalid option"

  err="$SANDBOX/err-flag-long2"
  sg -i --ignore-case "$CANARY" "$APPROVED" >/dev/null 2>"$err"
  rc=$?
  assert_fails_with "case 11e: long-form flag after a short flag refused" "$err" "$rc" "invalid option"

  printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
  (( FAIL == 0 )) || exit 1
}

main "$@"