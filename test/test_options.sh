#!/usr/bin/env bash
# Runs collect.sh with --profile and --encrypt-to and checks what comes out.
set -u
cd "$(dirname "$0")/.." || exit 2
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fail=0
check() { if eval "$2"; then echo "  [PASS] $1"; else echo "  [FAIL] $1"; fail=1; fi; }
run() { bash collect.sh --case OPT --investigator ci --no-report --timeout 120 "$@" >"$T/log" 2>&1; }

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=test" \
    -keyout "$T/key.pem" -out "$T/cert.pem" 2>/dev/null

run --output "$T/a" --profile nonsense
check "unknown profile is refused" '[ $? -ne 0 ] && [ ! -e "$T/a" ]'
echo junk > "$T/bad.pem"
run --output "$T/b" --encrypt-to "$T/bad.pem"
check "unusable certificate is refused before collecting" '[ $? -ne 0 ] && [ ! -e "$T/b" ]'
run --output "$T/b" --encrypt-to
check "missing certificate argument is refused" '[ $? -ne 0 ] && [ ! -e "$T/b" ]'

run --output "$T/c" --profile triage --collectors 01 --encrypt-to "$T/cert.pem"
enc=$(ls "$T"/c_OPT_*.tar.gz.cms 2>/dev/null)
check "encrypted archive written" '[ -s "$enc" ]'
check "unencrypted archive removed" '! ls "$T"/c_OPT_*.tar.gz >/dev/null 2>&1'
check "encrypted file is not readable as an archive" '! tar -tzf "$enc" >/dev/null 2>&1'
openssl cms -decrypt -binary -inform DER -inkey "$T/key.pem" -in "$enc" -out "$T/d.tgz" 2>/dev/null
want=$(sed -n 's/^ARCHIVE:.*sha256://p' "$T"/c/COLLECTION_MANIFEST_OPT.txt)
check "decrypts to the hash in the manifest" '[ -n "$want" ] && [ "$(sha256sum "$T/d.tgz" | cut -d" " -f1)" = "$want" ]'
check "decrypted archive lists evidence" 'tar -tzf "$T/d.tgz" | grep -q "system_info.*json"'
check "--collectors overrides the profile" 'grep -q "1 passed" "$T/log"'

run --output "$T/e" --profile triage
check "triage runs its 9 collectors" 'grep -Eq "9 passed \| 0 failed" "$T/log"'
[ "$fail" = 0 ] || tail -n 40 "$T/log"
exit "$fail"
