#!/bin/sh
# cli_smoke_test.sh - end-to-end checks of the trojanscope binary: exit codes,
# console output and report files. Usage: sh tests/cli_smoke_test.sh build/trojanscope
set -u
BIN=${1:-build/trojanscope}
SAMPLES=$(dirname "$0")/../samples
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
passed=0
failed=0

check() {  # check <description> <command...>: passes when the command succeeds
    description=$1
    shift
    if "$@" > /dev/null 2>&1; then
        passed=$((passed + 1))
    else
        failed=$((failed + 1))
        echo "  FAILED: $description"
    fi
}

exit_code() {  # exit_code <expected> <command...>
    expected=$1
    shift
    "$@" > "$TMP/out.txt" 2> "$TMP/err.txt"
    [ $? -eq "$expected" ]
}

check "help exits 0" exit_code 0 "$BIN" --help
check "version exits 0" exit_code 0 "$BIN" --version
check "bad option exits 2" exit_code 2 "$BIN" --nope "$SAMPLES/c17.bench"
check "missing file exits 1" exit_code 1 "$BIN" "$TMP/missing.bench"

printf 'INPUT(a)\nOUTPUT(y)\ny = AND(a, ghost)\n' > "$TMP/bad.bench"
check "undefined net exits 1" exit_code 1 "$BIN" "$TMP/bad.bench"
check "error names file and line" grep -q "bad.bench:3: error: net 'ghost'" "$TMP/err.txt"

check "trojan analysis exits 0" exit_code 0 "$BIN" --vectors 200000 \
    --json "$TMP/r.json" --dot "$TMP/r.dot" --html "$TMP/r.html" "$SAMPLES/adder4_trojan.bench"
check "trigger is flagged" grep -q "n27  AND .*FLAGGED" "$TMP/out.txt"
check "payload is reported" grep -q "likely payload  s2 = XOR(n28, n27)" "$TMP/out.txt"
check "JSON file written" grep -q '"trigger_net": "n27"' "$TMP/r.json"
check "DOT file written" grep -q "digraph" "$TMP/r.dot"
check "HTML file written" grep -q "<svg" "$TMP/r.html"

check "clean adder exits 0" exit_code 0 "$BIN" "$SAMPLES/adder4.bench"
check "clean adder has no candidates" grep -q "no trigger candidates found" "$TMP/out.txt"
check "exhaustive mode works" exit_code 0 "$BIN" --exhaustive "$SAMPLES/c17.bench"
check "exhaustive reports 32 vectors" grep -q "32 vectors (exhaustive" "$TMP/out.txt"
check "unwritable report exits 1" exit_code 1 "$BIN" --json "$TMP/no/such/dir/r.json" "$SAMPLES/c17.bench"

echo "CLI smoke test: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
