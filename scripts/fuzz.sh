#!/bin/sh
# Runs every Go fuzz target for a time each: scripts/fuzz.sh [time, as -fuzztime takes it; default 60s] [pattern of the targets]
# A failing input is left in the package's testdata/fuzz/<target>/, where `go test` runs it from then on: commit it with the fix.
set -eu
cd "$(dirname "$0")/../go"
status=0
targets=$(grep -rno --include='*_test.go' '^func Fuzz[A-Za-z0-9_]*' . | sed 's/^\(.*\)\/[^/]*:[0-9]*:func /\1 /' | grep -E -- "${2:-.}" | sort)
[ -n "$targets" ] || { echo "no such fuzz target"; exit 1; }
while read -r package target; do
    echo "== $package $target"
    # -run '^$': the tests of the package, and the seeds of its other targets, have run in the Go gate
    # 10x: at Go's own limit of 60 s for making one input smaller, that takes most of the time
    go test -run '^$' -fuzz "^$target\$" -fuzztime "${1:-60s}" -fuzzminimizetime 10x "$package" || status=1
done <<LIST
$targets
LIST
exit $status
