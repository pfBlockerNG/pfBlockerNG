#!/bin/sh
# govulncheck-scan.sh -- the reachable-vulnerability scan of the Go module in the current
# directory, for each build the package ships: FreeBSD amd64 and arm64 with cgo off. A call
# that exists only in the FreeBSD build is in no scan of the host's build.
#
# Usage: cd <module> && sh govulncheck-scan.sh
#   VULNDB  the vulnerability database (default https://vuln.go.dev); the red canary names
#           an offline fixture (tests/fixtures/govulndb-canary).
#
# Both builds are scanned. Exit 0 when neither reaches a vulnerable symbol, else the first
# nonzero govulncheck status (3 = a reachable vulnerability; 127 = no govulncheck).

status=0
for arch in amd64 arm64; do
	CGO_ENABLED=0 GOOS=freebsd GOARCH="${arch}" govulncheck -db "${VULNDB:-https://vuln.go.dev}" ./... && continue
	rc=$?
	[ "${status}" -ne 0 ] || status=${rc}
done
exit "${status}"
