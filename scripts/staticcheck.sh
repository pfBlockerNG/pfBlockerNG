#!/bin/sh
# staticcheck.sh -- staticcheck over the Go module in the current directory (issue #4401), with the checks of its
# staticcheck.conf. The version is pinned here alone: `go run` builds it and checks it against sum.golang.org.
#
# Usage: cd <module> && sh staticcheck.sh
exec go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
