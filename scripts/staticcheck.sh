#!/bin/sh
# staticcheck.sh -- staticcheck over the Go module in the current directory (issue #4401), with the checks of its
# staticcheck.conf. The CI image has the version that is pinned here (tests/test_ci_tool_pins.py compares the two); elsewhere
# `go run` builds it and checks it against sum.golang.org.
#
# Usage: cd <module> && sh staticcheck.sh
version=v0.8.2
case "$(staticcheck -version 2>/dev/null)" in
*"(${version#v})") exec staticcheck ./... ;;
esac
exec go run "honnef.co/go/tools/cmd/staticcheck@${version}" ./...
