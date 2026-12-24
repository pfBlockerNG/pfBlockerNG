#shellcheck shell=sh
# The `suppress` arm of pfblockerng.sh hands suppress() its last argument, 'typed' for a typed Custom List (issue #5746).
# It runs the script itself, not the sourced function: a copy whose fixed paths point into a scratch directory.

Describe 'pfblockerng.sh suppress dispatch'
	# The real iprange: spec_helper puts a stand-in ahead of it on PATH.
	real_iprange() { ( PATH="$(printf '%s\n' "${PATH}" | sed "s#${PFB_SHIMS}:##")"; command -v iprange 2>/dev/null ); }
	# Skipped only off CI; CI installs iprange, so a missing one fails there.
	no_iprange() { [ -z "$(real_iprange)" ] && [ -z "${CI:-}" ]; }

	setup() {
		work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/suppdispatch.XXXXXX")"
		mkdir -p "${work}/db/pfblockerng/snapshot" "${work}/deny" "${work}/log/pfblockerng"
		sed -e "s#/var/db/#${work}/db/#g" -e "s#/var/log/#${work}/log/#g" \
			-e "s#/usr/local/bin/iprange#$(real_iprange)#g" "${PFB_PKGDIR}/pfblockerng.sh" > "${work}/pfblockerng.sh"
		printf '192.0.2.100/32\n' > "${work}/db/pfblockerng/pfbsuppression.txt"
		printf '192.0.2.100\n' > "${work}/deny/Own_custom_v4.txt"
		cp "${work}/deny/Own_custom_v4.txt" "${work}/db/pfblockerng/snapshot/Own_custom_v4.typed"
	}
	cleanup() { rm -rf "$work"; }
	Before 'setup'
	After 'cleanup'

	It "leaves a suppressed address in the list it is typed in, with 'typed'"
		Skip if 'iprange is not installed' no_iprange
		When run sh "${work}/pfblockerng.sh" suppress Own_custom_v4 "${work}/deny" off typed
		The status should be success
		The stdout should start with 'Own_custom_v4'
		# The top-level init reads pfSense's configuration, which is not there off-appliance.
		The stderr should not equal ''
		The contents of file "${work}/deny/Own_custom_v4.txt" should equal '192.0.2.100'
	End

	It 'takes it out without that argument, as from a feed'
		Skip if 'iprange is not installed' no_iprange
		When run sh "${work}/pfblockerng.sh" suppress Own_custom_v4 "${work}/deny" off
		The status should be success
		The stdout should start with 'Own_custom_v4'
		The stderr should not equal ''
		The contents of file "${work}/deny/Own_custom_v4.txt" should equal ''
	End

	It 'exits non-zero when iprange is not executable, and leaves the member file'
		sed -e "s#/var/db/#${work}/db/#g" -e "s#/var/log/#${work}/log/#g" \
			-e "s#/usr/local/bin/iprange#${work}/no-such-iprange#g" \
			"${PFB_PKGDIR}/pfblockerng.sh" > "${work}/pfblockerng-missing.sh"
		When run sh "${work}/pfblockerng-missing.sh" suppress Own_custom_v4 "${work}/deny" off
		The status should be failure
		The stdout should include 'Not found'
		The stderr should not equal ''
		The contents of file "${work}/deny/Own_custom_v4.txt" should equal '192.0.2.100'
	End
End
