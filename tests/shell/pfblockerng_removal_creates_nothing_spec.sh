#shellcheck shell=sh
# Issue #5288: pfSense 26.10 runs the package removal twice within one `pkg delete`. The removal's teardown runs
# `pfblockerng.sh dnsbl_cache teardown`; the script's top-level initialisation then created /var/db/pfb_outpost (and
# /var/db/aliastables) on every invocation, so the second pass recreated the folder the first one removed. No command
# of the script needs it created up front: the boot restore's tar -P makes the folders it extracts into.

init_block() {
	sed -n '/^if \[ -z "\${PFB_SOURCED:-}" \]; then/,/^fi$/p' "${PFB_PKGDIR}/pfblockerng.sh"
}

Describe 'pfblockerng.sh creates no folder when it starts (#5288)'
	It 'has an initialisation block that makes no folder'
		When call init_block
		The output should include 'PFB_SOURCED'
		The output should not include 'mkdir'
	End
End
