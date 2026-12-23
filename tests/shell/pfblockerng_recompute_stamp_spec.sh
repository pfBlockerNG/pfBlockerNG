#shellcheck shell=sh
# pfb_recompute_finish() keeps a list's live deny file (reshaped by Suppression) only when the new recompute
# result is the same as the one its .rec stamp was written for. The two results below differ but have one
# cksum (CRC-32 and size: 1726925775 41), so a CRC stamp takes the second for the first. Addresses: RFC 5737.

Describe 'pfb_recompute_finish() skips the swap only for the same result as last time'
	# shellcheck disable=SC2034  # consumed by the sourced pfb_recompute_finish()
	setup() {
		work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/recstamp.XXXXXX")"
		pfbdeny="${work}/deny/"; pfbsnap="${work}/snap/"; mkdir -p "$pfbdeny" "$pfbsnap"
		errorlog="${work}/err.log"; true > "$errorlog"
		rec_family='v4'; rec_prio=1; rec_dedup='off'; rec_repmode='off'; rec_do_rep=0; rec_ccwhite='off'
		rec_priority="${work}/priority"; printf 'Feed_v4 1\n' > "$rec_priority"
		rec_countsfile="${work}/counts"; rec_countsfile_new="${rec_countsfile}.new"
		# The raw parse output differs from every live file below, so only the stamp decides.
		printf '192.0.2.1\n' > "${pfbsnap}Feed_v4.snap"
	}
	cleanup() { rm -rf "$work"; }
	# One finish pass over the recompute result $1 (printf format).
	finish_pass() {
		# shellcheck disable=SC2059
		printf "$1" > "${pfbdeny}Feed_v4.txt.new"
		printf 'Feed_v4 3\n' > "$rec_countsfile_new"
		pfb_recompute_finish > /dev/null 2>&1
	}
	reshape_live() { printf '192.0.2.112\n198.51.100.0/24\n' > "${pfbdeny}Feed_v4.txt"; }
	BeforeAll 'pfb_source'
	Before 'setup'
	After 'cleanup'

	It 'publishes a new result that has the CRC and the size of the last one'
		finish_pass '192.0.2.112\n198.51.100.199\n203.0.113.228\n'
		reshape_live

		When call finish_pass '192.0.2.200\n198.51.100.146\n203.0.113.100\n'
		The status should be success
		The contents of file "${pfbdeny}Feed_v4.txt" should equal "$(printf '192.0.2.200\n198.51.100.146\n203.0.113.100')"
		The path "${pfbdeny}Feed_v4.txt.new" should not be exist
	End

	It 'keeps the reshaped live file when the result is the same as last time'
		finish_pass '192.0.2.112\n198.51.100.199\n203.0.113.228\n'
		reshape_live

		When call finish_pass '192.0.2.112\n198.51.100.199\n203.0.113.228\n'
		The status should be success
		The contents of file "${pfbdeny}Feed_v4.txt" should equal "$(printf '192.0.2.112\n198.51.100.0/24')"
		The path "${pfbdeny}Feed_v4.txt.new" should not be exist
	End

	It 'publishes the same result once when its stamp is a CRC an earlier version wrote'
		finish_pass '192.0.2.112\n198.51.100.199\n203.0.113.228\n'
		reshape_live
		printf '192.0.2.112\n198.51.100.199\n203.0.113.228\n' | cksum > "${pfbsnap}Feed_v4.rec"

		When call finish_pass '192.0.2.112\n198.51.100.199\n203.0.113.228\n'
		The status should be success
		The contents of file "${pfbdeny}Feed_v4.txt" should equal "$(printf '192.0.2.112\n198.51.100.199\n203.0.113.228')"
	End

	It 'publishes when no SHA-256 tool runs, rather than matching two empty stamps'
		mkdir -p "${work}/bin"
		printf '#!/bin/sh\nexit 1\n' > "${work}/bin/sha256sum"; chmod +x "${work}/bin/sha256sum"
		printf '#!/bin/sh\nexit 1\n' > "${work}/bin/sha256"; chmod +x "${work}/bin/sha256"
		PATH="${work}/bin:${PATH}"
		# The stamp's command substitution fails here; keep the example's errexit out of the first pass.
		finish_pass '192.0.2.112\n198.51.100.199\n203.0.113.228\n' || return 1
		reshape_live

		When call finish_pass '192.0.2.112\n198.51.100.199\n203.0.113.228\n'
		The status should be success
		The contents of file "${pfbdeny}Feed_v4.txt" should equal "$(printf '192.0.2.112\n198.51.100.199\n203.0.113.228')"
	End
End
