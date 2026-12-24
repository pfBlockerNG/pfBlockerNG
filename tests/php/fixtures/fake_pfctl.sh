#!/bin/sh
# Fake pfctl for tests/php/PfbRemoveStatesTest.php.
#
# pfb_remove_states() (and its pfb_rule_interfaces() helper) reach pfctl exclusively
# through $pfb['pfctl'], in four invocation shapes. This stub answers each from
# env-configured canned data so the REAL function runs off-appliance:
#
#   pfctl -vvsr                   -> cat "$PFB_FAKE_RULES"   (pfb_rule_interfaces)
#   pfctl -vv -s state            -> cat "$PFB_FAKE_STATES"; when PFB_FAKE_STATES_FAIL is set, print it on
#                                    stderr first and exit 1 (pfctl's stdout is flushed as it ends,
#                                    after it wrote its error). PFB_FAKE_STATES_NOISE is a number
#                                    of bytes to write to stderr before all that; a write nobody
#                                    reads is given up with exit 1
#   pfctl -t <table> -T test <ip> -> "1/1 addresses match." when <ip> is listed in
#                                    PFB_FAKE_MATCH (space-separated), else "0/1 ..."
#   pfctl -t <table> -T test -v -f <file>
#                                 -> the batched form: one "M  <ip>" line on stdout per
#                                    address in <file> listed in PFB_FAKE_MATCH, then
#                                    "<n>/<total> addresses match." on stderr; exit 2 when
#                                    not every address matched (FreeBSD pfctl_table.c).
#                                    With PFB_FAKE_COUNT_ONLY set it prints no "M" line, as pfctl
#                                    on a FreeBSD from 281282e9357b up to f05af59fba69.
#   Both test forms append "<table> <address count>" to "$PFB_FAKE_TEST_LOG" (one line per
#   fork) and answer "pfctl: Table does not exist." (exit 1) for the table named in
#   PFB_FAKE_MISSING_TABLE.
#   pfctl -k <ip> [-k <ip>]       -> append the argv to "$PFB_FAKE_KILL_LOG" and print pfctl's
#                                    "killed N states ..." on stderr. The one-host form reports
#                                    PFB_FAKE_KILLED_SOURCE (default 0). The two-host form reports
#                                    PFB_FAKE_KILLED (default 0), or 0 when the hosts' address
#                                    families differ (pfctl skips such a destination).
#
# Anything else fails loud: the test drove an invocation this stub does not model.

case "$1" in
	-vvsr)
		cat "${PFB_FAKE_RULES}"
		;;
	-vv)
		[ "$#" -eq 3 ] && [ "$2 $3" = "-s state" ] || { echo "fake_pfctl: unexpected invocation: $*" >&2; exit 64; }
		[ -z "${PFB_FAKE_STATES_NOISE}" ] || timeout 20 head -c "${PFB_FAKE_STATES_NOISE}" /dev/zero >&2 || exit 1
		[ -z "${PFB_FAKE_STATES_FAIL}" ] || echo "${PFB_FAKE_STATES_FAIL}" >&2
		[ -z "${PFB_FAKE_STATES}" ] || cat "${PFB_FAKE_STATES}"
		[ -z "${PFB_FAKE_STATES_FAIL}" ] || exit 1
		;;
	-t)
		table="$2"
		if [ "$5" = "-v" ] && [ "$6" = "-f" ]; then
			# argv: -t <table> -T test -v -f <file>
			total=$(grep -c . "$7")
		else
			# argv: -t <table> -T test <ip>
			total=1
		fi
		[ -n "${PFB_FAKE_TEST_LOG}" ] && echo "${table} ${total}" >> "${PFB_FAKE_TEST_LOG}"
		if [ -n "${PFB_FAKE_MISSING_TABLE}" ] && [ "${table}" = "${PFB_FAKE_MISSING_TABLE}" ]; then
			echo "pfctl: Table does not exist." >&2
			exit 1
		fi
		if [ "$5" = "-v" ]; then
			matched=0
			while IFS= read -r ip; do
				[ -n "${ip}" ] || continue
				# shellcheck disable=SC2086 # PFB_FAKE_MATCH is a deliberate space-separated word list
				for m in ${PFB_FAKE_MATCH}; do
					if [ "${m}" = "${ip}" ]; then
						[ -n "${PFB_FAKE_COUNT_ONLY}" ] || echo "M  ${ip}"
						matched=$((matched + 1))
						break
					fi
				done
			done < "$7"
			echo "${matched}/${total} addresses match." >&2
			[ "${matched}" -eq "${total}" ] || exit 2
			exit 0
		fi
		ip="$5"
		# shellcheck disable=SC2086 # PFB_FAKE_MATCH is a deliberate space-separated word list
		for m in ${PFB_FAKE_MATCH}; do
			if [ "${m}" = "${ip}" ]; then
				echo "1/1 addresses match."
				exit 0
			fi
		done
		echo "0/1 addresses match."
		;;
	-k)
		echo "$*" >> "${PFB_FAKE_KILL_LOG}"
		killed="${PFB_FAKE_KILLED_SOURCE:-0}"
		if [ "$#" -eq 4 ]; then
			killed=0
			case "$2" in *:*) src_af=6 ;; *) src_af=4 ;; esac
			case "$4" in *:*) dst_af=6 ;; *) dst_af=4 ;; esac
			[ "${src_af}" = "${dst_af}" ] && killed="${PFB_FAKE_KILLED:-0}"
		fi
		echo "killed ${killed} states from 1 sources and 0 destinations" >&2
		;;
	*)
		echo "fake_pfctl: unexpected invocation: $*" >&2
		exit 64
		;;
esac
