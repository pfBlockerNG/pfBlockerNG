#shellcheck shell=sh
# The /24 steps of pfblockerng.sh as release/4.0 shipped them before rows wider than a /24 were kept, each
# renamed legacy_*: the oracle of the differential examples in pfblockerng_slash24_wider_rows_spec.sh.
# Kept byte for byte apart from the names; source it after pfblockerng.sh.

legacy_pfb_anchor_octet_pattern() {
	printf '^%s' "${1}" | sed 's/\./\\./g'
}

legacy_process255() {
	# issue #1172: rc-checked truncate-create (see pfb_recompute()'s 'true >'
	# rationale) -- abort before the #713 publish gate instead of falling through.
	if ! true > "${dedupfile}"; then
		log="process255 [ ${alias} ]: cannot create [ ${dedupfile} ]; aborting."
		echo "${log}" | tee -a "${errorlog}"
		return
	fi
	data255="$(cut -d '.' -f 1-3 "${pfbdeny}${alias}.txt" | awk '{a[$0]++}END{for(i in a){if(a[i] > 253){print i}}}')"

	if [ -n "${data255}" ]; then
		cp "${pfbdeny}${alias}.txt" "${tempfile}"

		# Iterate the octet prefixes safely (no IFS re-splitting) and validate each
		# to digits/dots before building the anchored '^10\.0\.0\.' grep pattern, so
		# a malformed token cannot reach grep as a live regex.
		while IFS= read -r ip; do
			pfb_is_octet_prefix "${ip}" || continue
			ii="$(legacy_pfb_anchor_octet_pattern "${ip}.")"
			grep "${ii}" "${tempfile}" >> "${dedupfile}"
		done <<EOF
${data255}
EOF

		# #713: gate the publish on awk's own exit status (awk has no "empty
		# result = rc 1" quirk -- non-zero is a real error) so a failed dedup
		# can't truncate the live deny list via a direct redirect; write to a
		# sibling temp and publish only on success.
		awk 'FNR==NR{a[$0];next}!($0 in a)' "${dedupfile}" "${tempfile}" > "${pfbdeny}${alias}.txt.tmp" && mv -f "${pfbdeny}${alias}.txt.tmp" "${pfbdeny}${alias}.txt"
		while IFS= read -r ip; do
			pfb_is_octet_prefix "${ip}" || continue
			echo "${ip}.0/24" >> "${pfbdeny}${alias}.txt"
		done <<EOF
${data255}
EOF
	fi
}

legacy_reputation_max() {
	LC_ALL=C sort -u "${pfbdeny}${alias}.txt" > "${tempfile}"
	data="$(cut -d '.' -f 1-3 "${tempfile}" | awk -v max="${max}" '{a[$0]++}END{for(i in a){if(a[i] > max){print i}}}')" 

	# Classify repeat offenders by Country code
	if [ -n "${data}" ]; then
		# Iterate the octet prefixes via a here-doc (no IFS re-splitting) so the
		# loop body stays in THIS shell -- it accumulates ${count}/${countr} and
		# appends to ${dupfile}/${matchfile}. Validate each to digits/dots and
		# skip a malformed token.
		while IFS= read -r ip; do
			pfb_is_octet_prefix "${ip}" || continue
			ccheck="$(${pathgeoip} -f "${pathgeoipdat}" -i "${ip}.1" country iso_code 2>&1 | grep -v 'Could\|Got\|^$' | cut -d '"' -f2)"
			# A failed GeoIP lookup yields an empty ${ccheck}; an unquoted *${ccheck}*
			# case pattern would collapse to '**' and match every ${cc}, wrongly
			# classifying the IP as a country match. Treat unknown as not-in-${cc}
			# (the block path, mirroring the default branch below).
			if [ -z "${ccheck}" ]; then
				count="$((count + 1))"
				echo "${ip}." >> "${dupfile}"
				continue
			fi
			case "${cc}" in
				*"${ccheck}"*)
					countr="$((countr + 1))"
					if [ "${ccwhite}" = 'match' ] || [ "${ccblack}" = 'match' ]; then
						echo "${ip}." >> "${matchfile}"
					fi
					;;
				*)
					count="$((count + 1))"
					echo "${ip}." >> "${dupfile}"
					;;
			esac
		done <<EOF
${data}
EOF
	else
		countr=0; count=0
	fi

	# Collect match file details
	if [ -s "${matchfile}" ] && [ "${dedup}" != 'on' ] && [ "${ccwhite}" = 'match' ]; then
		# Each matchfile line is a '10.0.0.'-style octet prefix. Read them
		# directly (no sed pre-escape, no IFS re-split), validate to digits/dots,
		# and build the anchored '^10\.0\.0\.' pattern via the shared helper so
		# only a literal prefix reaches grep.
		while IFS= read -r ip; do
			pfb_is_octet_prefix "${ip}" || continue
			grep "$(legacy_pfb_anchor_octet_pattern "${ip}")" "${tempfile}" >> "${tempfile2}"
		done < "${matchfile}"
		counts="$(grep -c ^ "${tempfile2}")"
		if [ "${ccwhite}" = 'match' ]; then
			sed 's/$/0\/24/' "${matchfile}" >> "${tempmatchfile}"
			sed 's/^/\!/' "${tempfile2}" >> "${tempmatchfile}"
		fi
	fi

	# If no matches found remove previous matchoutfile if exists.
	# Derive header from $alias (mirrors reputation_pmax()); operate on the
	# absolute ${pfbmatchgen} path, not a relative one (issue #27).
	header="${alias##*/}"; header="${header%%.*}"
	matchoutfile="pfB_Match_Rep_${header}.txt"
	if [ ! -s "${tempmatchfile}" ] && [ -f "${pfbmatchgen}${matchoutfile}" ]; then rm -f "${pfbmatchgen}${matchoutfile}"; fi
	# Move match file to the match folder by individual blocklist name
	if [ -s "${tempmatchfile}" ]; then mv -f "${tempmatchfile}" "${pfbmatchgen}${matchoutfile}"; fi

	# Find repeat offenders in each individual blocklist outfile
	if [ -s "${dupfile}" ]; then
		if ! true > "${tempfile2}"; then
			log="reputation_max [ ${alias} ]: cannot create [ ${tempfile2} ]; aborting, keeping existing list."
			echo "${log}" | tee -a "${errorlog}"
			return
		fi
		# Each dupfile line is a '10.0.0.'-style octet prefix. Read them directly
		# (no sed pre-escape, no IFS re-split), validate to digits/dots, and build
		# the anchored '^10\.0\.0\.' pattern via the shared helper so only a
		# literal prefix reaches grep.
		while IFS= read -r ip; do
			pfb_is_octet_prefix "${ip}" || continue
			grep "$(legacy_pfb_anchor_octet_pattern "${ip}")" "${tempfile}" >> "${tempfile2}"
		done < "${dupfile}"
		countb="$(grep -c ^ "${tempfile2}")"

		if [ "${ccblack}" = 'block' ]; then
			# #713: gate the publish on awk's own exit status (awk has no "empty
			# result = rc 1" quirk -- non-zero is a real error) so a failed dedup
			# can't truncate the live deny list via a direct redirect; write to a
			# sibling temp and publish only on success.
			awk 'FNR==NR{a[$0];next}!($0 in a)' "${tempfile2}" "${tempfile}" > "${pfbdeny}${alias}.txt.tmp" && mv -f "${pfbdeny}${alias}.txt.tmp" "${pfbdeny}${alias}.txt"
			sed 's/$/0\/24/' "${dupfile}" >> "${pfbdeny}${alias}.txt"
		elif [ "${ccblack}" = 'match' ]; then
			sed 's/$/0\/24/' "${dupfile}" >> "${tempmatchfile}"
			sed 's/^/\!/' "${tempfile2}" >> "${tempmatchfile}"
		fi
	fi

	if [ "${count}" -gt 0 ]; then
		echo; echo "  Reputation (Max=${max}) - Range(s)"
		tr '\n' '|' < "${dupfile}"; echo
		LC_ALL=C sort -u "${pfbdeny}${alias}.txt" > "${tempfile}"; mv -f "${tempfile}" "${pfbdeny}${alias}.txt"
	fi

	if [ "${count}" -gt 0 ] || [ "${countr}" -gt 0 ]; then
		echo; echo '  Reputation -Max Stats'
		echo '  ------------------------------'
		printf "%-17s %-10s\n" '  Blacklisted' 'Match'
		printf "%-8s %-8s %-8s %-8s\n" '  Ranges' 'IPs' 'Ranges' 'IPs'
		echo '  ------------------------------'
		printf "%-8s %-8s %-8s %-8s\n" "  ${count}" "${countb}" "${countr}" "${counts}"
		echo
	fi
}

legacy_pfb_pmax_owner_files() {
	awk -v customfile="${pfbcustomlists}" '
		BEGIN {
			while ((getline line < customfile) > 0) {
				split(line, f, " "); own[f[1]] = (f[2] == "resolved") ? 1 : 2
			}
			low = 2
		}
		{
			h = $0; sub(/.*\//, "", h); sub(/\..*/, "", h)
			file[NR] = $0; kind[NR] = (h in own) ? own[h] : 0
			if (kind[NR] < low) low = kind[NR]
		}
		END { for (i = 1; i <= NR; i++) if (kind[i] == low) print file[i] }'
}

legacy_reputation_pmax(){
	echo; echo; echo '===[ Reputation - pMax ]======================================'
	echo; echo "  Querying for repeat offenders ( pMax=${max} ) [ ${now} ]"
	set -- "${pfbdeny}"*.txt
	case "${1}" in "${pfbdeny}"\*.txt) set -- /dev/null ;; esac
	if ! true > "${tempfile}"; then
		log="reputation_pmax: cannot create [ ${tempfile} ]; aborting, keeping existing lists."
		echo "${log}" | tee -a "${errorlog}"
		return
	fi
	for pfbfile do
		case "${pfbfile##*/}" in pfB*.txt|*_v6.txt) continue ;; esac
		# A Custom List's rows that an earlier list covers count once (pfb_recompute()'s .counted).
		pfbcounted="${pfbfile##*/}"; pfbcounted="${pfbsnap}${pfbcounted%.txt}.counted"
		[ -f "${pfbcounted}" ] || pfbcounted="${pfbfile}"
		if ! cut -d '.' -f 1-3 "${pfbcounted}" >> "${tempfile}"; then
			log='reputation_pmax: deny-folder source scan failed; aborting, keeping existing lists.'
			echo "${log}" | tee -a "${errorlog}"
			return
		fi
	done
	if ! data="$(awk -v max="${max}" -v placeholder="${ip_placeholder3}" '{a[$0]++}END{for(i in a){if(a[i] > max && i != placeholder){print i}}}' "${tempfile}")"; then
		log='reputation_pmax: deny-folder source scan failed; aborting, keeping existing lists.'
		echo "${log}" | tee -a "${errorlog}"
		return
	fi

	if [ -n "${data}" ]; then
		# Find repeat offenders in each individual blocklist outfile
		echo '  Processing [ Block ] IPs'
		count=0
		# Create the list of added ranges up front, so the reads below always find it.
		if ! true > "${addfile}"; then
			log="reputation_pmax: cannot create [ ${addfile} ]; aborting, keeping existing lists."
			echo "${log}" | tee -a "${errorlog}"
			return
		fi

		# Iterate the octet prefixes via a here-doc (no IFS re-splitting) so the
		# loop body stays in THIS shell -- it accumulates ${count} and appends to
		# ${dedupfile}/${addfile}. Validate each to digits/dots, then build the
		# anchored '^10\.0\.0\.' pattern via the shared helper so only a literal
		# prefix reaches grep.
		while IFS= read -r ip; do
			pfb_is_octet_prefix "${ip}" || continue
			count="$((count + 1))"
			runonce=0; ii="$(legacy_pfb_anchor_octet_pattern "${ip}.")"
			if ! true > "${tempfile2}"; then
				log="reputation_pmax: cannot create [ ${tempfile2} ]; aborting, keeping existing lists."
				echo "${log}" | tee -a "${errorlog}"
				return
			fi
			for pfbfile do
				case "${pfbfile##*/}" in pfB*.txt|*_v6.txt) continue ;; esac
				grep -al "${ii}" "${pfbfile}" >> "${tempfile2}"
				grep_rc=$?
				if [ "${grep_rc}" -gt 1 ]; then
					log='reputation_pmax: deny-folder match scan failed; aborting, keeping existing lists.'
					echo "${log}" | tee -a "${errorlog}"
					return
				fi
			done
			if ! list="$(cat "${tempfile2}")"; then
				log='reputation_pmax: deny-folder match scan failed; aborting, keeping existing lists.'
				echo "${log}" | tee -a "${errorlog}"
				return
			fi
			# The rows of the other files stay where they are.
			list="$(printf '%s\n' "${list}" | legacy_pfb_pmax_owner_files)"

			# Iterate the matched blocklist files via a here-doc (no IFS re-split)
			# so the inner body's ${runonce}/file accumulation stays in THIS shell.
			while IFS= read -r blfile; do
				[ -z "${blfile}" ] && continue
				header="${blfile##*/}"; header="${header%%.*}"
				grep "${ii}" "${blfile}" > "${tempfile}"
				# #713: gate the publish on awk's own exit status (awk has no "empty
				# result = rc 1" quirk -- non-zero is a real error) so a failed dedup
				# can't truncate this blocklist via an unconditional mv.
				awk 'FNR==NR{a[$0];next}!($0 in a)' "${tempfile}" "${blfile}" > "${tempfile2}" && mv -f "${tempfile2}" "${blfile}"

				if [ "${runonce}" -eq 0 ]; then
					echo "${ip}.0/24" >> "${blfile}"
					echo "${header}" "${ip}." >> "${dedupfile}"
					echo "${header}" "${ip}.0/24" >> "${addfile}"
					runonce=1
				else
					echo "${header}" "${ip}." >> "${dedupfile}"
				fi
			done <<EOF
${list}
EOF
		done <<EOF
${data}
EOF

		# Remove repeat offenders in masterfile
		echo '  Removing   [ Block ] IPs'
		if ! true > "${tempfile}"; then
			log="reputation_pmax: cannot create [ ${tempfile} ]; aborting, keeping existing masterfile."
			echo "${log}" | tee -a "${errorlog}"
			return
		fi
		# Each dedupfile line is '<alias> 10.0.0.'. Anchor it at column 0 and escape
		# the prefix's dots (via legacy_pfb_anchor_octet_pattern; the alias field is \w-only,
		# so escaping the dots is sufficient) so the removal grep matches ONLY this
		# alias's own rows in that /24. An unanchored grep -F over-matched a SIBLING
		# alias whose name ends with this one's (e.g. row 'XMYLIST 1.2.3.9' contains
		# the substring 'MYLIST 1.2.3.'), silently dropping its masterfile entry (#730).
		while IFS= read -r ips; do
			[ -z "${ips}" ] && continue
			grep "$(legacy_pfb_anchor_octet_pattern "${ips}")" "${masterfile}" >> "${tempfile}"
		done < "${dedupfile}"
		countb="$(grep -c ^ "${tempfile}")"
		# #713: gate the publish on awk's own exit status (awk has no "empty
		# result = rc 1" quirk -- non-zero is a real error) so a failed dedup
		# can't truncate masterfile via an unconditional mv.
		awk 'FNR==NR{a[$0];next}!($0 in a)' "${tempfile}" "${masterfile}" > "${tempfile2}" && mv -f "${tempfile2}" "${masterfile}"
		# issue #1263: awk 1 guarantees masterfile stays newline-terminated --
		# cat would silently inherit addfile's bare tail if it lacked one.
		awk 1 "${addfile}" >> "${masterfile}"
		cut -d ' ' -f2 "${masterfile}" > "${mastercat}"

		echo; echo '  Removed the following IP ranges:'
		sed -e 's/^.* //' -e 's/0\/24//' "${addfile}" | tr '\n' '|'; echo

		echo; echo '  Reputation - pMax Stats'
		echo '  ----------------'
		printf "%-8s %-8s\n" '  Ranges' 'IPs'
		echo '  ----------------'
		printf "%-8s %-8s\n" "  ${count}" "${countb}"

		emptyfiles # Call emptyfiles function
	else
		echo '  Reputation -pMax ( None )'
	fi
}
