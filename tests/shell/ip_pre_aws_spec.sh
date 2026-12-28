#shellcheck shell=sh
# ip_pre_AWS_*.sh — per-region AWS prefix pre-scripts (list_scripts/).
#
# The 25 region scripts are now thin wrappers under list_scripts/ that each pass a
# jq `startswith()` region filter to the shared list_scripts/aws_region_prefixes.sh
# (the parse/check logic). This suite pins, per region, that the wrapper +
# shared script still select exactly the right prefix set: each is run over the
# SAME fixture and the exact surviving set is asserted.
#
# Mechanics: aws_filter (spec_helper) copies fixtures/aws-ip-ranges.json, runs the
# wrapper (cwd = its folder, so $0/dirname resolves the shared script) against
# the copy (which it overwrites in place), and emits the result sorted +
# space-joined. The list is not aggregated by the script; the fixture uses one
# non-adjacent /24 per region.
#
# NOTE on the us-/us-gov- overlap: ip_pre_AWS_US.sh filters `startswith("us-")`,
# which by design also matches the `us-gov-*` regions — so US includes the two
# us-gov prefixes below, while US_GOV (`us-gov-`) and US_EAST/US_WEST (`us-east-`/
# `us-west-`) stay disjoint from each other. These rows pin that behaviour.

# The scripts of the other groups, with the jq of this machine in place of the box's.
aws_copy() {
  aws_dir="${SHELLSPEC_TMPBASE:-/tmp}/aws_list_scripts"
  aws_scripts "${aws_dir}"
}

Describe 'ip_pre_AWS_*.sh region filters'
  Parameters
    # script                        proto  expected (sorted, space-joined)
    "ip_pre_AWS_AF.sh"              _v4    "10.10.0.0/24"
    "ip_pre_AWS_ALL_REGIONS.sh"     _v4    "10.10.0.0/24 10.11.0.0/24 10.12.0.0/24 10.13.0.0/24 10.14.0.0/24 10.15.0.0/24 10.16.0.0/24 10.17.0.0/24 10.18.0.0/24 10.19.0.0/24 10.20.0.0/24 10.21.0.0/24 10.22.0.0/24 10.23.0.0/24 10.24.0.0/24 10.25.0.0/24 10.26.0.0/24 10.27.0.0/24 10.28.0.0/24 10.29.0.0/24 10.30.0.0/24"
    "ip_pre_AWS_AP.sh"              _v4    "10.11.0.0/24 10.12.0.0/24 10.13.0.0/24 10.14.0.0/24"
    "ip_pre_AWS_AP_EAST.sh"         _v4    "10.11.0.0/24"
    "ip_pre_AWS_AP_NORTHEAST.sh"    _v4    "10.12.0.0/24"
    "ip_pre_AWS_AP_SOUTH.sh"        _v4    "10.13.0.0/24"
    "ip_pre_AWS_AP_SOUTHEAST.sh"    _v4    "10.14.0.0/24"
    "ip_pre_AWS_CA.sh"              _v4    "10.15.0.0/24"
    "ip_pre_AWS_CN.sh"              _v4    "10.16.0.0/24 10.17.0.0/24"
    "ip_pre_AWS_CN_NORTH.sh"        _v4    "10.16.0.0/24"
    "ip_pre_AWS_CN_NORTHWEST.sh"    _v4    "10.17.0.0/24"
    "ip_pre_AWS_EU.sh"              _v4    "10.18.0.0/24 10.19.0.0/24 10.20.0.0/24 10.21.0.0/24"
    "ip_pre_AWS_EU_CENTRAL.sh"      _v4    "10.18.0.0/24"
    "ip_pre_AWS_EU_NORTH.sh"        _v4    "10.19.0.0/24"
    "ip_pre_AWS_EU_SOUTH.sh"        _v4    "10.20.0.0/24"
    "ip_pre_AWS_EU_WEST.sh"         _v4    "10.21.0.0/24"
    "ip_pre_AWS_IL.sh"              _v4    "10.22.0.0/24"
    "ip_pre_AWS_ME.sh"              _v4    "10.23.0.0/24 10.24.0.0/24"
    "ip_pre_AWS_ME_CENTRAL.sh"      _v4    "10.23.0.0/24"
    "ip_pre_AWS_ME_SOUTH.sh"        _v4    "10.24.0.0/24"
    "ip_pre_AWS_SA.sh"              _v4    "10.25.0.0/24"
    "ip_pre_AWS_US.sh"              _v4    "10.26.0.0/24 10.27.0.0/24 10.28.0.0/24 10.29.0.0/24"
    "ip_pre_AWS_US_EAST.sh"         _v4    "10.26.0.0/24"
    "ip_pre_AWS_US_GOV.sh"          _v4    "10.28.0.0/24 10.29.0.0/24"
    "ip_pre_AWS_US_WEST.sh"         _v4    "10.27.0.0/24"
    # IPv6 path: a representative subset incl. the overlaps.
    "ip_pre_AWS_ALL_REGIONS.sh"     _v6    "2001:db8:10::/48 2001:db8:11::/48 2001:db8:12::/48 2001:db8:13::/48 2001:db8:14::/48 2001:db8:15::/48 2001:db8:16::/48 2001:db8:17::/48 2001:db8:18::/48 2001:db8:19::/48 2001:db8:20::/48 2001:db8:21::/48 2001:db8:22::/48 2001:db8:23::/48 2001:db8:24::/48 2001:db8:25::/48 2001:db8:26::/48 2001:db8:27::/48 2001:db8:28::/48 2001:db8:29::/48 2001:db8:30::/48"
    "ip_pre_AWS_EU.sh"              _v6    "2001:db8:18::/48 2001:db8:19::/48 2001:db8:20::/48 2001:db8:21::/48"
    "ip_pre_AWS_US.sh"              _v6    "2001:db8:26::/48 2001:db8:27::/48 2001:db8:28::/48 2001:db8:29::/48"
    "ip_pre_AWS_US_GOV.sh"          _v6    "2001:db8:28::/48 2001:db8:29::/48"
    "ip_pre_AWS_AP_SOUTH.sh"        _v6    "2001:db8:13::/48"
    "ip_pre_AWS_AP_SOUTHEAST.sh"    _v6    "2001:db8:14::/48"
  End

  Example "$1 ($2) selects only its region prefixes"
    When call aws_filter "$1" "$2"
    The output should equal "$3"
  End
End

# Failure handling (the shared aws_region_prefixes.sh). The pre-refactor scripts
# piped `jq | iprange` with no pipefail and exited 0 even on failure: a malformed
# download could be silently truncated into the alias, and "failed" looked like
# success. The shared script parses to a temp, checks jq's status, and only then
# publishes — failing loudly and leaving the input untouched.
Describe 'aws_region_prefixes.sh failure handling'
  awswork=""
  setup()   { awswork="$(mktemp "${SHELLSPEC_TMPBASE:-/tmp}/awsfail.XXXXXX")"; }
  cleanup() { rm -f "$awswork"; }
  BeforeAll 'aws_copy'
  Before 'setup'
  After 'cleanup'

  It 'fails (non-zero) and leaves the input untouched on malformed JSON'
    printf 'not-json{' > "$awswork"
    When run sh "${aws_dir}/ip_pre_AWS_AF.sh" "$awswork" _v4
    The status should be failure
    The output should include "jq failed"
    The stderr should include "jq: error"
    The contents of file "$awswork" should equal "not-json{"
  End

  It 'fails (non-zero) and leaves the input untouched when no region prefixes match'
    # Valid JSON, but the af- filter matches nothing -> empty result.
    printf '{"prefixes":[{"ip_prefix":"10.0.0.0/24","region":"us-east-1"}],"ipv6_prefixes":[]}' > "$awswork"
    When run sh "${aws_dir}/ip_pre_AWS_AF.sh" "$awswork" _v4
    The status should be failure
    The output should include "no prefixes matched"
    The contents of file "$awswork" should include '"region":"us-east-1"'
  End
End

# The v6 path used to publish raw jq output; the real ip-ranges.json lists the
# same ipv6_prefix once per service, so the published list carried duplicates.
Describe 'aws_region_prefixes.sh v6 dedup (issue #1079)'
  awswork=""
  setup()   { awswork="$(mktemp "${SHELLSPEC_TMPBASE:-/tmp}/awsdup.XXXXXX")"; }
  cleanup() { rm -f "$awswork"; }
  BeforeAll 'aws_copy'
  Before 'setup'
  After 'cleanup'

  It 'publishes a duplicated v6 prefix exactly once'
    printf '%s' '{"prefixes":[],"ipv6_prefixes":[{"ipv6_prefix":"2001:db8:13::/48","region":"ap-south-1"},{"ipv6_prefix":"2001:db8:13::/48","region":"ap-south-1"},{"ipv6_prefix":"2001:db8:14::/48","region":"ap-south-1"}]}' > "$awswork"
    When run sh "${aws_dir}/ip_pre_AWS_AP_SOUTH.sh" "$awswork" _v6
    The status should be success
    The first line of contents of file "$awswork" should equal "2001:db8:13::/48"
    The second line of contents of file "$awswork" should equal "2001:db8:14::/48"
    The lines of contents of file "$awswork" should equal 2
  End
End

# issue #714: aws_region_prefixes.sh used to invoke jq/iprange by bare name, so
# whatever came first on PATH decided which binary ran. It now calls jq
# by its absolute path, which nothing in the calling shell changes (#6237).
Describe 'aws_region_prefixes.sh ignores hostile PATH entries (issue #714)'
  hostiledir=""
  awswork=""
  setup() {
    hostiledir="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/awshostile.XXXXXX")"
    awswork="$(mktemp "${SHELLSPEC_TMPBASE:-/tmp}/awshostilein.XXXXXX")"
    cp "${PFB_FIXTURES}/aws-ip-ranges.json" "${awswork}"
  }
  cleanup() { rm -rf "${hostiledir}"; rm -f "${awswork}"; }
  BeforeAll 'aws_copy'
  Before 'setup'
  After 'cleanup'

  write_hostile_shim() {
    cat > "$1" <<'EOF'
#!/bin/sh
echo "HOSTILE $(basename "$0") INVOKED" >&2
exit 1
EOF
    chmod +x "$1"
  }

  It 'never invokes a hostile jq placed earlier in PATH'
    write_hostile_shim "${hostiledir}/jq"
    When run env PATH="${hostiledir}:${PATH}" sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}" _v4
    The status should be success
    The stderr should not include "HOSTILE"
    The contents of file "${awswork}" should equal "10.10.0.0/24"
  End

  It 'uses its own jq when the calling shell has a variable for it (#6237)'
    write_hostile_shim "${hostiledir}/jq"
    When run env pathjq="${hostiledir}/jq" sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}" _v4
    The status should be success
    The stderr should not include "HOSTILE"
    The contents of file "${awswork}" should equal "10.10.0.0/24"
  End
End

# A jq that doesn't exist/isn't executable must fail
# loudly naming the path, never silently run an empty command.
Describe 'aws_region_prefixes.sh fails loudly on a missing resolved binary (issue #714)'
  awswork=""
  setup() {
    awswork="$(mktemp "${SHELLSPEC_TMPBASE:-/tmp}/awsmissing.XXXXXX")"
    cp "${PFB_FIXTURES}/aws-ip-ranges.json" "${awswork}"
  }
  cleanup() { rm -f "${awswork}"; }
  BeforeAll 'aws_copy'
  Before 'setup'
  After 'cleanup'

  It 'fails naming the path when jq is not there'
    aws_scripts "${SHELLSPEC_TMPBASE:-/tmp}/aws_no_jq" /nonexistent/pfb-test-jq
    When run sh "${SHELLSPEC_TMPBASE:-/tmp}/aws_no_jq/ip_pre_AWS_AF.sh" "${awswork}" _v4
    The status should be failure
    The output should include "/nonexistent/pfb-test-jq"
  End
End

# What one downloaded document can do to the prefix list it is turned into: a wide
# prefix must not strip the others, a line that is not a prefix must not reach the
# alias, and the document is read as a stream so its size does not set the memory.
Describe 'aws_region_prefixes.sh bounds what a document can do'
  awswork=""
  shimdir=""
  setup() {
    awswork="$(mktemp "${SHELLSPEC_TMPBASE:-/tmp}/awsbound.XXXXXX")"
    shimdir="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/awsbound-shim.XXXXXX")"
  }
  cleanup() { rm -f "${awswork}"; rm -rf "${shimdir}"; }
  BeforeAll 'aws_copy'
  Before 'setup'
  After 'cleanup'

  # An aggregator that merges the way the real one does when a prefix covers the
  # rest: a wide prefix absorbs every other line. A script that ran one would lose
  # the other prefixes.
  write_absorbing_aggregator() {
    cat > "$1" <<'AGG'
#!/bin/sh
sort -u > "${0}.in"
if grep -qx '0.0.0.0/0' "${0}.in"; then echo '0.0.0.0/0'; else cat "${0}.in"; fi
AGG
    chmod +x "$1"
  }

  It 'keeps every prefix when the document also lists a wide one'
    printf '%s' '{"prefixes":[{"ip_prefix":"10.0.0.0/24","region":"af-south-1"},{"ip_prefix":"0.0.0.0/0","region":"af-south-1"},{"ip_prefix":"10.1.0.0/24","region":"af-south-1"}],"ipv6_prefixes":[]}' > "${awswork}"
    write_absorbing_aggregator "${shimdir}/iprange"
    When run env PATH="${shimdir}:${PATH}" pathaggregate="${shimdir}/iprange" sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}" _v4
    The status should be success
    The first line of contents of file "${awswork}" should equal "0.0.0.0/0"
    The second line of contents of file "${awswork}" should equal "10.0.0.0/24"
    The third line of contents of file "${awswork}" should equal "10.1.0.0/24"
    The lines of contents of file "${awswork}" should equal 3
  End

  It 'drops a line that is not a prefix, keeps the rest and says so'
    printf '%s' '{"prefixes":[{"ip_prefix":"10.0.0.0/24","region":"af-south-1"},{"ip_prefix":"not a prefix","region":"af-south-1"},{"ip_prefix":"10.1.0.0/33","region":"af-south-1"},{"ip_prefix":"10.2.0.0/24 extra","region":"af-south-1"},{"ip_prefix":"300.1.0.0/24","region":"af-south-1"},{"ip_prefix":"10.3.0.0/24","region":"af-south-1"}],"ipv6_prefixes":[]}' > "${awswork}"
    When run sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}" _v4
    The status should be success
    The output should include "dropped 4"
    The first line of contents of file "${awswork}" should equal "10.0.0.0/24"
    The second line of contents of file "${awswork}" should equal "10.3.0.0/24"
    The lines of contents of file "${awswork}" should equal 2
  End

  # Issue #4932: the value is dropped whole.
  It 'drops a v4 value that holds a line break or another control character, whole'
    printf '%s' '{"prefixes":[{"ip_prefix":"junk\n198.51.100.0/24\nmore","region":"af-south-1"},{"ip_prefix":"198.51.101.0/24\n","region":"af-south-1"},{"ip_prefix":"198.51.102.0/24\u0000","region":"af-south-1"},{"ip_prefix":"203.0.113.0/24\r\n203.0.114.0/24","region":"af-south-1"},{"ip_prefix":"10.0.0.0/24","region":"af-south-1"}],"ipv6_prefixes":[]}' > "${awswork}"
    When run sh "${PFB_PKGDIR}/list_scripts/ip_pre_AWS_AF.sh" "${awswork}" _v4
    The status should be success
    The output should include "dropped 4"
    The contents of file "${awswork}" should equal "10.0.0.0/24"
  End

  It 'drops a v6 value that holds a line break, whole'
    printf '%s' '{"prefixes":[],"ipv6_prefixes":[{"ipv6_prefix":"2001:db8:1::/48\n2001:db8:2::/48","region":"af-south-1"},{"ipv6_prefix":"2001:db8:3::/48","region":"af-south-1"}]}' > "${awswork}"
    When run sh "${PFB_PKGDIR}/list_scripts/ip_pre_AWS_AF.sh" "${awswork}" _v6
    The status should be success
    The output should include "dropped 1"
    The contents of file "${awswork}" should equal "2001:db8:3::/48"
  End

  It 'fails and leaves the input untouched when no line is a prefix'
    printf '%s' '{"prefixes":[{"ip_prefix":"nope","region":"af-south-1"}],"ipv6_prefixes":[]}' > "${awswork}"
    When run sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}" _v4
    The status should be failure
    The output should include "no prefixes matched"
    The contents of file "${awswork}" should include '"nope"'
  End

  It 'fails and leaves the input untouched when a prefixes entry is not an object'
    printf '%s' '{"prefixes":[{"ip_prefix":"10.0.0.0/24","region":"af-south-1"},7],"ipv6_prefixes":[]}' > "${awswork}"
    When run sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}" _v4
    The status should be failure
    The output should include "jq failed"
    The stderr should be present
    The contents of file "${awswork}" should include '"prefixes"'
  End

  # A document of about 57 MB under a 300 MB address-space limit: read whole, jq needs
  # many times its size and is refused memory; read as a stream it needs almost none.
  big_document() {
    awk 'BEGIN {
      printf "{\"syncToken\":\"1\",\"prefixes\":[";
      for (i = 0; i < 600000; i++) {
        if (i) printf ",";
        printf "{\"ip_prefix\":\"%d.%d.%d.0/24\",\"region\":\"%s\",\"service\":\"EC2\",\"network_border_group\":\"x\"}", 10 + int(i / 65536), int(i / 256) % 256, i % 256, (i % 1000 == 0) ? "af-south-1" : "us-east-1";
      }
      printf "],\"ipv6_prefixes\":[{\"ipv6_prefix\":\"2001:db8::/48\",\"region\":\"af-south-1\"}]}";
    }' > "$1"
  }

  It 'reads a large document in bounded memory'
    big_document "${awswork}"
    When run sh -c 'ulimit -v 300000 && exec sh "$1" "$2" _v4' sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}"
    The status should be success
    The lines of contents of file "${awswork}" should equal 600
  End

  It 'fails and leaves the input untouched on a document cut short after a valid entry'
    printf '%s' '{"prefixes":[{"ip_prefix":"10.0.0.0/24","region":"af-south-1"},{"ip_prefix":"10.1.0.0/24","reg' > "${awswork}"
    When run sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}" _v4
    The status should be failure
    The output should include "jq failed"
    The stderr should be present
    The contents of file "${awswork}" should include '"10.1.0.0/24","reg'
  End

  It 'fails and leaves the input untouched on a deeply nested entry'
    { printf '{"prefixes":'; awk 'BEGIN { for (i = 0; i < 400000; i++) printf "["; }'; } > "${awswork}"
    When run sh -c 'ulimit -v 300000 && exec sh "$1" "$2" _v4' sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}"
    The status should be failure
    The output should include "jq failed"
    The stderr should be present
    The contents of file "${awswork}" should start with '{"prefixes":[[['
  End

  # One entry carrying two million keys it never reads: the entry is rebuilt from the
  # two fields the script uses, so its size does not set the memory either.
  wide_entry() {
    awk 'BEGIN {
      printf "{\"prefixes\":[{\"ip_prefix\":\"10.0.0.0/24\",\"region\":\"af-south-1\"";
      for (i = 0; i < 2000000; i++) printf ",\"k%d\":1", i;
      printf "}],\"ipv6_prefixes\":[]}";
    }' > "$1"
  }

  It 'reads an entry with two million unused keys in bounded memory'
    wide_entry "${awswork}"
    When run sh -c 'ulimit -v 300000 && exec sh "$1" "$2" _v4' sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}"
    The status should be success
    The lines of contents of file "${awswork}" should equal 1
  End

  It 'fails and leaves the input untouched when an entry of prefixes is an array'
    printf '%s' '{"prefixes":[[1,2,3],{"ip_prefix":"10.0.0.0/24","region":"af-south-1"}],"ipv6_prefixes":[]}' > "${awswork}"
    When run sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}" _v4
    The status should be failure
    The output should include "jq failed"
    The stderr should include "entry of prefixes is not an object"
    The contents of file "${awswork}" should include '[1,2,3]'
  End

  # A two-million-element array where a prefix belongs, next to a valid entry: the array
  # is read past, not rebuilt, so the valid entry still publishes and the bad one is dropped.
  nested_prefix() {
    awk 'BEGIN {
      printf "{\"prefixes\":[{\"ip_prefix\":\"10.0.0.0/24\",\"region\":\"af-south-1\"},{\"region\":\"af-south-1\",\"ip_prefix\":[1";
      for (i = 0; i < 2000000; i++) printf ",1";
      printf "]}],\"ipv6_prefixes\":[]}";
    }' > "$1"
  }

  It 'keeps the valid entries when another holds a huge array where its prefix belongs'
    nested_prefix "${awswork}"
    When run sh -c 'ulimit -v 300000 && exec sh "$1" "$2" _v4' sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}"
    The status should be success
    The output should include "dropped 1"
    The contents of file "${awswork}" should equal "10.0.0.0/24"
  End

  It 'publishes a duplicated v4 prefix exactly once'
    printf '%s' '{"prefixes":[{"ip_prefix":"10.1.0.0/24","region":"af-south-1"},{"ip_prefix":"10.0.0.0/24","region":"af-south-1"},{"ip_prefix":"10.1.0.0/24","region":"af-south-1"}],"ipv6_prefixes":[]}' > "${awswork}"
    When run sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}" _v4
    The status should be success
    The first line of contents of file "${awswork}" should equal "10.0.0.0/24"
    The second line of contents of file "${awswork}" should equal "10.1.0.0/24"
    The lines of contents of file "${awswork}" should equal 2
  End

  It 'drops a v4 prefix with a leading zero or a bad octet anywhere, keeps the rest'
    printf '%s' '{"prefixes":[{"ip_prefix":"10.0.0.0/24","region":"af-south-1"},{"ip_prefix":"010.0.0.0/24","region":"af-south-1"},{"ip_prefix":"10.0.0.0/024","region":"af-south-1"},{"ip_prefix":"10.256.0.0/24","region":"af-south-1"},{"ip_prefix":"10.0.256.0/24","region":"af-south-1"},{"ip_prefix":"10.0.0.256/24","region":"af-south-1"},{"ip_prefix":"10.0.0.0/24 ","region":"af-south-1"}],"ipv6_prefixes":[]}' > "${awswork}"
    When run sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}" _v4
    The status should be success
    The output should include "dropped 6"
    The contents of file "${awswork}" should equal "10.0.0.0/24"
  End

  It 'drops a v6 line that is not a prefix, keeps the rest and says so'
    printf '%s' '{"prefixes":[],"ipv6_prefixes":[{"ipv6_prefix":"2001:db8:1::/48","region":"af-south-1"},{"ipv6_prefix":"","region":"af-south-1"},{"ipv6_prefix":"# comment","region":"af-south-1"},{"ipv6_prefix":"not-an-ip","region":"af-south-1"},{"ipv6_prefix":"2001:db8:2::/129","region":"af-south-1"},{"ipv6_prefix":"2001:db8:4::/048","region":"af-south-1"},{"ipv6_prefix":"10.0.0.0/24","region":"af-south-1"},{"ipv6_prefix":"2001:db8:3::/48","region":"af-south-1"}]}' > "${awswork}"
    When run sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}" _v6
    The status should be success
    The output should include "dropped 6"
    The first line of contents of file "${awswork}" should equal "2001:db8:1::/48"
    The second line of contents of file "${awswork}" should equal "2001:db8:3::/48"
    The lines of contents of file "${awswork}" should equal 2
  End

  It 'fails and leaves the input untouched when no v6 line is a prefix'
    printf '%s' '{"prefixes":[],"ipv6_prefixes":[{"ipv6_prefix":"","region":"af-south-1"},{"ipv6_prefix":"# comment","region":"af-south-1"}]}' > "${awswork}"
    When run sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}" _v6
    The status should be failure
    The output should include "no prefixes matched"
    The contents of file "${awswork}" should include '# comment'
  End

  # An IPv6 prefix is hex groups of 1 to 4 digits split by ':', with at most one '::'
  # standing for the groups left out: eight groups without it, at most seven with it.
  It 'keeps a v6 prefix only when each group is 1 to 4 hex digits with at most one ::'
    printf '%s' '{"prefixes":[],"ipv6_prefixes":[{"ipv6_prefix":"2001:db8::/32","region":"af-south-1"},{"ipv6_prefix":"::/0","region":"af-south-1"},{"ipv6_prefix":"::1/128","region":"af-south-1"},{"ipv6_prefix":"2001:0db8:0000:0000:0000:0000:0000:0001/128","region":"af-south-1"},{"ipv6_prefix":"fe80::1:2/64","region":"af-south-1"},{"ipv6_prefix":"1::/16","region":"af-south-1"},{"ipv6_prefix":"2001:DB8:5::/48","region":"af-south-1"},{"ipv6_prefix":"1:2:3:4:5:6:7::/112","region":"af-south-1"},{"ipv6_prefix":"2001:db8:::/48","region":"af-south-1"},{"ipv6_prefix":"12345::/64","region":"af-south-1"},{"ipv6_prefix":":::::::::/64","region":"af-south-1"},{"ipv6_prefix":"1.2.3.4:/0","region":"af-south-1"},{"ipv6_prefix":":/0","region":"af-south-1"},{"ipv6_prefix":"1::2::3/64","region":"af-south-1"},{"ipv6_prefix":"1:2:3:4:5:6:7/112","region":"af-south-1"},{"ipv6_prefix":"1:2:3:4:5:6:7:8:9/128","region":"af-south-1"},{"ipv6_prefix":"1:2:3:4::5:6:7:8/128","region":"af-south-1"},{"ipv6_prefix":"2001:db8:g::/48","region":"af-south-1"}]}' > "${awswork}"
    When run sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}" _v6
    The status should be success
    The output should include "dropped 10"
    The contents of file "${awswork}" should equal "$(printf '%s\n' '1:2:3:4:5:6:7::/112' '1::/16' '2001:0db8:0000:0000:0000:0000:0000:0001/128' '2001:DB8:5::/48' '2001:db8::/32' '::/0' '::1/128' 'fe80::1:2/64')"
  End

  It 'fails and keeps the last good list when every v6 line is a bad shape'
    printf '%s' '{"prefixes":[],"ipv6_prefixes":[{"ipv6_prefix":"2001:db8:::/48","region":"af-south-1"},{"ipv6_prefix":"12345::/64","region":"af-south-1"},{"ipv6_prefix":":::::::::/64","region":"af-south-1"},{"ipv6_prefix":"1.2.3.4:/0","region":"af-south-1"},{"ipv6_prefix":":/0","region":"af-south-1"}]}' > "${awswork}"
    When run sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}" _v6
    The status should be failure
    The output should include "no prefixes matched"
    The contents of file "${awswork}" should include '"12345::/64"'
  End
End

# An entry whose region is missing or is not a string has no region to match: it is
# dropped and counted, and the other entries publish, for one region as for all.
Describe 'aws_region_prefixes.sh drops an entry without a string region'
  awswork=""
  setup() { awswork="$(mktemp "${SHELLSPEC_TMPBASE:-/tmp}/awsregion.XXXXXX")"; }
  cleanup() { rm -f "${awswork}"; }
  BeforeAll 'aws_copy'
  Before 'setup'
  After 'cleanup'

  Parameters
    ip_pre_AWS_AF.sh
    ip_pre_AWS_ALL_REGIONS.sh
  End

  Example "$1 drops and counts entries with a missing, number, null or object region"
    printf '%s' '{"prefixes":[{"ip_prefix":"10.0.0.0/24","region":"af-south-1"},{"ip_prefix":"10.1.0.0/24"},{"ip_prefix":"10.2.0.0/24","region":7},{"ip_prefix":"10.3.0.0/24","region":null},{"ip_prefix":"10.4.0.0/24","region":{"name":"af-south-1"}},{"ip_prefix":"10.5.0.0/24","region":["af-south-1"]}],"ipv6_prefixes":[]}' > "${awswork}"
    When run sh "${aws_dir}/$1" "${awswork}" _v4
    The status should be success
    The output should include "dropped 5"
    The contents of file "${awswork}" should equal "10.0.0.0/24"
  End
End

# No temporary file outlives a run, whether it publishes, fails, or is told to stop.
Describe 'aws_region_prefixes.sh leaves no temporary file behind'
  awswork=""
  tmpdir=""
  slowdir=""
  setup() {
    awswork="$(mktemp "${SHELLSPEC_TMPBASE:-/tmp}/awsleft.XXXXXX")"
    tmpdir="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/awsleft-tmp.XXXXXX")"
    slowdir="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/awsleft-slow.XXXXXX")"
  }
  cleanup() { rm -rf "${awswork}" "${tmpdir}" "${slowdir}"; }
  BeforeAll 'aws_copy'
  Before 'setup'
  After 'cleanup'

  left() { ls -A "${tmpdir}" | wc -l | tr -d ' '; }

  It 'after a run that publishes'
    cp "${PFB_FIXTURES}/aws-ip-ranges.json" "${awswork}"
    When run env TMPDIR="${tmpdir}" sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}" _v4
    The status should be success
    The result of function left should equal 0
  End

  It 'after a run whose jq fails'
    printf 'not-json{' > "${awswork}"
    When run env TMPDIR="${tmpdir}" sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}" _v4
    The status should be failure
    The output should include "jq failed"
    The stderr should be present
    The result of function left should equal 0
  End

  It 'after a run that matches nothing'
    printf '%s' '{"prefixes":[{"ip_prefix":"10.0.0.0/24","region":"us-east-1"}],"ipv6_prefixes":[]}' > "${awswork}"
    When run env TMPDIR="${tmpdir}" sh "${aws_dir}/ip_pre_AWS_AF.sh" "${awswork}" _v4
    The status should be failure
    The output should include "no prefixes matched"
    The result of function left should equal 0
  End

  # pfb_list_script_exec() ends a script with SIGTERM when it runs too long.
  stopped_run() {
    printf '#!/bin/sh\nsleep 2\n' > "${slowdir}/jq"
    chmod +x "${slowdir}/jq"
    cp "${PFB_FIXTURES}/aws-ip-ranges.json" "${awswork}"
    aws_scripts "${slowdir}/scripts" "${slowdir}/jq"
    TMPDIR="${tmpdir}" sh "${slowdir}/scripts/ip_pre_AWS_AF.sh" "${awswork}" _v4 &
    pid=$!
    sleep 0.5
    kill -TERM "${pid}"
    wait "${pid}"
    echo "status=$?"
  }

  It 'after a run that is told to stop'
    When call stopped_run
    The output should not equal "status=0"
    The result of function left should equal 0
  End
End
