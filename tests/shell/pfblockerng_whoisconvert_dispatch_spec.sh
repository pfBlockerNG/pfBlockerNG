#shellcheck shell=sh
# issue #5227: both launch sites pass the DNSBL VIP of the list's family as the
# fifth script argument; the dispatch arm must hand it to whoisconvert(). The
# real entrypoint cannot run off-appliance (fixed /var/db paths and host(1)
# path), so this pins the arm itself; whoisconvert() is run in
# pfblockerng_whoisconvert_domain_spec.sh.

Describe 'pfblockerng.sh whoisconvert dispatch passes the DNSBL VIP (issue #5227)'
  It 'calls whoisconvert() with the fifth script argument'
    When call sed -n '/^[[:space:]]*whoisconvert)$/,/;;/p' "${PFB_PKGDIR}/pfblockerng.sh"
    The stdout should include 'whoisconvert "${5:-}"'
  End
End
