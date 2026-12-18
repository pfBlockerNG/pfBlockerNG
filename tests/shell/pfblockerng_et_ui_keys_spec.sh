#shellcheck shell=sh
# processet() must select every ET IQRisk category the settings page offers. The page stores
# 'ET_P2Pnode' (category 15) and 'ET_DDosattacker' (category 41); the split files are named
# after the category list in processet(), and the anchored membership test only matches a
# whole token, so a split file under any other name can never be selected.

Describe 'processet() ET category selection by the stored settings keys'
  setup() {
    work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/etkeys.XXXXXX")"
    pfborig="${work}/orig/"
    etdir="${work}/ET"
    pfbmatch="${work}/match"
    pfbmatchgen="${work}/match/generated/"
    mkdir -p "$pfborig" "$etdir" "$pfbmatch" "$pfbmatchgen"
    tempfile="${work}/t1"; tempfile2="${work}/t2"
    alias='MYLIST'
    ip_placeholder='240.0.0.0'
    ip_placeholder2="$(echo "${ip_placeholder}" | sed 's/\./\\\./g')"
    printf '10.0.0.15,15,50\n10.0.0.41,41,60\n10.0.0.31,31,70\n' > "${pfborig}${alias}.orig"
  }
  cleanup() { rm -rf "$work"; }
  BeforeAll 'pfb_source'
  Before 'setup'
  After 'cleanup'

  It 'blocks category 15 when the stored key ET_P2Pnode is selected'
    etblock='ET_P2Pnode'
    etmatch='x'
    When call processet
    The status should be success
    The stdout should include 'Block:   ET_P2Pnode'
    The contents of file "${pfborig}${alias}.orig" should include '10.0.0.15'
    The contents of file "${pfborig}${alias}.orig" should not include '10.0.0.41'
    The contents of file "${pfborig}${alias}.orig" should not include '10.0.0.31'
  End

  It 'matches category 41 when the stored key ET_DDosattacker is selected'
    etblock='x'
    etmatch='ET_DDosattacker'
    When call processet
    The status should be success
    The stdout should include 'Match:   ET_DDosattacker'
    The contents of file "${pfbmatchgen}/pfB_Match_ET_v4.txt" should include '10.0.0.41'
    The contents of file "${pfbmatchgen}/pfB_Match_ET_v4.txt" should not include '10.0.0.15'
  End
End
