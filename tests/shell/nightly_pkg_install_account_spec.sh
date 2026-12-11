#shellcheck shell=sh
# nightly_pkg_install_account_spec.sh — issue #4229: the nightly package's install script refuses, before anything is
# installed, a box where Core's account cannot be made: uid or gid 1500, or the name _pfblockerng, held by another account.
# pw(8) is a stub over master.passwd-style lines; every other byte of the shipped script runs under dash.
Describe 'nightly pkg-install: Core account check (issue #4229)'
  setup() {
    work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pfbpkginstall.XXXXXX")"
    : > "$work/groups"
    : > "$work/users"
    cat > "$work/pw" <<'STUB'
#!/bin/sh
dir="${0%/*}"
case "$1 $2" in
'groupshow -g'|'usershow -u') field=3 ;;
'groupshow -n'|'usershow -n') field=1 ;;
*) echo "unexpected pw $*" >&2; exit 2 ;;
esac
file="$dir/users"
[ "$1" = groupshow ] && file="$dir/groups"
line="$(awk -F: -v f="$field" -v k="$3" '$f == k { print; exit }' "$file")"
[ -n "$line" ] || exit 67
printf '%s\n' "$line"
STUB
    printf '#!/bin/sh\necho "php $*"\n' > "$work/php"
    chmod +x "$work/pw" "$work/php"
    sed -e "s|/usr/sbin/pw|$work/pw|g" -e "s|\${PKG_ROOTDIR}/usr/local/bin/php|$work/php|" \
      "$PFB_ROOT/packaging/nightly/pkg-install.in" > "$work/pkg-install"
  }
  cleanup() { rm -rf "$work"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'

  # install_with GROUP-LINE USER-LINE STEP: each line, when not empty, is the one master.passwd-style entry pw(8) holds
  install_with() {
    [ -z "$1" ] || printf '%s\n' "$1" > "$work/groups"
    [ -z "$2" ] || printf '%s\n' "$2" > "$work/users"
    dash "$work/pkg-install" pfSense-pkg-pfBlockerNG-nightly "$3"
  }

  ours_group='_pfblockerng:*:1500:'
  ours_user='_pfblockerng:*:1500:1500::0:0:pfBlockerNG Core:/nonexistent:/usr/sbin/nologin'

  It 'installs on a box without the account: the service makes it'
    When call install_with '' '' PRE-INSTALL
    The status should equal 0
    The output should equal ''
  End

  It 'installs over the account an earlier install made'
    When call install_with "$ours_group" "$ours_user" PRE-INSTALL
    The status should equal 0
    The output should equal ''
  End

  Parameters
    "uid 1500 is another user's" '_pfblockerng:*:1500:' 'someone:*:1500:1500::0:0::/home/someone:/bin/sh' someone
    'the name has another uid' '_pfblockerng:*:1500:' '_pfblockerng:*:1600:1500::0:0::/nonexistent:/usr/sbin/nologin' ':1600:'
    'the user is in another group' '_pfblockerng:*:1500:' '_pfblockerng:*:1500:0::0:0::/nonexistent:/usr/sbin/nologin' ':1500:0:'
    "gid 1500 is another group's" 'staff2:*:1500:' '_pfblockerng:*:1500:1500::0:0::/nonexistent:/usr/sbin/nologin' staff2
    'the group name has another gid' '_pfblockerng:*:1600:' '' ':1600:'
  End

  It "refuses the install when $1"
    When call install_with "$2" "$3" PRE-INSTALL
    The status should equal 1
    The stderr should include "Core's account _pfblockerng (uid and gid 1500)"
    The stderr should include "$4"
  End

  It 'leaves the post-install to pfSense whatever the account'
    When call install_with 'staff2:*:1500:' '' POST-INSTALL
    The status should equal 0
    The output should include 'php'
    The output should include 'POST-INSTALL'
  End
End
