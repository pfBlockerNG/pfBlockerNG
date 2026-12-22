#shellcheck shell=sh
# dep_reconcile_spec.sh — shellspec suite for scripts/lib/dep-reconcile.sh
# (issue #1806 final step: post-upgrade dependency reconcile).
#
# The image needs what every pfBlockerNG package we still build for its pfSense
# version declares (issue #5370). Which lines still build for it, and its PHP and
# Python, come from the version matrix; the names come from the package builder. No
# list is kept by hand. The matrix reader, the ports clone and the builder are
# doubles here, over a synthetic matrix. No network, no pkg(8), no VM.

Describe 'dep-reconcile.sh'
  setup() {
    scrub_git_env
    WORK="$(mktemp -d "${SHELLSPEC_TMPBASE}/dep-reconcile.XXXXXX")"
    PORTS="$WORK/ports"
    CALLS="$WORK/calls"
    export CALLS
    # shellcheck source=scripts/lib/dep-reconcile.sh
    . "${PFB_ROOT}/scripts/lib/dep-reconcile.sh"
    SCRIPT_DIR="$WORK"
    # No such pfSense versions: the rules must not depend on what the real matrix holds.
    # 91.2: devel dropped it. 91.1: only release/3.3 still has it. 91.3: we ship charset-normalizer.
    cat > "$WORK/read-version-matrix.sh" <<'SH'
printf 'matrix in %s\n' "$(pwd -P)" >> "$CALLS"
line=''
[ "$1" != --line ] || line=$2
[ "$line" != "${MATRIX_FAILS:-none}" ] || exit 1
jq -c --arg line "$line" 'map(select($line == "" or (.lines | index($line)))) | map(del(.lines))' <<'JSON'
[
  {"pfsense_version":"91.1","variant":"CE","php_version":"8.3","py_flavor":"py311","lines":["release/3.3"]},
  {"pfsense_version":"91.2","variant":"CE","php_version":"8.3","py_flavor":"py311",
   "lines":["release/3.3","release/4.0"]},
  {"pfsense_version":"91.3","variant":"CE","php_version":"8.5","py_flavor":"py311",
   "extra_pkgs":["textproc/py-charset-normalizer"],"lines":["release/3.3","release/4.0","devel"]},
  {"pfsense_version":"91.3","variant":"Plus","image_name":"pfsense-plus","php_version":"8.5","py_flavor":"py311",
   "lines":["release/3.3","release/4.0","devel"]},
  {"pfsense_version":"93.1","variant":"pfSense","image_name":"pfsense-ce","php_version":"8.5","py_flavor":"py312",
   "extra_pkgs":[],"lines":["release/3.3","release/4.0","devel"]},
  {"pfsense_version":"94.1","variant":"CE","php_version":"8.5","py_flavor":"py312","lines":[]},
  {"pfsense_version":"95.07","variant":"Plus","channel":"Plus","php_version":"8.5","py_flavor":"py311","lines":["devel"]},
  {"pfsense_version":"96.1","variant":"CE","channel":"CE","image_name":"pfsense-lab","php_version":"8.5","py_flavor":"py311",
   "lines":["devel"]}
]
JSON
SH
    cat > "$WORK/sparse-clone-ports.sh" <<'SH'
echo 'clone noise on stdout'
printf 'clone %s\n' "$*" >> "$CALLS"
case "$4" in
  "${CLONE_FAILS:-}") exit 1 ;;
  edge) version=4.0.0.b10 ;;
  testing) version=3.3.12.a1 ;;
  *) version=${STABLE_VERSION:-3.3.20} ;;
esac
mkdir -p "$3/net/$4"
printf 'PORTNAME=\tpfb\nPORTVERSION=\t%s\n' "$version" > "$3/net/$4/Makefile"
SH
    cat > "$WORK/build-pkg-portable.py" <<'PY'
import os
import sys

a = sys.argv[1:]
opt = {a[i]: a[i + 1] for i in range(0, len(a) - 1) if a[i].startswith("--") and not a[i + 1].startswith("--")}
channel = opt["--channel"]
if "--print-port-origin" in a:
    print(f"net/{channel}")
    sys.exit(0)
assert "--print-deps" in a
source = "--local-src" if channel == "nightly" else "--ports"
assert opt[source] == os.environ["WORK_DIR"] + ("/.." if channel == "nightly" else "/ports"), a
if channel == os.environ.get("BUILD_FAILS"):
    print("half a list")
    sys.exit(1)
py, php = opt["--py-flavor"], "php" + opt["--php"].replace(".", "")
deps = {
    "stable": [f"{py}-maxminddb net/py-maxminddb", "jq textproc/jq"],
    "testing": ["iprange net-mgmt/iprange"],
    "edge": [f"{py}-charset-normalizer textproc/py-charset-normalizer", "grepcidr net-mgmt/grepcidr"],
    "nightly": ["rsync net/rsync"],
}
if channel == os.environ.get("BUILD_GARBLES"):
    print("a line with too many fields")
print("\n".join([f"{php} lang/{php}", *deps[channel]]))
PY
    WORK_DIR="$WORK"
    export WORK_DIR
  }
  cleanup() { rm -rf "$WORK"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'

  Describe 'pfb_dep_needed'
    lines() { printf '%s\n' "$@"; }

    It 'is what all packages for the version declare, for the PHP and Python of that version'
      When call pfb_dep_needed pfsense-ce 93.1 "$PORTS"
      The status should be success
      The output should equal "$(lines grepcidr iprange jq php85 py312-charset-normalizer py312-maxminddb rsync)"
      The stderr should include 'clone noise'
    End

    It 'leaves out a package that pfBlockerNG ships itself for the version'
      When call pfb_dep_needed pfsense-ce 91.3 "$PORTS"
      The status should be success
      The output should equal "$(lines grepcidr iprange jq php85 py311-maxminddb rsync)"
      The stderr should include 'clone noise'
    End

    It 'keeps that package for the other edition of the same version, whose row does not list it'
      When call pfb_dep_needed pfsense-plus 91.3 "$PORTS"
      The status should be success
      The output should equal "$(lines grepcidr iprange jq php85 py311-charset-normalizer py311-maxminddb rsync)"
      The stderr should include 'clone noise'
    End

    It 'does not count the package of a line that dropped the version (devel)'
      When call pfb_dep_needed pfsense-ce 91.2 "$PORTS"
      The status should be success
      The output should equal "$(lines grepcidr iprange jq php83 py311-charset-normalizer py311-maxminddb)"
      The stderr should include 'clone noise'
    End

    It 'does not count the package of a line that dropped the version (a release line)'
      When call pfb_dep_needed pfsense-ce 91.1 "$PORTS"
      The status should be success
      The output should equal "$(lines iprange jq php83 py311-maxminddb)"
      The stderr should include 'clone noise'
    End

    It 'reads no ports recipe for nightly'
      When call pfb_dep_needed pfsense-ce 93.1 "$PORTS"
      The output should include 'rsync'
      The stderr should include 'clone noise'
      The contents of file "$CALLS" should include "$PORTS edge 8.5 py312"
      The contents of file "$CALLS" should not include 'nightly'
    End

    It 'fails for an image without a matrix row'
      When call pfb_dep_needed pfsense-plus 93.1 "$PORTS"
      The status should be failure
      The output should equal ''
      The stderr should include 'no matrix row for the pfsense-plus image of pfSense 93.1'
    End

    It 'fails when no line builds a package for the version'
      When call pfb_dep_needed pfsense-ce 94.1 "$PORTS"
      The status should be failure
      The output should equal ''
      The stderr should include 'no package declares a dependency for pfSense 94.1 (PHP 8.5, py312)'
    End

    It 'fails when the builder prints something else than names and origins'
      export BUILD_GARBLES=edge
      When call pfb_dep_needed pfsense-ce 93.1 "$PORTS"
      The status should be failure
      The output should equal ''
      The stderr should include 'a line with too many fields'
    End

    Describe 'the image of a row'
      Parameters
        'without an image name, for Plus' pfsense-plus 95.07
        'with a name of its own'          pfsense-lab  96.1
      End
      It "finds a row $1"
        When call pfb_dep_needed "$2" "$3" "$PORTS"
        The status should be success
        The output should equal "$(lines php85 rsync)"
        The stderr should include 'clone noise'
      End
    End

    It 'reads the matrix of its own checkout, wherever it is called from'
      cd /
      When call pfb_dep_needed pfsense-ce 93.1 "$PORTS"
      The output should include 'rsync'
      The stderr should include 'clone noise'
      The contents of file "$CALLS" should include "matrix in $WORK"
    End

    Describe 'a step that fails'
      Parameters
        CLONE_FAILS  testing     testing
        BUILD_FAILS  stable      stable
        BUILD_FAILS  nightly     nightly
        MATRIX_FAILS release/4.0 edge
        MATRIX_FAILS devel       nightly
        STABLE_VERSION none      stable
      End
      It "gives no partial list ($1=$2)"
        export "$1=$2"
        When call pfb_dep_needed pfsense-ce 93.1 "$PORTS"
        The status should be failure
        The output should equal ''
        The stderr should include "cannot read the dependencies of the $3 package"
      End
    End
  End

  Describe 'pfb_dep_missing'
    It 'lists each needed package that is not installed, by its whole name'
      When call pfb_dep_missing "$(printf 'jq\npy312-maxminddb\nrsync')" "$(printf 'py311-maxminddb\nrsync\njq-extra')"
      The output should equal "$(printf 'jq\npy312-maxminddb')"
    End

    It 'lists nothing when all are installed'
      When call pfb_dep_missing 'rsync' "$(printf 'jq\nrsync')"
      The output should equal ''
    End
  End

  Describe 'the step of image-upgrade.sh that uses it'
    # reconcile [TO] - run the shipped step against a stub guest that has rsync, and has $after
    # once the step has installed what it wants.
    reconcile() {
      sh -c '
        set -e
        log()  { printf "==> %s\n" "$*"; }
        warn() { printf "WARNING: %s\n" "$*" >&2; }
        die()  { printf "ERROR: %s\n" "$*" >&2; exit 1; }
        . "$1/scripts/image-lib.sh"
        . "$1/scripts/lib/dep-reconcile.sh"
        pfb_dep_needed() { echo "asked for [$1 $2]" >&2; [ "$needed" = 0 ] || return 1; printf "jq\nrsync\n"; }
        ssh_guest() {
          case "$1" in
            "pkg query"*) echo rsync ;;
            *"pkg install"*) echo "guest: $1" ;;
            "pkg info -e "*)
              _name=$(printf "%s" "${1#pkg info -e }" | tr -cd "a-z0-9-")
              case " $after " in *" $_name "*) ;; *) return 1 ;; esac ;;
          esac
        }
        LOCAL_DIR=$2 IMAGE=ghcr.io/x/pfsense-ce TO=$3 NEW_VER=93.1.2-RELEASE
        eval "$(sed -n "/^# pfb_dep_reconcile BEGIN/,/^# pfb_dep_reconcile END/p" "$1/scripts/image-upgrade.sh")"
        echo "publish [$TAG]"
      ' sh "$PFB_ROOT" "$WORK" "${1:-}"
    }

    It 'installs what the box lacks and goes on'
      export needed=0 after='jq rsync'
      When call reconcile
      The status should be success
      The output should include 'pkg install -y jq'
      The output should not include 'pkg install -y jq rsync'
      The output should include 'publish [93.1]'
      The stderr should include 'asked for [pfsense-ce 93.1]'
    End

    It 'takes the version it was told to publish as'
      export needed=0 after='jq rsync'
      When call reconcile 93.7
      The output should include 'publish [93.7]'
      The stderr should include 'asked for [pfsense-ce 93.7]'
    End

    It 'does not publish when a needed package is still missing'
      export needed=0 after='rsync'
      When call reconcile
      The status should be failure
      The output should not include 'publish'
      The stderr should include 'jq not resolved'
    End

    It 'does not publish when the list cannot be read'
      export needed=1 after='jq rsync'
      When call reconcile
      The status should be failure
      The output should not include 'publish'
      The stderr should include 'refusing to publish'
    End
  End

  Describe 'the check of image-upgrade.sh before the upgrade'
    # precheck IMAGE_NAME [TO]
    precheck() {
      sh -c '
        set -e
        die() { printf "ERROR: %s\n" "$*" >&2; exit 1; }
        . "$1/scripts/lib/dep-reconcile.sh"
        SCRIPT_DIR=$2 IMAGE=ghcr.io/x/$3 TO=$4
        eval "$(sed -n "/^# pfb_dep_precheck BEGIN/,/^# pfb_dep_precheck END/p" "$1/scripts/image-upgrade.sh")"
        echo upgrade
      ' sh "$PFB_ROOT" "$WORK" "$1" "${2:-}"
    }

    It 'goes on for a version with a matrix row, or one not known yet'
      When call eval 'precheck pfsense-ce 93.1 && precheck pfsense-ce'
      The status should be success
      The output should equal "$(printf 'upgrade\nupgrade')"
    End

    It 'stops for a version without a matrix row'
      When call precheck pfsense-plus 93.1
      The status should be failure
      The output should equal ''
      The stderr should include 'no matrix row for the pfsense-plus image of pfSense 93.1'
    End

    It 'stops when the matrix cannot be read'
      echo 'exit 1' > "$WORK/read-version-matrix.sh"
      When call precheck pfsense-ce
      The status should be failure
      The output should equal ''
      The stderr should include 'could not read the version matrix'
    End
  End
End
