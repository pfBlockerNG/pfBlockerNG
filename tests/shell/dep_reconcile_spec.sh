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
   "extra_pkgs":[],"lines":["release/3.3","release/4.0","devel"]}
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
  *) version=3.3.20 ;;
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
    "testing": ["jq textproc/jq"],
    "edge": [f"{py}-charset-normalizer textproc/py-charset-normalizer", "grepcidr net-mgmt/grepcidr"],
    "nightly": ["rsync net/rsync"],
}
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
      When call pfb_dep_needed ce 93.1 "$PORTS"
      The status should be success
      The output should equal "$(lines grepcidr jq php85 py312-charset-normalizer py312-maxminddb rsync)"
      The stderr should include 'clone noise'
    End

    It 'leaves out a package that pfBlockerNG ships itself for the version'
      When call pfb_dep_needed ce 91.3 "$PORTS"
      The status should be success
      The output should equal "$(lines grepcidr jq php85 py311-maxminddb rsync)"
      The stderr should include 'clone noise'
    End

    It 'keeps that package for the other edition of the same version, whose row does not list it'
      When call pfb_dep_needed plus 91.3 "$PORTS"
      The status should be success
      The output should equal "$(lines grepcidr jq php85 py311-charset-normalizer py311-maxminddb rsync)"
      The stderr should include 'clone noise'
    End

    It 'does not count the package of a line that dropped the version (devel)'
      When call pfb_dep_needed ce 91.2 "$PORTS"
      The status should be success
      The output should equal "$(lines grepcidr jq php83 py311-charset-normalizer py311-maxminddb)"
      The stderr should include 'clone noise'
    End

    It 'does not count the package of a line that dropped the version (a release line)'
      When call pfb_dep_needed ce 91.1 "$PORTS"
      The status should be success
      The output should equal "$(lines jq php83 py311-maxminddb)"
      The stderr should include 'clone noise'
    End

    It 'reads no ports recipe for nightly'
      When call pfb_dep_needed ce 93.1 "$PORTS"
      The output should include 'rsync'
      The stderr should include 'clone noise'
      The contents of file "$CALLS" should include "$PORTS edge 8.5 py312"
      The contents of file "$CALLS" should not include 'nightly'
    End

    It 'fails for an image without a matrix row'
      When call pfb_dep_needed plus 93.1 "$PORTS"
      The status should be failure
      The output should equal ''
      The stderr should include 'no matrix row for the plus image of pfSense 93.1'
    End

    Describe 'a step that fails'
      Parameters
        CLONE_FAILS  testing     testing
        BUILD_FAILS  stable      stable
        BUILD_FAILS  nightly     nightly
        MATRIX_FAILS release/4.0 edge
        MATRIX_FAILS devel       nightly
      End
      It "gives no partial list ($1=$2)"
        export "$1=$2"
        When call pfb_dep_needed ce 93.1 "$PORTS"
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
End
