#shellcheck shell=sh
# smoke_on_box_pkgversion_spec.sh — issue #2754: nightly --pkgversion on build-leg argv.
#
# WHY THIS EXISTS: after issue #2754 M1, nightly identity is derived from the
# just-checked-out HEAD, not in local-smoke.sh (local_smoke_pkgversion_spec.sh pins that
# the orchestrator does not stamp a SHA from its own clone). The derivation itself lives in
# build-leg.sh (build_leg_spec.sh, from --local-src, which smoke-on-box.sh points at its own
# checkout); this spec pins that smoke-on-box.sh leaves it there and forwards only an explicit
# override, and only on nightly. Same PFB_ONBOX_* seams as smoke_on_box_spec.sh; build-leg.sh
# is stubbed to record argv and print a fake .pkg. The run then dies on the missing guest SSH
# key — after the argv is written.
#
# RED→GREEN: forwarding a second, script-local derivation (or dropping the override) flips the
# examples below.

Describe 'smoke-on-box.sh --pkgversion (issue #2754)'
  SCRIPT="${PFB_ROOT}/scripts/smoke-on-box.sh"

  setup() {
    scrub_git_env
    unset PFB_NIGHTLY_PKGVERSION SMOKE_GHCR_TOKEN SMOKE_SSH_KEY
    WORK="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/onboxpkgver.XXXXXX")"
    FAKE_ROOT="${WORK}/repo"
    mkdir -p "${FAKE_ROOT}/scripts/lib" "${WORK}/bin"

    cp "${PFB_ROOT}/scripts/lib/git-env-scrub.sh" "${FAKE_ROOT}/scripts/lib/"
    cp "${PFB_ROOT}/scripts/lib/smoke-tier.sh"    "${FAKE_ROOT}/scripts/lib/"
    cp "${PFB_ROOT}/scripts/lib/lan-registry.sh"  "${FAKE_ROOT}/scripts/lib/"
    cp "${PFB_ROOT}/scripts/nightly-pkgversion.sh" "${FAKE_ROOT}/scripts/"

    cat > "${FAKE_ROOT}/scripts/sparse-clone-ports.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' "$*" > "${SPARSE_CLONE_ARGV}"
exit 0
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/sparse-clone-ports.sh"

    cat > "${FAKE_ROOT}/scripts/read-version-matrix.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' '[{"freebsd_major":"16","php_version":"8.5","py_flavor":"py311","extra_pkgs":[]}]'
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/read-version-matrix.sh"

    BUILD_LEG_ARGV="${WORK}/build-leg-argv"
    SPARSE_CLONE_ARGV="${WORK}/sparse-clone-argv"
    cat > "${FAKE_ROOT}/scripts/build-leg.sh" <<STUBEOF
#!/bin/sh
printf '%s\n' "\$*" >> "${BUILD_LEG_ARGV}"
printf '%s\n' "${WORK}/fake.pkg"
exit 0
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/build-leg.sh"

    # The previous-devel package build (issue #3455) is not what this spec covers.
    cat > "${FAKE_ROOT}/scripts/build-prev-pkg.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' /tmp/fake-prev.pkg
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/build-prev-pkg.sh"

    cat > "${WORK}/bin/oras" <<'STUBEOF'
#!/bin/sh
case "$*" in
    resolve*) printf '%s\n' 'sha256:manifest'; exit 0 ;;
    *manifest\ fetch*)
        case "$*" in
            *--descriptor*) printf '{"digest":"sha256:manifest"}\n' ;;
            *) printf '%s\n' '{"annotations":{"org.opencontainers.image.version":"2.9"}}' ;;
        esac
        exit 0
        ;;
    *\ pull\ *|pull\ *)
        true > pfsense.qcow2
        exit 0
        ;;
esac
exit 0
STUBEOF
    chmod +x "${WORK}/bin/oras"

    cat > "${WORK}/bin/uv" <<'STUBEOF'
#!/bin/sh
exit 0
STUBEOF
    chmod +x "${WORK}/bin/uv"

    for _absent in qemu-system-x86_64 qemu-img iptables dig ssh curl zstd tar unzip; do
        printf '#!/bin/sh\nexit 0\n' > "${WORK}/bin/${_absent}"
        chmod +x "${WORK}/bin/${_absent}"
    done
    for _killer in pkill killall; do
        printf '#!/bin/sh\necho "%s $*" >> "%s/killed-by-name"\n' "$_killer" "$WORK" > "${WORK}/bin/${_killer}"
        chmod +x "${WORK}/bin/${_killer}"
    done
    # The real pgrep, but it finds only the processes that an example started, so the script can kill no other.
    true > "${WORK}/stand-ins"
    _pgrep="$(command -v pgrep)"
    printf '#!/bin/sh\n"%s" "$@" | grep -Fxf "%s/stand-ins"\n' "$_pgrep" "$WORK" > "${WORK}/bin/pgrep"
    chmod +x "${WORK}/bin/pgrep"
    PATH="${WORK}/bin:${PATH}"
    export PATH

    git_fixture -C "$FAKE_ROOT" init --quiet . >/dev/null 2>&1
    git_fixture -C "$FAKE_ROOT" -c user.name=t -c user.email=t@example.com \
        commit --quiet --allow-empty -m seed >/dev/null 2>&1
    HEAD_SHA="$(git_fixture -C "$FAKE_ROOT" rev-parse HEAD)"
    HEAD_SHORT="$(printf '%.7s' "$HEAD_SHA")"

    printf '53\n' > "${WORK}/port-floor"
    PFB_ONBOX_PORT_FLOOR_FILE="${WORK}/port-floor"
    PFB_ONBOX_REPO_ROOT="$FAKE_ROOT"
    PFB_ONBOX_PORTS_DIR="${WORK}/ports"
    PFB_ONBOX_IMAGES_DIR="${WORK}/images"
    export WORK FAKE_ROOT BUILD_LEG_ARGV SPARSE_CLONE_ARGV HEAD_SHA HEAD_SHORT \
        PFB_ONBOX_REPO_ROOT PFB_ONBOX_PORTS_DIR PFB_ONBOX_IMAGES_DIR \
        PFB_ONBOX_PORT_FLOOR_FILE
  }

  # No example may kill by name: that reaches every VM of this user on the host (issue #6598). setup's stubs kill nothing and say so.
  teardown() {
    while read -r _stand_in; do kill -9 "$_stand_in" 2>/dev/null || true; done < "${WORK}/stand-ins"
    _killed="$(cat "${WORK}/killed-by-name" 2>/dev/null || true)"
    rm -rf "$WORK"
    [ -z "$_killed" ] || { echo "$_killed" >&2; return 1; }
  }

  BeforeEach 'setup'
  AfterEach  'teardown'

  run_to_build() {
    sh "$SCRIPT" --no-two-vm "$@" >/dev/null 2>&1 || true
    [ -f "$BUILD_LEG_ARGV" ] || { printf 'no-argv\n'; return 0; }
    cat "$BUILD_LEG_ARGV"
  }

  # The ports checkout the launcher prepares before building, as `url ref dir ...`.
  run_to_build_and_clone() {
    run_to_build "$@"
    if [ -f "$SPARSE_CLONE_ARGV" ]; then
      printf 'clone: %s\n' "$(tr '\n' ' ' < "$SPARSE_CLONE_ARGV")"
    else
      printf 'clone: none\n'
    fi
  }

  # issue #3791: devel builds the -nightly port; build-leg.sh stamps its identity.
  It 'builds nightly by default and leaves the identity to build-leg.sh'
    When call run_to_build
    The output should include "--channel nightly"
    The output should not include "--pkgversion"
  End

  # issue #3791: a pre-landing run builds against a ports commit that is not on the default branch.
  It 'puts --ports-ref and --ports-repo on build-leg and on the ports checkout'
    When call run_to_build_and_clone --channel testing --ports-repo someone/FreeBSD-ports --ports-ref 0123abcd
    The output should include "--ports-repo someone/FreeBSD-ports"
    The output should include "--ports-ref 0123abcd"
    The output should include "clone: https://github.com/someone/FreeBSD-ports 0123abcd "
  End

  It 'checks out the default ports ref when none is given'
    When call run_to_build_and_clone --channel testing
    The output should include "clone: https://github.com/pfBlockerNG/FreeBSD-ports pfblockerng/use-github "
  End

  # issue #4322: nightly builds from the source's packaging/ definition.
  It 'builds nightly with no ports checkout and no ports options'
    When call run_to_build_and_clone
    The output should include "--channel nightly"
    The output should not include "--ports"
    The output should include "clone: none"
  End

  It 'leaves the identity to build-leg.sh for an explicit --channel nightly'
    When call run_to_build --channel nightly
    The output should include "--channel nightly"
    The output should not include "--pkgversion"
  End

  It 'forwards an explicit --pkgversion verbatim to build-leg on nightly'
    When call run_to_build --channel nightly --pkgversion 20260101120000.abcdef0
    The output should include "--pkgversion 20260101120000.abcdef0"
    The output should not include ".${HEAD_SHORT}"
  End

  It 'does not put --pkgversion on build-leg for --channel edge'
    When call run_to_build --channel edge --pkgversion 20260101120000.abcdef0
    The output should include "--channel edge"
    The output should not include "--pkgversion"
  End

  # The repo marker's nightly cases need a builder-produced nightly .pkg carrying the commit
  # (SMOKE_NIGHTLY_PKG); every other marker builds the branch package only.
  It 'builds the annotated nightly package for --marker repo, apart from the branch package'
    When call run_to_build --marker repo --channel edge
    The output should include "--channel edge"
    The output should include "--channel nightly"
    The output should include "--annotate commit=${HEAD_SHA}"
    The output should include "--out-dir ${WORK}/nightly"
  End

  It 'builds the repo flow nightly package with no ports options'
    When call run_to_build --marker repo --channel edge
    The line 1 of output should include "--ports-repo"
    The line 2 of output should include "--channel nightly"
    The line 2 of output should not include "--ports"
  End

  It 'builds no nightly package for the default marker'
    When call run_to_build
    The output should not include "--annotate"
    The output should not include "--out-dir"
  End
End
