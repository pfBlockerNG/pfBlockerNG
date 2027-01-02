#shellcheck shell=sh
# smoke_on_box_spec.sh — issue #2223: execution coverage for smoke-on-box.sh itself.
#
# WHY THIS EXISTS: smoke_on_box_channel_spec.sh used to be the only spec that RAN this
# script, and it was removed with the re-exec it tested. Its properties are covered on the
# orchestrator side, but its *execution* coverage was not: with nothing running the script,
# breaking its argument parsing or its new port-floor precondition produced no failure
# anywhere in the suite. This restores a direct run.
#
# TOPOLOGY: PFB_ONBOX_REPO_ROOT points the script at a throwaway git repo carrying only the
# libs it sources, so no image is pulled, no package is built and no VM boots. The script
# reaches the port-floor precondition and stops there, which is exactly the region this
# spec covers.

Describe 'smoke-on-box.sh (issue #2223)'
  SCRIPT="${PFB_ROOT}/scripts/smoke-on-box.sh"

  setup() {
    scrub_git_env
    unset ORAS_DESCRIPTOR_DIGEST SMOKE_PFSENSE_REF SMOKE_PFSENSE_VERSION SMOKE_PHP_VERSION SMOKE_PY_FLAVOR
    WORK="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/smokeonbox.XXXXXX")"
    FAKE_ROOT="${WORK}/repo"
    mkdir -p "${FAKE_ROOT}/scripts/lib"

    # The real libs the script sources before it parses anything.
    cp "${PFB_ROOT}/scripts/lib/git-env-scrub.sh" "${FAKE_ROOT}/scripts/lib/"
    cp "${PFB_ROOT}/scripts/lib/smoke-tier.sh"    "${FAKE_ROOT}/scripts/lib/"
    cp "${PFB_ROOT}/scripts/lib/lan-registry.sh"  "${FAKE_ROOT}/scripts/lib/"
    # The default channel is nightly (issue #3791), whose identity the script derives with this helper.
    cp "${PFB_ROOT}/scripts/nightly-pkgversion.sh" "${FAKE_ROOT}/scripts/"

    # Stubs for the steps between arg-parsing and the port-floor gate: the ports update
    # and image pulls both shell out, and neither is what this setup covers.
    cat > "${FAKE_ROOT}/scripts/sparse-clone-ports.sh" <<'STUBEOF'
#!/bin/sh
[ -z "${SPARSE_CHANNEL_FILE:-}" ] || printf '%s\n' "$4" > "$SPARSE_CHANNEL_FILE"
exit "${SPARSE_EXIT:-0}"
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/sparse-clone-ports.sh"
    # build-prev-pkg.sh builds the previous-devel package (issue #3455); its own spec
    # covers it. Here it is a stub that records argv and prints a fake package path.
    cat > "${FAKE_ROOT}/scripts/build-prev-pkg.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' "$*" > "${PREV_PKG_ARGV_LOG:-/dev/null}"
[ "${PREV_PKG_EXIT:-0}" -eq 0 ] || { printf 'build-prev-pkg: build failed\n' >&2; exit "$PREV_PKG_EXIT"; }
printf '%s\n' "${PREV_PKG_OUT:-/tmp/fake-prev.pkg}"
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/build-prev-pkg.sh"
    # fetch-legacy-pkg.sh fetches the shipped v3.3.13 package (issue #3710); its own spec
    # covers it. Here it is a stub that records argv and prints a fake package path.
    cat > "${FAKE_ROOT}/scripts/fetch-legacy-pkg.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' "$*" > "${LEGACY_PKG_ARGV_LOG:-/dev/null}"
[ "${LEGACY_PKG_EXIT:-0}" -eq 0 ] || { printf 'fetch-legacy-pkg: stub exit %s\n' "$LEGACY_PKG_EXIT" >&2; exit "$LEGACY_PKG_EXIT"; }
printf '%s\n' "${LEGACY_PKG_OUT:-/tmp/fake-legacy.pkg}"
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/fetch-legacy-pkg.sh"
    mkdir -p "${WORK}/bin"
    cat > "${WORK}/bin/oras" <<'STUBEOF'
#!/bin/sh
printf '%s\n' "$*" >> "${ORAS_ARGV_LOG:-/dev/null}"
case "$*" in
    resolve*)
        printf '%s\n' 'sha256:manifest'
        exit 0
        ;;
    *manifest\ fetch*)
        case "$*" in
            *--descriptor*) printf '{"digest":"%s"}\n' "${ORAS_DESCRIPTOR_DIGEST:-sha256:manifest}" ;;
            *) printf '%s\n' '{"annotations":{"io.github.pfblockerng.pfsense-version":"2.9.2-RELEASE","org.opencontainers.image.version":"2.9","org.opencontainers.image.created":"2026-07-28T08:48:36Z"}}' ;;
        esac
        exit 0
        ;;
    *\ pull\ *|pull\ *)
        case "$*" in
            *geoip-seed*)
                [ "${ORAS_SEED_PULL_EXIT:-0}" -eq 0 ] || exit "$ORAS_SEED_PULL_EXIT"
                for _f in ${ORAS_SEED_FILES:-geoip-seed.tgz}; do true > "$_f"; done
                exit 0
                ;;
            *civm*) true > civm.qcow2 ;;
            *)      true > pfsense.qcow2 ;;
        esac
        exit "${ORAS_PULL_EXIT:-0}"
        ;;
esac
exit 0
STUBEOF
    chmod +x "${WORK}/bin/oras"
    # The venv step shells out to uv; these examples cover the steps around it, not
    # dependency resolution, so the stub records its argv and cwd instead.
    cat > "${WORK}/bin/uv" <<'STUBEOF'
#!/bin/sh
printf '%s|%s\n' "$PWD" "$*" >> "${FAKE_UV_LOG:-/dev/null}"
if [ "${FAKE_UV_CREATE_PYTHON:-0}" -eq 1 ]; then
    mkdir -p "$PWD/.venv/bin"
    cat > "$PWD/.venv/bin/python" <<'PYEOF'
#!/bin/sh
printf '%s\n' "$*" > "$DEP_BUILDER_ARGV_LOG"
printf '%s\n' /tmp/fake-dep.pkg
PYEOF
    chmod +x "$PWD/.venv/bin/python"
fi
exit "${FAKE_UV_EXIT:-0}"
STUBEOF
    chmod +x "${WORK}/bin/uv"

    # The leg preflights every tool it shells out to, and several are box-only (no
    # qemu or iptables on a dev laptop, none of them in a CI container). Stub the
    # presence of exactly those so these examples assert the SCRIPT's behaviour rather
    # than the host's package list; the tools these examples actually invoke (git, jq,
    # python3) stay real.
    for _absent in qemu-system-x86_64 qemu-img iptables dig ssh; do
        printf '#!/bin/sh\nexit 0\n' > "${WORK}/bin/${_absent}"
        chmod +x "${WORK}/bin/${_absent}"
    done
    PATH="${WORK}/bin:${PATH}"
    ORAS_ARGV_LOG="${WORK}/oras-argv"
    FAKE_UV_LOG="${WORK}/uv-argv"
    true > "$ORAS_ARGV_LOG"
    true > "$FAKE_UV_LOG"
    export PATH ORAS_ARGV_LOG FAKE_UV_LOG

    git_fixture -C "$FAKE_ROOT" init --quiet . >/dev/null 2>&1
    git_fixture -C "$FAKE_ROOT" -c user.name=t -c user.email=t@example.com \
        commit --quiet --allow-empty -m seed >/dev/null 2>&1

    for _killer in pkill killall; do
        printf '#!/bin/sh\necho "%s $*" >> "%s/killed-by-name"\n' "$_killer" "$WORK" > "${WORK}/bin/${_killer}"
        chmod +x "${WORK}/bin/${_killer}"
    done
    # The real pgrep, but it finds only the processes that an example started, so the script can kill no other.
    true > "${WORK}/stand-ins"
    _pgrep="$(command -v pgrep)"
    printf '#!/bin/sh\n"%s" "$@" | grep -Fxf "%s/stand-ins"\n' "$_pgrep" "$WORK" > "${WORK}/bin/pgrep"
    chmod +x "${WORK}/bin/pgrep"

    # Pin the port floor ABOVE 53 so the gate fires on every host. Reading the ambient
    # /proc value would make these examples host-dependent: on a host that already has the
    # floor lowered the run sails past the gate into the real host prep.
    printf '1024\n' > "${WORK}/port-floor"
    PFB_ONBOX_PORT_FLOOR_FILE="${WORK}/port-floor"

    PFB_ONBOX_REPO_ROOT="$FAKE_ROOT"
    PFB_ONBOX_PORTS_DIR="${WORK}/ports"
    PFB_ONBOX_IMAGES_DIR="${WORK}/images"
    export WORK FAKE_ROOT PFB_ONBOX_REPO_ROOT PFB_ONBOX_PORTS_DIR PFB_ONBOX_IMAGES_DIR \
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
  AfterEach 'teardown'

  # ── the port-floor precondition ──────────────────────────────────────────── #

  It 'refuses to run when the unprivileged port floor is above 53'
    # The floor is the caller's to lower -- it needs a privilege this script does not
    # assume. If this precondition is dropped the run continues and the non-root mock DNS
    # fails to bind :53 halfway through, which reads as a test failure rather than as
    # unprepared host state. A host that has NOT lowered the floor (any dev machine, and
    # the spec runner) takes this path, so the example is meaningful wherever the suite
    # runs.
    When run sh "$SCRIPT" --ref HEAD
    The status should equal 1
    The stderr should include 'ip_unprivileged_port_start'
    The stderr should include 'sysctl -w'
  End

  It 'reads the floor from the seam, not from the ambient host'
    # Proves the seam is load-bearing WITHOUT letting a run past the gate: the message
    # echoes the floor it actually read, so a distinctive value can only appear if the seam
    # was honoured. Drop the seam and the script reads /proc, reporting the host's value
    # (1024 on any default host) instead of this one.
    printf '4321\n' > "${WORK}/port-floor"
    When run sh "$SCRIPT" --ref HEAD
    The status should equal 1
    The stderr should include '4321'
  End

  It 'names the flag the caller has to pass, not just the symptom'
    # A bare "cannot bind" would send the reader looking at the mock DNS instead of at the
    # invocation that is actually missing a flag.
    When run sh "$SCRIPT" --ref HEAD
    The status should equal 1
    The stderr should include 'net.ipv4.ip_unprivileged_port_start=53'
  End

  # ── argument parsing ─────────────────────────────────────────────────────── #

  It 'parses --ref and reports the ref it is running at'
    # The caller resolves the ref before invoking this script; the value still has to
    # survive parsing, because it is what the run is labelled with.
    When run sh "$SCRIPT" --ref my-test-ref
    The stderr should include 'running at ref my-test-ref'
    The status should equal 1
  End

  It 'falls back to the checked-out HEAD when no --ref is given'
    When run sh "$SCRIPT"
    The stderr should include 'running at ref'
    The status should equal 1
  End

  It 'parses every flag, not just the ones used before the precondition'
    # The precondition exits before --abi/--channel/--marker/--filter/--shard are USED, so
    # without the config echo their parsing is unobservable and a broken flag reads as a
    # leg that quietly ran the default.
    When run sh "$SCRIPT" --ref r --abi FreeBSD:16:amd64 --channel testing --marker ui \
        --filter 'a and b' --shard 2 --shard-total 5 --no-two-vm
    The stderr should include 'abi=FreeBSD:16:amd64'
    The stderr should include 'channel=testing'
    The stderr should include 'marker=ui'
    The stderr should include 'filter=a and b'
    The stderr should include 'shard=2/5'
    The stderr should include 'two-vm=no'
    The status should equal 1
  End

  It 'rejects an unknown flag instead of silently ignoring it'
    # A typo in the bootstrap command would otherwise be dropped on the floor and the leg
    # would run with defaults, producing a green result for the wrong configuration.
    When run sh "$SCRIPT" --not-a-real-flag
    The status should not equal 0
    The stderr should be present
  End

  It 'prepares the same channel selected for the package build'
    # Stop at the sparse-Ports boundary: no image pull, host prep, package build or VM.
    printf '0\n' > "${WORK}/port-floor"
    # The php/py the ports prep is given come from this leg's matrix row (issue #2464),
    # so the boundary needs the row present.
    cat > "${FAKE_ROOT}/scripts/read-version-matrix.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' '[{"freebsd_major":"16","extra_pkgs":[],"py_flavor":"py311","php_version":"8.5"}]'
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/read-version-matrix.sh"
    SPARSE_CHANNEL_FILE="${WORK}/sparse-channel"
    SPARSE_EXIT=42
    export SPARSE_CHANNEL_FILE SPARSE_EXIT

    When run sh "$SCRIPT" --ref HEAD --channel testing
    The status should equal 42
    The stderr should include 'channel=testing'
    The contents of file "$SPARSE_CHANNEL_FILE" should equal 'testing'
  End

  It 'reports active runtime selectors when no matrix row matches'
    # issue #2926: a zero match may be caused by php/py selectors, not the ABI major.
    # The refusal must name the active tuple so the mismatched axis is diagnosable.
    printf '0\n' > "${WORK}/port-floor"
    cat > "${FAKE_ROOT}/scripts/read-version-matrix.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' '[{"freebsd_major":"15","extra_pkgs":[],"py_flavor":"py311","php_version":"8.3"}]'
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/read-version-matrix.sh"
    SPARSE_CHANNEL_FILE="${WORK}/sparse-channel-unused"
    SPARSE_EXIT=42
    export SPARSE_CHANNEL_FILE SPARSE_EXIT
    SMOKE_PHP_VERSION=8.5
    SMOKE_PY_FLAVOR=py312
    export SMOKE_PHP_VERSION SMOKE_PY_FLAVOR

    When run sh "$SCRIPT" --ref HEAD --abi FreeBSD:15:amd64
    The status should not equal 0
    The status should not equal 42
    The stderr should include 'no matrix row for FreeBSD major 15'
    The stderr should include 'php=8.5 py=py312'
    The path "$SPARSE_CHANNEL_FILE" should not be exist
  End

  It 'pulls both images into distinct per-run directories'
    printf '0\n' > "${WORK}/port-floor"
    cat > "${FAKE_ROOT}/scripts/build-leg.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' /tmp/fake.pkg
STUBEOF
    cat > "${FAKE_ROOT}/scripts/read-version-matrix.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' '[{"freebsd_major":"16","extra_pkgs":[],"py_flavor":"py311","php_version":"8.5"}]'
STUBEOF
    cat > "${FAKE_ROOT}/scripts/run-smoke.sh" <<'STUBEOF'
#!/bin/sh
printf 'server=%s count=%s\n' "$SMOKE_IMAGE_DIR" \
    "$(find "$SMOKE_IMAGE_DIR" -maxdepth 1 -name '*.qcow2' | wc -l | tr -d ' ')"
printf 'client=%s count=%s\n' "$SMOKE_CLIENT_IMAGE_DIR" \
    "$(find "$SMOKE_CLIENT_IMAGE_DIR" -maxdepth 1 -name '*.qcow2' | wc -l | tr -d ' ')"
printf 'identity image_ref=%s expected_version=%s expected_abi=%s\n' \
    "$SMOKE_IMAGE_REF" "$SMOKE_PFSENSE_VERSION" "$SMOKE_ABI"
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/build-leg.sh" "${FAKE_ROOT}/scripts/read-version-matrix.sh" \
        "${FAKE_ROOT}/scripts/run-smoke.sh"

    mkdir -p "${FAKE_ROOT}/.venv/bin"
    true > "${FAKE_ROOT}/.venv/reuse-sentinel"
    cat > "${FAKE_ROOT}/.venv/bin/python" <<'STUBEOF'
#!/bin/sh
exit 0
STUBEOF
    chmod +x "${FAKE_ROOT}/.venv/bin/python"
    true > "${WORK}/smoke-ssh-key"
    SMOKE_SSH_KEY="${WORK}/smoke-ssh-key"
    PFB_LAN_REGISTRY=10.0.0.111
    SMOKE_GHCR_TOKEN=test-token
    PFB_ONBOX_IMAGES_DIR="${FAKE_ROOT}/out/smoke-images"
    export SMOKE_SSH_KEY PFB_LAN_REGISTRY SMOKE_GHCR_TOKEN PFB_ONBOX_IMAGES_DIR

    # A qcow2 left by an earlier run of a DIFFERENT variant or version. The names carry
    # both, so it would not be overwritten -- and tests/smoke/conftest.py refuses a
    # directory holding more than one, which strands the box for every later run. The
    # count=1 assertions below are what pin the emptying.
    mkdir -p "${FAKE_ROOT}/out/smoke-images/pfsense" "${FAKE_ROOT}/out/smoke-images/civm"
    true > "${FAKE_ROOT}/out/smoke-images/pfsense/pfSense-Plus_26.03.qcow2"
    true > "${FAKE_ROOT}/out/smoke-images/civm/civm_v0.qcow2"

    When run sh "$SCRIPT" --ref HEAD
    The status should equal 0
    The stderr should include 'running smoke'
    The stdout should include "server=${FAKE_ROOT}/out/smoke-images/pfsense count=1"
    The stdout should include "client=${FAKE_ROOT}/out/smoke-images/civm count=1"
    The stdout should include 'identity image_ref=10.0.0.111/pfblockerng/pfsense-ce:2.9 expected_version=2.9 expected_abi=FreeBSD:16:amd64'
    The stderr should include '"pfsense_version":"2.9.2-RELEASE"'
    The file "${FAKE_ROOT}/.venv/reuse-sentinel" should be exist
    The contents of file "$ORAS_ARGV_LOG" should include 'pull --plain-http 10.0.0.111/pfblockerng/pfsense-ce:2.9@sha256:manifest'
    The contents of file "$ORAS_ARGV_LOG" should include 'pull --plain-http 10.0.0.111/pfblockerng/civm:v1@sha256:manifest'
    The contents of file "$ORAS_ARGV_LOG" should include 'resolve --plain-http 10.0.0.111/pfblockerng/pfsense-ce:2.9'
    The contents of file "$ORAS_ARGV_LOG" should include 'manifest fetch --plain-http 10.0.0.111/pfblockerng/pfsense-ce:2.9@sha256:manifest --descriptor'
    The contents of file "$ORAS_ARGV_LOG" should include 'manifest fetch --plain-http 10.0.0.111/pfblockerng/pfsense-ce:2.9@sha256:manifest'
    The contents of file "$ORAS_ARGV_LOG" should not include 'login'
  End

  # ── the GeoIP seed (issue #4649) ─────────────────────────────────────────── #

  geoip_seed_setup() {
    printf '0\n' > "${WORK}/port-floor"
    cat > "${FAKE_ROOT}/scripts/build-leg.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' /tmp/fake.pkg
STUBEOF
    cat > "${FAKE_ROOT}/scripts/read-version-matrix.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' '[{"freebsd_major":"16","extra_pkgs":[],"py_flavor":"py311","php_version":"8.5"}]'
STUBEOF
    cat > "${FAKE_ROOT}/scripts/run-smoke.sh" <<'STUBEOF'
#!/bin/sh
printf 'seed=%s\n' "${SMOKE_GEOIP_SEED:-unset}"
[ -z "${SMOKE_GEOIP_SEED:-}" ] || printf 'seed_is_file=%s\n' "$([ -f "$SMOKE_GEOIP_SEED" ] && echo yes || echo no)"
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/build-leg.sh" "${FAKE_ROOT}/scripts/read-version-matrix.sh" \
        "${FAKE_ROOT}/scripts/run-smoke.sh"
    mkdir -p "${FAKE_ROOT}/.venv/bin"
    printf '#!/bin/sh\nexit 0\n' > "${FAKE_ROOT}/.venv/bin/python"
    chmod +x "${FAKE_ROOT}/.venv/bin/python"
    true > "${WORK}/smoke-ssh-key"
    SMOKE_SSH_KEY="${WORK}/smoke-ssh-key"
    PFB_LAN_REGISTRY=10.0.0.111
    PFB_ONBOX_IMAGES_DIR="${FAKE_ROOT}/out/smoke-images"
    export SMOKE_SSH_KEY PFB_LAN_REGISTRY PFB_ONBOX_IMAGES_DIR
    unset SMOKE_GEOIP_SEED SMOKE_GEOIP_SEED_REF
  }

  It 'pulls the GeoIP seed and hands pytest the tarball path when SMOKE_GEOIP_SEED_REF is set'
    geoip_seed_setup
    SMOKE_GEOIP_SEED_REF=10.0.0.111/pfblockerng/geoip-seed:latest
    export SMOKE_GEOIP_SEED_REF

    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 0
    The stderr should include 'pulling GeoIP seed'
    The stdout should include "seed=${FAKE_ROOT}/out/geoip-seed/geoip-seed.tgz"
    The stdout should include 'seed_is_file=yes'
    The contents of file "$ORAS_ARGV_LOG" should include 'pull --plain-http 10.0.0.111/pfblockerng/geoip-seed:latest'
  End

  It 'defaults the seed ref to the LAN registry when none is given'
    geoip_seed_setup

    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 0
    The stderr should include 'pulling GeoIP seed (10.0.0.111/pfblockerng/geoip-seed:latest)'
    The stdout should include "seed=${FAKE_ROOT}/out/geoip-seed/geoip-seed.tgz"
    The contents of file "$ORAS_ARGV_LOG" should include 'pull --plain-http 10.0.0.111/pfblockerng/geoip-seed:latest'
  End

  It 'lets an explicit seed ref win over the LAN registry default'
    geoip_seed_setup
    SMOKE_GEOIP_SEED_REF=10.9.9.9/other/seed:v1
    export SMOKE_GEOIP_SEED_REF

    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 0
    The stderr should include 'pulling GeoIP seed (10.9.9.9/other/seed:v1)'
    The stdout should include 'seed_is_file=yes'
    The contents of file "$ORAS_ARGV_LOG" should not include 'geoip-seed:latest'
  End

  It 'carries on unseeded, and says so, when only the default seed cannot be pulled'
    geoip_seed_setup
    ORAS_SEED_PULL_EXIT=9
    export ORAS_SEED_PULL_EXIT

    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 0
    The stderr should include 'default GeoIP seed unavailable'
    The stdout should include 'seed=unset'
  End

  It 'neither pulls a seed nor exports SMOKE_GEOIP_SEED when SMOKE_GEOIP_SEED_REF is unset'
    geoip_seed_setup
    unset PFB_LAN_REGISTRY
    # An inherited path must not leak through when no ref asks for a seed.
    SMOKE_GEOIP_SEED=/stale/seed.tgz
    export SMOKE_GEOIP_SEED

    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 0
    The stderr should not include 'GeoIP seed'
    The stdout should include 'seed=unset'
    The contents of file "$ORAS_ARGV_LOG" should not include 'geoip-seed'
  End

  It 'fails the run when the seed pull fails, rather than running c8 against a download'
    geoip_seed_setup
    SMOKE_GEOIP_SEED_REF=10.0.0.111/pfblockerng/geoip-seed:latest
    ORAS_SEED_PULL_EXIT=9
    export SMOKE_GEOIP_SEED_REF ORAS_SEED_PULL_EXIT

    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should not equal 0
    The stderr should include 'GeoIP seed'
    The stdout should not include 'seed='
  End

  It 'fails the run when the seed artifact does not carry exactly one file'
    geoip_seed_setup
    SMOKE_GEOIP_SEED_REF=10.0.0.111/pfblockerng/geoip-seed:latest
    ORAS_SEED_FILES='a.tgz b.tgz'
    export SMOKE_GEOIP_SEED_REF ORAS_SEED_FILES

    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 1
    The stderr should include 'exactly one file'
    The stdout should not include 'seed='
  End

  It 'fails the run when the seed artifact carries no file at all'
    geoip_seed_setup
    SMOKE_GEOIP_SEED_REF=10.0.0.111/pfblockerng/geoip-seed:latest
    # A blank (not empty) list makes the oras stub write no file for the seed.
    ORAS_SEED_FILES=' '
    export SMOKE_GEOIP_SEED_REF ORAS_SEED_FILES

    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 1
    The stderr should include 'exactly one file'
    The stdout should not include 'seed='
  End

  It 'neither pulls a seed nor exports SMOKE_GEOIP_SEED when SMOKE_GEOIP_SEED_REF is none, even with a LAN registry'
    geoip_seed_setup
    SMOKE_GEOIP_SEED_REF=none
    SMOKE_GEOIP_SEED=/stale/seed.tgz
    export SMOKE_GEOIP_SEED_REF SMOKE_GEOIP_SEED

    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 0
    The stderr should include 'GeoIP seed off'
    The stdout should include 'seed=unset'
    The contents of file "$ORAS_ARGV_LOG" should not include 'geoip-seed'
    The contents of file "$ORAS_ARGV_LOG" should not include 'pull --plain-http none'
  End

  # ── only the VMs this checkout left behind are killed (issue #6598) ──────── #

  # stand_in CWD DISK — a process that `pgrep -f` sees as a qemu with that disk; its pid in $VM.
  stand_in() {
    mkdir -p "${WORK}/vm" "$1"
    [ -e "${WORK}/vm/qemu-system-x86_64" ] || cp "$(readlink -f "$(command -v sh)")" "${WORK}/vm/qemu-system-x86_64"
    # In a substitution, so that it is no job of this shell, which would report the kill.
    VM="$(cd "$1" && { "${WORK}/vm/qemu-system-x86_64" -c 'while true; do sleep 1; done' vm -drive "file=$2,if=none" </dev/null >/dev/null 2>&1 & echo "$!"; })"
    echo "$VM" >> "${WORK}/stand-ins"
    for _ in $(seq 100); do
      ! ps -o args= -p "$VM" | grep -qF "file=$2" || return 0
      sleep 0.1
    done
    echo "the stand-in with $2 did not start" >&2
    return 1
  }
  state_of() { case "$(ps -o stat= -p "$1")" in ''|Z*) echo gone ;; *) echo running ;; esac; }

  It 'kills the VM that a dead run of this checkout left behind, and no other VM'
    Skip if 'no /proc, which tells where a process runs' [ ! -d /proc/self/cwd ]
    geoip_seed_setup
    stand_in "$FAKE_ROOT" "${WORK}/tmp/smoke-overlay.qcow2"; LEFT=$VM
    stand_in "${WORK}/other-checkout" "${WORK}/tmp2/smoke-overlay.qcow2"; OTHER_RUN=$VM
    stand_in "$FAKE_ROOT" "${WORK}/another-project/disk.qcow2"; FOREIGN=$VM
    AfterRun look
    look() { echo "left=$(state_of "$LEFT") other_run=$(state_of "$OTHER_RUN") foreign=$(state_of "$FOREIGN")"; }

    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 0
    The stderr should include 'running smoke'
    The stdout should include 'left=gone other_run=running foreign=running'
  End

  It 'pulls only pfSense when --no-two-vm is set'
    printf '0\n' > "${WORK}/port-floor"
    cat > "${FAKE_ROOT}/scripts/build-leg.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' /tmp/fake.pkg
STUBEOF
    cat > "${FAKE_ROOT}/scripts/read-version-matrix.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' '[{"freebsd_major":"16","extra_pkgs":[],"py_flavor":"py311","php_version":"8.5"}]'
STUBEOF
    cat > "${FAKE_ROOT}/scripts/run-smoke.sh" <<'STUBEOF'
#!/bin/sh
printf 'server=%s count=%s\n' "$SMOKE_IMAGE_DIR" \
    "$(find "$SMOKE_IMAGE_DIR" -maxdepth 1 -name '*.qcow2' | wc -l | tr -d ' ')"
printf 'expected_version=%s\n' "$SMOKE_PFSENSE_VERSION"
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/build-leg.sh" "${FAKE_ROOT}/scripts/read-version-matrix.sh" \
        "${FAKE_ROOT}/scripts/run-smoke.sh"
    mkdir -p "${FAKE_ROOT}/.venv/bin"
    cat > "${FAKE_ROOT}/.venv/bin/python" <<'STUBEOF'
#!/bin/sh
exit 0
STUBEOF
    chmod +x "${FAKE_ROOT}/.venv/bin/python"
    true > "${WORK}/smoke-ssh-key"
    SMOKE_SSH_KEY="${WORK}/smoke-ssh-key"
    SMOKE_GHCR_TOKEN=test-token
    SMOKE_PFSENSE_REF=ghcr.io/pfblockerng/pfsense-ce@sha256:manifest
    PFB_ONBOX_IMAGES_DIR="${FAKE_ROOT}/out/smoke-images"
    export SMOKE_SSH_KEY SMOKE_GHCR_TOKEN SMOKE_PFSENSE_REF PFB_ONBOX_IMAGES_DIR
    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 0
    The stderr should include 'running smoke'
    The stdout should include "server=${FAKE_ROOT}/out/smoke-images/pfsense count=1"
    The stdout should include 'expected_version=?'
    The contents of file "$ORAS_ARGV_LOG" should include 'login ghcr.io --username pfBlockerNG --password-stdin'
    The contents of file "$ORAS_ARGV_LOG" should include 'pull ghcr.io/pfblockerng/pfsense-ce@sha256:manifest'
    The contents of file "$ORAS_ARGV_LOG" should not include '--plain-http'
    The contents of file "$ORAS_ARGV_LOG" should not include 'civm'
  End

  It 'propagates a direct image pull failure'
    printf '0\n' > "${WORK}/port-floor"
    cat > "${FAKE_ROOT}/scripts/read-version-matrix.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' '[{"freebsd_major":"16","extra_pkgs":[],"py_flavor":"py311","php_version":"8.5"}]'
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/read-version-matrix.sh"
    ORAS_PULL_EXIT=37
    export ORAS_PULL_EXIT

    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 37
    The stderr should include 'pulling pfSense image'
    The stderr should not include 'building .pkg'
  End

  It 'rejects a descriptor that disagrees with the resolved digest before pulling'
    printf '0\n' > "${WORK}/port-floor"
    cat > "${FAKE_ROOT}/scripts/read-version-matrix.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' '[{"freebsd_major":"16","extra_pkgs":[],"py_flavor":"py311","php_version":"8.5"}]'
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/read-version-matrix.sh"
    ORAS_DESCRIPTOR_DIGEST=sha256:different
    export ORAS_DESCRIPTOR_DIGEST

    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 1
    The stderr should include 'descriptor digest sha256:different disagrees with resolved digest sha256:manifest'
    The contents of file "$ORAS_ARGV_LOG" should not include 'pull ghcr.io/pfblockerng/pfsense-ce'
  End

  It 'syncs the LOCKED smoke group into the repo-root venv, and fails the run when that fails'
    # `--locked` is the property: it resolves against the checked-out ref's uv.lock, so
    # the box gets the same transitive graph CI does. Run from REPO_ROOT, since uv reads
    # the pyproject and lock relative to its cwd. A sync failure must abort the run, not
    # fall through to a pytest that would import whatever the box happens to have.
    printf '0\n' > "${WORK}/port-floor"

    # Reach only the venv boundary: package/image work is unrelated and remains stubbed.
    cat > "${FAKE_ROOT}/scripts/lib/lan-registry.sh" <<'STUBEOF'
pfb_lan_registry_active() { return 1; }
pfb_rewrite_lan_registry() { printf '%s\n' "$1"; }
STUBEOF
    cat > "${FAKE_ROOT}/scripts/build-leg.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' /tmp/fake.pkg
STUBEOF
    cat > "${FAKE_ROOT}/scripts/read-version-matrix.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' '[{"freebsd_major":"16","extra_pkgs":[],"py_flavor":"py311","php_version":"8.5"}]'
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/build-leg.sh" "${FAKE_ROOT}/scripts/read-version-matrix.sh"

    true > "${WORK}/smoke-ssh-key"
    SMOKE_SSH_KEY="${WORK}/smoke-ssh-key"
    FAKE_UV_EXIT=42
    export SMOKE_SSH_KEY FAKE_UV_EXIT

    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 42
    The stderr should include 'provisioning test venv'
    The contents of file "$FAKE_UV_LOG" should equal "${FAKE_ROOT}|sync --locked --group smoke --group dep-pkg-build"
  End

  It 'syncs dep-pkg-build before an extra_pkgs leg reaches the locked builder argv'
    printf '0\n' > "${WORK}/port-floor"
    cat > "${FAKE_ROOT}/scripts/lib/lan-registry.sh" <<'STUBEOF'
pfb_lan_registry_active() { return 1; }
pfb_rewrite_lan_registry() { printf '%s\n' "$1"; }
STUBEOF
    cat > "${FAKE_ROOT}/scripts/build-leg.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' /tmp/fake.pkg
STUBEOF
    cat > "${FAKE_ROOT}/scripts/read-version-matrix.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' '[{"freebsd_major":"16","extra_pkgs":["textproc/py-charset-normalizer"],"py_flavor":"py311","php_version":"8.5"}]'
STUBEOF
    cat > "${FAKE_ROOT}/scripts/run-smoke.sh" <<'STUBEOF'
#!/bin/sh
printf 'deps=%s\n' "$SMOKE_DEP_PKGS"
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/build-leg.sh" "${FAKE_ROOT}/scripts/read-version-matrix.sh" \
        "${FAKE_ROOT}/scripts/run-smoke.sh"

    mkdir -p "${PFB_ONBOX_PORTS_DIR}/textproc/py-charset-normalizer"
    printf 'PORTNAME=charset-normalizer\n' > "${PFB_ONBOX_PORTS_DIR}/textproc/py-charset-normalizer/Makefile"
    git_fixture -C "$PFB_ONBOX_PORTS_DIR" init --quiet .
    git_fixture -C "$PFB_ONBOX_PORTS_DIR" add .
    git_fixture -C "$PFB_ONBOX_PORTS_DIR" -c user.name=t -c user.email=t@example.com \
        commit --quiet -m seed
    git_fixture -C "$PFB_ONBOX_PORTS_DIR" sparse-checkout init --cone
    PORTS_HEAD="$(git_fixture -C "$PFB_ONBOX_PORTS_DIR" rev-parse HEAD)"
    SOURCE_EPOCH="$(git_fixture -C "$FAKE_ROOT" show -s --format=%ct HEAD)"

    true > "${WORK}/smoke-ssh-key"
    SMOKE_SSH_KEY="${WORK}/smoke-ssh-key"
    DEP_BUILDER_ARGV_LOG="${WORK}/dep-builder-argv"
    FAKE_UV_CREATE_PYTHON=1
    export SMOKE_SSH_KEY DEP_BUILDER_ARGV_LOG FAKE_UV_CREATE_PYTHON
    When run sh "$SCRIPT" --ref HEAD --channel testing --no-two-vm
    The status should equal 0
    The stdout should include 'deps=/tmp/fake-dep.pkg'
    The stderr should include 'dep pkgs built: /tmp/fake-dep.pkg'
    The contents of file "$FAKE_UV_LOG" should equal "${FAKE_ROOT}|sync --locked --group smoke --group dep-pkg-build"
    The contents of file "$DEP_BUILDER_ARGV_LOG" should equal \
        "scripts/build-dep-pkg-portable.py --ports ${PFB_ONBOX_PORTS_DIR} --ports-sha ${PORTS_HEAD} --port textproc/py-charset-normalizer --py-flavor py311 --freebsd-major 16 --source-date-epoch ${SOURCE_EPOCH} --out-dir ${FAKE_ROOT}/out/deppkgs"
  End

  # issue #4322: nightly builds from packaging/ and clones no ports tree. Only the previous-devel
  # package still declares the row's extra_pkgs, so a nightly leg builds them from that package's
  # own pinned ports tree, which build-prev-pkg.sh checks out under PFB_PREV_PKG_WORK.
  It 'builds the dep pkgs of a nightly leg from the previous package ports tree'
    printf '0\n' > "${WORK}/port-floor"
    cat > "${FAKE_ROOT}/scripts/lib/lan-registry.sh" <<'STUBEOF'
pfb_lan_registry_active() { return 1; }
pfb_rewrite_lan_registry() { printf '%s\n' "$1"; }
STUBEOF
    cat > "${FAKE_ROOT}/scripts/build-leg.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' /tmp/fake.pkg
STUBEOF
    cat > "${FAKE_ROOT}/scripts/read-version-matrix.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' '[{"freebsd_major":"16","extra_pkgs":["textproc/py-charset-normalizer"],"py_flavor":"py311","php_version":"8.5"}]'
STUBEOF
    cat > "${FAKE_ROOT}/scripts/run-smoke.sh" <<'STUBEOF'
#!/bin/sh
printf 'deps=%s\n' "$SMOKE_DEP_PKGS"
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/build-leg.sh" "${FAKE_ROOT}/scripts/read-version-matrix.sh" \
        "${FAKE_ROOT}/scripts/run-smoke.sh"
    true > "${WORK}/smoke-ssh-key"
    SMOKE_SSH_KEY="${WORK}/smoke-ssh-key"
    SPARSE_CHANNEL_FILE="${WORK}/sparse-channel"
    DEP_BUILDER_ARGV_LOG="${WORK}/dep-builder-argv"
    FAKE_UV_CREATE_PYTHON=1
    PFB_PREV_PKG_WORK="${WORK}/prev"
    export SMOKE_SSH_KEY SPARSE_CHANNEL_FILE DEP_BUILDER_ARGV_LOG FAKE_UV_CREATE_PYTHON PFB_PREV_PKG_WORK
    PREV_PORTS="${PFB_PREV_PKG_WORK}/ports"
    mkdir -p "${PREV_PORTS}/textproc/py-charset-normalizer"
    printf 'PORTNAME=charset-normalizer\n' > "${PREV_PORTS}/textproc/py-charset-normalizer/Makefile"
    git_fixture -C "$PREV_PORTS" init --quiet .
    git_fixture -C "$PREV_PORTS" add .
    git_fixture -C "$PREV_PORTS" -c user.name=t -c user.email=t@example.com commit --quiet -m seed
    git_fixture -C "$PREV_PORTS" sparse-checkout init --cone
    PREV_PORTS_HEAD="$(git_fixture -C "$PREV_PORTS" rev-parse HEAD)"
    SOURCE_EPOCH="$(git_fixture -C "$FAKE_ROOT" show -s --format=%ct HEAD)"
    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 0
    The stdout should equal 'deps=/tmp/fake-dep.pkg'
    The stderr should include 'channel=nightly'
    The path "$SPARSE_CHANNEL_FILE" should not be exist
    The contents of file "$DEP_BUILDER_ARGV_LOG" should equal \
        "scripts/build-dep-pkg-portable.py --ports ${PREV_PORTS} --ports-sha ${PREV_PORTS_HEAD} --port textproc/py-charset-normalizer --py-flavor py311 --freebsd-major 16 --source-date-epoch ${SOURCE_EPOCH} --out-dir ${FAKE_ROOT}/out/deppkgs"
  End

  # A single-tool example proves the mechanism but not the LIST, so dropping an entry from it
  # would otherwise go unnoticed.
  # Parametrised over a tool the box always had and one this migration added. Not over a
  # tool that lives in /usr/bin: this example hides the tool by dropping every PATH entry
  # carrying it, and on Linux /bin symlinks to /usr/bin, so that would take `sh` with it
  # and the run would fail on a missing shell instead of on the preflight.
  Context 'required-tool parameter rows'
  Parameters
    uv
    iptables
  End

  It 'refuses to run at all when a required tool is missing from the box'
    # Without the tool a run that continued would grade against whatever the box happens
    # to carry, or fail far later with a worse message.
    printf '0\n' > "${WORK}/port-floor"

    cat > "${FAKE_ROOT}/scripts/lib/lan-registry.sh" <<'STUBEOF'
pfb_lan_registry_active() { return 1; }
pfb_rewrite_lan_registry() { printf '%s\n' "$1"; }
STUBEOF
    cat > "${FAKE_ROOT}/scripts/build-leg.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' /tmp/fake.pkg
STUBEOF
    cat > "${FAKE_ROOT}/scripts/read-version-matrix.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' '[{"freebsd_major":"16","extra_pkgs":[],"py_flavor":"py311","php_version":"8.5"}]'
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/build-leg.sh" "${FAKE_ROOT}/scripts/read-version-matrix.sh"

    true > "${WORK}/smoke-ssh-key"
    SMOKE_SSH_KEY="${WORK}/smoke-ssh-key"
    export SMOKE_SSH_KEY

    # Drop every PATH entry that carries the tool, the stub's included: a bare
    # "$WORK/bin only" PATH would fail on a missing `sh` instead, which proves nothing.
    rm -f "${WORK}/bin/$1"
    NOUV_PATH=''
    _oldifs="$IFS"; IFS=':'
    for _d in $PATH; do
      [ -x "${_d}/$1" ] && continue
      NOUV_PATH="${NOUV_PATH:+${NOUV_PATH}:}${_d}"
    done
    IFS="$_oldifs"

    When run sh -c "PATH='$NOUV_PATH' sh '$SCRIPT' --ref HEAD --no-two-vm"
    The status should equal 2
    The stderr should include 'missing required tools on this box'
    The stderr should include "$1"
  End
  End

  It 'refuses a symlinked venv root without clearing its target'
    printf '0\n' > "${WORK}/port-floor"

    cat > "${FAKE_ROOT}/scripts/lib/lan-registry.sh" <<'STUBEOF'
pfb_lan_registry_active() { return 1; }
pfb_rewrite_lan_registry() { printf '%s\n' "$1"; }
STUBEOF
    cat > "${FAKE_ROOT}/scripts/build-leg.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' /tmp/fake.pkg
STUBEOF
    cat > "${FAKE_ROOT}/scripts/read-version-matrix.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' '[{"freebsd_major":"16","extra_pkgs":[],"py_flavor":"py311","php_version":"8.5"}]'
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/build-leg.sh" "${FAKE_ROOT}/scripts/read-version-matrix.sh"

    VENV_TARGET="${WORK}/external-venv-target"
    mkdir -p "$VENV_TARGET" "${FAKE_ROOT}/tests/smoke"
    true > "${VENV_TARGET}/sentinel"
    ln -s "$VENV_TARGET" "${FAKE_ROOT}/.venv"
    true > "${WORK}/smoke-ssh-key"
    SMOKE_SSH_KEY="${WORK}/smoke-ssh-key"
    PIP_NO_INDEX=1
    export SMOKE_SSH_KEY PIP_NO_INDEX

    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 2
    The stderr should include 'unsafe venv path'
    The file "${VENV_TARGET}/sentinel" should be exist
  End

  It 'refuses a non-directory venv root without clearing it'
    printf '0\n' > "${WORK}/port-floor"

    cat > "${FAKE_ROOT}/scripts/lib/lan-registry.sh" <<'STUBEOF'
pfb_lan_registry_active() { return 1; }
pfb_rewrite_lan_registry() { printf '%s\n' "$1"; }
STUBEOF
    cat > "${FAKE_ROOT}/scripts/build-leg.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' /tmp/fake.pkg
STUBEOF
    cat > "${FAKE_ROOT}/scripts/read-version-matrix.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' '[{"freebsd_major":"16","extra_pkgs":[],"py_flavor":"py311","php_version":"8.5"}]'
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/build-leg.sh" "${FAKE_ROOT}/scripts/read-version-matrix.sh"

    printf 'sentinel\n' > "${FAKE_ROOT}/.venv"
    true > "${WORK}/smoke-ssh-key"
    SMOKE_SSH_KEY="${WORK}/smoke-ssh-key"
    export SMOKE_SSH_KEY

    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 2
    The stderr should include 'unsafe venv path'
    The contents of file "${FAKE_ROOT}/.venv" should equal 'sentinel'
  End

  # ── the previous-devel package (issue #3455) ─────────────────────────────── #
  # The HA mixed-version rows install it on node B; the harness reads it from
  # SMOKE_PREV_PKG, so a run that cannot build it must stop here, not start pytest.

  prev_pkg_leg() {
    printf '0\n' > "${WORK}/port-floor"
    cat > "${FAKE_ROOT}/scripts/build-leg.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' /tmp/fake-branch.pkg
STUBEOF
    cat > "${FAKE_ROOT}/scripts/read-version-matrix.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' '[{"freebsd_major":"16","extra_pkgs":[],"py_flavor":"py311","php_version":"8.5"}]'
STUBEOF
    cat > "${FAKE_ROOT}/scripts/run-smoke.sh" <<'STUBEOF'
#!/bin/sh
printf 'smoke_pkg=%s\nsmoke_prev_pkg=%s\nsmoke_legacy_pkg=%s\n' "$SMOKE_PKG" "${SMOKE_PREV_PKG-<unset>}" "${SMOKE_LEGACY_PKG-<unset>}"
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/build-leg.sh" "${FAKE_ROOT}/scripts/read-version-matrix.sh" \
        "${FAKE_ROOT}/scripts/run-smoke.sh"
    mkdir -p "${FAKE_ROOT}/.venv/bin"
    printf '#!/bin/sh\nexit 0\n' > "${FAKE_ROOT}/.venv/bin/python"
    chmod +x "${FAKE_ROOT}/.venv/bin/python"
    true > "${WORK}/smoke-ssh-key"
    SMOKE_SSH_KEY="${WORK}/smoke-ssh-key"
    SMOKE_GHCR_TOKEN=test-token
    SMOKE_PFSENSE_REF=ghcr.io/pfblockerng/pfsense-ce@sha256:manifest
    PREV_PKG_ARGV_LOG="${WORK}/prev-pkg-argv"
    PREV_PKG_OUT="${WORK}/prev dir/prev.pkg"
    LEGACY_PKG_ARGV_LOG="${WORK}/legacy-pkg-argv"
    LEGACY_PKG_OUT="${WORK}/legacy dir/legacy.pkg"
    export SMOKE_SSH_KEY SMOKE_GHCR_TOKEN SMOKE_PFSENSE_REF PREV_PKG_ARGV_LOG PREV_PKG_OUT \
      LEGACY_PKG_ARGV_LOG LEGACY_PKG_OUT
  }

  It 'builds the previous-devel package for the branch package and runs smoke with SMOKE_PREV_PKG set'
    prev_pkg_leg
    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 0
    The stderr should include 'running smoke'
    The stdout should include 'smoke_pkg=/tmp/fake-branch.pkg'
    The stdout should include "smoke_prev_pkg=${WORK}/prev dir/prev.pkg"
    # The previous package follows the branch package's channel and this leg's
    # runtime tuple; the ports recipe is pinned with the source commit.
    The contents of file "$PREV_PKG_ARGV_LOG" should include '--like /tmp/fake-branch.pkg'
    The contents of file "$PREV_PKG_ARGV_LOG" should include '--abi FreeBSD:16:amd64'
    The contents of file "$PREV_PKG_ARGV_LOG" should include '--php 8.5'
    The contents of file "$PREV_PKG_ARGV_LOG" should include '--py-flavor py311'
  End

  It 'stops before the smoke run, naming build-prev-pkg, when the previous package cannot be built'
    prev_pkg_leg
    PREV_PKG_EXIT=3
    export PREV_PKG_EXIT
    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should not equal 0
    The stdout should not include 'smoke_pkg='
    The stderr should include 'build-prev-pkg failed'
    The stderr should not include 'running smoke'
  End

  # ── the shipped legacy package (issue #3710) ─────────────────────────────── #
  # The settings-family lifecycle smoke installs the shipped v3.3.13 package over the branch
  # build; the harness reads it from SMOKE_LEGACY_PKG. A download or hash failure must stop the
  # run here, not start pytest. A leg v3.3.13 never shipped for (exit 3 of fetch-legacy-pkg.sh)
  # must not: every other module still runs, and only the lifecycle module fails, at its fixture.

  It 'fetches the shipped legacy package for this leg and runs smoke with SMOKE_LEGACY_PKG set'
    prev_pkg_leg
    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 0
    The stderr should include 'running smoke'
    The stdout should include "smoke_legacy_pkg=${WORK}/legacy dir/legacy.pkg"
    # A digest-only ref has no tag, so the version is the `?` smoke-on-box.sh derives for it.
    The contents of file "$LEGACY_PKG_ARGV_LOG" should equal \
      '--image-ref ghcr.io/pfblockerng/pfsense-ce@sha256:manifest --pfsense-version ?'
  End

  It 'hands the leg image ref and the pfSense version to the legacy fetch, so a Plus leg gets its own asset'
    prev_pkg_leg
    SMOKE_PFSENSE_REF=ghcr.io/pfblockerng/pfsense-plus:26.03
    export SMOKE_PFSENSE_REF
    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 0
    The stderr should include 'running smoke'
    The stdout should include 'smoke_legacy_pkg='
    The contents of file "$LEGACY_PKG_ARGV_LOG" should equal \
      '--image-ref ghcr.io/pfblockerng/pfsense-plus:26.03 --pfsense-version 26.03'
  End

  It 'stops before the smoke run, naming fetch-legacy-pkg, when the legacy package cannot be fetched'
    prev_pkg_leg
    LEGACY_PKG_EXIT=1
    export LEGACY_PKG_EXIT
    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should not equal 0
    The stdout should not include 'smoke_pkg='
    The stderr should include 'fetch-legacy-pkg failed'
    The stderr should not include 'running smoke'
  End

  It 'runs smoke without SMOKE_LEGACY_PKG, stale or not, on a leg v3.3.13 shipped no package for'
    prev_pkg_leg
    LEGACY_PKG_EXIT=3
    SMOKE_LEGACY_PKG="${WORK}/stale.pkg"
    export LEGACY_PKG_EXIT SMOKE_LEGACY_PKG
    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 0
    The stderr should include 'running smoke'
    The stderr should include 'no shipped v3.3.13 package'
    The stdout should include 'smoke_pkg=/tmp/fake-branch.pkg'
    The stdout should include 'smoke_legacy_pkg=<unset>'
  End

  # ── the Go toolchain for the pfB-DNS payload (issue #3513) ──────────────── #
  # A source that carries go/go.mod needs Go to build its payload and a leased box has
  # none: the leg gets the pinned toolchain BEFORE the build and removes it only AFTER the whole
  # smoke run (the smoke module's DoQ client reuses it). A legacy source gets neither.

  go_leg() {
    prev_pkg_leg
    GO_TC_LOG="${WORK}/go-log"
    GO_TC_ROOT="${WORK}/toolchain"
    true > "$GO_TC_LOG"
    export GO_TC_LOG GO_TC_ROOT
    cat > "${FAKE_ROOT}/scripts/go_toolchain.py" <<'STUBEOF'
#!/usr/bin/env python3
import os
import shutil
import sys

root = os.environ["GO_TC_ROOT"]
with open(os.environ["GO_TC_LOG"], "a") as log:
    log.write("toolchain " + " ".join(sys.argv[1:]) + "\n")
if sys.argv[1] == "install":
    if os.environ.get("GO_TC_FAIL"):
        sys.stderr.write("go_toolchain: no pinned archive for this machine\n")
        sys.exit(1)
    os.makedirs(root + "/go/bin")
    with open(root + "/go/bin/go", "w") as go:
        go.write("#!/bin/sh\necho go version go1.27.0\n")
    os.chmod(root + "/go/bin/go", 0o755)
    print("export PFB_GO_ROOT=" + root)
    print("export PATH=" + root + "/go/bin:" + os.environ["PATH"])
elif sys.argv[1] == "remove":
    shutil.rmtree(sys.argv[2])
STUBEOF
    cat > "${FAKE_ROOT}/scripts/build-leg.sh" <<'STUBEOF'
#!/bin/sh
printf 'build-leg go=%s\n' "$(command -v go || echo none)" >> "$GO_TC_LOG"
[ "${BUILD_LEG_EXIT:-0}" -eq 0 ] || exit "$BUILD_LEG_EXIT"
printf '%s\n' /tmp/fake-branch.pkg
STUBEOF
    cat > "${FAKE_ROOT}/scripts/run-smoke.sh" <<'STUBEOF'
#!/bin/sh
printf 'run-smoke go=%s root=%s\n' "$(command -v go || echo none)" "$([ -d "${PFB_GO_ROOT:-}" ] && echo present || echo gone)" >> "$GO_TC_LOG"
exit "${RUN_SMOKE_EXIT:-0}"
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/go_toolchain.py" "${FAKE_ROOT}/scripts/build-leg.sh" "${FAKE_ROOT}/scripts/run-smoke.sh"
  }

  with_go_module() {
    mkdir -p "${FAKE_ROOT}/go"
    true > "${FAKE_ROOT}/go/go.mod"
  }

  It 'provides the pinned Go before the build and removes it only after the whole smoke run'
    go_leg
    with_go_module
    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 0
    The stderr should include 'running smoke'
    The contents of file "$GO_TC_LOG" should equal "$(printf 'toolchain install\nbuild-leg go=%s/go/bin/go\nrun-smoke go=%s/go/bin/go root=present\ntoolchain remove %s\n' "$GO_TC_ROOT" "$GO_TC_ROOT" "$GO_TC_ROOT")"
    The path "$GO_TC_ROOT" should not be exist
  End

  It 'removes the toolchain and keeps the smoke run exit status when the run fails'
    go_leg
    with_go_module
    RUN_SMOKE_EXIT=7
    export RUN_SMOKE_EXIT
    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 7
    The stderr should include 'running smoke'
    The contents of file "$GO_TC_LOG" should include "toolchain remove ${GO_TC_ROOT}"
    The path "$GO_TC_ROOT" should not be exist
  End

  It 'removes the toolchain when the package build fails, and never reaches the smoke run'
    go_leg
    with_go_module
    BUILD_LEG_EXIT=1
    export BUILD_LEG_EXIT
    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should not equal 0
    The stderr should not include 'running smoke'
    The contents of file "$GO_TC_LOG" should equal "$(printf 'toolchain install\nbuild-leg go=%s/go/bin/go\ntoolchain remove %s\n' "$GO_TC_ROOT" "$GO_TC_ROOT")"
    The path "$GO_TC_ROOT" should not be exist
  End

  It 'stops before any build, naming the toolchain, when it cannot be installed'
    go_leg
    with_go_module
    GO_TC_FAIL=1
    export GO_TC_FAIL
    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should not equal 0
    The stderr should include 'Go toolchain'
    The stderr should include 'no pinned archive'
    The contents of file "$GO_TC_LOG" should equal 'toolchain install'
  End

  It 'neither installs nor removes a toolchain for a source without the Go module'
    go_leg
    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 0
    The stderr should include 'running smoke'
    The contents of file "$GO_TC_LOG" should not include 'toolchain'
    The contents of file "$GO_TC_LOG" should include 'run-smoke'
  End

  # The REAL go_toolchain.py behind the EXIT trap: the exit paths the stub above cannot reach (issue #3513).
  real_go_leg() {
    go_leg
    GO_TC_PARENT="${WORK}/gotmp"
    mkdir -p "$GO_TC_PARENT"
    export GO_TC_PARENT REAL_SCRIPTS="${PFB_ROOT}/scripts"
    cat > "${FAKE_ROOT}/scripts/go_toolchain.py" <<'STUBEOF'
#!/usr/bin/env python3
import os, shlex, sys, tempfile
from pathlib import Path
sys.path.insert(0, os.environ["REAL_SCRIPTS"])
import go_toolchain as g
with open(os.environ["GO_TC_LOG"], "a") as log:
    log.write("toolchain " + " ".join(sys.argv[1:]) + "\n")
if sys.argv[1] == "install":
    root = Path(tempfile.mkdtemp(prefix=g.PREFIX, dir=os.environ["GO_TC_PARENT"]))
    (root / g.MARKER).write_text(g.MARKER_TEXT)
    (root / "go" / "bin").mkdir(parents=True)
    for key, value in g.environment(root).items():
        print(f"export {key}={shlex.quote(value)}")
else:
    if os.environ.get("GO_TC_REMOVE_FAIL"):
        sys.stderr.write("go_toolchain: simulated failure\n")
        sys.exit(1)
    try:
        g.remove(Path(sys.argv[2]))
    except g.ToolchainError as exc:
        sys.stderr.write(f"go_toolchain: {exc}\n")
        sys.exit(1)
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/go_toolchain.py"
  }

  ls_gotmp() { ls "$GO_TC_PARENT"; }

  It 'removes the real toolchain directory after a clean run'
    real_go_leg
    with_go_module
    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 0
    The stderr should include 'running smoke'
    The result of function ls_gotmp should equal ''
  End

  It 'exits 1 and says so when the removal fails after a successful run'
    real_go_leg
    with_go_module
    GO_TC_REMOVE_FAIL=1
    export GO_TC_REMOVE_FAIL
    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 1
    The stderr should include 'was not removed'
  End

  It 'keeps a failing run status (7) when the removal also fails'
    real_go_leg
    with_go_module
    GO_TC_REMOVE_FAIL=1
    RUN_SMOKE_EXIT=7
    export GO_TC_REMOVE_FAIL RUN_SMOKE_EXIT
    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 7
    The stderr should include 'was not removed'
  End

  It 'exits 143 on TERM during the run and still removes the real toolchain'
    real_go_leg
    with_go_module
    cat > "${FAKE_ROOT}/scripts/run-smoke.sh" <<'STUBEOF'
#!/bin/sh
kill -TERM "$PPID"
exit 0
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/run-smoke.sh"
    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 143
    The result of function ls_gotmp should equal ''
  End

  It 'exits 130 on INT during the run and still removes the real toolchain'
    # issue #6602: restore default SIGINT before exec so dash --jobs workers can trap INT.
    run_with_default_sigint() {
      if env --default-signal=INT true 2>/dev/null; then
        env --default-signal=INT "$@"
      else
        "$@"
      fi
    }
    real_go_leg
    with_go_module
    cat > "${FAKE_ROOT}/scripts/run-smoke.sh" <<'STUBEOF'
#!/bin/sh
kill -INT "$PPID"
exit 0
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/run-smoke.sh"
    When run run_with_default_sigint sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 130
    The result of function ls_gotmp should equal ''
  End

  It 'refuses a toolchain directory swapped for a symlink to a victim, and the victim survives'
    real_go_leg
    with_go_module
    VICTIM="${WORK}/victim"
    mkdir -p "$VICTIM"
    printf 'precious\n' > "${VICTIM}/keep"
    export VICTIM
    cat > "${FAKE_ROOT}/scripts/run-smoke.sh" <<'STUBEOF'
#!/bin/sh
rm -rf "$PFB_GO_ROOT"
ln -s "$VICTIM" "$PFB_GO_ROOT"
exit 0
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/run-smoke.sh"
    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 1
    The stderr should include 'refusing to delete'
    The contents of file "${VICTIM}/keep" should equal 'precious'
  End

  It 'refuses a managed-name directory that lost its marker'
    real_go_leg
    with_go_module
    cat > "${FAKE_ROOT}/scripts/run-smoke.sh" <<'STUBEOF'
#!/bin/sh
rm -rf "$PFB_GO_ROOT"
mkdir -p "$PFB_GO_ROOT/nested"
exit 0
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/run-smoke.sh"
    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 1
    The stderr should include 'refusing to delete'
  End

  # ── LAN registry ref rewrite (issue #2247) ───────────────────────────────── #
  #
  # The config echo (config abi=... pfsense_ref=... civm_ref=...) fires BEFORE the
  # port-floor gate exits, so it is the seam these examples use to observe the
  # rewrite without letting the run reach real host prep (stale VMs, venv, oras pulls).
  # pfsense_ref/civm_ref are echoed AFTER their rewrite by construction (single
  # choke point right after PFSENSE_REF/CIVM_REF resolve).

  It 'rewrites the default ghcr.io pfsense/civm refs to the LAN registry when set'
    PFB_LAN_REGISTRY=10.0.0.111
    export PFB_LAN_REGISTRY
    When run sh "$SCRIPT" --ref HEAD
    The status should equal 1
    The stderr should include 'pfsense_ref=10.0.0.111/pfblockerng/pfsense-ce:2.9'
    The stderr should include 'civm_ref=10.0.0.111/pfblockerng/civm:v1'
  End

  It 'rewrites a workflow-injected full ghcr.io ref the same way'
    # Covers both script defaults (above) and a full ref a caller injects via
    # SMOKE_PFSENSE_REF/CIVM_REF -- one choke point, same rewrite either way.
    PFB_LAN_REGISTRY=10.0.0.111
    SMOKE_PFSENSE_REF=ghcr.io/pfblockerng/pfsense-ce:2.9
    CIVM_REF=ghcr.io/pfblockerng/civm:v2
    export PFB_LAN_REGISTRY SMOKE_PFSENSE_REF CIVM_REF
    When run sh "$SCRIPT" --ref HEAD
    The status should equal 1
    The stderr should include 'pfsense_ref=10.0.0.111/pfblockerng/pfsense-ce:2.9'
    The stderr should include 'civm_ref=10.0.0.111/pfblockerng/civm:v2'
  End

  It 'leaves a ref that does not start with ghcr.io/ untouched even when the var is set'
    PFB_LAN_REGISTRY=10.0.0.111
    SMOKE_PFSENSE_REF=quay.io/pfblockerng/pfsense-ce:2.8
    export PFB_LAN_REGISTRY SMOKE_PFSENSE_REF
    When run sh "$SCRIPT" --ref HEAD
    The status should equal 1
    The stderr should include 'pfsense_ref=quay.io/pfblockerng/pfsense-ce:2.8'
  End

  It 'leaves refs untouched when PFB_LAN_REGISTRY is unset (hosted-CI fallback)'
    When run sh "$SCRIPT" --ref HEAD
    The status should equal 1
    The stderr should include 'pfsense_ref=ghcr.io/pfblockerng/pfsense-ce:2.9'
    The stderr should include 'civm_ref=ghcr.io/pfblockerng/civm:v1'
  End

  It 'keeps an @digest suffix intact when rewriting to the LAN registry'
    PFB_LAN_REGISTRY=10.0.0.111
    SMOKE_PFSENSE_REF=ghcr.io/pfblockerng/pfsense-ce:2.8@sha256:deadbeef
    export PFB_LAN_REGISTRY SMOKE_PFSENSE_REF
    When run sh "$SCRIPT" --ref HEAD
    The status should equal 1
    The stderr should include 'pfsense_ref=10.0.0.111/pfblockerng/pfsense-ce:2.8@sha256:deadbeef'
  End

  It 'joins a port-bearing LAN registry with exactly one slash'
    PFB_LAN_REGISTRY=10.0.0.111:80
    export PFB_LAN_REGISTRY
    When run sh "$SCRIPT" --ref HEAD
    The status should equal 1
    The stderr should include 'pfsense_ref=10.0.0.111:80/pfblockerng/pfsense-ce:2.9'
  End

  It 'treats an empty-but-set PFB_LAN_REGISTRY as unset'
    PFB_LAN_REGISTRY=
    export PFB_LAN_REGISTRY
    When run sh "$SCRIPT" --ref HEAD
    The status should equal 1
    The stderr should include 'pfsense_ref=ghcr.io/pfblockerng/pfsense-ce:2.9'
  End

  # ── runtime-tuple row selection (issue #2926) ────────────────────────────── #
  # The BUILD matrix now dedupes to one row per (freebsd_major, php_version,
  # py_flavor) — a same-major leg MUST select its own exact tuple, never
  # fall back to major-only [0] selection.

  It 'selects the exact runtime tuple for a same-major php 8.5 leg'
    printf '0\n' > "${WORK}/port-floor"
    BUILD_LEG_ARGV_LOG="${WORK}/build-leg-argv"
    export BUILD_LEG_ARGV_LOG
    true > "$BUILD_LEG_ARGV_LOG"
    # Two rows share freebsd_major=16 with DIFFERENT php_version: the tuple,
    # never the major alone, must pick the row (issue #2926).
    cat > "${FAKE_ROOT}/scripts/read-version-matrix.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' '[{"freebsd_major":"15","extra_pkgs":[],"py_flavor":"py311","php_version":"8.3"},{"freebsd_major":"16","extra_pkgs":[],"py_flavor":"py311","php_version":"8.4"},{"freebsd_major":"16","extra_pkgs":[],"py_flavor":"py311","php_version":"8.5"}]'
STUBEOF
    cat > "${FAKE_ROOT}/scripts/build-leg.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' "$*" > "$BUILD_LEG_ARGV_LOG"
printf '%s\n' /tmp/fake.pkg
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/build-leg.sh" "${FAKE_ROOT}/scripts/read-version-matrix.sh"
    cat > "${FAKE_ROOT}/scripts/run-smoke.sh" <<'STUBEOF'
#!/bin/sh
exit 0
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/run-smoke.sh"
    mkdir -p "${FAKE_ROOT}/.venv/bin"
    printf '#!/bin/sh\nexit 0\n' > "${FAKE_ROOT}/.venv/bin/python"
    chmod +x "${FAKE_ROOT}/.venv/bin/python"
    true > "${WORK}/smoke-ssh-key"
    SMOKE_SSH_KEY="${WORK}/smoke-ssh-key"
    SMOKE_GHCR_TOKEN=test-token
    SMOKE_PFSENSE_REF=ghcr.io/pfblockerng/pfsense-ce@sha256:manifest
    SMOKE_PHP_VERSION=8.5
    export SMOKE_SSH_KEY SMOKE_GHCR_TOKEN SMOKE_PFSENSE_REF SMOKE_PHP_VERSION
    When run sh "$SCRIPT" --ref HEAD --abi FreeBSD:16:amd64 --no-two-vm
    The status should equal 0
    The stderr should include 'php=8.5 py311'
    The contents of file "$BUILD_LEG_ARGV_LOG" should include '--php 8.5'
    The contents of file "$BUILD_LEG_ARGV_LOG" should include '--py-flavor py311'
  End

  It 'names the runtime tuple of the default image, so a run with no overrides is not ambiguous (issue #6591)'
    unset PFB_LAN_REGISTRY   # the image ref below is the one without a LAN registry
    printf '0\n' > "${WORK}/port-floor"
    BUILD_LEG_ARGV_LOG="${WORK}/build-leg-argv"
    export BUILD_LEG_ARGV_LOG
    true > "$BUILD_LEG_ARGV_LOG"
    # FreeBSD 16 holds three tuples. The default image is pfSense CE 2.9, so the default
    # selectors are its tuple (php 8.5, py311): no --abi, no SMOKE_* override.
    cat > "${FAKE_ROOT}/scripts/read-version-matrix.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' '[{"freebsd_major":"15","extra_pkgs":[],"py_flavor":"py311","php_version":"8.3"},{"freebsd_major":"16","extra_pkgs":[],"py_flavor":"py311","php_version":"8.4"},{"freebsd_major":"16","extra_pkgs":[],"py_flavor":"py311","php_version":"8.5"},{"freebsd_major":"16","extra_pkgs":[],"py_flavor":"py312","php_version":"8.5"}]'
STUBEOF
    cat > "${FAKE_ROOT}/scripts/build-leg.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' "$*" > "$BUILD_LEG_ARGV_LOG"
printf '%s\n' /tmp/fake.pkg
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/build-leg.sh" "${FAKE_ROOT}/scripts/read-version-matrix.sh"
    # The smoke run reads the same selectors (tests/smoke/_matrix.py), so they are exported.
    cat > "${FAKE_ROOT}/scripts/run-smoke.sh" <<'STUBEOF'
#!/bin/sh
printf 'run-smoke php=%s py=%s\n' "${SMOKE_PHP_VERSION-unset}" "${SMOKE_PY_FLAVOR-unset}"
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/run-smoke.sh"
    mkdir -p "${FAKE_ROOT}/.venv/bin"
    printf '#!/bin/sh\nexit 0\n' > "${FAKE_ROOT}/.venv/bin/python"
    chmod +x "${FAKE_ROOT}/.venv/bin/python"
    true > "${WORK}/smoke-ssh-key"
    SMOKE_SSH_KEY="${WORK}/smoke-ssh-key"
    SMOKE_GHCR_TOKEN=test-token
    export SMOKE_SSH_KEY SMOKE_GHCR_TOKEN

    When run sh "$SCRIPT" --ref HEAD --no-two-vm
    The status should equal 0
    The stderr should include 'abi=FreeBSD:16:amd64'
    The stderr should include 'pfsense_ref=ghcr.io/pfblockerng/pfsense-ce:2.9'
    The stderr should include 'php=8.5 py311'
    The stdout should include 'run-smoke php=8.5 py=py311'
    The contents of file "$BUILD_LEG_ARGV_LOG" should include '--abi FreeBSD:16:amd64'
    The contents of file "$BUILD_LEG_ARGV_LOG" should include '--php 8.5'
    The contents of file "$BUILD_LEG_ARGV_LOG" should include '--py-flavor py311'
  End

  It 'refuses a same-major py-flavor ambiguity when no SMOKE_PY_FLAVOR names the tuple'
    printf '0\n' > "${WORK}/port-floor"
    BUILD_LEG_ARGV_LOG="${WORK}/build-leg-argv"
    export BUILD_LEG_ARGV_LOG
    true > "$BUILD_LEG_ARGV_LOG"
    # Same major AND same php, differing ONLY in py_flavor: still two rows
    # (issue #2926) — the flavor axis must participate in the selection.
    cat > "${FAKE_ROOT}/scripts/read-version-matrix.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' '[{"freebsd_major":"15","extra_pkgs":[],"py_flavor":"py311","php_version":"8.3"},{"freebsd_major":"16","extra_pkgs":[],"py_flavor":"py311","php_version":"8.5"},{"freebsd_major":"16","extra_pkgs":[],"py_flavor":"py312","php_version":"8.5"}]'
STUBEOF
    cat > "${FAKE_ROOT}/scripts/build-leg.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' "$*" > "$BUILD_LEG_ARGV_LOG"
printf '%s\n' /tmp/fake.pkg
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/build-leg.sh" "${FAKE_ROOT}/scripts/read-version-matrix.sh"
    cat > "${FAKE_ROOT}/scripts/run-smoke.sh" <<'STUBEOF'
#!/bin/sh
exit 0
STUBEOF
    chmod +x "${FAKE_ROOT}/scripts/run-smoke.sh"
    mkdir -p "${FAKE_ROOT}/.venv/bin"
    printf '#!/bin/sh\nexit 0\n' > "${FAKE_ROOT}/.venv/bin/python"
    chmod +x "${FAKE_ROOT}/.venv/bin/python"
    true > "${WORK}/smoke-ssh-key"
    SMOKE_SSH_KEY="${WORK}/smoke-ssh-key"
    SMOKE_GHCR_TOKEN=test-token
    SMOKE_PFSENSE_REF=ghcr.io/pfblockerng/pfsense-ce@sha256:manifest
    export SMOKE_SSH_KEY SMOKE_GHCR_TOKEN SMOKE_PFSENSE_REF
    When run sh "$SCRIPT" --ref HEAD --abi FreeBSD:16:amd64 --no-two-vm
    The status should equal 1
    The stderr should include 'matches more than one BUILD row for runtime tuple selection'
  End
  Describe '--scheduled-exception maintenance opt-in'
    scheduled_cli_leg() {
      unset SMOKE_SCHEDULED_EXCEPTION
      prev_pkg_leg
      SPARSE_CHANNEL_FILE="${WORK}/scheduled-ports"
      BUILD_LEG_ARGV_LOG="${WORK}/scheduled-build"
      SCHEDULED_RUN_LOG="${WORK}/scheduled-run"
      export SPARSE_CHANNEL_FILE BUILD_LEG_ARGV_LOG SCHEDULED_RUN_LOG
      cat > "${FAKE_ROOT}/scripts/build-leg.sh" <<'STUBEOF'
#!/bin/sh
printf '%s\n' "$*" > "$BUILD_LEG_ARGV_LOG"
printf '%s\n' /tmp/fake-branch.pkg
STUBEOF
      cat > "${FAKE_ROOT}/scripts/run-smoke.sh" <<'STUBEOF'
#!/bin/sh
printf 'exception=%s\n' "${SMOKE_SCHEDULED_EXCEPTION-<unset>}" > "$SCHEDULED_RUN_LOG"
printf 'arg=%s\n' "$@" >> "$SCHEDULED_RUN_LOG"
STUBEOF
    }
    BeforeEach 'scheduled_cli_leg'

    It 'mints allow at pytest only for the exact single-shard maintenance case'
      When run sh "$SCRIPT" --ref HEAD --no-two-vm --scheduled-exception allow \
          --marker smoke --shard 0 --shard-total 1 \
          --filter test_core_scheduled_maintenance_applies_and_retries
      The status should equal 0
      The stderr should include 'running smoke'
      The line 1 of contents of file "$SCHEDULED_RUN_LOG" should equal 'exception=allow'
      The contents of file "$SCHEDULED_RUN_LOG" should include "$(printf 'arg=--marker\narg=smoke\n')"
      The contents of file "$SCHEDULED_RUN_LOG" should include "$(printf 'arg=--filter\narg=test_core_scheduled_maintenance_applies_and_retries\n')"
      The contents of file "$SCHEDULED_RUN_LOG" should not include 'arg=--scheduled-exception'
    End

    It 'scrubs inherited allow when the CLI flag is absent'
      SMOKE_SCHEDULED_EXCEPTION=allow
      export SMOKE_SCHEDULED_EXCEPTION
      When run sh "$SCRIPT" --ref HEAD --no-two-vm
      The status should equal 0
      The stderr should include 'running smoke'
      The line 1 of contents of file "$SCHEDULED_RUN_LOG" should equal 'exception=<unset>'
    End

    It 'does not mint allow in an ordinary run'
      When run sh "$SCRIPT" --ref HEAD --no-two-vm
      The status should equal 0
      The stderr should include 'running smoke'
      The line 1 of contents of file "$SCHEDULED_RUN_LOG" should equal 'exception=<unset>'
    End

    Context 'nonliteral authorization parameter rows'
    Parameters
      deny
      ''
      ALLOW
      'allow; exit 0'
      '$(exit 0)'
    End
    It 'rejects nonliteral allow before ports, image transport, build or pytest'
      When run sh "$SCRIPT" --ref HEAD --no-two-vm --scheduled-exception "$1" \
          --filter test_core_scheduled_maintenance_applies_and_retries
      The status should not equal 0
      The stderr should include 'scheduled-exception'
      The file "$SPARSE_CHANNEL_FILE" should not be exist
      The contents of file "$ORAS_ARGV_LOG" should equal ''
      The file "$BUILD_LEG_ARGV_LOG" should not be exist
      The file "$SCHEDULED_RUN_LOG" should not be exist
    End
    End

    It 'rejects a missing authorization value before expensive work'
      When run sh "$SCRIPT" --ref HEAD --scheduled-exception
      The status should not equal 0
      The stderr should include 'scheduled-exception'
      The file "$SPARSE_CHANNEL_FILE" should not be exist
      The contents of file "$ORAS_ARGV_LOG" should equal ''
      The file "$SCHEDULED_RUN_LOG" should not be exist
    End

    Context 'broader and unrelated selection rows'
    Parameters
      --marker repo --filter test_core_scheduled_maintenance_applies_and_retries
      --marker 'smoke or repo' --filter test_core_scheduled_maintenance_applies_and_retries
      --shard-total 2 --filter test_core_scheduled_maintenance_applies_and_retries
      --shard 1 --filter test_core_scheduled_maintenance_applies_and_retries
      --marker smoke
      --filter ''
      --filter test_core_scheduled_maintenance
      --filter 'test_core_scheduled_maintenance_applies_and_retries or test_other'
      --filter test_scheduled_update_runs_core_feedphase_for_every_feed_kind
    End
    It 'rejects broader and unrelated selections before any expensive work'
      When run sh "$SCRIPT" --ref HEAD --no-two-vm --scheduled-exception allow "$@"
      The status should not equal 0
      The stderr should include 'scheduled-exception'
      The file "$SPARSE_CHANNEL_FILE" should not be exist
      The contents of file "$ORAS_ARGV_LOG" should equal ''
      The file "$BUILD_LEG_ARGV_LOG" should not be exist
      The file "$SCHEDULED_RUN_LOG" should not be exist
    End
    End
  End
End
