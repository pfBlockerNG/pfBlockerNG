import json
import os
import re
import subprocess
import tomllib
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import yaml

from scripts import go_toolchain

ROOT = Path(__file__).resolve().parents[1]

SHELLCHECK_PIN = "v0.11.0"
SHELLSPEC_PIN = "0.28.1"
KCOV_PIN = "a39874f938ce13f7a65f253120d1ec946b349ffe"  # the commit tag v43 pointed at
GO_PIN = "1.27.5"  # the compiler that cross-builds the pfB-DNS payload (issue #3513)
# The oldest Go whose standard library holds every fix govulncheck finds reachable from pfb-dns. Chosen by hand: no
# test scans with this Go. Re-check it with `GOTOOLCHAIN=local govulncheck ./...` under the floor's own toolchain
# whenever the database gains a standard-library entry (go1.27.4 still reached GO-2026-7052, fixed in go1.27.5).
GO_FIXES_FLOOR = "1.27.5"
GOVULNCHECK_PIN = "v1.11.0"  # the scanner the Go vulnerability scan runs
UV_PIN = "0.12.6"  # the uv that syncs the locked dependency-package toolchain


_WORKFLOWS = ROOT / ".github/workflows"
_DOCKERFILE = ROOT / ".github/docker/Dockerfile"
_SCANNER_DOCKERFILE = ROOT / ".oss-scanner/Dockerfile"
_SCANNER_LABEL = ".oss-scanner/Dockerfile"
# Site prefixes (`<file>:<line>`) of the Dockerfiles that own pins; `_pins` labels the CI image's by file name.
_IMAGE_HOMES = ("Dockerfile:", f"{_SCANNER_LABEL}:")

# A pinned tool version, upstream commit or release-asset checksum: an env key in a workflow
# whose value is a literal, or an `ARG` in the CI image's Dockerfile (the single home of the
# tool pins) or in the OSS scanner's own Dockerfile, which holds its own copy of shellspec's.
# `${{ ... }}` values are expressions resolved per run (a matrix leg, an input), not pins, so
# they are skipped.
_PIN_NAME = r"[A-Z][A-Z0-9_]*(?:_VERSION|_COMMIT|_SHA256)"
_PIN_ENTRY = re.compile(rf"^\s*({_PIN_NAME}):\s*(\S+)\s*$")
_DOCKERFILE_ARG = re.compile(rf"^ARG\s+({_PIN_NAME})=(\S+)\s*$")


def _pin_index(sources: Iterable[tuple[str, str]]) -> dict[str, dict[str, list[str]]]:
    """{PIN: {value: [where:line, ...]}} over (name, text) pairs."""
    found: dict[str, dict[str, list[str]]] = {}
    for where, text in sources:
        for line_no, line in enumerate(text.splitlines(), 1):
            match = _PIN_ENTRY.match(line) or _DOCKERFILE_ARG.match(line)
            if not match:
                continue
            name, value = match.group(1), match.group(2).strip("\"'")
            if value.startswith("${{"):
                continue
            found.setdefault(name, {}).setdefault(value, []).append(f"{where}:{line_no}")
    return found


def _pins() -> dict[str, dict[str, list[str]]]:
    paths = sorted([*_WORKFLOWS.glob("*.yml"), *_WORKFLOWS.glob("*.yaml"), _DOCKERFILE])
    sources = [(path.name, path.read_text(encoding="utf-8")) for path in paths]
    sources.append((_SCANNER_LABEL, _SCANNER_DOCKERFILE.read_text(encoding="utf-8")))
    return _pin_index(sources)


def _docs_under(root: Path) -> list[Path]:
    """The Markdown files this checkout is answerable for.

    `.claude/worktrees/` and `.worktrees/` are excluded by PATH, not by directory name: they hold per-task
    agent worktrees — gitignored, one whole repository checkout each — so a name-based
    skip would also drop a legitimate `worktrees/` directory elsewhere in the tree, while
    walking into them grades OTHER branches' documentation at commits this checkout has no
    say over. One worktree pinned before #2198 then reports an unpinned installer forever,
    and no edit here can make the suite green (#2353). CI never sees it: a fresh
    actions/checkout has no worktrees.
    """
    skip = {"node_modules", ".venv", "vendor", "plugins", ".git"}
    worktrees = {root / ".claude" / "worktrees", root / ".worktrees"}
    return [path for path in root.rglob("*.md") if not skip & set(path.parts) and not worktrees & set(path.parents)]


def test_gate_deciding_pins_agree_wherever_they_appear() -> None:
    """A tool version decides gate verdicts, so every place that declares it must declare
    the SAME build. The pins live as ARGs in the CI image's Dockerfile; two spellings of one
    pin drift, and the jobs then grade against different binaries while both read as green
    (#2185)."""
    pins = _pins()

    # Floor: the pins whose drift changes a verdict or a shipped binary must actually be found,
    # in the Dockerfile and nowhere with another value. A restructured install would otherwise
    # pass vacuously.
    for name, expected in (
        ("SHELLCHECK_VERSION", SHELLCHECK_PIN),
        ("SHELLSPEC_VERSION", SHELLSPEC_PIN),
        ("KCOV_COMMIT", KCOV_PIN),
        ("GO_VERSION", GO_PIN),
        ("GOVULNCHECK_VERSION", GOVULNCHECK_PIN),
        ("UV_VERSION", UV_PIN),
    ):
        assert name in pins, f"nothing pins {name} any more — the install moved; retarget this gate"
        assert set(pins[name]) == {expected}, f"{name} is pinned to {pins[name]}, this gate records {expected}"
        assert any(site.startswith("Dockerfile:") for site in pins[name][expected]), (
            f"the CI image's Dockerfile does not pin {name}: {pins[name]}"
        )

    # Floor: the scanner image's own shellspec copy must still be found, or agreeing with it is vacuous.
    for name in ("SHELLSPEC_VERSION", "SHELLSPEC_SHA256"):
        sites = [site for where in pins[name].values() for site in where]
        assert any(site.startswith(f"{_SCANNER_LABEL}:") for site in sites), (
            f"{_SCANNER_LABEL} no longer pins {name}: {pins[name]}"
        )

    split = {
        name: {value: sorted(where) for value, where in values.items()}
        for name, values in pins.items()
        if len(values) > 1
    }
    assert not split, (
        "these pins have more than one value across the workflows and Dockerfiles, "
        "so the jobs grade against different builds: " + repr(split)
    )


def test_pin_scanner_reports_a_planted_disagreement() -> None:
    """Vacuity guard for the scanner: two jobs pinning one tool differently are
    reported with both sites, a matching pair is not, and an expression value is
    never read as a pin (it resolves per run, so it has no fixed value to compare)."""
    index = _pin_index(
        [
            ("a.yml", "        env:\n          TOOL_VERSION: 1.0.0\n          KEPT_VERSION: 9\n"),
            ("b.yml", "        env:\n          TOOL_VERSION: 2.0.0\n          KEPT_VERSION: 9\n"),
            ("c.yml", "        env:\n          TOOL_VERSION: ${{ matrix.tool }}\n"),
        ]
    )
    assert index["TOOL_VERSION"] == {"1.0.0": ["a.yml:2"], "2.0.0": ["b.yml:2"]}
    assert index["KEPT_VERSION"] == {"9": ["a.yml:3", "b.yml:3"]}


def _declared_outside_the_dockerfile(index: dict[str, dict[str, list[str]]]) -> dict[str, list[str]]:
    """{PIN: [site, ...]}: every site beyond the image Dockerfiles that declares a pin one of them owns."""
    stray: dict[str, list[str]] = {}
    for name, values in index.items():
        sites = [site for where in values.values() for site in where]
        if any(site.startswith(_IMAGE_HOMES) for site in sites):
            others = [site for site in sites if not site.startswith(_IMAGE_HOMES)]
            if others:
                stray[name] = others
    return stray


def test_a_tool_pin_the_image_owns_is_declared_only_in_the_dockerfile() -> None:
    """The jobs run inside the image, so its Dockerfile ARG is the one version they use. A
    workflow that spells the same name again states a version nothing installs any more, and
    the two drift apart while both read as current."""
    pins = _pins()
    owned = {
        name for name, values in pins.items() if any(s.startswith("Dockerfile:") for v in values.values() for s in v)
    }
    # Floor: a scan that stopped reading the Dockerfile's ARGs would find nothing to compare.
    assert {
        "GO_VERSION",
        "NODE_VERSION",
        "ORAS_VERSION",
        "SHELLSPEC_VERSION",
        "KCOV_COMMIT",
        "MARKDOWNLINT_CLI2_VERSION",
    } <= owned
    assert _declared_outside_the_dockerfile(pins) == {}


def test_image_pin_scanner_reports_a_workflow_that_redeclares_a_dockerfile_pin() -> None:
    """Vacuity guard: a workflow env key named like a Dockerfile ARG is reported with its site; a pin
    only a workflow declares, a Dockerfile-only pin, and the scanner Dockerfile's copy of an image
    pin are not."""
    dockerfile = ("Dockerfile", "ARG TOOL_VERSION=1.0.0\nARG DEBIAN_FRONTEND=noninteractive\n")
    scanner = (_SCANNER_LABEL, "ARG TOOL_VERSION=1.0.0\n")
    workflow = ("w.yml", '    env:\n      TOOL_VERSION: "1.0.0"\n      OTHER_VERSION: 2\n')
    assert _declared_outside_the_dockerfile(_pin_index([dockerfile, workflow])) == {"TOOL_VERSION": ["w.yml:2"]}
    assert _declared_outside_the_dockerfile(_pin_index([dockerfile])) == {}
    assert _declared_outside_the_dockerfile(_pin_index([workflow])) == {}
    assert _declared_outside_the_dockerfile(_pin_index([dockerfile, scanner])) == {}
    assert _declared_outside_the_dockerfile(_pin_index([dockerfile, scanner, workflow])) == {
        "TOOL_VERSION": ["w.yml:2"]
    }


def _contributing() -> str:
    return (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")


def test_ci_shellcheck_pin_matches_the_documented_local_version() -> None:
    """CI and a clean local run must agree — 0.11.0 accepts constructs 0.9.0 rejects
    (`A && B || C` / SC2015, issue #2185), so a drift here reds CI after a green local run."""
    documented = re.findall(
        r"ShellCheck.{0,200}?\bv(\d+\.\d+\.\d+)\b",
        (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8"),
        re.DOTALL,
    )

    assert documented, "CONTRIBUTING.md must document the ShellCheck version contributors install locally"
    assert set(documented) == {SHELLCHECK_PIN.lstrip("v")}, (
        f"CONTRIBUTING.md documents ShellCheck {documented}, CI pins {SHELLCHECK_PIN}"
    )


def test_contributing_documents_the_shellspec_version_ci_pins() -> None:
    """A contributor whose local shellspec differs from the verified CI one gets a verdict
    CI will not reproduce, so the documented install names the pinned version (#2198)."""
    # Anchored on the install instruction itself. Scanning a window after any mention of
    # shellspec would take its version from whatever unrelated `X.Y.Z` a later doc edit
    # happens to put nearby — the file names shellspec ~20 times.
    documented = re.findall(r"Install shellspec\D{0,40}?\b(\d+\.\d+\.\d+)\b", _contributing())

    assert documented, "CONTRIBUTING.md must document the shellspec version contributors install locally"
    assert set(documented) == {SHELLSPEC_PIN}, (
        f"CONTRIBUTING.md documents shellspec {documented}, CI pins {SHELLSPEC_PIN}"
    )


def test_no_doc_offers_an_unpinned_shellspec_installer() -> None:
    """CONTRIBUTING.md's pinned instructions are only worth anything if they are the ones a
    contributor finds: tests/shell/README.md carried a second, unpinned install (`brew` +
    the upstream `curl | sh`) that CONTRIBUTING.md itself links to (#2198)."""
    offenders = sorted(
        str(path.relative_to(ROOT))
        for path in _docs_under(ROOT)
        if "git.io/shellspec" in path.read_text(encoding="utf-8")
    )

    assert offenders == [], (
        f"these docs still hand out an unpinned shellspec installer instead of pointing at"
        f" CONTRIBUTING.md's pinned instructions: {offenders}"
    )


def test_the_doc_scan_ignores_agent_worktrees(tmp_path: Path) -> None:
    """`.claude/worktrees/` holds per-task agent worktrees — gitignored, one whole
    repository checkout each. Walking into them grades OTHER branches' documentation, at
    commits this checkout has no say over, so a worktree pinned before #2198 reports an
    unpinned installer forever and the suite cannot be made green from here (#2353)."""
    (tmp_path / ".claude/worktrees/issue-1/docs").mkdir(parents=True)
    (tmp_path / ".claude/worktrees/issue-1/CONTRIBUTING.md").write_text("stale", encoding="utf-8")
    (tmp_path / ".claude/worktrees/issue-1/docs/deep.md").write_text("stale", encoding="utf-8")

    assert _docs_under(tmp_path) == []


def test_the_doc_scan_ignores_worktrees_cut_inside_the_repository(tmp_path: Path) -> None:
    """`.worktrees/` holds the worktrees `work-branch.sh` and the owner's `wt` cut inside the repository (#4265), each
    another branch's whole checkout, so the scan skips it as it skips `.claude/worktrees/`."""
    (tmp_path / ".worktrees/issue-1/docs").mkdir(parents=True)
    (tmp_path / ".worktrees/issue-1/CONTRIBUTING.md").write_text("stale", encoding="utf-8")
    (tmp_path / ".worktrees/issue-1/docs/deep.md").write_text("stale", encoding="utf-8")

    assert _docs_under(tmp_path) == []


def test_the_doc_scan_still_reaches_the_checkouts_own_docs(tmp_path: Path) -> None:
    """The exclusion has to be the worktree directory and nothing more: a scan that skipped
    `.claude/` wholesale, or simply returned nothing, would pass every assertion above while
    guarding nothing at all."""
    (tmp_path / "docs/misc").mkdir(parents=True)
    (tmp_path / ".claude").mkdir()
    (tmp_path / "vendor").mkdir()
    (tmp_path / "docs/misc/notes.md").write_text("kept", encoding="utf-8")
    (tmp_path / ".claude/rules.md").write_text("kept", encoding="utf-8")
    (tmp_path / "README.md").write_text("kept", encoding="utf-8")
    (tmp_path / "vendor/upstream.md").write_text("skipped — not ours to grade", encoding="utf-8")

    found = sorted(str(path.relative_to(tmp_path)) for path in _docs_under(tmp_path))

    assert found == [".claude/rules.md", "README.md", "docs/misc/notes.md"]


def test_the_baked_playwright_matches_the_locked_one() -> None:
    """No job runs `playwright install`: the browser tier uses the Chromium baked into ci-vm at
    PLAYWRIGHT_BROWSERS_PATH. On a mismatch the locked playwright cannot find its browser build
    there and the tier fails, so the drift cannot pass silently."""
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    locked = [package["version"] for package in lock["package"] if package["name"] == "playwright"]
    baked = re.findall(r"^ARG\s+PLAYWRIGHT_VERSION=(\S+)\s*$", _DOCKERFILE.read_text(encoding="utf-8"), re.MULTILINE)

    assert len(locked) == 1, f"uv.lock must lock exactly one playwright, found {locked}"
    assert baked == locked, f"the Dockerfile bakes playwright {baked}, uv.lock locks {locked}"


def _playwright_installs(root: Path) -> list[str]:
    """`file:line` of every `playwright install` in root's workflows and composite actions."""
    workflows, actions = root / ".github/workflows", root / ".github/actions"
    paths = sorted([*workflows.glob("*.yml"), *workflows.glob("*.yaml"), *actions.glob("**/action.y*ml")])
    assert [path for path in paths if path.parent == workflows], "the scan read no workflow file"
    return [
        f"{path.relative_to(root)}:{line_no}"
        for path in paths
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if re.search(r"\bplaywright\s+install\b", line)
    ]


def test_no_workflow_downloads_a_playwright_browser() -> None:
    """The Chromium for the browser tier comes only from the ci-vm image. A workflow or composite
    action that runs `playwright install` fetches a browser on every run, or no-ops while the
    baked build matches, so the step hides a drift the pin test is there to catch."""
    offenders = _playwright_installs(ROOT)

    assert not offenders, (
        f"the browser comes only from the ci-vm image, but these run `playwright install`: {offenders}"
    )


def test_the_playwright_scan_reports_a_workflow_and_a_composite_action(tmp_path: Path) -> None:
    """Vacuity guard: both places a job can run the install are reported, a clean file is not."""
    (tmp_path / ".github/workflows").mkdir(parents=True)
    (tmp_path / ".github/actions/ui").mkdir(parents=True)
    (tmp_path / ".github/workflows/clean.yml").write_text("steps:\n  - run: uv sync\n", encoding="utf-8")
    (tmp_path / ".github/workflows/w.yml").write_text("steps:\n  - run: uv run playwright install chromium\n")
    (tmp_path / ".github/actions/ui/action.yml").write_text("runs:\n  steps:\n    - run: playwright  install\n")

    assert _playwright_installs(tmp_path) == [".github/actions/ui/action.yml:3", ".github/workflows/w.yml:2"]


def _image_pin(name: str) -> str:
    """The one value the ci image's Dockerfile gives ARG `name`."""
    values = _pin_index([("Dockerfile", _DOCKERFILE.read_text(encoding="utf-8"))]).get(name, {})
    assert len(values) == 1, f"the ci image's Dockerfile must pin {name} exactly once, found {values}"
    return next(iter(values))


def test_the_contributing_version_table_matches_the_image_pins() -> None:
    """A contributor installs the versions the table lists; a row that lags an ARG bump grades their
    local run against binaries CI no longer uses."""
    php = re.search(r"sury.*?\bfor v in ([\d. ]+); do", _DOCKERFILE.read_text(encoding="utf-8"), re.DOTALL)
    assert php, "the Dockerfile's sury RUN no longer loops `for v in ...; do`; retarget this check"
    expected = {
        "Python": [".".join(_image_pin(pin).split(".")[:2]) for pin in ("PYTHON_VERSION", "PYTHON_312_VERSION")],
        "PHP": php.group(1).split(),
        "ShellCheck": [_image_pin("SHELLCHECK_VERSION").lstrip("v")],
        "shellspec": [_image_pin("SHELLSPEC_VERSION")],
        "actionlint": [_image_pin("ACTIONLINT_VERSION")],
        "Node": [_image_pin("NODE_VERSION")],
        "Go": [_image_pin("GO_VERSION")],
    }
    rows = re.findall(r"^\| (Python|PHP|ShellCheck|shellspec|actionlint|Node|Go) \| ([^|]+?) \|", _contributing(), re.M)
    # Floor: every tool's row, exactly once; a reworded table would otherwise pass vacuously.
    assert sorted(tool for tool, _ in rows) == sorted(expected), f"CONTRIBUTING.md's version table rows: {rows}"
    documented = {tool: re.findall(r"\d+(?:\.\d+)+", cell) for tool, cell in rows}
    wrong = {tool: (documented[tool], expected[tool]) for tool in expected if documented[tool] != expected[tool]}
    assert wrong == {}, f"CONTRIBUTING.md's table disagrees with the ci image Dockerfile (documented, pinned): {wrong}"


def test_the_baked_charset_normalizer_matches_the_locked_one() -> None:
    """The image installs charset-normalizer into the system Python by hand; the lock owns the
    version everything else resolves, so a lock bump that leaves the ARG behind goes unflagged."""
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    locked = [package["version"] for package in lock["package"] if package["name"] == "charset-normalizer"]
    baked = re.findall(
        r"^ARG\s+CHARSET_NORMALIZER_VERSION=(\S+)\s*$", _DOCKERFILE.read_text(encoding="utf-8"), re.MULTILINE
    )

    assert len(locked) == 1, f"uv.lock must lock exactly one charset-normalizer, found {locked}"
    assert baked == locked, f"the Dockerfile bakes charset-normalizer {baked}, uv.lock locks {locked}"


def test_the_go_quality_canary_declares_the_baked_go() -> None:
    """The canary modules prove the Go gate can go red; their `go` directive must name the compiler
    the image bakes, or they exercise other rules than the real module does."""
    workflow = (_WORKFLOWS / "test.yml").read_text(encoding="utf-8")
    directives = re.findall(r"module canary\\n\\ngo (\d+\.\d+\.\d+)\\n", workflow)

    # Floor: one go.mod printf per canary module (gofmt, failing test); fewer means the printf moved.
    assert len(directives) >= 2, f"test.yml's go-quality canary go.mod printfs moved: found {directives}"
    assert set(directives) == {_image_pin("GO_VERSION")}, (
        f"test.yml's go-quality canary declares go {directives}, the ci image bakes {_image_pin('GO_VERSION')}"
    )


def test_the_go_toolchain_helper_installs_the_archive_the_image_bakes() -> None:
    """go_toolchain.py puts Go on a runner that has none; its archive must be the image's
    (GO_VERSION / GO_SHA256), or leased boxes and CI build the payload with different compilers."""
    archive, sha256 = go_toolchain.ARCHIVES[("Linux", "x86_64")]

    assert archive == f"go{_image_pin('GO_VERSION')}.linux-amd64.tar.gz", f"go_toolchain.py installs {archive}"
    assert sha256 == _image_pin("GO_SHA256"), (
        f"go_toolchain.py pins sha256 {sha256}, the Dockerfile {_image_pin('GO_SHA256')}"
    )


def test_the_contributing_go_row_names_the_pinned_govulncheck() -> None:
    """The Go row says which govulncheck the scan runs; a row that lags a GOVULNCHECK_VERSION bump sends a
    contributor's local scan to another scanner than CI's."""
    rows = re.findall(r"^\| Go \| [^|]+ \| ([^|]+) \|", _contributing(), re.M)
    assert len(rows) == 1, f"CONTRIBUTING.md's Go row moved: {rows}"
    named = re.findall(r"govulncheck (v\d+\.\d+\.\d+)", rows[0])
    assert named == [_image_pin("GOVULNCHECK_VERSION")], f"CONTRIBUTING.md's Go row names govulncheck {named}"


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


_GO_MOD = ROOT / "go/pfb_dns_gateway/go.mod"


def test_pfb_dns_requires_a_go_with_every_reachable_fix() -> None:
    """The `go` directive is the floor every builder must meet: CI, and a ports `make package` whose lang/goNNN
    builds pfb-dns with GOTOOLCHAIN=local. It is no older than the patch release holding every standard-library fix
    govulncheck finds reachable, and no newer than the image's Go, so an older Go refuses to build."""
    image = _image_pin("GO_VERSION")
    directives = re.findall(r"^go (\S+)$", _GO_MOD.read_text(encoding="utf-8"), re.MULTILINE)
    assert len(directives) == 1, f"go/pfb_dns_gateway/go.mod declares go {directives}; want one directive"
    floor = directives[0]
    assert _version(GO_FIXES_FLOOR) <= _version(floor) <= _version(image), (
        f"go.mod declares go {floor}; want at least {GO_FIXES_FLOOR} (every reachable fix) and at most {image}"
    )


_SCAN_WORKFLOW = _WORKFLOWS / "govulncheck.yml"
_VULNDB_CANARY = ROOT / "tests/fixtures/govulndb-canary"


def _workflow(path: Path) -> dict[str, Any]:
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict), f"{path.name} is not a workflow mapping"
    # YAML 1.1 reads the bare key `on` as True.
    return {("on" if key is True else key): value for key, value in loaded.items()}


def test_the_vulnerability_scan_runs_on_dispatch_and_on_pull_requests_that_touch_go() -> None:
    """Owner decision: the scan runs nightly, and on a pull request only when it touches go/ (or the scan itself): a
    newly published advisory would otherwise turn every open pull request red with nothing in it changed. GitHub fires
    a schedule only from the default branch's copy, so devel's nightly starts this workflow on release/4.0 with
    `gh workflow run` and waits for it; this copy has no schedule and no branch matrix, and every run scans the commit
    it was started on, with this line's own image, Go and folder. The scan runs in the ci image, so a pull request that
    changes the image (its Go judges the stdlib, and it pins govulncheck) runs it too."""
    on = _workflow(_SCAN_WORKFLOW)["on"]
    assert set(on) == {"workflow_dispatch", "pull_request"}, f"govulncheck.yml triggers: {sorted(on)}"
    assert set(on["pull_request"]) == {"paths"}, on["pull_request"]
    assert set(on["pull_request"]["paths"]) == {
        "go/**",
        "scripts/govulncheck-scan.sh",
        "tests/fixtures/govulndb-canary/**",
        ".github/workflows/govulncheck.yml",
        ".github/docker/Dockerfile",
        ".github/workflows/ci-image.yml",
    }
    (job,) = [job for name, job in _workflow(_SCAN_WORKFLOW)["jobs"].items() if name != "ci-image"]
    assert "strategy" not in job, f"the scan has no branch matrix: {job.get('strategy')}"
    (checkout,) = [step for step in job["steps"] if str(step.get("uses", "")).startswith("actions/checkout@")]
    assert checkout["with"]["ref"] == "${{ github.sha }}", f"a run must scan its own commit: {checkout['with']}"
    test_yml = (_WORKFLOWS / "test.yml").read_text(encoding="utf-8")
    assert "govulncheck" not in test_yml, "test.yml runs on every pull request; the scan must not"


def test_the_scan_runs_the_shipped_freebsd_builds_and_its_canary_must_fail_first() -> None:
    """The scan reads the FreeBSD builds the package ships (scripts/govulncheck-scan.sh), and its red canary runs
    first: a module whose vulnerable call exists only in its FreeBSD build must make the same script exit 3 against
    the committed offline database, so a scan of the host's build, a crash or a missing scanner cannot pass."""
    (job,) = [job for name, job in _workflow(_SCAN_WORKFLOW)["jobs"].items() if name != "ci-image"]
    runs = [step["env"]["SCAN"] for step in job["steps"] if "SCAN" in step.get("env", {})]
    assert len(runs) == 1, "the scan step moved; retarget this check"
    script = runs[0]
    canary = script.index("file://$root/tests/fixtures/govulndb-canary")
    real = script.index("cd go/pfb_dns_gateway && sh ../../scripts/govulncheck-scan.sh")
    loop = script.index("for arch in amd64 arm64")
    assert loop < canary < real, "each architecture's canary must run before the real scan"
    assert script.index('[ "$rc" -eq 3 ]') < real, "each architecture's canary must require exit 3"
    assert script.index('sh "$root/scripts/govulncheck-scan.sh"') < real, (
        "the canary must go through the script of the real scan"
    )
    assert "//go:build freebsd && %s" in script and "//go:build !(freebsd && %s)" in script, (
        "the canary's call must exist in one FreeBSD build only"
    )


def _scan_step_script() -> str:
    (job,) = [job for name, job in _workflow(_SCAN_WORKFLOW)["jobs"].items() if name != "ci-image"]
    (script,) = [step["env"]["SCAN"] for step in job["steps"] if "SCAN" in step.get("env", {})]
    return script


def _run_scan_canary(
    tmp_path: Path, *, amd64: int, arm64: int, reads: str = "$GOARCH"
) -> subprocess.CompletedProcess[str]:
    """Run the workflow scan with a govulncheck that reports one status per architecture, for a module
    whose call is in the build of the architecture it ``reads``.

    The real module's scan, after the canary, exits 0. A canary that accepts a combined status
    still passes when one architecture was the host build (exit 0) or crashed (exit 1).
    """
    fake = tmp_path / "govulncheck"
    fake.write_text(
        "#!/bin/sh\n"
        'case "$PWD" in\n'
        "  */pfb_dns_gateway) exit 0 ;;\n"
        "esac\n"
        f'arch="{reads}"\n'
        'grep -q "^//go:build freebsd && $arch$" run_freebsd.go || exit 0\n'
        'case "$arch" in\n'
        f"  amd64) exit {amd64} ;;\n"
        f"  arm64) exit {arm64} ;;\n"
        "esac\n"
        "exit 0\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    env = os.environ | {"PATH": f"{tmp_path}{os.pathsep}{os.environ.get('PATH', '')}", "TMPDIR": str(tmp_path)}
    return subprocess.run(
        ["bash", "-ec", _scan_step_script()],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_the_canary_rejects_an_architecture_scanned_as_the_host_build(tmp_path: Path) -> None:
    """Exit 0 is a scan of the host build: the FreeBSD-only call is not in it. The other architecture's
    exit 3 must not carry that canary."""
    result = _run_scan_canary(tmp_path, amd64=0, arm64=3)
    assert result.returncode != 0, result.stdout + result.stderr


def test_the_canary_rejects_an_architecture_whose_scan_crashes(tmp_path: Path) -> None:
    """A crash on one architecture is not covered by the other architecture exiting 3."""
    result = _run_scan_canary(tmp_path, amd64=3, arm64=1)
    assert result.returncode != 0, result.stdout + result.stderr


def test_the_canary_rejects_a_scan_that_reads_one_architecture_twice(tmp_path: Path) -> None:
    """A scan that ignores GOARCH finds the call of amd64 twice and that of arm64 never."""
    result = _run_scan_canary(tmp_path, amd64=3, arm64=3, reads="amd64")
    assert "red canary failed for arm64" in result.stdout, result.stdout + result.stderr
    assert result.returncode != 0


def test_the_canary_passes_when_each_architecture_exits_3(tmp_path: Path) -> None:
    """Both shipped architectures report the entry of the fixture database, and the real scan is clean."""
    result = _run_scan_canary(tmp_path, amd64=3, arm64=3)
    assert result.returncode == 0, result.stdout + result.stderr


def test_a_failed_scan_fails_the_run_that_started_it_and_this_alert_does_not_watch_it() -> None:
    """Owner decision: devel's nightly starts this workflow on release/4.0 with `gh workflow run` and waits for that run
    with `gh run watch --exit-status`, so a scan that finds a reachable vulnerability turns devel's scheduled run red,
    and the alert files it there. This line's nightly alert does not watch the scan: GitHub starts no `workflow_run`
    workflow for a run started with `github.token`, and it reads only the default branch's copy of the alert. So the
    scan's own conclusion is the report, and nothing in it may turn a finding into a green run."""
    workflow = _workflow(_SCAN_WORKFLOW)
    watched = _workflow(_WORKFLOWS / "nightly-failure-alert.yml")["on"]["workflow_run"]["workflows"]
    assert workflow["name"] not in watched, f"nightly-failure-alert.yml watches {workflow['name']!r}: {watched}"
    for job_name, job in workflow["jobs"].items():
        assert "continue-on-error" not in job, f"job {job_name} lets a failed scan pass"
        for step in job.get("steps", []):
            assert "continue-on-error" not in step, f"step {step.get('name')!r} of {job_name} lets a failed scan pass"


def test_the_vulndb_canary_fixture_marks_only_strings_repeat() -> None:
    """Vacuity guard for the canary's database: its index lists the one entry, and that entry marks
    strings.Repeat in every Go release, so the canary module's call is always reachable and always reported."""
    modules = json.loads((_VULNDB_CANARY / "index/modules.json").read_text(encoding="utf-8"))
    assert [(m["path"], [v["id"] for v in m["vulns"]]) for m in modules] == [("stdlib", ["GO-0000-0001"])]
    entry = json.loads((_VULNDB_CANARY / "ID/GO-0000-0001.json").read_text(encoding="utf-8"))
    (affected,) = entry["affected"]
    assert affected["package"] == {"name": "stdlib", "ecosystem": "Go"}
    assert affected["ranges"] == [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "99.0.0"}]}]
    assert affected["ecosystem_specific"]["imports"] == [{"path": "strings", "symbols": ["Repeat"]}]
