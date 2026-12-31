import json
import os
import re
import subprocess
import tomllib
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts import go_toolchain

ROOT = Path(__file__).resolve().parents[1]

SHELLCHECK_PIN = "v0.11.0"
SHELLSPEC_PIN = "0.28.1"
KCOV_PIN = "a39874f938ce13f7a65f253120d1ec946b349ffe"  # the commit tag v43 pointed at
GO_PIN = "1.27.5"  # the compiler that cross-builds the pfB-DNS payload (issue #3513)
# The oldest Go whose standard library holds every fix govulncheck finds reachable from Core and pfb-dns.
# Chosen by hand: no test scans with this Go. Re-check it with `GOTOOLCHAIN=local sh ../scripts/govulncheck-scan.sh`
# in go/ under the floor's own toolchain whenever the database gains a standard-library entry (go1.27.4 still reached
# GO-2026-7037, -7038, -7049, -7051 and -7052, all fixed in go1.27.5).
GO_FIXES_FLOOR = "1.27.5"
GOVULNCHECK_PIN = "v1.11.0"  # the scanner the Go vulnerability scan runs
UV_PIN = "0.13.9"  # the uv that syncs the locked dependency-package toolchain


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


def test_the_go_quality_canary_declares_the_baked_go() -> None:
    """The canary modules prove the Go gate can go red; their `go` directive must name the compiler
    the image bakes, or they exercise other rules than the real module does."""
    workflow = (_WORKFLOWS / "test.yml").read_text(encoding="utf-8")
    directives = re.findall(r"module canary\\n\\ngo (\d+\.\d+\.\d+)\\n", workflow)

    # Floor: one go.mod printf per canary module (gofmt, staticcheck, failing test); fewer means the printf moved.
    assert len(directives) >= 3, f"test.yml's go-quality canary go.mod printfs moved: found {directives}"
    assert set(directives) == {_image_pin("GO_VERSION")}, (
        f"test.yml's go-quality canary declares go {directives}, the ci image bakes {_image_pin('GO_VERSION')}"
    )
    scan = (_WORKFLOWS / "govulncheck.yml").read_text(encoding="utf-8")
    scan_directives = re.findall(r"module canary\\n\\ngo (\d+\.\d+\.\d+)\\n", scan)
    assert scan_directives == [_image_pin("GO_VERSION")], (
        f"govulncheck.yml's scan canary declares go {scan_directives}, the ci image bakes {_image_pin('GO_VERSION')}"
    )


def test_the_contributing_go_row_names_the_pinned_govulncheck() -> None:
    """The Go row says which govulncheck the scan runs; a row that lags a GOVULNCHECK_VERSION bump sends a
    contributor's local scan to another scanner than CI's."""
    rows = re.findall(r"^\| Go \| [^|]+ \| ([^|]+) \|", _contributing(), re.M)
    assert len(rows) == 1, f"CONTRIBUTING.md's Go row moved: {rows}"
    named = re.findall(r"govulncheck (v\d+\.\d+\.\d+)", rows[0])
    assert named == [_image_pin("GOVULNCHECK_VERSION")], f"CONTRIBUTING.md's Go row names govulncheck {named}"


def test_the_ci_image_has_the_staticcheck_that_the_gate_pins() -> None:
    """scripts/staticcheck.sh runs the installed staticcheck only when it is its own version: with another one in the
    image, every CI run would fetch the tool."""
    script = (_WORKFLOWS.parents[1] / "scripts" / "staticcheck.sh").read_text(encoding="utf-8")
    assert re.findall(r"^version=(\S+)$", script, re.M) == [_image_pin("STATICCHECK_VERSION")]


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def test_core_and_pfb_dns_require_a_go_with_every_reachable_fix() -> None:
    """The `go` directive is the floor every builder must meet: CI, and a ports `make package` whose lang/goNNN
    builds Core and pfb-dns with GOTOOLCHAIN=local. It names the image's minor, because x/net picks its IDNA tables
    by compiler (go1.27 selects Unicode 17, issue #3982), and a patch release no older than the one holding every
    standard-library fix the Go gate's govulncheck finds reachable, so an older Go refuses to build them."""
    image = _image_pin("GO_VERSION")
    go_mod = (ROOT / "go" / "go.mod").read_text(encoding="utf-8")  # the one module of all three binaries (#4303)
    directives = re.findall(r"^go (\S+)$", go_mod, re.MULTILINE)
    assert len(directives) == 1, f"go/go.mod declares go {directives}; want one directive"
    floor = directives[0]
    assert _version(floor)[:2] == _version(image)[:2], f"go/go.mod declares go {floor}, the ci image bakes {image}"
    assert _version(GO_FIXES_FLOOR) <= _version(floor) <= _version(image), (
        f"go/go.mod declares go {floor}; want at least {GO_FIXES_FLOOR} (every reachable fix) and at most {image}"
    )


def test_the_go_toolchain_helper_installs_the_archive_the_image_bakes() -> None:
    """go_toolchain.py puts Go on a runner that has none; its archive must be the image's
    (GO_VERSION / GO_SHA256), or leased boxes and CI build the payload with different compilers."""
    archive, sha256 = go_toolchain.ARCHIVES[("Linux", "x86_64")]

    assert archive == f"go{_image_pin('GO_VERSION')}.linux-amd64.tar.gz", f"go_toolchain.py installs {archive}"
    assert sha256 == _image_pin("GO_SHA256"), (
        f"go_toolchain.py pins sha256 {sha256}, the Dockerfile {_image_pin('GO_SHA256')}"
    )


_SCAN_WORKFLOW = _WORKFLOWS / "govulncheck.yml"
_VULNDB_CANARY = ROOT / "tests/fixtures/govulndb-canary"


def _workflow(path: Path) -> dict[str, Any]:
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict), f"{path.name} is not a workflow mapping"
    # YAML 1.1 reads the bare key `on` as True.
    return {("on" if key is True else key): value for key, value in loaded.items()}


def test_the_vulnerability_scan_runs_nightly_and_on_pull_requests_that_touch_go() -> None:
    """Owner decision: the scan runs nightly, and on a pull request only when it touches go/ (or the scan itself): a
    newly published advisory would otherwise turn every open pull request red with nothing in it changed. The scan runs
    in the ci image, so a pull request that changes the image (its Go judges the stdlib, and it pins govulncheck) runs
    it too. Every run scans the commit it was started on; there is no branch matrix, because release/4.0's module sits
    in another folder and must be judged by its own image and Go."""
    on = _workflow(_SCAN_WORKFLOW)["on"]
    assert set(on) == {"schedule", "workflow_dispatch", "pull_request"}, f"govulncheck.yml triggers: {sorted(on)}"
    assert len(on["schedule"]) == 1, on["schedule"]
    assert set(on["pull_request"]) == {"paths"}, on["pull_request"]
    assert set(on["pull_request"]["paths"]) == {
        "go/**",
        "scripts/govulncheck-scan.sh",
        "tests/fixtures/govulndb-canary/**",
        ".github/workflows/govulncheck.yml",
        ".github/docker/Dockerfile",
        ".github/workflows/ci-image.yml",
    }
    job = _workflow(_SCAN_WORKFLOW)["jobs"]["scan"]
    assert "strategy" not in job, f"the scan has no branch matrix: {job.get('strategy')}"
    (checkout,) = [step for step in job["steps"] if str(step.get("uses", "")).startswith("actions/checkout@")]
    assert checkout["with"]["ref"] == "${{ github.sha }}", f"a run must scan its own commit: {checkout['with']}"
    test_yml = (_WORKFLOWS / "test.yml").read_text(encoding="utf-8")
    assert "govulncheck" not in test_yml, "test.yml runs on every pull request; the scan must not"


def _release_4_0_job() -> dict[str, Any]:
    jobs = _workflow(_SCAN_WORKFLOW)["jobs"]
    starters = [
        job
        for job in jobs.values()
        if any("gh workflow run" in str(step.get("run", "")) for step in job.get("steps", []))
    ]
    assert len(starters) == 1, f"one job starts release/4.0's scan, found {len(starters)}"
    return starters[0]


def test_the_nightly_scan_then_starts_release_4_0s_own_scan_and_waits_for_it() -> None:
    """Owner decision: GitHub fires a schedule only from devel's copy, so devel's nightly scans devel, then starts
    release/4.0's copy of this workflow with `gh workflow run`, which scans with release/4.0's own image, Go and
    folder. It does so only on the schedule, after devel's scan, and also when devel's scan failed: a finding on
    devel must not hide one on release/4.0. It then waits for that run with `gh run watch --exit-status` and fails
    with it, because GitHub starts no `workflow_run` workflow (the nightly alert) for a run started with
    `github.token`; its time limit covers release/4.0's image build and scan."""
    job = _release_4_0_job()
    (run,) = [step["run"] for step in job["steps"] if "gh workflow run" in str(step.get("run", ""))]
    assert re.search(r"gh workflow run govulncheck\.yml (--repo \S+ )?--ref release/4\.0\b", run), run
    assert re.search(r"gh run watch \S+ .*--exit-status", run), f"the job must wait for the run it started: {run}"
    needs = job["needs"] if isinstance(job["needs"], list) else [job["needs"]]
    assert "scan" in needs, f"release/4.0's scan starts after devel's: {needs}"
    condition = job["if"]
    for event in ("schedule", "workflow_dispatch", "pull_request"):
        for cancelled in ("true", "false"):
            runs = _evaluate(condition, {"github.event_name": event, "cancelled()": cancelled})
            assert runs == (event == "schedule" and cancelled == "false"), (event, cancelled, condition)
    # actions: write starts the run; checks: read lets `gh run watch` read the run's annotations.
    assert job["permissions"] == {"actions": "write", "checks": "read"}, job["permissions"]
    image_build = _workflow(_WORKFLOWS / "ci-image.yml")["jobs"]["build"]["timeout-minutes"]
    scan = _workflow(_SCAN_WORKFLOW)["jobs"]["scan"]["timeout-minutes"]
    assert job["timeout-minutes"] >= image_build + scan, (
        f"the wait ({job['timeout-minutes']} min) is shorter than an image build ({image_build}) plus a scan ({scan})"
    )


def _wait_for_release_4_0_scan(
    tmp_path: Path,
    before: list[dict[str, Any]],
    after: list[dict[str, Any]],
    watch_status: int,
    dispatch_out: str = "",
    not_found_count: int = 0,
) -> tuple[int, list[str]]:
    """Run the release-4-0 job's step as the runner would (bash -eo pipefail), with a `gh` double that logs its calls.
    `gh run list` lists BEFORE until `gh workflow run` was called, AFTER from then on, keeping only the runs whose
    actor is the one `--user` names; `gh workflow run` prints DISPATCH_OUT; the first NOT_FOUND_COUNT `run view` or
    `run watch` lookups fail with HTTP 404 (GitHub's propagation lag right after workflow_dispatch); once visible,
    `run view` exits 0 and `run watch` exits WATCH_STATUS; `sleep` does nothing. Every run's createdAt is long past,
    so a step that compares times with its own clock finds nothing."""
    (step,) = [step for step in _release_4_0_job()["steps"] if "gh workflow run" in str(step.get("run", ""))]
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "gh.log"
    for name, runs in (("before", before), ("after", after)):
        dated = [{**run, "createdAt": "2000-01-01T00:00:00Z"} for run in runs]
        (tmp_path / f"{name}.json").write_text(json.dumps(dated), encoding="utf-8")
    (tmp_path / "dispatch_out").write_text(dispatch_out, encoding="utf-8")
    (tmp_path / "not_found").write_text(str(not_found_count), encoding="utf-8")
    (bin_dir / "gh").write_text(
        f"""#!/bin/sh
printf '%s\\n' "$*" >> "{log}"
user=""
prev=""
for arg; do [ "$prev" = --user ] && user=$arg; prev=$arg; done
case "$1 $2" in
  "workflow run") true > "{tmp_path}/dispatched"; cat "{tmp_path}/dispatch_out" ;;
  "run list")
    if [ -e "{tmp_path}/dispatched" ]; then runs="{tmp_path}/after.json"; else runs="{tmp_path}/before.json"; fi
    jq --arg user "$user" '[.[] | select($user == "" or .actor == $user) | del(.actor)]' "$runs" ;;
  "run view"|"run watch")
    left=$(cat "{tmp_path}/not_found")
    if [ "$left" -gt 0 ]; then
      printf '%s' "$((left - 1))" > "{tmp_path}/not_found"
      echo "failed to get run: HTTP 404: Not Found" >&2
      exit 1
    fi
    if [ "$2" = "view" ]; then
      printf '{{"status":"queued"}}\\n'
      exit 0
    fi
    exit {watch_status} ;;
esac
""",
        encoding="utf-8",
    )
    (bin_dir / "sleep").write_text("#!/bin/sh\n", encoding="utf-8")
    for tool in ("gh", "sleep"):
        (bin_dir / tool).chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "GH_TOKEN": "t", "REPO": "o/r"}
    proc = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    return proc.returncode, calls


_BOT = "github-actions[bot]"
# Before the dispatch: an earlier nightly's run and a run a person started.
_RUNS_BEFORE = [{"databaseId": 11, "actor": _BOT}, {"databaseId": 15, "actor": "someone"}]
# After it: a person's run started in the gap, the run the step started (22), and a later one (33).
_RUNS_AFTER = [*_RUNS_BEFORE, {"databaseId": 33, "actor": _BOT}, {"databaseId": 18, "actor": "someone"}]
_RUNS_AFTER.append({"databaseId": 22, "actor": _BOT})


def _watched(calls: list[str]) -> list[str]:
    return [call for call in calls if call.startswith("run watch ")]


@pytest.mark.parametrize(("watch_status", "fails"), [(1, True), (0, False)])
def test_the_nightly_fails_with_the_release_4_0_scan_it_started(tmp_path: Path, watch_status: int, fails: bool) -> None:
    """The step watches the first run the nightly's own token dispatched after the newest one it saw before the
    dispatch: not a person's run started in the gap, not a later one, and with no clock comparison (a runner clock
    ahead of GitHub's would otherwise miss the run)."""
    status, calls = _wait_for_release_4_0_scan(tmp_path, _RUNS_BEFORE, _RUNS_AFTER, watch_status)

    assert (status != 0) == fails, (status, calls)
    (dispatch,) = [index for index, call in enumerate(calls) if call.startswith("workflow run ")]
    assert calls[dispatch] == "workflow run govulncheck.yml --repo o/r --ref release/4.0", calls
    assert any(call.startswith("run list ") for call in calls[:dispatch]), f"no lookup before the dispatch: {calls}"
    (watch,) = _watched(calls)
    assert watch.split()[2] == "22", f"the step must watch the run it started, not {watch}"
    assert "--exit-status" in watch.split(), watch
    for listed in {call for call in calls if call.startswith("run list ")}:
        for want in (
            "--workflow govulncheck.yml",
            "--branch release/4.0",
            "--event workflow_dispatch",
            f"--user {_BOT}",
        ):
            assert want in listed, f"{want} missing from {listed}"


def test_the_nightly_watches_the_run_gh_workflow_run_names(tmp_path: Path) -> None:
    status, calls = _wait_for_release_4_0_scan(
        tmp_path, _RUNS_BEFORE, _RUNS_AFTER, 0, dispatch_out="https://github.com/o/r/actions/runs/44\n"
    )

    assert status == 0, calls
    (watch,) = _watched(calls)
    assert watch.split()[2] == "44", watch


@pytest.mark.parametrize(("watch_status", "fails"), [(0, False), (1, True)])
def test_the_nightly_waits_for_a_dispatched_run_to_become_readable_before_watching(
    tmp_path: Path, watch_status: int, fails: bool
) -> None:
    """`gh workflow run` can print the run URL before GitHub's read endpoint indexes it, so an immediate
    `gh run watch` fails with HTTP 404 (issues #5127, #6720). Wait until the run is readable, then watch it
    and still fail when the watched scan itself fails."""
    status, calls = _wait_for_release_4_0_scan(
        tmp_path,
        _RUNS_BEFORE,
        _RUNS_AFTER,
        watch_status,
        dispatch_out="https://github.com/o/r/actions/runs/44\n",
        not_found_count=2,
    )

    assert (status != 0) == fails, (status, calls)
    views = [call for call in calls if call.startswith("run view ")]
    assert len(views) == 3, calls
    for view in views:
        assert view.split()[2] == "44", view
        assert "--repo o/r" in view, view
    (watch,) = _watched(calls)
    assert watch.split()[2] == "44", watch
    assert calls.index(watch) > calls.index(views[-1]), calls


def test_the_nightly_fails_bounded_when_a_dispatched_run_never_becomes_readable(tmp_path: Path) -> None:
    """If the dispatched run stays unreadable past the retry budget, fail closed after a bounded wait."""
    status, calls = _wait_for_release_4_0_scan(
        tmp_path,
        _RUNS_BEFORE,
        _RUNS_AFTER,
        0,
        dispatch_out="https://github.com/o/r/actions/runs/44\n",
        not_found_count=100,
    )

    assert status != 0, calls
    read_checks = [call for call in calls if call.startswith(("run view ", "run watch "))]
    assert 2 < len(read_checks) <= 35, f"readiness wait must retry a bounded number of times: {len(read_checks)}"
    for check in read_checks:
        assert check.split()[2] == "44", check
        assert "--repo o/r" in check, check


def test_the_nightly_fails_when_the_release_4_0_run_never_appears(tmp_path: Path) -> None:
    status, calls = _wait_for_release_4_0_scan(
        tmp_path, _RUNS_BEFORE, [*_RUNS_BEFORE, {"databaseId": 18, "actor": "x"}], 0
    )

    assert status != 0, calls
    assert not _watched(calls), calls
    lookups = [call for call in calls if call.startswith("run list ")]
    assert 2 < len(lookups) <= 61, f"the lookup must retry a bounded number of times: {len(lookups)}"


def test_the_scan_runs_the_shipped_freebsd_builds_and_its_canary_must_fail_first() -> None:
    """The scan reads the FreeBSD builds the package ships (scripts/govulncheck-scan.sh), and its red canary runs
    first: a module whose vulnerable call exists only in its FreeBSD build must make the same script exit 3 against
    the committed offline database, so a scan of the host's build, a crash or a missing scanner cannot pass."""
    job = _workflow(_SCAN_WORKFLOW)["jobs"]["scan"]
    runs = [step["env"]["SCAN"] for step in job["steps"] if "SCAN" in step.get("env", {})]
    assert len(runs) == 1, "the scan step moved; retarget this check"
    script = runs[0]
    canary = script.index('VULNDB="file://$PWD/tests/fixtures/govulndb-canary"')
    real = script.index("cd go && sh ../scripts/govulncheck-scan.sh")
    assert canary < real, "the canary must run before the real scan"
    assert re.search(r'\[ "\$canary_status" -eq 3 \]', script), "the scan canary must require exit 3"


# A govulncheck double: exit 3 when a file of the module in the current directory that calls strings.Repeat is in
# the build GOOS/GOARCH select (its `//go:build` line, `a && b` only), else 0; the arch in CRASH_ARCH crashes (exit 1).
_GOVULNCHECK_DOUBLE = """#!/bin/sh
[ "$GOARCH" = "${CRASH_ARCH:-}" ] && { echo "govulncheck: internal error" >&2; exit 1; }
for f in *.go; do
  grep -q 'strings.Repeat' "$f" || continue
  built=1
  for tag in $(sed -n 's|^//go:build ||p' "$f" | sed 's/&&/ /g'); do
    [ "$tag" = "$GOOS" ] || [ "$tag" = "$GOARCH" ] || built=0
  done
  [ "$built" = 1 ] && { echo "Your code is affected by 1 vulnerability"; exit 3; }
done
echo "No vulnerabilities found."
"""
_SCAN_BUILD = 'CGO_ENABLED=0 GOOS=freebsd GOARCH="${arch}"'


def _run_scan_canary(tmp_path: Path, scan_script: str, crash_arch: str = "") -> subprocess.CompletedProcess[str]:
    job = _workflow(_SCAN_WORKFLOW)["jobs"]["scan"]
    (script,) = [step["env"]["SCAN"] for step in job["steps"] if "SCAN" in step.get("env", {})]
    canary = script[: script.index("cd go && sh ../scripts/govulncheck-scan.sh")]
    root = tmp_path / "repo"
    (root / "scripts").mkdir(parents=True)
    (root / "scripts/govulncheck-scan.sh").write_text(scan_script, encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "govulncheck").write_text(_GOVULNCHECK_DOUBLE, encoding="utf-8")
    (bin_dir / "govulncheck").chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "CRASH_ARCH": crash_arch}
    return subprocess.run(
        ["bash", "-ec", canary], cwd=root, env=env, capture_output=True, text=True, timeout=60, check=False
    )


def test_the_scan_canary_passes_a_scan_of_both_freebsd_builds(tmp_path: Path) -> None:
    scan = (ROOT / "scripts/govulncheck-scan.sh").read_text(encoding="utf-8")
    assert _SCAN_BUILD in scan, "the scan's build selection moved; retarget this check"

    proc = _run_scan_canary(tmp_path, scan)

    assert proc.returncode == 0, proc.stdout + proc.stderr


@pytest.mark.parametrize(
    ("broken", "build", "crash_arch"),
    [
        (
            "arm64 scanned as the host's build",
            'CGO_ENABLED=0 GOOS=$([ "$arch" = arm64 ] && echo linux || echo freebsd) GOARCH="${arch}"',
            "",
        ),
        (
            "amd64 scanned as the host's build",
            'CGO_ENABLED=0 GOOS=$([ "$arch" = amd64 ] && echo linux || echo freebsd) GOARCH="${arch}"',
            "",
        ),
        ("the arm64 scan crashes", _SCAN_BUILD, "arm64"),
        ("the amd64 scan crashes", _SCAN_BUILD, "amd64"),
    ],
    ids=["arm64-as-host", "amd64-as-host", "arm64-crash", "amd64-crash"],
)
def test_the_scan_canary_fails_when_either_freebsd_build_is_not_scanned(
    tmp_path: Path, broken: str, build: str, crash_arch: str
) -> None:
    """The canary must prove each architecture's scan, not only the first nonzero status of the two: with one
    vulnerable call for both builds, a scan that reads one of them as the host's build, or crashes on one, still
    exits 3 through the other."""
    scan = (ROOT / "scripts/govulncheck-scan.sh").read_text(encoding="utf-8")
    assert _SCAN_BUILD in scan, "the scan's build selection moved; retarget this check"

    proc = _run_scan_canary(tmp_path, scan.replace(_SCAN_BUILD, build), crash_arch)

    assert proc.returncode != 0, f"{broken}: the canary passed\n{proc.stdout}{proc.stderr}"
    assert "red canary failed" in proc.stdout, proc.stdout + proc.stderr


# A GitHub Actions `if:` expression of the shapes the alert uses: context paths, '...' literals, ==, &&, || and
# parentheses. Anything else fails the parse, so a rewrite into another shape retargets this check loudly.
_EXPR_TOKEN = re.compile(
    r"\s*(?:(?P<op>==|&&|\|\||\(|\))|(?P<call>!?cancelled\(\))|'(?P<lit>[^']*)'|(?P<path>[a-z_][a-z0-9_.]*))"
)


def _evaluate(expression: str, context: dict[str, str]) -> bool:
    tokens: list[tuple[str, str]] = []
    rest = expression.strip()
    if rest.startswith("${{") and rest.endswith("}}"):
        rest = rest[3:-2].strip()
    while rest:
        match = _EXPR_TOKEN.match(rest)
        assert match and match.end() > 0, f"unexpected expression text: {rest!r}"
        if match.group("op"):
            tokens.append(("op", match.group("op")))
        elif match.group("call"):
            cancelled = context.get("cancelled()", "") == "true"
            tokens.append(("bool", str(cancelled != match.group("call").startswith("!"))))
        elif match.group("lit") is not None:
            tokens.append(("value", match.group("lit")))
        else:
            tokens.append(("value", context.get(match.group("path"), "")))
        rest = rest[match.end() :].lstrip()
    position = 0

    def take(kind: str, text: str | None = None) -> str:
        nonlocal position
        assert position < len(tokens), f"expression ends early: {expression!r}"
        got_kind, got = tokens[position]
        assert got_kind == kind and text in (None, got), f"expected {text or kind} at {got!r} in {expression!r}"
        position += 1
        return got

    def peek(text: str) -> bool:
        return position < len(tokens) and tokens[position] == ("op", text)

    def term() -> bool:
        if position < len(tokens) and tokens[position][0] == "bool":
            return take("bool") == "True"
        if peek("("):
            take("op", "(")
            value = either()
            take("op", ")")
            return value
        left = take("value")
        take("op", "==")
        return left == take("value")

    def both() -> bool:
        value = term()
        while peek("&&"):
            take("op", "&&")
            value = term() and value
        return value

    def either() -> bool:
        value = both()
        while peek("||"):
            take("op", "||")
            value = both() or value
        return value

    result = either()
    assert position == len(tokens), f"trailing tokens in {expression!r}"
    return result


def _alert_jobs_started(event: str, conclusion: str, workflow: str) -> set[str]:
    """The nightly-failure-alert jobs a completed run of WORKFLOW (started by EVENT) starts."""
    context = {
        "github.event_name": "workflow_run",
        "github.event.workflow_run.event": event,
        "github.event.workflow_run.conclusion": conclusion,
        "github.event.workflow_run.name": workflow,
    }
    jobs = _workflow(_WORKFLOWS / "nightly-failure-alert.yml")["jobs"]
    return {name for name, job in jobs.items() if _evaluate(job["if"], context)}


def test_only_a_scheduled_scan_files_the_nightly_alert_and_nothing_turns_a_finding_green() -> None:
    """A scan that finds a reachable vulnerability fails where nobody is watching a pull request: the shared nightly
    alert watches the scheduled scan like every other scheduled workflow. Owner decision: a failed release/4.0 scan
    reaches the alert through devel's scheduled run, which waits for it and fails with it; the alert accepts no
    dispatched run, because a run started with `github.token` never reaches it. So nothing in the scan workflow may
    turn a finding into a green run."""
    workflow = _workflow(_SCAN_WORKFLOW)
    name = workflow["name"]
    watched = _workflow(_WORKFLOWS / "nightly-failure-alert.yml")["on"]["workflow_run"]["workflows"]
    assert name in watched, f"nightly-failure-alert.yml does not watch {name!r}: {watched}"
    assert _alert_jobs_started("schedule", "failure", name) == {"alert"}
    assert _alert_jobs_started("schedule", "success", name) == {"recovery"}
    for event in ("workflow_dispatch", "pull_request"):
        for conclusion in ("failure", "success"):
            assert _alert_jobs_started(event, conclusion, name) == set(), (event, conclusion)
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
