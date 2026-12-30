"""Only a refusal by Netgate's own repositories lets the repo smoke tests go on without them (issue #4491)."""

import subprocess
from types import SimpleNamespace

import pytest

from tests.smoke.test_repo_install import NETGATE_OFF_CONF, netgate_repos_refused, pkg_update

_REFUSED = """Unable to update repository pfSense-core
Unable to update repository pfSense
Error updating repositories!
pkg: https://update00.atx.netgate.com/pfSense_core/latest/meta.txz: Bad Request
"""


@pytest.mark.parametrize(
    ("output", "refused"),
    [
        pytest.param(_REFUSED, True, id="netgate-refuses"),
        pytest.param(_REFUSED + "Unable to update repository pfblockerng\n", False, id="ours-fails-too"),
        pytest.param(_REFUSED.replace("Bad Request", "Operation timed out"), False, id="netgate-times-out"),
        pytest.param(
            _REFUSED + "pkg: https://update01.atx.netgate.com/pfSense/latest/meta.txz: Operation timed out\n",
            False,
            id="netgate-refuses-and-times-out",
        ),
        pytest.param("pkg: database is locked\n", False, id="no-repository-named"),
        pytest.param(_REFUSED.splitlines()[-1], False, id="refused-but-no-repository-named"),
    ],
)
def test_only_a_refusal_by_netgates_repositories_counts(output: str, refused: bool) -> None:
    assert netgate_repos_refused(output) is refused


class _RefusedVM:
    """A guest Netgate refuses, with none of our repositories: once Netgate's are off, none is left."""

    def __init__(self) -> None:
        self.off = False

    def ssh(self, *remote: str, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
        if remote[0] == "test":
            return subprocess.CompletedProcess(remote, 0 if self.off else 1, "", "")
        if NETGATE_OFF_CONF in remote[0]:
            self.off = True
            return subprocess.CompletedProcess(remote, 0, "", "")
        return subprocess.CompletedProcess(remote, 1, "No repositories are enabled.\n" if self.off else _REFUSED, "")


def _run_as(monkeypatch: pytest.MonkeyPatch, variant: str) -> None:
    monkeypatch.setattr("tests.smoke.test_repo_install.own_variant", lambda: SimpleNamespace(variant=variant))


def test_a_refused_guest_goes_on_without_netgates_repositories(monkeypatch: pytest.MonkeyPatch) -> None:
    _run_as(monkeypatch, "pfSense")
    vm = _RefusedVM()
    pkg_update(vm)  # type: ignore[arg-type]
    assert vm.off


def test_a_refused_plus_guest_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    _run_as(monkeypatch, "Plus")
    vm = _RefusedVM()
    with pytest.raises(RuntimeError, match="Bad Request"):
        pkg_update(vm)  # type: ignore[arg-type]
    assert not vm.off


def test_no_repository_at_all_is_an_error_when_netgates_were_not_switched_off() -> None:
    vm = _RefusedVM()
    vm.off = True
    answers = vm.ssh
    vm.ssh = lambda *remote, timeout=60.0: (  # type: ignore[method-assign]
        subprocess.CompletedProcess(remote, 1, "", "") if remote[0] == "test" else answers(*remote, timeout=timeout)
    )
    with pytest.raises(RuntimeError, match="No repositories are enabled"):
        pkg_update(vm)  # type: ignore[arg-type]
