"""Only a refusal by Netgate's own repositories lets the repo smoke tests go on without them (issue #4491)."""

import pytest

from tests.smoke.test_repo_install import netgate_repos_refused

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
    ],
)
def test_only_a_refusal_by_netgates_repositories_counts(output: str, refused: bool) -> None:
    assert netgate_repos_refused(output) is refused
