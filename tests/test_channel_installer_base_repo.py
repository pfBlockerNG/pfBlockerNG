"""Which repository the fresh-box installer may take a missing dependency from.

#6285: the lookup asked only for a repository named pfSense.
A box whose pkg configuration has no repository by that name rejected every
candidate. When pfSense is configured it stays the only candidate, so a
dependency that only another repository offers still does not qualify.
"""

from __future__ import annotations

from tests.smoke.test_repo_install import base_repo_candidates

_CE = """\
Version                 : 1.21.3
PKG_DBDIR = "/var/db/pkg";
Repositories:
  pfSense: {
    url             : "pkg+https://pkg.pfsense.org/pfSense_v2_8_0_amd64-core",
    enabled         : yes,
    priority        : 0,
  }
  pfSense-core: {
    url             : "pkg+https://pkg.pfsense.org/pfSense_v2_8_0_amd64-core",
    enabled         : yes,
  }
  pfblockerng: {
    url             : "file:///tmp/ours",
    enabled         : yes,
  }
  netgate-decoy: {
    url             : "file:///tmp/decoy",
    enabled         : yes,
  }
"""

_NO_PFSENSE = """\
Repositories:
  pfSense-core: {
    url             : "pkg+https://pkg.example/core",
    enabled         : yes,
  }
  pfblockerng-stable: {
    url             : "file:///tmp/ours",
    enabled         : yes,
  }
  netgate-decoy: {
    url             : "file:///tmp/decoy",
    enabled         : yes,
  }
  pfSense-plus: {
    url             : "pkg+https://pkg.example/plus",
    enabled         : yes,
  }
"""


def test_pfsense_is_the_only_candidate_when_that_repository_is_configured() -> None:
    assert base_repo_candidates(_CE) == ["pfSense"]


def test_other_configured_repos_are_candidates_when_pfsense_is_absent() -> None:
    assert base_repo_candidates(_NO_PFSENSE) == ["pfSense-core", "pfSense-plus"]


def test_no_repository_block_leaves_no_candidate() -> None:
    assert base_repo_candidates('Version                 : 1.21.3\nPKG_DBDIR = "/var/db/pkg";\n') == []
