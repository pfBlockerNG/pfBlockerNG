# ci-metadata branch: agent rules

This orphan branch holds `supported-versions.json`, its schema and the workflow that reacts to changes in it. It holds no pfBlockerNG code. How to edit the matrix: [`README.md`](README.md).

## The matrix is only a version matrix

`supported-versions.json` is data. It says which pfSense versions pfBlockerNG supports right now, and which FreeBSD, PHP and Python versions each one runs on. **Any version in it can be added, changed or removed at any time, and every change to pfBlockerNG, on any branch, must assume that.** So:

- Read versions from the matrix at runtime, through `scripts/read-version-matrix.sh` or the `read-version-matrix` action. Never hardcode a pfSense, FreeBSD, PHP or Python version that the matrix provides.
- Never treat what the matrix holds today as a guarantee. "Every supported version runs PHP X" or "only FreeBSD Y is left" describes one moment, not a property of the project. Do not present it as a benefit or an assumption in plans, issues, pull requests or documentation.
- Dropping a version is never a reason to simplify code or remove handling for other values. The steps that do follow a matrix change are in `docs/misc/version-bump-runbook.md` on `devel`.
- Tests of code that reads the matrix use a synthetic matrix, not today's contents.
