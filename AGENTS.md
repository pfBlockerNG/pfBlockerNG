# ci-metadata branch: agent rules

This orphan branch holds `supported-versions.json`, its schema and the workflow that reacts to changes in it. It holds no pfBlockerNG code.

## The matrix is only a version matrix

`supported-versions.json` is data. It says which pfSense versions pfBlockerNG supports right now, and which FreeBSD, PHP and Python versions each one runs on. **Any version in it can be added, changed or removed at any time.**

Every change to pfBlockerNG, on any branch, must assume that:

- Read versions from the matrix at runtime, through `scripts/read-version-matrix.sh` or the `read-version-matrix` action. Never hardcode a pfSense, FreeBSD, PHP or Python version that the matrix provides.
- Never treat what the matrix holds today as a guarantee. "Every supported version runs PHP X" or "only FreeBSD Y is left" describes one moment, not a property of the project.
- Adding or dropping a version changes this file and nothing else. It is never a reason to simplify code, remove handling or fix a value elsewhere.
- Do not present what is left after a drop as a benefit or an assumption in plans, issues, pull requests or documentation.
- Tests of code that reads the matrix use a synthetic matrix, not today's contents.

## Changing the matrix

- Make the change in a pull request against `ci-metadata`, never against `devel`.
- Keep the file in `jq .` format.
- Keep `supported-versions.json` valid against `supported-versions.schema.json`.
- Older release lines read this same file. To drop a version from `devel` and later release lines only, add it to `last_line` and keep its entry in `versions`.
- `lifecycle_policy` in the file explains when to add and drop versions.
