# govulncheck red-canary database

An offline vulnerability database in govulncheck's `-db file://` layout, for the Go vulnerability scan's red canary
in `.github/workflows/govulncheck.yml`. Its one entry, `GO-0000-0001`, is not a real vulnerability: it marks
`strings.Repeat` in every Go release (fixed in 99.0.0), so a canary module that calls it makes
`scripts/govulncheck-scan.sh` exit 3 with `VULNDB=file://<this folder>`, without the network.
`tests/test_ci_tool_pins.py` pins the entry.
