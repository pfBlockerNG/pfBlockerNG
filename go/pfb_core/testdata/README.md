# DNSBL upgrade snapshot fixtures

Each fixture was produced by the original commit's `decider.WriteSnapshot` using `coretest.Settings`. The inputs used a feed named
`Legacy` in group `DNSBL_Legacy`, with mode `deny`, provenance `feed`, and builtin and feed log flags set to `1`.

- `dnsbl-snapshot.v1` comes from `267768cf27d4b8dc1b3939ad74548892d115d5dc` and lists `legacy-only.example`.
- `dnsbl-snapshot.v2` comes from `2c09ed3901c85e4e182433c456cafe4f9ebe93ae` and adds
  `||legacy-zone.example^$denyallow=skip.legacy-zone.example`.

The tests use these bytes as written. They publish separate local inputs to verify that an upgrade rebuilds the active file from the manifest.
