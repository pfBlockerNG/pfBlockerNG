# CodeRabbit missed reviews

Append-only, newest first. One line per merged SHA without a finished CodeRabbit review.

Format, one line of at most 200 bytes: ``- `SHA`  title  (#PR) — one clause``.
Two spaces separate the fields; the em-dash clause is optional. The clause is a
pointer, never a narrative: the review story — legs, findings, quota windows —
already lives in that PR's own audit comments, so record only the outcome here.
The list opens at the first line that begins with a dash and a space, and from
there the file is entries only (blank lines aside).
This header is prose of at most 1,200 bytes, the one place a narrative could
otherwise park. `scripts/check_context_budget.py` enforces the shape and reports
both caps as guidelines; the file itself has no byte budget. The recorded SHAs
and their order are pinned by `tests/test_context_budget.py`.

- `94afbaca1`  core, www: keep the list scripts in Core, behind its API  (#4803) — two quota notices; Codex out of quota; Leveret triaged
- `061b49605`  apply: read the version 2 request and write its result line in the nft Outpost  (#4796) — two quota notices; Codex clean
- `59f82dd53`  nightly: drop the FreeBSD-ports ref from the snapshot workflow and provenance  (#4772) — two quota notices; Codex clean
- `e76a8425a`  core, outpost, www: Core logs the firewall events, the PHP daemon is gone  (#4750) — no CodeRabbit review; Codex reviewed
- `43111c28e`  core: read the settings from a file the platform owns, and check a change against them  (#4755) — two quota notices; Codex clean; Leveret triaged
- `7f705e8fb`  dnsbl: report a slow pfB-DNS start as still starting, not as not serving  (#4678) — two quota notices; Codex clean at `ed4f865`
- `f87cf14a0`  dnsbl (4.0): block a listed name for every query type  (#4645) — finished review at `73d13d647`; test-only head after
- `cbf3d31e6`  pkg: keep the pfB-DNS certificate while pfB-DNS serves it in either mode  (#4638) — quota notice; Codex clean; Leveret failed
- `62be45eb8`  core: serve every settings change Core reads in pfB-DNS, told or not  (#4641) — quota notice; Codex clean; Leveret failed
- `c5a2a1d8e`  core, outpost: settle a pending change only from a walk of every feed  (#4644) — quota notice; Codex clean; Leveret failed
- `42db7831f`  outpost: remove the PHP schedule runtime model the retired tick used  (#4631) — two quota notices; Codex clean; Leveret triaged
- `c651b6bdc`  go, ci: raise every Go module and pin go1.27.5  (#4636) — two quota notices; Codex clean; Leveret failed
- `5de0e4f1b`  go, ci (4.0): raise every Go module and pin go1.27.5  (#4643) — two quota notices; Codex clean; Leveret failed
- `8a89cfd2d`  dnsbl (4.0): bound the decision cache and require a 1000-5000000 maximum  (#4632) — two quota notices; Codex clean; Leveret failed
- `47fe3b610`  feedfetch: select an AS's ranges by the asn column of asn.csv  (#4635) — two quota notices; Codex clean; Leveret triaged
- `ad46c346b`  pkg (4.0): select an AS's ranges by the asn column of asn.csv  (#4634) — two quota notices; Codex clean; Leveret triaged
- `82e7ec153`  core: wait for the maintenance workers before the lifetime tests' folder cleanup  (#4633) — two quota notices; Codex clean; Leveret failed
- `e9dcf5066`  rc.d: give each conf rewrite its own staging file  (#4612) — two quota notices; Codex clean; Leveret triaged
- `cf2629d9c`  rc.d (4.0): give each conf rewrite its own staging file  (#4611) — two quota notices; Codex clean; Leveret triaged
- `217a31aa0`  pkg: restore our build after pfSense 26.10's pkgbase migration  (#4595) — two quota notices; Codex clean; Leveret triaged
- `d509edc77`  pkg (4.0): restore our build after pfSense 26.10's pkgbase migration  (#4594) — two quota notices; Codex clean; Leveret failed
- `689b8eb21`  pkg (3.3): restore our build after pfSense 26.10's pkgbase migration  (#4592) — finished review at `148b34ee4`; test-only head after
- `3a3a03004`  pkg: look for failed feeds where Core's feed stages keep their fail markers  (#4574) — quota notice; Codex clean; Leveret failed
- `67929d2ef`  tests: count only the running Core's metrics lane flips  (#4576) — quota notice; Codex clean; Leveret triaged
- `e4722b899`  tests: read Core's Update record where smoke read the removed PHP pass lines  (#4573) — quota notice; Codex clean
- `49e2c7b62`  tests: let Kea 3 use the independent-update fixture's private folder  (#4569) — quota notice; Codex clean
- `5aa17ce8f`  tests: reset Core's crash count before the safe-mode test counts exits  (#4572) — quota notice; Codex clean
- `a452e6244`  tests: wait for a refused LAPI pull before checking the refusal is reported  (#4571) — quota notice; Codex clean
- `fdb7af978`  tests: count the decider ledger among the metrics sources Core answers  (#4570) — quota notice; Codex clean
- `aabfaa0b2`  tests: put back an absent Resolver port as absent after the gateway tests  (#4567) — quota notice; Codex clean
- `93790f241`  pkg: keep the driver's own files in /var/db/pfb_outpost  (#4530) — skipped at 128 files (over the 100 cap); Codex clean
- `0c4f2bc3d`  core: publish an AS with no prefix of the family as an empty list  (#4481) — one review on an earlier head; two quota notices on the fix heads
- `1a356a59b`  feeds: decode the &amp; layers 3.1.0_14 left in feed URLs  (#4482) — never asked
- `9aae02f83`  widget: name the feed or set of each Core issue in the failed list  (#4479) — never asked
- `eba43e884`  pfb-dns (4.0): 60 s proxy start and decider restart  (#4306) — quota notice
- `464f5872d`  dnsbl (4.0): parse Adblock feeds as Adblock, add a parsing mode  (#4278) — two quota notices, no review.
- `ade1a7895`  dnsbl: refresh the PSL and TLD Allow data (4.0)  (#4238) — two quota notices; data-only backport; review and Codex clean
- `dab470ffc`  core: publish the settings revision key whole  (#4204) — two quota notices, the second from an early re-ask; Codex unavailable
- `43d7e5ddf`  smoke: end-to-end CrowdSec bouncer tests against a stub LAPI  (#4121) — reviewed `a17a700fd` only; Codex at its limit
- `5dacd18fe`  crowdsec: write the status file on its own timer  (#4120) — quota notice; Codex at its limit; three review rounds
- `c7a5a0d4e`  crowdsec: take the bouncer off the update pass and run it the way Core is run  (#4143) — quota notice; Codex at its limit; three review rounds
- `cce29053b7`  geoip: convert the MaxMind CSVs into the country and continent lists in Go  (#4130) — quota notice only; owner merged; Codex at usage limit
- `40b5c030fd`  core: download the IPinfo ASN and MaxMind GeoLite2 Extras in Go  (#4059) — reviewed `1659988577` only; last 3 fix commits unreviewed, re-ask spent; Codex at usage limit
- `6a28bfa166`  dnsbl: remove the HSTS preload list  (#4056) — 103 files (over the 100 cap) and quota; review clean, Codex at usage limit
- `1bb9841093`  dnsbl: remove the VIP response and the block-page web server  (#4054) — skipped at 323 files; review clean, Codex at usage limit
- `52904d3b3e`  core: Core schedules the tick, metrics export and counter clears  (#4046) — two quota notices; review clean, Codex at usage limit
- `27b6af1bf4`  test: keep the LAN DHCP pool so the listener-only DNS test leaves no notice  (#3862) — two quota notices; two review rounds and Codex clean
- `fd9e201400`  dns: translate the DNSBL matcher to the Go decider  (#3807) — rate limit, then skipped at 115 files; condensed review and Codex clean
- `c908dd2688`  unbound: wait for a SIGKILLed start group to be gone before returning  (#3682) — one quota notice; owner squash-merged; review and Codex clean
- `e1ff3f6cc7`  dns: let an in-flight query outlive the idle read  (#3666) — two quota responses; condensed review and Codex clean
- `927b416d65`  sync: send legacy-scope edits made after a policy receive  (#3681) — two quota responses; condensed review and Codex clean
- `79804e0bc0`  dns: keep the upstream exchange on the matching reply  (#3670) — two quota responses; combined review and Codex clean
- `c8eeb66fad`  dns: screen each DoQ stream at its current address  (#3669) — two quota responses; condensed review and Codex clean
- `009d3b8efa`  dnsbl: honor per-group TOP1M filtering  (#3668) — two quota responses; condensed review and Codex clean
- `1fe857b0e`  feeds: add Q-Feeds malware IP and domain feeds to the catalog  (#3611) — two quota notices; four legs, two rounds; Codex clean
- `e2da38f2e`  tests: rebuild the schedule cache and await the pass in the Run Now ownership test  (#3596) — one quota notice, owner waived the retry; Codex timed out; four legs, three rounds
- `70b820fa7`  dns: roll back a failed pfB-DNS start after reboot  (#3575) — finished review of `37a1df9ba` only; two quota notices later; Codex resolved
- `9bcbd074c`  pfb-dns: offer and keep the Resolver's listener interface tokens  (#3570) — two quota notices; condensed review, Codex clean
- `2818d0393`  dns proxy: file the busy-lock restore notice only when pfB-DNS was in use  (#3563) — two quota notices; condensed review; Codex timed out
- `2ec24c967`  dns: add independent experimental pfB-DNS frontend and reporting  (#3517) — declined: 325 files over its 100-file cap; condensed review, Codex resolved
- `be317588b`  pkg: keep pending marks made during an update pass  (#3501) — finished review pre-redesign; full review timed out; Codex resolved
- `b1341ce5`  sync: hint to re-select the DNSBL VIP in the HA warning (3.3)  (#3460) — two quota notices; condensed review, Codex clean
- `834438b2`  deps: override pyjwt to 2.15.1 past semgrep's ~=2.13.0 pin  (#3399) — two quota notices; condensed review, exact-head CI PASS
- `654b9f463`  smoke: restore the DNS config at each module end so forwarding no longer leaks  (#3326) — quota twice on the ask.
- `2babdcbf9`  src: define dispatch-referenced constants before the CLI dispatch  (#3303) — finished review pre-fix, quota on the landed head; two review rounds, Copilot approval.
- `c6f52993a`  test: pin singular reviewer quota units  (#3269) — asked twice, two quota notices; condensed review and Copilot finding resolved.
- `31201726f`  pfblockerng: record post-script staging failures  (#3265) — asked twice, two quota notices; condensed review and Copilot findings resolved.
- `78a498db9`  fix: isolate webassets reproducibility build  (#3266) — asked twice, two quota notices; condensed review and Copilot approval resolved.
- `e1aa16c16`  tests: share PID shim harness  (#3264) — asked twice, two quota notices; four legs + Copilot approval resolved; rebase CI PASS.
- `2dce4766b`  gui: point apply guidance at the Update tab's Run Now, not retired Force actions  (#3241) — asked twice, two quota notices; findings of the finished pre-delta review resolved.
- `01e9baa22`  perf: avoid Python DNS-label charset scans  (#3235) — two quota notices; condensed review and Copilot findings resolved.
- `52c4ffe68`  tests: replace timing verdicts with controlled events  (#3232) — two quota notices; condensed review and Copilot findings resolved.
- `c6ae311db`  tests: use kernel-assigned HTTP fixture ports  (#3230) — asked twice, two quota notices; condensed review, two blocking fixed.
- `0d6990961`  run-gates: select the pytest gate for a skip-allowlist-only diff  (#3171) — asked twice, two quota notices; four legs, no blocking.
- `505f1ad73`  pfblockerng: skip identical member republish  (#3172) — asked twice, two quota notices; four legs, two blocking fixed.
- `c7aa8992b`  agent: suppress default diffs for the tracked graph  (#3169) — asked twice, two quota notices; four legs, no blocking.
- `49d25ea0d`  agent: enforce that the committed root graph equals a rebuild of its tree  (#3147) — asked twice, two quota notices; twelve legs over three rounds, three blocking fixed.
- `23cb2a0ad`  pfblockerng.sh: sort each closing sanity side once  (#3162) — asked, two quota notices (10 then 59 min); eight legs over two rounds, two blocking fixed.
- `def1073fe`  tests: match routing-doc pins on collapsed whitespace  (#3133) — never asked, owner directive; four legs, no blocking.
- `aa0329b07`  tests: accept Node 24 and Node 26 JUnit skip classnames  (#3131) — never asked, owner directive; four legs, no blocking.
- `ec53a84a9`  tests: skip five chmod-denial ShellSpec rows under uid 0  (#3130) — never asked, owner directive; four legs, no blocking.
- `f0a243b32`  pfblockerng: see hyphenated config keys, classify widget-* as foreign  (#3138) — never asked, owner directive; four legs, no blocking.
- `784b71479`  pfblockerng: gate the toggle contract wherever a config mirror is declared  (#3134) — never asked, owner directive; eight legs over two rounds, one blocking deferred to #3136.
- `e9ad19cf4`  pfblockerng: hide the DNSBL TOP1M API Token field for keyless types  (#3132) — never asked, owner directive (slot saturated, cosmetic); four legs, no blocking.
- `b621614be`  hooks: stop counting untracked files as tree dirt in session-branch-sync  (#3109) — asked twice, two quota notices; four legs over two rounds, two blocking fixed.
- `ed6fcb85e`  agent-tools: never self-update an installed uv  (#3110) — asked twice, two quota notices; four legs, no blocking.
- `574afbf59`  pkg repo: ci: sign pkg catalogue commits as pfblockerng-bot  (#32) — pfBlockerNG/pkg; finished review on the fix head, two quota notices on the landed one; three blocking fixed.
- `53f0d856b`  unbound: refuse to start a second resolver when the stop wait times out  (#3093) — finished review on the pre-fix head, quota on the landed one; four legs, one blocking fixed.
- `fa13d609`  archive: probe and list ZIP with unzip, not the host's tar flavour  (#3078) — asked once, quota (33 min); four legs, one blocking fixed.
- `f36c2a9a8`  webassets: parse ? before flag letters as quantifiers  (#3074) — asked twice, two quota notices; four legs, one blocking applied.
- `5674413a6`  tests: assert the code-graph grammar parses, not a heredoc shape  (#3071) — asked twice, two quota notices; four legs over two rounds, two blocking fixed.
- `2f17bc84c`  ci: sign workflow Git objects as project bot  (#3043) — asked twice, no engagement; four legs over three rounds, four blocking fixed.
- `6b1863cd0`  tests: recognise escaped-quote delimiters in the theme-safety vocabulary  (#3002) — never asked (orchestrator miss); four legs over two rounds, three blocking fixed.
- `1dd73d237`  tests: stop eight fixture teardowns stranding their temp directories  (#3022) — never asked, slot spent inside the window; four legs, no blocking.
- `bef489935`  tests: pin the widget shim shutdown-hook cleanup where it is load-bearing  (#3001) — never asked, slot spent inside the window; four legs, one blocking fix.
- `f7efc321d`  tests: exercise ThemeSafety's CSS scan path and pin the extension filter  (#3014) — one quota notice, owner said do not re-ask; four legs, nine findings resolved.
- `f805d7d6`  pfblockerng: align update feed statuses  (#2993) — one quota notice, owner waived retry; four legs CLEAN and exact-head CI PASS.
- `6cf8c77f`  fix(apply): honor ET reuse processet exit status  (#2980) — finished review before bot-suggested fix; two quota notices on fix heads; four carried legs + exact-head CI PASS.
- `118acc80`  fix(download): bound rsync wall time  (#2981) — two quota notices (25 min, then 36 s), no review; four carried legs CLEAN on identical content.
- `ee9490e9`  geoip: fix bare-text `<ul>` help markup and make long paths/URL wrap  (#2927) — two quota notices, no review; four exact-head legs + verifier PASS; rebase CI/gates PASS.
- `3b622554`  pfblockerng: route runtime toggles through config gateway  (#2933) — two quota notices, no review; four final exact-head legs and canonical/CI PASS.
- `4e040033`  unbound: bound daemon startup wait  (#2925) — two quota notices, no review; four exact-head legs, canonical/CI/live PASS.
- `c25135ab`  smoke: stop reading the due ledger while Run Now writes it  (#2921) — never asked; test-only, slot held for shipped code. three legs, oracle-driven; CI green.
- `888ed710`  www/wizards: put the step-2 callouts in rows  (#2916) — never asked; the hourly slot went to #2917 and test-only PRs were skipped. five legs, blockers fixed; CI green.
- `edeb3865`  www/wizards: stop advertising a retired sinkhole VIP range  (#2912) — asked, rate-limited, not retried. Four legs, mutation table re-run. CI green.
- `64623d72`  widgets: pair the jQuery-set backgrounds so the scanner sees them  (#2891) — never asked, same slot call. Four legs; helper defects split to #2866/#2892. CI green.
- `07b4894e`  pfblockerng: name the schedule-cache failure instead of asking for a bug report  (#2887) — one quota notice, no review; 4 legs over three rounds, two blockers fixed.
- `a12bae30`  test: repair the UI coverage the DNSBL/IP tab reorganisation broke  (#2885) — one quota notice, no review; 4 legs over two rounds, one blocker fixed; live-VM gate green.
- `ee6c4efe`  pfblockerng: serialize Alerts mutations  (#2883) — two quota notices, no review; 4 legs + verifier PASS; live-VM gate green.
- `e3cc14df`  pfblockerng: close the script stage when an alias is removed  (#2847) — two quota notices, no review.
- `e7d66d89`  tests: stop the lint endpoint shim leaking a PID-keyed temp dir  (#2835) — two quota notices (10 min, then 59 min), no review; 8 leg passes over two rounds.
- `d41cabc1`  extras: name the lost dispatcher lock in the Extras guard  (#2826) — two quota notices, no review; 6 leg rounds + verifier PASS.
- `38a2332c`  download: drop a refused ingest's promoted validators  (#2831) — one quota notice, no review.
- `85bb57e3`  download: sanity-scan an archive's extracted payload  (#2819) — two quota notices, no review; 4 legs + verifier PASS.
- `76b4ecc9`  download: stream the XLSX shared-strings part past the run tmpdir  (#2816) — one quota notice, no review; 4 legs over two rounds, three blockers fixed.
- `309b1902`  download: refuse an XLSX extraction that finds no address  (#2806) — two quota notices, no review; 4 legs over two rounds + verifier PASS.
- `3aa51d4d`  pfblockerng: stage the two direct-write GeoIP extractions  (#2782) — finished review at `aa696272` applied, then rebased; this SHA unreviewed.
- `4fa68d01`  tests: align the worktree-intelligence pin with the tracked root graph  (#2790) — one quota notice (19 min), no review; 4 legs, one blocking hole fixed.
- `3aab75a1`  install-pkg.sh: fail closed when pkg POST-INSTALL fails  (#2775) — one quota notice, no review; substitute review plus a correctness/test-honesty round.
- `624e9a75`  install.sh: document fetch-to-file not fetch|sh  (#2756) — two quota notices (59 then 52 min), no review; 4 legs, one blocking defect fixed.
- `f9a7e158`  pfblockerng: unlink leftover Blacklist orig/hash sidecars  (#2740) — finished review at `aa6567dc` resolved, then rebased twice; this SHA unreviewed.
- `8bb7d925`  pfblockerng: fail closed on bzip2/zip Blacklist bodies  (#2742) — never asked, never engaged; 4 legs over two rounds.
- `dc1debe1`  ci: add scripted refresh for artifact-action majors  (#2741) — never asked, never engaged; 4 legs, two blockers discharged.
- `7896e379`  pfblockerng: return from gzip Blacklist success arm  (#2737) — one quota notice (51 min); owner said no re-review; 4 legs.
- `b9cc813d`  smoke: bootstrap ports clone into an empty pre-created dir  (#2593) — two quota notices, no review; 3 legs.
- `86792fc5`  download: reject tar-bearing feeds  (#2594) — two quota notices, no review; 3 legs.
- `29c9111e`  install: fail closed when pkg reports a script failure  (#2576) — one quota notice; owner said do not re-ask; 3 legs.
- `01c6ebd6`  install.sh: refuse an empty CA hash directory  (#2536) — one quota notice (40 min), not re-asked; 3 legs off-PR; a walkthrough auto-posted despite auto_review off (also #2534/#2535).
- `1f348346b`  Consented pkg.conf PKG_ENV patch so GUI and CLI pkg operations work on Plus boxes  (#2523) — finished review at `58b25ec25` resolved; two quota notices on the fix heads; 3 legs.
- `f0dddeb6`  pfblockerng: carry the box's CA locations on the Software catalog reads  (#2520) — never asked (orchestrator miss); 3 legs, contract lens only post-merge.
- `b2df9957`  install: export SSL_CA_CERT_PATH for every pkg call  (#2515) — never asked (orchestrator miss); 3 rounds of legs, contract lens never run.
- `1e735e38`  smoke: keep polling when the post-boot metadata job has not started  (#2485) — finished review of an earlier head only; fix heads unreviewed; 4 rounds of legs.
- `de69f67b`  wait-checks.sh: resolve an abbreviated `--sha` at arm time  (#2482) — three quota notices, no review; 3 legs.
- `aaf8019d`  pkg Pages: one install-`<ch>`.sh per channel that converges the box from any starting state  (#2444) — finished review of `ed359c69` only; fix heads unreviewed; nudge already spent.
