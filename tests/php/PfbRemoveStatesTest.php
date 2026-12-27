<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * pfb_remove_states() — the kill-states validation walk (issues #702 / #705;
 * ADR-53 Phase 7).
 *
 * The function reaches pfctl exclusively through $pfb['pfctl'], reads the state
 * table straight from `pfctl -vv -s state`, and takes every policy input from config — so
 * the REAL function runs off-appliance against the committed
 * fixtures/fake_pfctl.sh stub (canned rules/states in, issued kills recorded to
 * a log the tests assert on). The live end-to-end legs (a real pf state killed /
 * preserved across an Update) are tests/smoke/test_smoke_killstates.py.
 *
 * Feature: kill-states state validation and suppression
 *   Background:
 *     Given a pfB block rule on interface em0 referencing the urltable aliases
 *           pfB_pfbunit_v4 / pfB_pfbunit_v6 (so both tables are kill candidates
 *           and em0 is a pfB interface)
 *     And   the fake pfctl reports which IPs "match" a table and records kills
 *
 * Pinned behaviour (every branch, both sides):
 *   * #702 — regression pinning for a behaviour-PRESERVING cleanup. Contrary to
 *     the issue's crash claim, the removed fourth filter_var() term never
 *     fataled: 'FILTER_FLAG_NO_LOOPBACK_RANGE' names a REAL function defined in
 *     pfblockerng.inc (:7826, the legacy "fake filter flag" idiom), so
 *     FILTER_CALLBACK had a valid callable — and for any IPv6 input that
 *     callback returns the value (truthy), making the term a NO-OP on the v6
 *     branch (its 127/8 check is IPv4-only). These tests pin the v6 walk across
 *     the removal (green before AND after, per the mandate's refactor rule): a
 *     table-matched public IPv6 state is killed, and loopback/link-local stay
 *     excluded via FILTER_FLAG_NO_RES_RANGE in the surviving term.
 *   * #705 — red→green: a state whose IP sits on a 'Permit_*' custom list is
 *     EXCLUDED from clearing (pre-fix two independent bugs each broke this: the
 *     config path 'installedpackages{type}' missed its '/' so the suppression
 *     set was always empty, and the inner-loop 'continue' was a no-op —
 *     'continue 2' is required to skip the state). Covered for bare-IP
 *     (/32-append branch) and explicit-CIDR entries, v4 and v6 list types, and
 *     the negative side (a 'Deny_*' custom list does NOT suppress).
 *   * ADR-53 Phase 7 — red→green: the v4/v6 Suppression-textarea exclusion is
 *     now prefix-aware (any mask, both families) via the pure
 *     pfb_ip_suppressed() helper (KillstatesSuppressionTest.php covers it in
 *     isolation), replacing the old exact-IP hashmap + subnetv4_expand() '/24'
 *     materialisation, which could express only a bare host or an exact '/24'.
 *     Investigating this swap also surfaced an UNRELATED pre-existing bug in
 *     the $pfb_local plumbing this phase deletes for suppression: the "Remove
 *     any duplicate IPs" step (`array_flip(array_unique($pfb_local))`, still
 *     present, still governing local-IP/DNS-server exact-match — untouched,
 *     out of this phase's scope) blindly re-flips whatever arrives already
 *     hashmap-shaped, so any source that itself returns a pre-flipped IP=>key
 *     map (the old suppression flip; pfb_collect_localip()'s own internal
 *     flip) gets double-flipped back into a plain list — and array_unique()'s
 *     value-based dedup silently drops collisions on the arbitrary
 *     position-derived former index. Confirmed empirically (isolated php -r
 *     traces, both empty and populated local-IP/DNS scenarios): the legacy
 *     v4suppression exact '/32' match never reliably worked via $pfb_local.
 *     test_v4_suppression_legacy_slash32_now_reliably_spares_state() is
 *     therefore ALSO a red→green case, not a pure oracle — this swap fixes it
 *     as a side effect by moving suppression off that plumbing entirely.
 */
#[CoversFunction('pfb_remove_states')]
final class PfbRemoveStatesTest extends TestCase
{
	/** @var string Per-test sandbox root; one fresh dir tree per test. */
	private string $root;

	/** @var array Snapshot of $GLOBALS['config'] to restore in tearDown. */
	private array $savedConfig;

	/** @var array Snapshot of $GLOBALS['pfb'] to restore in tearDown. */
	private array $savedPfb;

	// The pfB interface every fixture state line sits on (must match the rules
	// fixture: pfb_remove_states skips states on non-pfB interfaces).
	private const IFACE = 'em0';

	// Inert addresses: RFC 5737 TEST-NET-2 (v4) and the RFC 9637 documentation
	// block 3fff::/20 (v6). 3fff:: is deliberate: FILTER_FLAG_NO_RES_RANGE may
	// treat other doc ranges (2001:db8::/32) as reserved depending on the PHP
	// version, which would short-circuit the branch under test — a precondition
	// assert below pins that 3fff:: stays public on the running PHP.
	private const V4_ADDR = '198.51.100.9';
	private const V4_PERMIT = '198.51.100.7';
	private const V6_ADDR = '3fff::9';
	private const V6_PERMIT = '3fff::7';

	protected function setUp(): void
	{
		$this->root = sys_get_temp_dir() . '/pfb_killstates_' . getmypid() . '_' . uniqid();
		if (!mkdir($this->root, 0777, TRUE)) {
			$this->fail("could not create sandbox {$this->root}");
		}
		$this->savedConfig = $GLOBALS['config'] ?? [];
		$this->savedPfb    = $GLOBALS['pfb'] ?? [];

		// Route every pfctl call through the committed stub; logs land in the sandbox.
		$GLOBALS['pfb']['pfctl']      = __DIR__ . '/fixtures/fake_pfctl.sh';
		// The former fixed dump path; the walk must neither write nor read it.
		$GLOBALS['pfb']['states_tmp'] = "{$this->root}/states_tmp";
		$GLOBALS['pfb']['log']        = "{$this->root}/pfblockerng.log";
		$GLOBALS['pfb']['errlog']     = "{$this->root}/error.log";
		$GLOBALS['pfb']['supp'] = PfbToggle::On;
		$GLOBALS['pfb']['ipconfig']['v4suppression'] = '';
		$GLOBALS['pfb']['ipconfig']['v6suppression'] = '';
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
		$GLOBALS['pfb_test_dns_servers'] = [];

		// One pfB block rule on IFACE — enough for pfb_rule_interfaces() to list the
		// interface.
		$rules = '@1(0) block return in log quick on ' . self::IFACE
			. ' inet from any to <pfB_pfbunit_v4:1> label "USER_RULE" ridentifier 1770000001' . "\n";
		file_put_contents("{$this->root}/rules.txt", $rules);
		putenv("PFB_FAKE_RULES={$this->root}/rules.txt");
		putenv("PFB_FAKE_KILL_LOG={$this->root}/kill.log");
		putenv('PFB_FAKE_MATCH=');
		putenv('PFB_FAKE_STATES=');
		putenv("PFB_FAKE_TEST_LOG={$this->root}/test.log");
		putenv('PFB_FAKE_MISSING_TABLE=');
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->savedConfig;
		$GLOBALS['pfb']    = $this->savedPfb;
		unset($GLOBALS['pfb_test_dns_servers'], $GLOBALS['pfb_test_interface_ip'], $GLOBALS['pfb_test_interface_subnet'], $GLOBALS['pfb_test_interface_subnetv6'],
			$GLOBALS['pfb_test_configured_ipv6'], $GLOBALS['pfb_test_interfaces_with_gateway'], $GLOBALS['pfb_test_interfaces_with_gatewayv6'],
			$GLOBALS['pfb_test_ifaddrs'], $GLOBALS['pfb_test_real_interface'], $GLOBALS['pfb_test_real_interface_inet6']);
		foreach (['PFB_FAKE_RULES', 'PFB_FAKE_STATES', 'PFB_FAKE_STATES_FAIL', 'PFB_FAKE_STATES_NOISE', 'PFB_FAKE_MATCH', 'PFB_FAKE_KILL_LOG', 'PFB_FAKE_KILLED', 'PFB_FAKE_KILLED_SOURCE', 'PFB_FAKE_TEST_LOG', 'PFB_FAKE_MISSING_TABLE', 'PFB_FAKE_COUNT_ONLY'] as $env) {
			putenv($env);
		}
		// Best-effort recursive cleanup of the sandbox.
		if (is_dir($this->root)) {
			$it = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator($this->root, FilesystemIterator::SKIP_DOTS),
				RecursiveIteratorIterator::CHILD_FIRST
			);
			foreach ($it as $file) {
				$file->isDir() ? @rmdir($file->getPathname()) : @unlink($file->getPathname());
			}
			@rmdir($this->root);
		}
	}

	/** Only pfB rules say where states are killed: not the CrowdSec bouncer's (#4164), and an interface keeps its whole name (#4725). */
	public function testTheInterfacesOfThePfbRules(): void
	{
		file_put_contents("{$this->root}/rules.txt", <<<'RULES'
			@3(0) block drop in log quick on vtnet2 inet from <crowdsec_v4:2> to any label "CrowdSec IPv4" ridentifier 177400401
			  [ Evaluations: 10        Packets: 0         Bytes: 0           States: 0     ]
			@7(0) block drop in log quick on vtnet0 inet from <pfB_Test_v4:1> to any label "USER_RULE: pfB_Test_v4" ridentifier 1770000001
			@8(0) pass out log quick on ovpns1 inet from any to <pfB_Test_v4> flags S/SA keep state label "x on y" ridentifier 1770000002
			@9(0) match in log on vtnet0 inet from <pfB_Other_v4:1> to any ridentifier 1770000003
			@10(0) block drop in log quick inet from <pfB_Floating_v4:1> to any label "USER_RULE on vtnet9" ridentifier 1770000004
			@11(0) pass on em0 inet from any to <pfB_Test_v4:1> flags S/SA keep state label "USER_RULE: any direction" ridentifier 1770000006
			@12(0) block drop in log quick on vtnet3 inet all label "USER_RULE" ridentifier 1770000005

			RULES);
		$this->assertSame(['vtnet0', 'ovpns1', 'em0'], pfb_rule_interfaces());
	}

	/**
	 * Seed $GLOBALS['config']: both pfB urltable aliases wired to block rules
	 * (so pfB_pfbunit_v4/_v6 are kill-candidate tables) plus the given
	 * groups, each with `custom` as its Custom Source (the Permit-customlist suppression source).
	 */
	private function seedConfig(array $lists_v4 = [], array $lists_v6 = []): void
	{
		$sections = [];
		foreach (['v4' => $lists_v4, 'v6' => $lists_v6] as $family => $lists) {
			$feeds = [];
			foreach ($lists as $n => $list) {
				$id = "00000000-0000-4000-8000-00000000000{$n}";
				$feeds[] = ['id' => $id, 'name' => "{$list['aliasname']}_custom", 'text' => $list['custom'], 'cron' => 'Never'];
				$lists[$n] = array_diff_key($list, ['custom' => 0, 'state' => 0]) + ['item' => [['kind' => 'feed', 'feed' => $id, 'state' => $list['state'] ?? 'Enabled']]];
			}
			$sections += ["pfblockerngfeeds{$family}" => ['config' => $feeds], "pfblockernggroups{$family}" => ['config' => $lists]];
		}
		$GLOBALS['config'] = [
			'aliases' => ['alias' => [
				['type' => 'urltable', 'name' => 'pfB_pfbunit_v4', 'descr' => 'pfBlockerNG unit'],
				['type' => 'urltable', 'name' => 'pfB_pfbunit_v6', 'descr' => 'pfBlockerNG unit'],
			]],
			'filter' => ['rule' => [
				['type' => 'block', 'source' => ['address' => 'pfB_pfbunit_v4'], 'descr' => ''],
				['type' => 'block', 'source' => ['address' => 'pfB_pfbunit_v6'], 'descr' => ''],
			]],
			'installedpackages' => $sections,
		];
	}

	/** Write the canned `pfctl -vv -s state` dump the walk will parse. */
	private function seedStates(string ...$lines): void
	{
		file_put_contents("{$this->root}/states.txt", implode("\n", $lines) . "\n");
		putenv("PFB_FAKE_STATES={$this->root}/states.txt");
	}

	/** Declare which IPs the fake pfctl reports as members of ANY pfB table. */
	private function seedTableMatches(string ...$ips): void
	{
		putenv('PFB_FAKE_MATCH=' . implode(' ', $ips));
	}

	/** Seed the IPv4 Suppression textarea config value (same encode shape the real page writes). */
	private function seedV4Suppression(string ...$lines): void
	{
		$GLOBALS['pfb']['ipconfig']['v4suppression'] = base64_encode(implode("\r\n", $lines));
	}

	/** Seed the IPv6 Suppression textarea config value (same encode shape the real page writes). */
	private function seedV6Suppression(string ...$lines): void
	{
		$GLOBALS['pfb']['ipconfig']['v6suppression'] = base64_encode(implode("\r\n", $lines));
	}

	/** A NAT-shaped (7-token) v4 state line whose kill-candidate IP is the DESTINATION. */
	private function v4State(string $dst, int $port = 54321): string
	{
		return self::IFACE . " tcp 10.0.2.15:{$port} (192.168.1.10:{$port}) -> {$dst}:80 SYN_SENT:CLOSED";
	}

	/** A 6-token v6 state line whose kill-candidate IP is the LEFT endpoint. */
	private function v6State(string $left): string
	{
		return self::IFACE . " tcp {$left}[443] -> 3fff:ffff::1[80] ESTABLISHED:ESTABLISHED";
	}

	/** A LAN-ingress v6 state as pf prints it: the kill-candidate IP is the DESTINATION. */
	private function v6InState(string $dst): string
	{
		return self::IFACE . " tcp {$dst}[80] <- fd00::1000[54321] CLOSED:SYN_SENT";
	}

	/** The run's pfblockerng.log (the walk's removal report). */
	private function removalLog(): string
	{
		$log = "{$this->root}/pfblockerng.log";
		return is_file($log) ? (string) file_get_contents($log) : '';
	}

	/** Run the REAL pfb_remove_states() and return the recorded kill log. */
	private function runRemoveStates(): string
	{
		pfb_remove_states();
		$kill_log = "{$this->root}/kill.log";
		return is_file($kill_log) ? (string) file_get_contents($kill_log) : '';
	}

	/**
	 * Scenario — the state table is read from pfctl itself, never through a file.
	 *
	 * Given: another object already sits at the former fixed dump path, and pfctl
	 *        reports one table-matched public IPv6 state.
	 * When:  pfb_remove_states() runs.
	 * Then:  the state is killed, so the table was read, and the object at the
	 *        dump path is left exactly as it was: not overwritten, read or removed.
	 */
	public function test_state_table_is_read_from_pfctl_without_a_dump_file(): void
	{
		$stray = $GLOBALS['pfb']['states_tmp'];
		file_put_contents($stray, "stray\n");
		$this->seedConfig();
		$this->seedStates($this->v6State(self::V6_ADDR));
		$this->seedTableMatches(self::V6_ADDR);

		$kills = $this->runRemoveStates();

		$this->assertStringContainsString(self::V6_ADDR, $kills, "expected a kill for the pfctl-reported state — kill log was:\n{$kills}");
		$this->assertFileExists($stray, 'the object at the former dump path must not be removed');
		$this->assertSame("stray\n", file_get_contents($stray), 'the object at the former dump path must not be overwritten');
	}

	/**
	 * Scenario (#702) — a table-matched PUBLIC IPv6 state is killed.
	 *
	 * Given: a state on a pfB interface whose examined endpoint is the public
	 *        3fff::9 (asserted public under THIS PHP's NO_PRIV/NO_RES flags), and
	 *        the fake pfctl reporting 3fff::9 as a member of the v6 block table.
	 * When:  pfb_remove_states() runs.
	 * Then:  the state's kill is issued. Behaviour-preserving pin: the removed
	 *        FILTER_CALLBACK term was a no-op for IPv6 (its named callback
	 *        returns any v6 input truthily), so this must hold before AND after
	 *        the cleanup — it guards the removal, it does not chase a crash.
	 */
	public function test_public_ipv6_state_completes_and_kills_when_table_matched(): void
	{
		// Precondition (not theater): the chosen doc-range v6 must be PUBLIC to
		// this PHP's filter, or the branch under test is never reached.
		$this->assertNotFalse(
			filter_var(self::V6_ADDR, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE),
			self::V6_ADDR . ' must validate as public IPv6 under NO_PRIV|NO_RES on this PHP — pick a different fixture address'
		);

		$this->seedConfig();
		$this->seedStates($this->v6State(self::V6_ADDR));
		$this->seedTableMatches(self::V6_ADDR);

		$kills = $this->runRemoveStates();

		$this->assertStringContainsString(
			self::V6_ADDR,
			$kills,
			'expected a kill for the table-matched public IPv6 state ' . self::V6_ADDR
			. " — kill log was:\n{$kills}"
		);
	}

	/**
	 * Scenario (#702 rationale) — loopback, link-local and multicast IPv6 states stay excluded.
	 *
	 * Given: states for ::1, fe80::1 and multicast groups of link and global scope on a
	 *        pfB interface, with the fake pfctl willing to report all as table members.
	 * When:  pfb_remove_states() runs.
	 * Then:  none is killed: FILTER_FLAG_NO_RES_RANGE excludes the first two, but no
	 *        multicast address.
	 */
	public function test_reserved_ipv6_states_are_not_killed(): void
	{
		$this->seedConfig();
		$reserved = ['::1', 'fe80::1', 'ff02::fb', 'ff3e::9'];
		$this->seedStates(...array_map($this->v6State(...), $reserved));
		$this->seedTableMatches(...$reserved);

		$kills = $this->runRemoveStates();

		$this->assertSame(
			'',
			$kills,
			"reserved IPv6 endpoints must never be killed — kill log was:\n{$kills}"
		);
	}

	/**
	 * Scenario (#3406) — the destination kill uses the destination's own address family.
	 *
	 * Given: table-matched states TO the public 198.51.100.9 and TO 3fff::9.
	 * When:  pfb_remove_states() runs.
	 * Then:  each destination kill pairs a same-family source wildcard with the
	 *        destination — pfctl skips a destination whose family differs from the
	 *        source's, so '-k 0.0.0.0/0 -k 3fff::9' killed nothing live.
	 */
	public function test_destination_kill_wildcard_matches_the_destinations_family(): void
	{
		$this->seedConfig();
		$this->seedStates($this->v4State(self::V4_ADDR), $this->v6InState(self::V6_ADDR));
		$this->seedTableMatches(self::V4_ADDR, self::V6_ADDR);

		$kills = explode("\n", trim($this->runRemoveStates()));

		foreach (['-k 0.0.0.0/0 -k ' . self::V4_ADDR, '-k ::/0 -k ' . self::V6_ADDR] as $want) {
			$this->assertContains($want, $kills, "expected the destination kill '{$want}' — kills were:\n" . implode("\n", $kills));
		}
		$this->assertNotContains('-k 0.0.0.0/0 -k ' . self::V6_ADDR, $kills, 'an IPv4 wildcard never kills an IPv6 destination');
	}

	/** Noncanonical pfctl output must never inflate the removal count. */
	public function test_killed_count_rejects_noncanonical_pfctl_output(): void
	{
		foreach ([
			'killed -3 states',
			'killed 1e3 states',
			'killed 2.9 states',
			'killed ' . PHP_INT_MAX . '0 states',
			'prefix killed 4 states',
		] as $line) {
			$this->assertSame(0, pfb_pfctl_killed_count([$line]), "unexpected count parsed from '{$line}'");
		}
	}

	/**
	 * Scenario (#3406) — the removal log reports what both pfctl kills removed.
	 *
	 * Given: one table-matched state TO 3fff::9, and pfctl reporting 2 states
	 *        killed by the source kill plus 3 by the destination kill.
	 * When:  pfb_remove_states() runs.
	 * Then:  the log says 5 were removed — the sum, not the 1 collected line.
	 */
	public function test_removal_log_reports_pfctl_killed_count(): void
	{
		$this->seedConfig();
		$this->seedStates($this->v6InState(self::V6_ADDR));
		$this->seedTableMatches(self::V6_ADDR);
		putenv('PFB_FAKE_KILLED_SOURCE=2');
		putenv('PFB_FAKE_KILLED=3');

		$this->runRemoveStates();

		$this->assertStringContainsString('Removed 5 state(s) for [ ' . self::V6_ADDR . ' ]', $this->removalLog());
	}

	/**
	 * Scenario (#3406) — no removal is claimed when pfctl kills nothing.
	 *
	 * Given: one table-matched state TO 3fff::9, and pfctl reporting 0 killed
	 *        (the state is already gone, or the kill matched nothing).
	 * When:  pfb_remove_states() runs.
	 * Then:  the log reports 0 removed, never the collected line count.
	 */
	public function test_removal_log_claims_nothing_when_pfctl_kills_nothing(): void
	{
		$this->seedConfig();
		$this->seedStates($this->v6InState(self::V6_ADDR));
		$this->seedTableMatches(self::V6_ADDR);

		$this->runRemoveStates();

		$log = $this->removalLog();
		$this->assertStringContainsString('Removed 0 state(s) for [ ' . self::V6_ADDR . ' ]', $log);
		$this->assertStringNotContainsString('Removed 1 state(s)', $log);
	}

	/**
	 * Scenario (#705) — a bare-IP 'Permit_*' custom entry spares its state.
	 *
	 * Given: a v4 Permit custom list holding the bare IP 198.51.100.7 (exercises
	 *        the '/32'-append branch), and BOTH 198.51.100.7 and 198.51.100.9 as
	 *        members of the v4 block table with a live state each (the genuine
	 *        permit-vs-deny conflict).
	 * When:  pfb_remove_states() runs.
	 * Then:  the unlisted 198.51.100.9 is killed (kill-states did run) and the
	 *        permitted 198.51.100.7 is NOT (pre-fix either bug killed it: the
	 *        misspelt config path made the suppression set empty, and the inner
	 *        'continue' skipped nothing — 'continue 2' skips the state).
	 */
	public function test_permit_customlist_bare_ip_spares_state_others_still_killed(): void
	{
		$this->seedConfig(lists_v4: [[
			'aliasname' => 'pfbpermit',
			'action'    => 'Permit_Outbound',
			'custom'    => base64_encode(self::V4_PERMIT),
		]]);
		$this->seedStates($this->v4State(self::V4_PERMIT), $this->v4State(self::V4_ADDR, 54322));
		$this->seedTableMatches(self::V4_PERMIT, self::V4_ADDR);

		$kills = $this->runRemoveStates();

		$this->assertStringContainsString(
			self::V4_ADDR,
			$kills,
			'the non-permitted ' . self::V4_ADDR . " must be killed (proves the pass ran) — kill log was:\n{$kills}"
		);
		$this->assertStringNotContainsString(
			self::V4_PERMIT,
			$kills,
			'the Permit-customlist IP ' . self::V4_PERMIT . " must be excluded from clearing — kill log was:\n{$kills}"
		);
	}

	/**
	 * Scenario (#705) — an explicit-CIDR 'Permit_*' entry spares only members.
	 *
	 * Given: a v4 Permit custom list holding 198.51.100.0/29 (no '/32' append),
	 *        one state inside the CIDR (198.51.100.5) and one outside
	 *        (198.51.100.99), both v4-table members.
	 * When:  pfb_remove_states() runs.
	 * Then:  the inside IP survives, the outside IP is killed — the exclusion is
	 *        real subnet membership, not list-presence.
	 */
	public function test_permit_customlist_cidr_spares_members_only(): void
	{
		$this->seedConfig(lists_v4: [[
			'aliasname' => 'pfbpermitcidr',
			'action'    => 'Permit_Both',
			'custom'    => base64_encode('198.51.100.0/29'),
		]]);
		$this->seedStates($this->v4State('198.51.100.5'), $this->v4State('198.51.100.99', 54322));
		$this->seedTableMatches('198.51.100.5', '198.51.100.99');

		$kills = $this->runRemoveStates();

		$this->assertStringContainsString(
			'198.51.100.99',
			$kills,
			"198.51.100.99 lies outside the permitted /29 and must be killed — kill log was:\n{$kills}"
		);
		$this->assertStringNotContainsString(
			'198.51.100.5',
			$kills,
			"198.51.100.5 lies inside the permitted 198.51.100.0/29 and must survive — kill log was:\n{$kills}"
		);
	}

	/**
	 * Scenario (#705) — the v6 list type feeds the suppression set too.
	 *
	 * Given: an IPv6 Permit group's Custom Source holding 3fff::7/128, and
	 *        v6-table-matched states for 3fff::7 and 3fff::9.
	 * When:  pfb_remove_states() runs.
	 * Then:  3fff::7 survives, 3fff::9 is killed — the config walk reads both
	 *        families' groups.
	 */
	public function test_permit_customlist_v6_row_spares_v6_state(): void
	{
		$this->seedConfig(lists_v6: [[
			'aliasname' => 'pfbpermitv6',
			'action'    => 'Permit_Outbound',
			'custom'    => base64_encode(self::V6_PERMIT . '/128'),
		]]);
		$this->seedStates($this->v6State(self::V6_PERMIT), $this->v6State(self::V6_ADDR));
		$this->seedTableMatches(self::V6_PERMIT, self::V6_ADDR);

		$kills = $this->runRemoveStates();

		$this->assertStringContainsString(
			self::V6_ADDR,
			$kills,
			'the non-permitted ' . self::V6_ADDR . " must be killed — kill log was:\n{$kills}"
		);
		$this->assertStringNotContainsString(
			self::V6_PERMIT,
			$kills,
			'the v6 Permit-customlist IP ' . self::V6_PERMIT . " must survive — kill log was:\n{$kills}"
		);
	}

	/**
	 * Scenario (#705, negative branch) — a 'Deny_*' custom list does NOT suppress.
	 *
	 * Given: the SAME custom entry as the bare-IP scenario but on a Deny-action
	 *        list, with a table-matched state for it.
	 * When:  pfb_remove_states() runs.
	 * Then:  the IP is killed — only 'Permit_*' actions feed the suppression set
	 *        (pins the strpos($list['action'], 'Permit_') filter as a real branch).
	 */
	public function test_deny_customlist_does_not_suppress(): void
	{
		$this->seedConfig(lists_v4: [[
			'aliasname' => 'pfbdenycustom',
			'action'    => 'Deny_Outbound',
			'custom'    => base64_encode(self::V4_PERMIT),
		]]);
		$this->seedStates($this->v4State(self::V4_PERMIT));
		$this->seedTableMatches(self::V4_PERMIT);

		$kills = $this->runRemoveStates();

		$this->assertStringContainsString(
			self::V4_PERMIT,
			$kills,
			'a Deny-action custom list must NOT spare ' . self::V4_PERMIT . " — kill log was:\n{$kills}"
		);
	}

	/** Issue #6119: a Custom Source that the Permit group has off permits nothing. */
	public function test_permit_customlist_that_is_off_does_not_suppress(): void
	{
		$this->seedConfig(lists_v4: [['aliasname' => 'pfbpermit', 'action' => 'Permit_Outbound', 'custom' => base64_encode(self::V4_PERMIT), 'state' => 'Disabled']]);
		$this->seedStates($this->v4State(self::V4_PERMIT));
		$this->seedTableMatches(self::V4_PERMIT);

		$this->assertStringContainsString(self::V4_PERMIT, $this->runRemoveStates());
	}

	// --- ADR-53 P7 — suppression exclusion is prefix-aware, both families ---
	//
	// pfb_remove_states() previously excluded suppressed IPs via an exact-IP
	// hashmap ('/32' entries verbatim + a subnetv4_expand() '/24' materialisation),
	// which could only express a bare host or an exact '/24'. These scenarios
	// prove the wiring itself (not just the pure pfb_ip_suppressed() helper,
	// covered in isolation by KillstatesSuppressionTest.php): a state inside a
	// containing suppression entry is spared, a sibling outside it is still
	// killed.

	/**
	 * Scenario (ADR-53 P7, red->green) — a v4 '/16' suppression entry spares a
	 * contained state; the old mechanism could only express '/32' or '/24'.
	 *
	 * Given: v4suppression = '198.51.0.0/16', a table-matched state inside it
	 *        (198.51.100.9) and a table-matched sibling outside it
	 *        (198.52.100.9).
	 * When:  pfb_remove_states() runs.
	 * Then:  198.51.100.9 survives (the suppression exclusion), 198.52.100.9 is
	 *        killed (proves the pass still runs and is not over-suppressing).
	 *        FAILS pre-Phase-7: the old exact-map/subnetv4_expand() block cannot
	 *        express a '/16' entry, so 198.51.100.9 would have been killed too.
	 */
	public function test_v4_suppression_slash16_spares_contained_state_others_still_killed(): void
	{
		$contained = '198.51.100.9';
		$outside   = '198.52.100.9';

		$this->seedConfig();
		$this->seedV4Suppression('198.51.0.0/16');
		$this->seedStates($this->v4State($contained), $this->v4State($outside, 54322));
		$this->seedTableMatches($contained, $outside);

		$kills = $this->runRemoveStates();

		$this->assertStringNotContainsString(
			$contained,
			$kills,
			"{$contained} lies inside the suppressed 198.51.0.0/16 and must survive — kill log was:\n{$kills}"
		);
		$this->assertStringContainsString(
			$outside,
			$kills,
			"{$outside} lies outside the suppressed range and must be killed — kill log was:\n{$kills}"
		);
	}

	/**
	 * Scenario (ADR-53 P7, red->green — an UNEXPECTED second bug this swap also
	 * fixes) — a legacy exact '/32' v4 suppression entry spares its state.
	 *
	 * ADR-53 §2.2 asks Phase 7 to keep "existing /32 + /24 user entries...
	 * working identically" -- expected to be a pure oracle (green both sides).
	 * It is NOT: investigation traced a PRE-EXISTING, unrelated bug in the old
	 * $pfb_local plumbing this phase deletes. The suppression foreach's own
	 * array_flip() (old code, now removed) hands back a hashmap keyed by IP;
	 * the LATER "Remove any duplicate IPs" step (`array_flip(array_unique(...))`,
	 * untouched by this phase -- it still governs local-IP/DNS-server exact
	 * match, out of scope) blindly re-flips that same array. Any hashmap-shaped
	 * input arriving pre-flipped (suppression's own flip, and
	 * pfb_collect_localip()'s own internal flip) gets double-flipped back into
	 * a plain list, AND array_unique()'s value-based comparison silently drops
	 * whichever entries collide on their (arbitrary, position-derived) former
	 * index. Empirically confirmed off-appliance (php -r trace) with both empty
	 * and populated local-IP/DNS data: v4suppression's own /32 exact-match
	 * NEVER reliably worked via $pfb_local. This phase's swap moves suppression
	 * off that fragile plumbing entirely onto the standalone pfb_ip_suppressed()
	 * scan, incidentally fixing this too -- the local-IP/DNS half of the same
	 * bug is untouched (still fragile, out of this phase's scope).
	 *
	 * Given: v4suppression = '198.51.100.55/32', a table-matched state for it
	 *        and a table-matched sibling that is NOT suppressed.
	 * When:  pfb_remove_states() runs.
	 * Then:  198.51.100.55 survives, the sibling is killed. FAILS pre-Phase-7
	 *        (the double-flip bug above), not merely pre-existing-and-still-broken.
	 */
	public function test_v4_suppression_legacy_slash32_now_reliably_spares_state(): void
	{
		$suppressed = '198.51.100.55';
		$sibling    = '198.51.100.56';

		$this->seedConfig();
		$this->seedV4Suppression("{$suppressed}/32");
		$this->seedStates($this->v4State($suppressed), $this->v4State($sibling, 54322));
		$this->seedTableMatches($suppressed, $sibling);

		$kills = $this->runRemoveStates();

		$this->assertStringNotContainsString(
			$suppressed,
			$kills,
			"the exactly-suppressed {$suppressed} must survive — kill log was:\n{$kills}"
		);
		$this->assertStringContainsString(
			$sibling,
			$kills,
			"the non-suppressed sibling {$sibling} must be killed — kill log was:\n{$kills}"
		);
	}

	/**
	 * Scenario (ADR-53 P7, red->green) — a v6 '/64' suppression entry spares a
	 * contained state. Before this phase, v6suppression was not read by
	 * pfb_remove_states() AT ALL, so this is red for any v6 entry, not just a
	 * containing mask.
	 *
	 * Given: v6suppression = '3fff:0:0:1::/64' (RFC 9637 documentation range —
	 *        NOT 2001:db8::/32, which may validate as reserved under
	 *        FILTER_FLAG_NO_RES_RANGE depending on PHP version, same rationale
	 *        as V6_ADDR/V6_PERMIT above), a table-matched state inside it
	 *        (3fff:0:0:1::9) and a table-matched sibling outside it
	 *        (3fff:0:0:2::9).
	 * When:  pfb_remove_states() runs.
	 * Then:  the contained state survives, the outside sibling is killed.
	 *        FAILS pre-Phase-7: v6suppression was never consulted, so the
	 *        contained state would have been killed too.
	 */
	public function test_v6_suppression_slash64_spares_contained_state_others_still_killed(): void
	{
		$contained = '3fff:0:0:1::9';
		$outside   = '3fff:0:0:2::9';

		// Precondition (not theater): both fixture addresses must validate as
		// PUBLIC under this PHP's NO_PRIV/NO_RES flags, or the branch under test
		// is never reached (same rationale as the class's V6_ADDR precondition).
		foreach ([$contained, $outside] as $addr) {
			$this->assertNotFalse(
				filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE),
				"{$addr} must validate as public IPv6 under NO_PRIV|NO_RES on this PHP — pick a different fixture address"
			);
		}

		$this->seedConfig();
		$this->seedV6Suppression('3fff:0:0:1::/64');
		$this->seedStates($this->v6State($contained), $this->v6State($outside));
		$this->seedTableMatches($contained, $outside);

		$kills = $this->runRemoveStates();

		$this->assertStringNotContainsString(
			$contained,
			$kills,
			"{$contained} lies inside the suppressed 3fff:0:0:1::/64 and must survive — kill log was:\n{$kills}"
		);
		$this->assertStringContainsString(
			$outside,
			$kills,
			"{$outside} lies outside the suppressed range and must be killed — kill log was:\n{$kills}"
		);
	}

	/**
	 * Scenario (#769) — local IPs collected by pfb_collect_localip() spare their
	 * states, both families.
	 *
	 * Given: a NAT rule whose target is the (public, otherwise-killable)
	 *        198.51.100.44 and a bare-address v6 VIP 3fff::44 — pfb_collect_localip()
	 *        folds both into its IP-keyed local map — plus a table-matched address
	 *        state per family.
	 * When:  pfb_remove_states() runs.
	 * Then:  both addresses are killed (proves the pass ran) and neither local IP is.
	 *        FAILS pre-fix (both families): the "Remove any duplicate IPs" step
	 *        re-flipped the already-flipped local map (array_flip(array_unique())),
	 *        turning its IP keys back into integers, so isset($pfb_local[$s_ip])
	 *        never matched.
	 */
	public function test_local_ips_from_collect_localip_spare_states_both_families_others_still_killed(): void
	{
		$local4 = '198.51.100.44';
		$local6 = '3fff::44';

		// Precondition (not theater): the v6 fixture must be PUBLIC to this PHP's
		// filter, or the v6 branch under test is never reached.
		$this->assertNotFalse(
			filter_var($local6, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE),
			"{$local6} must validate as public IPv6 under NO_PRIV|NO_RES on this PHP — pick a different fixture address"
		);

		$this->seedConfig();
		$GLOBALS['config']['nat']['rule'] = [['target' => $local4]];
		// Bare-address VIP (no subnet_bits) rides pfb_collect_localip()'s is_ipaddr() branch.
		$GLOBALS['config']['virtualip']['vip'] = [['subnet' => $local6]];
		$this->seedStates(
			$this->v4State($local4),
			$this->v4State(self::V4_ADDR, 54322),
			$this->v6State($local6),
			$this->v6State(self::V6_ADDR)
		);
		$this->seedTableMatches($local4, self::V4_ADDR, $local6, self::V6_ADDR);

		$kills = $this->runRemoveStates();

		$this->assertStringContainsString(
			self::V4_ADDR,
			$kills,
			'the non-local ' . self::V4_ADDR . " must be killed (proves the v4 pass ran) — kill log was:\n{$kills}"
		);
		$this->assertStringContainsString(
			self::V6_ADDR,
			$kills,
			'the non-local ' . self::V6_ADDR . " must be killed (proves the v6 pass ran) — kill log was:\n{$kills}"
		);
		$this->assertStringNotContainsString(
			$local4,
			$kills,
			"the pfb_collect_localip()-sourced {$local4} must be excluded from clearing — kill log was:\n{$kills}"
		);
		$this->assertStringNotContainsString(
			$local6,
			$kills,
			"the pfb_collect_localip()-sourced {$local6} must be excluded from clearing — kill log was:\n{$kills}"
		);
	}

	/**
	 * Scenario (#769, regression pin) — configured DNS servers spare their states,
	 * both families.
	 *
	 * Given: get_dns_servers() returning a v4 and a v6 server (both public,
	 *        table-matched, with live states), plus a table-matched address per
	 *        family.
	 * When:  pfb_remove_states() runs.
	 * Then:  both addresses are killed, neither DNS server is. Deliberately green
	 *        pre-fix too (the plain DNS list happened to survive the old re-flip
	 *        with IP keys) — this pins the accidental-working side so the #769
	 *        shape normalisation (array_fill_keys, no re-flip) cannot regress it.
	 */
	public function test_dns_server_states_spared_both_families_others_still_killed(): void
	{
		$dns4 = '198.51.100.53';
		$dns6 = '3fff::53';

		// Precondition (not theater): the v6 fixture must be PUBLIC to this PHP's
		// filter, or the v6 branch under test is never reached.
		$this->assertNotFalse(
			filter_var($dns6, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE),
			"{$dns6} must validate as public IPv6 under NO_PRIV|NO_RES on this PHP — pick a different fixture address"
		);

		$this->seedConfig();
		$GLOBALS['pfb_test_dns_servers'] = [$dns4, $dns6];
		$this->seedStates(
			$this->v4State($dns4),
			$this->v4State(self::V4_ADDR, 54322),
			$this->v6State($dns6),
			$this->v6State(self::V6_ADDR)
		);
		$this->seedTableMatches($dns4, self::V4_ADDR, $dns6, self::V6_ADDR);

		$kills = $this->runRemoveStates();

		$this->assertStringContainsString(
			self::V4_ADDR,
			$kills,
			'the non-DNS ' . self::V4_ADDR . " must be killed (proves the v4 pass ran) — kill log was:\n{$kills}"
		);
		$this->assertStringContainsString(
			self::V6_ADDR,
			$kills,
			'the non-DNS ' . self::V6_ADDR . " must be killed (proves the v6 pass ran) — kill log was:\n{$kills}"
		);
		$this->assertStringNotContainsString(
			$dns4,
			$kills,
			"the configured DNS server {$dns4} must be excluded from clearing — kill log was:\n{$kills}"
		);
		$this->assertStringNotContainsString(
			$dns6,
			$kills,
			"the configured DNS server {$dns6} must be excluded from clearing — kill log was:\n{$kills}"
		);
	}

	// --- Every address on every state-line shape, the matched table, batched tests ---

	/**
	 * One row per `pfctl -vv -s state` line shape. Each line holds exactly one address
	 * that is neither local nor reserved (the victim); every other address on the
	 * line is private or ULA, so the existing exclusions must drop it.
	 *
	 * The third element lists every address on the line; the fake pfctl reports
	 * all of them as table members, so only the exclusions can spare one.
	 *
	 * @return array<string, array{string, string, list<string>}>
	 */
	public static function stateShapeProvider(): array
	{
		return [
			'6-field inbound, remote end on the right' => [
				'em0 tcp 192.168.1.1:22 <- 198.51.100.9:50000 ESTABLISHED:ESTABLISHED', '198.51.100.9', ['192.168.1.1', '198.51.100.9'],
			],
			'6-field outbound, remote end on the right' => [
				'em0 tcp 192.168.1.1:50000 -> 198.51.100.9:443 SYN_SENT:CLOSED', '198.51.100.9', ['192.168.1.1', '198.51.100.9'],
			],
			'6-field without ports' => [
				'em0 gre 192.168.1.1 <- 198.51.100.9 MULTIPLE:MULTIPLE', '198.51.100.9', ['192.168.1.1', '198.51.100.9'],
			],
			'7-field A <- B (C), translation address in parentheses' => [
				'em0 tcp 192.168.1.10:80 <- 10.0.0.5:50000 (198.51.100.9:50000) ESTABLISHED:ESTABLISHED', '198.51.100.9', ['192.168.1.10', '10.0.0.5', '198.51.100.9'],
			],
			'7-field A (B) -> C, translation address in parentheses' => [
				'em0 tcp 10.0.2.15:5000 (198.51.100.9:5000) -> 10.0.0.9:80 SYN_SENT:CLOSED', '198.51.100.9', ['10.0.2.15', '198.51.100.9', '10.0.0.9'],
			],
			'8-field A (B) <- C (D)' => [
				'em0 tcp 10.0.0.1:80 (198.51.100.9:80) <- 10.0.0.2:5555 (10.0.0.3:5555) ESTABLISHED:ESTABLISHED', '198.51.100.9', ['10.0.0.1', '198.51.100.9', '10.0.0.2', '10.0.0.3'],
			],
			'6-field IPv6 inbound, remote end on the right' => [
				'em0 tcp fd00::1[22] <- 3fff::9[50000] ESTABLISHED:ESTABLISHED', '3fff::9', ['fd00::1', '3fff::9'],
			],
			'8-field IPv6 A (B) <- C (D)' => [
				'em0 tcp fd00::1[80] (3fff::9[80]) <- fd00::2[5555] (fd00::3[5555]) ESTABLISHED:ESTABLISHED', '3fff::9', ['fd00::1', '3fff::9', 'fd00::2', 'fd00::3'],
			],
		];
	}

	/**
	 * Scenario — every address on every state-line shape is examined.
	 *
	 * Given: a state line of the given shape on a pfB interface, and the fake
	 *        pfctl reporting EVERY address on that line as a table member.
	 * When:  pfb_remove_states() runs.
	 * Then:  the one non-local, non-reserved address is killed, wherever it sits
	 *        on the line (either end, or a NAT translation address in
	 *        parentheses), and no private or ULA address is killed: the local
	 *        and reserved exclusions still apply to every address.
	 */
	#[DataProvider('stateShapeProvider')]
	public function test_every_address_on_every_state_line_shape_is_examined(string $line, string $victim, array $all): void
	{
		$this->seedConfig();
		$this->seedStates($line);
		$this->seedTableMatches(...$all);

		$kills = $this->runRemoveStates();

		$this->assertSame(
			[$victim],
			$this->killedHosts($kills),
			"only {$victim} may be killed from the line '{$line}' — kill log was:\n{$kills}"
		);
	}

	/**
	 * Scenario — a Deny Outbound rule with a Custom Source tests the pfB_ table.
	 *
	 * Given: the only rule is `block from <CustomSrc> to <pfB_pfbunit_v4>` (the
	 *        pfB_ alias is the DESTINATION), and a state to a table member.
	 * When:  pfb_remove_states() runs.
	 * Then:  the state is killed and the removal log names pfB_pfbunit_v4, the
	 *        side of the rule that holds the pfB_ alias, not the Custom Source.
	 */
	public function test_custom_source_rule_tests_the_pfb_table_on_the_destination(): void
	{
		$this->seedConfig();
		$GLOBALS['config']['aliases']['alias'][] = ['type' => 'host', 'name' => 'CustomSrc', 'descr' => ''];
		$GLOBALS['config']['filter']['rule'] = [
			['type' => 'block', 'source' => ['address' => 'CustomSrc'], 'destination' => ['address' => 'pfB_pfbunit_v4'], 'descr' => ''],
		];
		$this->seedStates($this->v4State(self::V4_ADDR));
		$this->seedTableMatches(self::V4_ADDR);

		$kills = $this->runRemoveStates();

		$this->assertSame([self::V4_ADDR], $this->killedHosts($kills), "kill log was:\n{$kills}");
		$this->assertStringContainsString(
			'[ pfB_pfbunit_v4 ] Removed',
			$this->removalLog(),
			"the removal must name the pfB_ table — log was:\n" . $this->removalLog()
		);
	}

	/**
	 * Scenario (pin) — an inverted pfB_ side is not a kill candidate.
	 *
	 * Given: the only rule is `block from <CustomSrc> to ! <pfB_pfbunit_v4>`.
	 * When:  pfb_remove_states() runs with a table-matched state.
	 * Then:  nothing is tested or killed: a `not` side never contributes a table.
	 */
	public function test_inverted_pfb_side_is_not_a_kill_candidate(): void
	{
		$this->seedConfig();
		$GLOBALS['config']['filter']['rule'] = [
			['type' => 'block', 'source' => ['address' => 'CustomSrc'], 'destination' => ['address' => 'pfB_pfbunit_v4', 'not' => ''], 'descr' => ''],
		];
		$this->seedStates($this->v4State(self::V4_ADDR));
		$this->seedTableMatches(self::V4_ADDR);

		$kills = $this->runRemoveStates();

		$this->assertSame([], $this->killedHosts($kills), "kill log was:\n{$kills}");
		$this->assertSame('', $this->tableTests(), 'no table may be tested');
	}

	/**
	 * Scenario — the table test is batched: one fork per table, not per address.
	 *
	 * Given: 40 distinct public IPv4 states, all members of pfB_pfbunit_v4, and
	 *        no IPv6 state.
	 * When:  pfb_remove_states() runs.
	 * Then:  pfB_pfbunit_v4 is tested exactly once, with all 40 addresses in one
	 *        file, pfB_pfbunit_v6 is not tested at all, and all 40 are killed.
	 */
	public function test_table_test_is_one_batched_fork_per_table(): void
	{
		$this->seedConfig();
		$victims = [];
		$lines = [];
		for ($i = 10; $i < 50; $i++) {
			$victims[] = "198.51.100.{$i}";
			$lines[] = $this->v4State("198.51.100.{$i}", 50000 + $i);
		}
		$this->seedStates(...$lines);
		$this->seedTableMatches(...$victims);

		$kills = $this->runRemoveStates();

		$this->assertSame("pfB_pfbunit_v4 40\n", $this->tableTests(), 'one batched test of 40 addresses on the v4 table only');
		$this->assertSame($victims, $this->killedHosts($kills), "kill log was:\n{$kills}");
	}

	/**
	 * Scenario — a failed table test is logged, never read as "no match".
	 *
	 * Given: pfctl answering "Table does not exist." for pfB_pfbunit_v4, and a
	 *        state to an address that would otherwise be tested against it.
	 * When:  pfb_remove_states() runs.
	 * Then:  nothing is killed and the log names the table and pfctl's error.
	 */
	public function test_failed_table_test_is_logged(): void
	{
		$this->seedConfig();
		$this->seedStates($this->v4State(self::V4_ADDR));
		$this->seedTableMatches(self::V4_ADDR);
		putenv('PFB_FAKE_MISSING_TABLE=pfB_pfbunit_v4');

		$kills = $this->runRemoveStates();

		$this->assertSame([], $this->killedHosts($kills), "kill log was:\n{$kills}");
		$this->assertMatchesRegularExpression(
			'/\[ pfB_pfbunit_v4 \] table test failed: pfctl: Table does not exist\./',
			$this->removalLog()
		);
	}

	/** A pass in which a table test failed says so at its end, whether or not another table held an address. */
	public function test_a_pass_with_a_failed_table_test_ends_as_incomplete(): void
	{
		$incomplete = 'Kill States is incomplete: a table could not be tested, so connections of its addresses may remain';
		$this->seedConfig();
		$this->seedStates($this->v4State(self::V4_ADDR), $this->v6State(self::V6_ADDR));
		$this->seedTableMatches();

		$this->runRemoveStates();
		$this->assertStringContainsString('No matching states found', $this->removalLog());
		$this->assertStringNotContainsString($incomplete, $this->removalLog());

		file_put_contents($GLOBALS['pfb']['log'], '');
		putenv('PFB_FAKE_MISSING_TABLE=pfB_pfbunit_v4');
		$this->runRemoveStates();
		$this->assertStringContainsString($incomplete, $this->removalLog());
		$this->assertStringNotContainsString('No matching states found', $this->removalLog());

		file_put_contents($GLOBALS['pfb']['log'], '');
		$this->seedTableMatches(self::V6_ADDR);
		$this->assertSame([self::V6_ADDR], $this->killedHosts($this->runRemoveStates()));
		$this->assertStringContainsString($incomplete, $this->removalLog());
	}

	/**
	 * Scenario — the log records what was examined, so a miss is not silent.
	 *
	 * Given: a 7-field v4 state (two private addresses and the victim), a 6-field
	 *        v6 state (two public addresses), a state on a non-pfB interface, and
	 *        a pfB-interface line of an unrecognised shape.
	 * When:  pfb_remove_states() runs with no table match.
	 * Then:  the log counts 3 pfB-interface lines, 5 distinct addresses examined,
	 *        1 IPv4 and 2 IPv6 addresses tested against 2 tables, and 1 line of
	 *        an unrecognised shape skipped.
	 */
	public function test_log_counts_what_was_examined(): void
	{
		$this->seedConfig();
		$this->seedStates(
			$this->v4State(self::V4_ADDR),
			$this->v6State(self::V6_ADDR),
			'em9 tcp 198.51.100.77:5000 -> 198.51.100.78:80 SYN_SENT:CLOSED',
			'em0 tcp garbled'
		);

		$this->runRemoveStates();
		$log = $this->removalLog();

		$this->assertStringContainsString(
			'Kill States examined [ 3 ] state line(s) on pfB interfaces and [ 5 ] address(es); '
			. 'tested [ 1 ] IPv4 and [ 2 ] IPv6 address(es) against [ 2 ] table(s)',
			$log
		);
		$this->assertStringContainsString('[ 1 ] state line(s) of an unrecognised format skipped', $log);
	}

	/**
	 * Scenario (pin) — a repeated state line is reported once.
	 *
	 * Given: the same table-matched state line twice in the state dump.
	 * When:  pfb_remove_states() runs.
	 * Then:  the removal report lists that line once.
	 */
	public function test_repeated_state_line_is_reported_once(): void
	{
		$this->seedConfig();
		$line = $this->v4State(self::V4_ADDR);
		$this->seedStates($line, $line);
		$this->seedTableMatches(self::V4_ADDR);

		$this->runRemoveStates();

		$this->assertSame(1, substr_count($this->removalLog(), $line), "log was:\n" . $this->removalLog());
	}

	/**
	 * Scenario — the `pfctl -T test -v` parser takes only "M" (match) lines.
	 *
	 * Given: verbose test output with a match per family, a negated-entry match
	 *        ("X"), the summary line, and an error line.
	 * When:  pfb_pfctl_test_verbose_matches() parses it.
	 * Then:  only the two "M" addresses are returned, keyed for lookup.
	 */
	public function test_verbose_test_parser_takes_match_lines_only(): void
	{
		$out = [
			'M  198.51.100.9',
			'X !198.51.100.11',
			'M  3fff::9',
			'2/4 addresses match.',
			'pfctl: Table does not exist.',
		];

		$this->assertSame(
			['198.51.100.9' => TRUE, '3fff::9' => TRUE],
			pfb_pfctl_test_verbose_matches($out)
		);
	}

	/**
	 * Scenario — the batched table test is bounded by its chunk size.
	 *
	 * Given: 7 addresses, 3 of them table members, and a chunk size of 3.
	 * When:  pfb_pfctl_table_test() runs.
	 * Then:  pfctl is forked 3 times (3 + 3 + 1 addresses), the 3 members are
	 *        returned, and no error is reported.
	 */
	public function test_batched_table_test_is_bounded_by_chunk_size(): void
	{
		$addrs = [];
		for ($i = 1; $i <= 7; $i++) {
			$addrs[] = "198.51.100.{$i}";
		}
		$this->seedTableMatches('198.51.100.2', '198.51.100.5', '198.51.100.7');

		$result = pfb_pfctl_table_test('pfB_pfbunit_v4', $addrs, $GLOBALS['pfb']['pfctl'], "{$this->root}/batch", 3);

		$this->assertSame("pfB_pfbunit_v4 3\npfB_pfbunit_v4 3\npfB_pfbunit_v4 1\n", $this->tableTests());
		$this->assertSame(
			['matched' => ['198.51.100.2' => TRUE, '198.51.100.5' => TRUE, '198.51.100.7' => TRUE], 'error' => ''],
			$result
		);
		$this->assertFileDoesNotExist("{$this->root}/batch", 'the address file is removed after the test');
	}

	/** @return array<string, array{int, list<int>, int}> addresses, the listed ones, and the pfctl runs that find them by count */
	public static function countOnlyProvider(): array
	{
		return [
			'none'            => [64, [], 1],
			'all'             => [64, range(1, 64), 2],
			'the first'       => [64, [1], 8],
			'the last'        => [64, [64], 8],
			'one in the middle, an odd number of addresses' => [61, [31], 7],
			'neighbours over the middle' => [64, [32, 33], 13],
			'all but one'     => [64, array_values(array_diff(range(1, 64), [20])), 8],
			'one address'     => [1, [1], 2],
		];
	}

	/** A pfctl that only counts the matches: halving finds them, and one last run confirms them. */
	#[DataProvider('countOnlyProvider')]
	public function test_matches_are_found_by_their_count(int $total, array $listed, int $runs): void
	{
		$ip = static fn (int $i): string => "198.51.100.{$i}";
		$listed = array_map($ip, $listed);
		$this->seedTableMatches(...$listed);
		putenv('PFB_FAKE_COUNT_ONLY=1');

		$result = pfb_pfctl_table_test('pfB_pfbunit_v4', array_map($ip, range(1, $total)), $GLOBALS['pfb']['pfctl'], "{$this->root}/batch");

		ksort($result['matched'], SORT_NATURAL);
		$this->assertSame(['matched' => array_fill_keys($listed, TRUE), 'error' => ''], $result);
		$this->assertSame($runs, substr_count($this->tableTests(), "\n"), $this->tableTests());
	}

	/** A pfctl that dies after its summary and before its last match line: the count finds the address it did not name. */
	public function test_a_match_that_pfctl_counts_but_does_not_name_is_found(): void
	{
		$this->seedTableMatches('198.51.100.1', '198.51.100.3');
		$bin = "{$this->root}/pfctl_cut.sh";
		file_put_contents($bin, "#!/bin/sh\n" . escapeshellarg($GLOBALS['pfb']['pfctl']) . " \"\$@\" 2>&1 | grep -v '^M  198.51.100.3$'\nexit 139\n");
		chmod($bin, 0755);

		$result = pfb_pfctl_table_test('pfB_pfbunit_v4', ['198.51.100.1', '198.51.100.2', '198.51.100.3', '198.51.100.4'], $bin, "{$this->root}/batch");

		ksort($result['matched'], SORT_NATURAL);
		$this->assertSame(['matched' => ['198.51.100.1' => TRUE, '198.51.100.3' => TRUE], 'error' => ''], $result);
	}

	/** @return array<string, array{string, string}> what a pfctl prints for four addresses, one line per run, and the error */
	public static function badCountProvider(): array
	{
		return [
			'no number'              => ['x/4 addresses match.', 'x/4 addresses match.'],
			'another total'          => ['1/5 addresses match.', '1/5 addresses match.'],
			'more than were tested'  => ['5/4 addresses match.', '5/4 addresses match.'],
			'a half that fails'      => ["1/4 addresses match.\npfctl: Table does not exist.", 'pfctl: Table does not exist.'],
			'a half above the whole' => ["1/4 addresses match.\n2/2 addresses match.", 'the table changed during the test'],
			'a half with too few'    => ["3/4 addresses match.\n0/2 addresses match.", 'the table changed during the test'],
			'the found ones are gone' => ["2/4 addresses match.\n2/2 addresses match.\n0/2 addresses match.", 'the table changed during the test'],
		];
	}

	/** Counts that cannot be read, or do not agree, are a failed test and name no address. */
	#[DataProvider('badCountProvider')]
	public function test_a_count_that_does_not_hold_is_a_failed_test(string $runs, string $error): void
	{
		file_put_contents("{$this->root}/runs", "{$runs}\n");
		$bin = "{$this->root}/pfctl_runs.sh";
		file_put_contents($bin, "#!/bin/sh\nf=" . escapeshellarg("{$this->root}/runs") . "\nhead -n 1 \"\$f\"\nsed 1d \"\$f\" > \"\$f.new\"\nmv \"\$f.new\" \"\$f\"\n");
		chmod($bin, 0755);

		$result = pfb_pfctl_table_test('pfB_pfbunit_v4', ['198.51.100.1', '198.51.100.2', '198.51.100.3', '198.51.100.4'], $bin, "{$this->root}/batch");

		$this->assertSame(['matched' => [], 'error' => $error], $result);
		$this->assertSame('', trim((string) file_get_contents("{$this->root}/runs")), 'every scripted run was asked for');
		$this->assertFileDoesNotExist("{$this->root}/batch");
	}

	/** @return array<string, array{string, array<mixed>}> cases that a match missed, or one too many, would fail */
	public static function countOnlyPassProvider(): array
	{
		$cases = [];
		foreach ([
			'test_public_ipv6_state_completes_and_kills_when_table_matched', 'test_permit_customlist_bare_ip_spares_state_others_still_killed',
			'test_v4_suppression_slash16_spares_contained_state_others_still_killed', 'test_v6_suppression_slash64_spares_contained_state_others_still_killed',
			'test_local_ips_from_collect_localip_spare_states_both_families_others_still_killed', 'test_dns_server_states_spared_both_families_others_still_killed',
			'test_custom_source_rule_tests_the_pfb_table_on_the_destination',
			'test_ks_marked_pass_rule_contributes_its_table', 'test_every_permit_entry_spares_its_address',
			'test_floating_state_is_judged_by_the_interface_it_was_made_on', 'test_suppression_lists_spare_nothing_while_suppression_is_off',
		] as $test) {
			$cases[$test] = [$test, []];
		}
		foreach (['test_every_address_on_every_state_line_shape_is_examined' => self::stateShapeProvider(),
			'test_wan_neighbours_are_killed_and_local_addresses_spared' => self::wanSubnetProvider()] as $test => $rows) {
			foreach ($rows as $name => $row) {
				$cases["{$test}: {$name}"] = [$test, array_values($row)];
			}
		}
		return $cases;
	}

	#[DataProvider('countOnlyPassProvider')]
	public function test_the_pass_on_a_pf_that_only_counts(string $test, array $row): void
	{
		putenv('PFB_FAKE_COUNT_ONLY=1');
		$this->$test(...$row);
	}

	/**
	 * Firewall-owned NAT addresses without a VIP, one row per config source.
	 * 198.51.100.201 is the owned address in every row.
	 *
	 * @return array<string, array{array<string, mixed>}>
	 */
	public static function natOwnedProvider(): array
	{
		return [
			'outbound NAT target, other subnet' => [[
				'nat' => ['outbound' => ['mode' => 'hybrid', 'rule' => [['target' => 'other-subnet', 'targetip' => '198.51.100.200', 'targetip_subnet' => '30']]]],
			]],
			'outbound NAT target, single address' => [[
				'nat' => ['outbound' => ['mode' => 'advanced', 'rule' => [['target' => '198.51.100.201']]]],
			]],
			'outbound NAT target, host alias pool' => [[
				'nat' => ['outbound' => ['mode' => 'hybrid', 'rule' => [['target' => 'NatPool']]]],
				'alias' => ['type' => 'host', 'name' => 'NatPool', 'address' => '198.51.100.222 198.51.100.201', 'descr' => ''],
			]],
			'1:1 NAT external address' => [[
				'nat' => ['onetoone' => [['external' => '198.51.100.201', 'source' => ['address' => '192.168.1.10']]]],
			]],
			'1:1 NAT external subnet' => [[
				'nat' => ['onetoone' => [['external' => '198.51.100.200', 'source' => ['address' => '192.168.1.8/29']]]],
			]],
			'outbound NAT target, routed pool (address + subnet bits)' => [[
				'nat' => ['outbound' => ['mode' => 'hybrid', 'rule' => [['target' => '198.51.100.200', 'target_subnet' => '30']]]],
			]],
			'outbound NAT target, nested alias pool' => [[
				'nat' => ['outbound' => ['mode' => 'hybrid', 'rule' => [['target' => 'NatPool']]]],
				'aliases' => [
					['type' => 'host', 'name' => 'NatPool', 'address' => '198.51.100.222 NatInner', 'descr' => ''],
					['type' => 'host', 'name' => 'NatInner', 'address' => 'NatPool 198.51.100.201', 'descr' => ''],
				],
			]],
			'outbound NAT target, alias pool holding a range' => [[
				'nat' => ['outbound' => ['mode' => 'hybrid', 'rule' => [['target' => 'NatPool']]]],
				'aliases' => [['type' => 'host', 'name' => 'NatPool', 'address' => '198.51.100.200-198.51.100.203', 'descr' => '']],
			]],
			'1:1 NAT, internal side an interface net' => [[
				'nat' => ['onetoone' => [['external' => '198.51.100.200', 'source' => ['network' => 'lan']]]],
				'subnet' => ['lan' => '29'],
			]],
			'port forward, external address' => [[
				'nat' => ['rule' => [['interface' => 'wan', 'destination' => ['address' => '198.51.100.201', 'port' => '443'], 'target' => '192.168.1.10']]],
				'interfaces' => ['wan' => ['if' => 'em0', 'ipaddr' => '203.0.113.2', 'subnet' => '24']], 'gateway' => ['wan'],
			]],
			'port forward on a WAN whose only gateway is an IPv6 one' => [[
				'nat' => ['rule' => [['interface' => 'wan', 'destination' => ['address' => '198.51.100.201'], 'target' => '192.168.1.10']]],
				'interfaces' => ['wan' => ['if' => 'em0', 'ipaddr' => '203.0.113.2', 'subnet' => '24']], 'gatewayv6' => ['wan'],
			]],
			'port forward, external subnet' => [[
				'nat' => ['rule' => [['interface' => 'wan', 'destination' => ['address' => '198.51.100.200/30'], 'target' => '192.168.1.10']]],
			]],
			'port forward, alias of external addresses, on an interface group' => [[
				'nat' => ['rule' => [['interface' => 'WanGroup', 'destination' => ['address' => 'NatPool'], 'target' => '192.168.1.10']]],
				'alias' => ['type' => 'host', 'name' => 'NatPool', 'address' => '198.51.100.222 198.51.100.201', 'descr' => ''],
			]],
		];
	}

	/**
	 * Scenario — an IPv6 1:1 rule whose internal side is an interface net owns its range.
	 *
	 * Given: a 1:1 rule with external 3fff::200 and internal side the LAN net, LAN's
	 *        IPv6 prefix length 126 (no IPv4 one), and a state whose address
	 *        3fff::201 is in that range, both it and the victim table-matched.
	 * When:  pfb_remove_states() runs.
	 * Then:  only the victim is killed: the IPv6 prefix length sized the range.
	 */
	public function test_ipv6_interface_net_one_to_one_range_is_excluded(): void
	{
		$this->seedConfig();
		$GLOBALS['config']['nat'] = ['onetoone' => [['external' => '3fff::200', 'source' => ['network' => 'lan']]]];
		$GLOBALS['pfb_test_interface_subnetv6'] = ['lan' => '126'];
		$this->seedStates('em0 tcp 3fff::201[5000] -> ' . self::V6_ADDR . '[80] SYN_SENT:CLOSED');
		$this->seedTableMatches('3fff::201', self::V6_ADDR);

		$kills = $this->runRemoveStates();

		$this->assertSame([self::V6_ADDR], $this->killedHosts($kills), "kill log was:\n{$kills}");
	}

	/**
	 * Scenario — a firewall-owned NAT address is never a kill candidate.
	 *
	 * Given: an outbound-NAT, 1:1 NAT or port forward address the firewall owns without a VIP
	 *        (198.51.100.201), a NAT state whose post-NAT address is that address,
	 *        and the fake pfctl reporting both it and the remote victim as table
	 *        members.
	 * When:  pfb_remove_states() runs.
	 * Then:  only the victim is killed: killing by the firewall's own NAT address
	 *        would clear every state translated through it.
	 */
	#[DataProvider('natOwnedProvider')]
	public function test_firewall_owned_nat_address_is_excluded(array $seed): void
	{
		$this->seedConfig();
		$GLOBALS['config']['nat'] = $seed['nat'];
		if (isset($seed['alias'])) {
			$GLOBALS['config']['aliases']['alias'][] = $seed['alias'];
		}
		foreach ($seed['aliases'] ?? [] as $alias) {
			$GLOBALS['config']['aliases']['alias'][] = $alias;
		}
		$GLOBALS['config']['interfaces'] = $seed['interfaces'] ?? [];
		$GLOBALS['pfb_test_interfaces_with_gateway'] = $seed['gateway'] ?? [];
		$GLOBALS['pfb_test_interfaces_with_gatewayv6'] = $seed['gatewayv6'] ?? [];
		$GLOBALS['pfb_test_interface_subnet'] = $seed['subnet'] ?? [];
		$this->seedStates('em0 tcp 198.51.100.201:5000 (192.168.1.10:5000) -> 198.51.100.9:80 SYN_SENT:CLOSED');
		$this->seedTableMatches('198.51.100.201', self::V4_ADDR);

		$kills = $this->runRemoveStates();

		$this->assertSame([self::V4_ADDR], $this->killedHosts($kills), "kill log was:\n{$kills}");
	}

	/** @return array<string, array{array<string, mixed>, bool}> an NPt entry, and whether 3fff:5::9 is one of its addresses */
	public static function nptProvider(): array
	{
		$ula = ['address' => 'fd00:5::/64'];
		$typed = ['source' => $ula, 'destination' => ['address' => '3FFF:5::/64']];
		return [
			'a typed prefix'                   => [$typed, TRUE],
			'one address'                      => [['source' => ['address' => 'fd00:5::9'], 'destination' => ['address' => '3FFF:5:0::9']], TRUE],
			'the prefix of a tracked interface' => [['source' => $ula, 'destination' => ['network' => 'lan/64']], TRUE],
			'another prefix'                   => [['source' => $ula, 'destination' => ['address' => '3fff:6::/64']], FALSE],
			'a disabled entry'                 => [['disabled' => ''] + $typed, FALSE],
			'an inverted internal prefix'      => [['source' => $ula + ['not' => '']] + $typed, FALSE],
			'an inverted external prefix'      => [['destination' => $typed['destination'] + ['not' => '']] + $typed, FALSE],
			'an entry without its prefixes'    => [['source' => '', 'destination' => ''], FALSE],
		];
	}

	/** The external prefix of an NPt entry is the firewall's; pfSense makes no rule of a disabled or inverted entry. */
	#[DataProvider('nptProvider')]
	public function test_the_external_prefix_of_npt_is_excluded(array $entry, bool $owned): void
	{
		$this->seedConfig();
		$GLOBALS['config']['nat'] = ['npt' => [['interface' => 'wan'] + $entry]];
		if (isset($entry['destination']['network'])) {
			$GLOBALS['config']['interfaces'] = ['lan' => ['if' => 'em1', 'ipaddr' => 'none', 'ipaddrv6' => 'track6']];
			$GLOBALS['pfb_test_configured_ipv6'] = ['lan' => '3fff:5::1'];
			$GLOBALS['pfb_test_interface_subnetv6'] = ['lan' => '64'];
		}
		$this->seedStates('em0 tcp 3fff:5::9[5000] (fd00:5::9[5000]) -> ' . self::V6_ADDR . '[80] ESTABLISHED:ESTABLISHED');
		$this->seedTableMatches('3fff:5::9', self::V6_ADDR);

		$this->assertSame($owned ? [self::V6_ADDR] : ['3fff:5::9', self::V6_ADDR], $this->killedHosts($this->runRemoveStates()));
	}

	/**
	 * Disabled NAT rules, one row per config source. 198.51.100.201 would be the
	 * owned address if the rule were enabled.
	 *
	 * @return array<string, array{0: array<string, mixed>, 1?: array<string, array<string, string>>}>
	 */
	public static function disabledNatProvider(): array
	{
		$forward = ['interface' => 'wan', 'destination' => ['address' => '198.51.100.201'], 'target' => '192.168.1.10'];
		return [
			'disabled port forward' => [['rule' => [['disabled' => ''] + $forward]]],
			'"No RDR" port forward' => [['rule' => [['nordr' => ''] + $forward]]],
			'port forward of every other address' => [['rule' => [['destination' => ['address' => '198.51.100.201', 'not' => '']] + $forward]]],
			'port forward of a remote address, on the LAN' => [
				['rule' => [['interface' => 'lan'] + $forward]], ['lan' => ['if' => 'em1', 'ipaddr' => '192.168.1.1', 'subnet' => '24']]],
			'disabled outbound NAT rule' => [['outbound' => ['mode' => 'hybrid', 'rule' => [['target' => '198.51.100.201', 'disabled' => '']]]]],
			'disabled 1:1 NAT rule' => [['onetoone' => [['external' => '198.51.100.201', 'source' => ['address' => '192.168.1.10'], 'disabled' => '']]]],
			'outbound "Do not NAT" rule' => [['outbound' => ['mode' => 'hybrid', 'rule' => [['target' => '198.51.100.201', 'nonat' => '']]]]],
			'1:1 "Do not BINAT" rule' => [['onetoone' => [['external' => '198.51.100.201', 'source' => ['address' => '192.168.1.10'], 'nobinat' => '']]]],
			'outbound rule in automatic mode' => [['outbound' => ['mode' => 'automatic', 'rule' => [['target' => '198.51.100.201']]]]],
			'outbound rule in disabled mode' => [['outbound' => ['mode' => 'disabled', 'rule' => [['target' => '198.51.100.201']]]]],
			'outbound rule with no mode saved' => [['outbound' => ['rule' => [['target' => '198.51.100.201']]]]],
		];
	}

	/**
	 * Scenario — a NAT rule pf does not load or that translates nothing owns no address.
	 *
	 * Given: a NAT rule that is disabled, a "Do not NAT" / "Do not BINAT" / "No RDR" rule, a port
	 *        forward of every other address or for connections that leave the LAN, or an outbound
	 *        rule while outbound NAT is not in advanced or hybrid mode, whose address
	 *        198.51.100.201 is a table-matched remote peer on a state line.
	 * When:  pfb_remove_states() runs.
	 * Then:  both that peer and the victim are killed: a retired translation
	 *        address is not the firewall's.
	 */
	#[DataProvider('disabledNatProvider')]
	public function test_disabled_nat_rule_excludes_nothing(array $nat, array $interfaces = []): void
	{
		$this->seedConfig();
		$GLOBALS['config']['interfaces'] = $interfaces;
		$GLOBALS['config']['nat'] = $nat;
		$this->seedStates('em0 tcp 198.51.100.201:5000 -> 198.51.100.9:80 SYN_SENT:CLOSED');
		$this->seedTableMatches('198.51.100.201', self::V4_ADDR);

		$kills = $this->runRemoveStates();

		$this->assertSame([self::V4_ADDR, '198.51.100.201'], $this->killedHosts($kills), "kill log was:\n{$kills}");
	}

	/**
	 * Scenario — an IPv6 NAT address written in a non-canonical form is still excluded.
	 *
	 * Given: a 1:1 NAT external address typed as 3FFF:0:0::201 and a state line
	 *        where pfctl prints it as 3fff::201, both it and the victim table-matched.
	 * When:  pfb_remove_states() runs.
	 * Then:  only the victim is killed.
	 */
	public function test_ipv6_nat_address_is_matched_in_canonical_form(): void
	{
		$this->seedConfig();
		$GLOBALS['config']['nat'] = ['onetoone' => [['external' => '3FFF:0:0::201', 'source' => ['address' => 'fd00::10']]]];
		$this->seedStates('em0 tcp 3fff::201[5000] -> ' . self::V6_ADDR . '[80] SYN_SENT:CLOSED');
		$this->seedTableMatches('3fff::201', self::V6_ADDR);

		$kills = $this->runRemoveStates();

		$this->assertSame([self::V6_ADDR], $this->killedHosts($kills), "kill log was:\n{$kills}");
	}

	/** A DNS server and a port forward's target spare their address however it was typed; a scoped address does not stop the pass. */
	public function test_typed_ipv6_addresses_are_matched_in_canonical_form(): void
	{
		$this->seedConfig();
		$GLOBALS['pfb_test_dns_servers'] = ['3FFF:9:0::53', 'fe80::1%em0'];
		$GLOBALS['config']['nat'] = ['rule' => [['target' => '3fff:9:0:0::80']]];
		$this->seedStates($this->v6InState('3fff:9::53'), $this->v6InState('3fff:9::80'), $this->v6InState(self::V6_ADDR));
		$this->seedTableMatches('3fff:9::53', '3fff:9::80', self::V6_ADDR);

		$this->assertSame([self::V6_ADDR], $this->killedHosts($this->runRemoveStates()));
	}

	/**
	 * Scenario — a pass rule marked [ks] still contributes its pfB_ table.
	 *
	 * Given: the only rule naming the v4 pfB_ alias is a pass rule whose
	 *        description carries [ks], and a table-matched victim.
	 * When:  pfb_remove_states() runs.
	 * Then:  the victim is killed.
	 */
	public function test_ks_marked_pass_rule_contributes_its_table(): void
	{
		$this->seedConfig();
		$GLOBALS['config']['filter']['rule'] = [
			['type' => 'pass', 'source' => ['address' => 'pfB_pfbunit_v4'], 'descr' => 'pfB_pfbunit_v4 [ks]'],
		];
		$this->seedStates($this->v4State(self::V4_ADDR));
		$this->seedTableMatches(self::V4_ADDR);

		$kills = $this->runRemoveStates();

		$this->assertSame([self::V4_ADDR], $this->killedHosts($kills), "kill log was:\n{$kills}");
	}

	/** pfSense loads no disabled rule: its table blocks nothing, so it ends no state. */
	public function test_a_disabled_rule_contributes_no_table(): void
	{
		$this->seedConfig();
		$GLOBALS['config']['filter']['rule'][0]['disabled'] = '';
		$this->seedStates($this->v4State(self::V4_ADDR), $this->v6State(self::V6_ADDR));
		$this->seedTableMatches(self::V4_ADDR, self::V6_ADDR);

		$this->assertSame([self::V6_ADDR], $this->killedHosts($this->runRemoveStates()));
	}

	/**
	 * Scenario — an address matched by one table is not tested against the next.
	 *
	 * Given: two v4 pfB_ tables on block rules and one table-matched victim.
	 * When:  pfb_remove_states() runs.
	 * Then:  only the first table is tested (one fork, one address), and the
	 *        removal is reported against it.
	 */
	public function test_an_address_matched_by_one_table_is_not_tested_again(): void
	{
		$this->seedConfig();
		$GLOBALS['config']['aliases']['alias'][] = ['type' => 'urltable', 'name' => 'pfB_second_v4', 'descr' => 'pfBlockerNG unit'];
		$GLOBALS['config']['filter']['rule'][] = ['type' => 'block', 'source' => ['address' => 'pfB_second_v4'], 'descr' => ''];
		$this->seedStates($this->v4State(self::V4_ADDR));
		$this->seedTableMatches(self::V4_ADDR);

		$this->runRemoveStates();

		$this->assertSame("pfB_pfbunit_v4 1\n", $this->tableTests());
		$this->assertStringContainsString('[ pfB_pfbunit_v4 ] Removed', $this->removalLog());
	}

	/**
	 * Scenario — with no line on another interface, the log does not mention them.
	 *
	 * Given: one pfB-interface state and nothing else.
	 * When:  pfb_remove_states() runs.
	 * Then:  the log carries no "on other interfaces skipped" line.
	 */
	public function test_log_omits_other_interfaces_when_there_are_none(): void
	{
		$this->seedConfig();
		$this->seedStates($this->v4State(self::V4_ADDR));

		$this->runRemoveStates();

		$this->assertStringNotContainsString('on other interfaces skipped', $this->removalLog());
	}

	/**
	 * Scenario — blank lines in the state dump are not counted as state lines.
	 *
	 * Given: a pfB-interface state, a line on another interface, and blank lines.
	 * When:  pfb_remove_states() runs.
	 * Then:  the log counts 1 pfB-interface line and 1 line on other interfaces.
	 */
	public function test_blank_state_lines_are_not_counted(): void
	{
		$this->seedConfig();
		$this->seedStates($this->v4State(self::V4_ADDR), '', 'em9 tcp 198.51.100.77:5000 -> 198.51.100.78:80 SYN_SENT:CLOSED', '   ');

		$this->runRemoveStates();
		$log = $this->removalLog();

		$this->assertStringContainsString('Kill States examined [ 1 ] state line(s) on pfB interfaces', $log);
		$this->assertStringContainsString('[ 1 ] state line(s) on other interfaces skipped', $log);
	}

	/**
	 * Scenario — a failed state dump stops the pass with its error.
	 *
	 * Given: `pfctl -vv -s state` fails ("pfctl: /dev/pf: Permission denied", exit 1).
	 * When:  pfb_remove_states() runs.
	 * Then:  the log names the failure, nothing is counted, tested or killed.
	 */
	public function test_failed_state_dump_is_logged_and_stops_the_pass(): void
	{
		$this->seedConfig();
		putenv('PFB_FAKE_STATES_FAIL=pfctl: /dev/pf: Permission denied');
		$this->seedTableMatches(self::V4_ADDR);

		$kills = $this->runRemoveStates();
		$log = $this->removalLog();

		$this->assertStringContainsString('Kill States skipped: pfctl -vv -s state failed: pfctl: /dev/pf: Permission denied', $log);
		$this->assertStringNotContainsString('Kill States examined', $log);
		$this->assertSame('', $kills);
		$this->assertSame('', $this->tableTests());
	}

	/**
	 * Scenario — a dump that breaks off after some states stops the pass too.
	 *
	 * Given: pfctl prints a table-matched state, then fails.
	 * When:  pfb_remove_states() runs.
	 * Then:  the log has pfctl's error, not the state, and nothing is killed.
	 */
	public function test_state_dump_that_breaks_off_kills_nothing(): void
	{
		$this->seedConfig();
		$this->seedStates($this->v4State(self::V4_ADDR));
		$this->seedTableMatches(self::V4_ADDR);
		putenv("PFB_FAKE_STATES_FAIL=No ALTQ support in kernel\npfctl: DIOCGETSTATES: Cannot allocate memory");

		$kills = $this->runRemoveStates();

		$this->assertStringContainsString('Kill States skipped: pfctl -vv -s state failed: pfctl: DIOCGETSTATES: Cannot allocate memory', $this->removalLog());
		$this->assertSame('', $kills);
	}

	/** More on stderr than a pipe holds (64 KiB) must not stop pfctl. */
	public function test_long_pfctl_stderr_does_not_stop_the_pass(): void
	{
		$this->seedConfig();
		$this->seedStates($this->v4State(self::V4_ADDR));
		$this->seedTableMatches(self::V4_ADDR);
		putenv('PFB_FAKE_STATES_NOISE=200000');

		$this->assertSame([self::V4_ADDR], $this->killedHosts($this->runRemoveStates()), $this->removalLog());
	}

	public function test_pfctl_that_cannot_start_is_a_failed_dump(): void
	{
		$this->seedConfig();
		$GLOBALS['pfb']['pfctl'] = "{$this->root}/no_pfctl";

		$kills = $this->runRemoveStates();
		$log = $this->removalLog();

		$this->assertStringContainsString('Kill States skipped: pfctl -vv -s state failed: it could not start', $log);
		$this->assertStringNotContainsString('No Firewall States found', $log);
		$this->assertStringNotContainsString('Kill States examined', $log);
		$this->assertSame('', $kills);
	}

	/** pfctl's error is logged as a state line is: escaped and cut at 200 bytes. */
	public function test_pfctl_error_is_escaped_and_cut_in_the_log(): void
	{
		$this->seedConfig();
		putenv("PFB_FAKE_STATES_FAIL=pfctl: \x1b[31m" . str_repeat('x', 300));

		$this->runRemoveStates();

		$this->assertStringContainsString('failed: pfctl: \033[31m' . str_repeat('x', 188) . "\n", $this->removalLog());
	}

	/**
	 * Scenario — the Suppression lists spare addresses only while Suppression is on.
	 *
	 * Given: both lists hold a table-matched state's address, and Suppression is off, so that the tables hold it too.
	 * When:  pfb_remove_states() runs.
	 * Then:  both addresses are killed.
	 */
	public function test_suppression_lists_spare_nothing_while_suppression_is_off(): void
	{
		$this->seedConfig();
		$GLOBALS['pfb']['supp'] = PfbToggle::Off;
		$this->seedV4Suppression(self::V4_ADDR . '/32');
		$this->seedV6Suppression(self::V6_ADDR . '/128');
		$this->seedStates($this->v4State(self::V4_ADDR), $this->v6State(self::V6_ADDR));
		$this->seedTableMatches(self::V4_ADDR, self::V6_ADDR);

		$this->assertSame([self::V4_ADDR, self::V6_ADDR], $this->killedHosts($this->runRemoveStates()));
	}

	/**
	 * Interfaces and virtual IPs, the interfaces with a gateway, and the table-matched addresses that are killed and spared.
	 *
	 * @return array<string, array{array<string, mixed>, list<string>, list<string>}>
	 */
	public static function wanSubnetProvider(): array
	{
		$wan  = ['if' => 'em0', 'ipaddr' => '198.51.100.1', 'subnet' => '24', 'gateway' => 'WANGW'];
		$lan  = ['if' => 'em1', 'ipaddr' => '203.0.113.1', 'subnet' => '24'];
		$vip  = static fn (string $mode, string $subnet, string $bits, string $on = 'wan'): array =>
			['mode' => $mode, 'subnet' => $subnet, 'subnet_bits' => $bits, 'interface' => $on, 'uniqid' => $subnet];
		$v6   = static fn (string $if, string $ipaddr = 'none'): array => ['if' => $if, 'ipaddr' => $ipaddr];
		$bare = ['if' => 'em0', 'ipaddr' => 'dhcp'];
		return [
			'WAN /24: a neighbour, not the own address' => [['interfaces' => ['wan' => $wan]], ['198.51.100.9'], ['198.51.100.1']],
			'WAN /20: a neighbour, not the own address' => [
				['interfaces' => ['wan' => ['ipaddr' => '198.51.96.1', 'subnet' => '20'] + $wan]], ['198.51.100.9'], ['198.51.96.1']],
			'a public network behind the firewall' => [['interfaces' => ['wan' => $wan, 'lan' => $lan]], ['198.51.100.9'], ['203.0.113.9']],
			'an IP alias and a CARP address on a WAN' => [
				['interfaces' => ['wan' => $bare], 'vips' => [$vip('ipalias', '198.51.100.20', '24'), $vip('carp', '203.0.113.20', '20')]],
				['198.51.100.9', '203.0.113.9'], ['198.51.100.20', '203.0.113.20']],
			'an IP alias on a CARP address of a WAN' => [
				['interfaces' => ['wan' => $bare], 'vips' => [
					['uniqid' => 'c1'] + $vip('carp', '203.0.113.20', '32'), $vip('ipalias', '198.51.100.20', '24', '_vipc1')]],
				['198.51.100.9'], ['198.51.100.20', '203.0.113.20']],
			'an IP alias on a CARP address that is gone' => [
				['interfaces' => ['wan' => $bare], 'vips' => [$vip('ipalias', '198.51.100.20', '24', '_vip_gone_1')]], [], ['198.51.100.9']],
			'a range a WAN answers for' => [
				['interfaces' => ['wan' => $bare], 'vips' => [$vip('proxyarp', '198.51.100.0', '28'), $vip('other', '203.0.113.0', '28')]],
				['198.51.100.99'], ['198.51.100.9', '203.0.113.9']],
			'an IP alias behind the firewall' => [
				['interfaces' => ['wan' => $wan, 'lan' => $lan], 'vips' => [$vip('ipalias', '192.0.2.1', '24', 'lan')]], [], ['192.0.2.9']],
			'an IPv6 WAN: a neighbour, not the own address' => [
				['interfaces' => ['wan' => $v6('em0'), 'lan' => $v6('em1')], 'v6' => ['wan' => '3fff:1::1', 'lan' => '3fff:2::1']],
				['3fff:1::9'], ['3fff:1::1', '3fff:2::9']],
			'an IPv6 alias on a WAN, as typed' => [
				['interfaces' => ['wan' => $v6('em0')], 'vips' => [$vip('ipalias', '3FFF:3:0::1', '64')]], ['3fff:3::9'], ['3fff:3::1']],
			'an IPv6 CARP address on a WAN, and an alias on it' => [
				['interfaces' => ['wan' => $v6('em0')], 'vips' => [
					['uniqid' => 'c1'] + $vip('carp', '3fff:3::1', '64'), $vip('ipalias', '3fff:4::1', '64', '_vipc1')]],
				['3fff:3::9', '3fff:4::9'], ['3fff:3::1', '3fff:4::1']],
			'an IPv6 alias behind the firewall' => [
				['interfaces' => ['wan' => $v6('em0'), 'lan' => $v6('em1')], 'vips' => [$vip('ipalias', '3fff:3::1', '64', 'lan')]],
				[], ['3fff:3::1', '3fff:3::9']],
			'a WAN with a DHCPv6 and a SLAAC address' => [
				['interfaces' => ['wan' => $v6('em0')], 'v6' => ['wan' => '3fff:1::1'], 'ifaddrs' => ['em0' => ['3fff:1::1', '3fff:4::1']]],
				['3fff:1::9', '3fff:4::9'], ['3fff:1::1', '3fff:4::1']],
			'a PPPoE WAN whose IPv6 is on the port below' => [
				['interfaces' => ['wan' => $v6('pppoe0', 'pppoe')], 'real6' => ['wan' => 'em0'],
					'ifaddrs' => ['pppoe0' => ['3fff:1::1'], 'em0' => ['3fff:4::1']]],
				['3fff:4::9'], ['3fff:1::1', '3fff:4::1']],
			'a DHCP WAN with a second address' => [
				['interfaces' => ['wan' => $bare], 'ifaddrs' => ['em0' => ['198.51.100.1', '203.0.113.1']]],
				['198.51.100.9', '203.0.113.9'], ['198.51.100.1', '203.0.113.1']],
			'a WAN that is a member of a bridge' => [
				['interfaces' => ['wan' => $wan, 'lan' => ['if' => 'em1', 'ipaddr' => 'none']], 'bridge' => 'lan,wan',
					'vips' => [$vip('ipalias', '203.0.113.20', '24')]],
				[], ['198.51.100.1', '198.51.100.9', '203.0.113.9']],
			'a WAN that is a bridge' => [
				['interfaces' => ['wan' => ['if' => 'bridge0'] + $wan], 'bridge' => 'opt1,opt2'], [], ['198.51.100.1', '198.51.100.9']],
			'an IPv6 WAN that is a member of a bridge' => [
				['interfaces' => ['wan' => $v6('em0')], 'v6' => ['wan' => '3fff:1::1'], 'bridge' => 'lan,wan'], [], ['3fff:1::1', '3fff:1::9']],
			'a WAN beside a bridge' => [
				['interfaces' => ['wan' => $wan], 'bridge' => 'opt1,opt2'], ['198.51.100.9'], ['198.51.100.1']],
			'the clients of an OpenVPN server' => [
				['interfaces' => ['wan' => $v6('ovpns1')], 'v6' => ['wan' => '3fff:1::1']], [], ['3fff:1::1', '3fff:1::9']],
			'the IPv4 clients of an OpenVPN server' => [
				['interfaces' => ['wan' => ['if' => 'ovpns1']], 'ip' => ['wan' => '198.51.100.1'], 'bits' => ['wan' => '24'],
					'ifaddrs' => ['ovpns1' => ['198.51.100.1']]],
				['203.0.113.9'], ['198.51.100.1', '198.51.100.9']],
			'an OpenVPN server that is down' => [
				['interfaces' => ['wan' => ['if' => 'ovpns1']]], ['198.51.100.9'], []],
			'the IPv4 far end of an OpenVPN client' => [
				['interfaces' => ['wan' => ['if' => 'ovpnc1']], 'ip' => ['wan' => '198.51.100.1'], 'bits' => ['wan' => '24'],
					'ifaddrs' => ['ovpnc1' => ['198.51.100.1']]],
				['198.51.100.9'], ['198.51.100.1']],
			'the far end of an OpenVPN client' => [
				['interfaces' => ['wan' => $v6('ovpnc1')], 'v6' => ['wan' => '3fff:1::1']], ['3fff:1::9'], ['3fff:1::1']],
		];
	}

	/**
	 * Scenario — a listed host in a WAN's own subnet is killed; the firewall's addresses and the networks behind it are not.
	 *
	 * @param array<string, mixed> $seed
	 * @param list<string> $killed
	 * @param list<string> $spared
	 */
	#[DataProvider('wanSubnetProvider')]
	public function test_wan_neighbours_are_killed_and_local_addresses_spared(array $seed, array $killed, array $spared): void
	{
		$this->seedConfig();
		$GLOBALS['config']['interfaces'] = $seed['interfaces'];
		$GLOBALS['config']['virtualip']['vip'] = $seed['vips'] ?? [];
		$GLOBALS['config']['bridges']['bridged'] = isset($seed['bridge']) ? [['bridgeif' => 'bridge0', 'members' => $seed['bridge']]] : [];
		$all = [...$killed, ...$spared];
		$ipv6 = str_contains($all[0], ':');
		$GLOBALS['pfb_test_interfaces_with_gateway'] = $ipv6 ? [] : ['wan'];
		$GLOBALS['pfb_test_interfaces_with_gatewayv6'] = $ipv6 ? ['wan'] : [];
		$GLOBALS['pfb_test_interface_ip'] = $seed['ip'] ?? [];
		$GLOBALS['pfb_test_interface_subnet'] = $seed['bits'] ?? [];
		$GLOBALS['pfb_test_configured_ipv6'] = $seed['v6'] ?? [];
		$GLOBALS['pfb_test_real_interface'] = array_map(static fn (array $if): string => $if['if'], $seed['interfaces']);
		$GLOBALS['pfb_test_real_interface_inet6'] = $seed['real6'] ?? [];
		$GLOBALS['pfb_test_ifaddrs'] = $seed['ifaddrs'] ?? [];
		$GLOBALS['pfb_test_interface_subnetv6'] = array_map(static fn (): string => '64', $seed['v6'] ?? []);
		$this->seedStates(...array_map(fn (string $ip): string => str_contains($ip, ':') ? $this->v6InState($ip) : $this->v4State($ip), $all));
		$this->seedTableMatches(...$all);

		$this->assertSame($killed, $this->killedHosts($this->runRemoveStates()), $this->removalLog());
	}

	/** One state as `pfctl -vv -s state` prints it on FreeBSD, with the interface it was made on when it floats. */
	private function verboseState(string $line, string $origif = ''): string
	{
		return "{$line}\n   [3673298563 + 65537] wscale 8  [2556266855 + 65792] wscale 8\n"
			. "   age 00:00:04, expires in 23:59:56, 2:1 pkts, 112:60 bytes, rule 1\n   id: 18f32b6b00000000 creatorid: 565e0ff9"
			. ($origif === '' ? '' : "\n   origif: {$origif}");
	}

	/**
	 * Scenario — a floating state is judged by the interface it was made on.
	 *
	 * Given: floating states ("all") made on the pfB interface and on another one, one that names no interface, and an
	 *        interface-bound state after each kind, also with another "origif", all with table-matched addresses.
	 * When:  pfb_remove_states() runs.
	 * Then:  those of the pfB interface are killed, the others counted and left alone.
	 */
	public function test_floating_state_is_judged_by_the_interface_it_was_made_on(): void
	{
		$this->seedConfig();
		$state = static fn (string $if, string $ip): string => "{$if} tcp 203.0.113.1:41479 -> {$ip}:80       ESTABLISHED:ESTABLISHED";
		$this->seedStates(
			$this->verboseState($state('all', '198.51.100.11'), self::IFACE),
			$this->verboseState($state('all', '198.51.100.12'), 'em1'),
			$this->verboseState($state('em1', '198.51.100.13')),
			$this->verboseState($state('all', '198.51.100.14')),
			$this->verboseState($state(self::IFACE, '198.51.100.15')),
			$this->verboseState('all tcp 3fff:2::9[80] <- 3fff:1::2[53147]       ESTABLISHED:ESTABLISHED', self::IFACE),
			$this->verboseState($state(self::IFACE, '198.51.100.16'), 'em1'),
			$this->verboseState($state('em1', '198.51.100.17'), self::IFACE)
		);
		$this->seedTableMatches('198.51.100.11', '198.51.100.12', '198.51.100.13', '198.51.100.14', '198.51.100.15', '3fff:2::9',
			'198.51.100.16', '198.51.100.17');

		$kills = $this->runRemoveStates();
		$log = $this->removalLog();

		$this->assertSame(['198.51.100.11', '198.51.100.15', '198.51.100.16', '3fff:2::9'], $this->killedHosts($kills), $log);
		$this->assertStringContainsString('examined [ 4 ] state line(s) on pfB interfaces', $log);
		$this->assertStringContainsString('[ 3 ] state line(s) on other interfaces skipped', $log);
		$this->assertStringContainsString('[ 1 ] floating state(s) without an interface skipped, first: all tcp 203.0.113.1:41479 -> 198.51.100.14:80', $log);
		$this->assertStringNotContainsString('origif', $log);
	}

	/** A stand-in pfctl for the batched table test that prints $out (stdout) and exits $rc. */
	private function scriptedPfctl(string $out, int $rc): string
	{
		$bin = "{$this->root}/pfctl_scripted.sh";
		file_put_contents($bin, "#!/bin/sh\nprintf '%s' " . escapeshellarg($out) . "\nexit {$rc}\n");
		chmod($bin, 0755);
		return $bin;
	}

	/**
	 * Scenario — indented table-test output is still read.
	 *
	 * Given: a pfctl that prints its match and summary lines indented.
	 * When:  pfb_pfctl_table_test() runs.
	 * Then:  the match is taken and no error is reported.
	 */
	public function test_table_test_reads_indented_output(): void
	{
		$bin = $this->scriptedPfctl("  M  198.51.100.9\n  1/1 addresses match.\n", 0);

		$this->assertSame(
			['matched' => ['198.51.100.9' => TRUE], 'error' => ''],
			pfb_pfctl_table_test('pfB_pfbunit_v4', ['198.51.100.9'], $bin, "{$this->root}/batch")
		);
	}

	/**
	 * Scenario — a table-test error is its first non-empty line.
	 *
	 * Given: a pfctl that prints two blank lines, then an error, and fails.
	 * When:  pfb_pfctl_table_test() runs.
	 * Then:  the error is that line, nothing matched.
	 */
	public function test_table_test_error_is_the_first_non_empty_line(): void
	{
		$bin = $this->scriptedPfctl("\n\npfctl: bad table\n", 1);

		$this->assertSame(
			['matched' => [], 'error' => 'pfctl: bad table'],
			pfb_pfctl_table_test('pfB_pfbunit_v4', ['198.51.100.9'], $bin, "{$this->root}/batch")
		);
	}

	/** A pfctl that prints nothing ran no test. */
	public function test_table_test_without_output_is_an_error(): void
	{
		$this->assertSame(
			['matched' => [], 'error' => 'no output'],
			pfb_pfctl_table_test('pfB_pfbunit_v4', ['198.51.100.9'], $this->scriptedPfctl('', 0), "{$this->root}/batch")
		);
	}

	/** Without its file of addresses pfctl is not asked: a file that an earlier run left could answer for them. */
	public function test_an_address_file_that_cannot_be_written_is_an_error(): void
	{
		$bin = $this->scriptedPfctl("M  198.51.100.9\n1/1 addresses match.\n", 0);

		$this->assertSame(
			['matched' => [], 'error' => "could not write {$this->root}/missing/batch"],
			pfb_pfctl_table_test('pfB_pfbunit_v4', ['198.51.100.9'], $bin, "{$this->root}/missing/batch")
		);
	}

	/**
	 * Scenario — every Permit custom list entry spares its own address.
	 *
	 * Given: a Permit custom list holding two bare addresses, each a table-matched
	 *        peer with its own state, and a table-matched victim.
	 * When:  pfb_remove_states() runs.
	 * Then:  only the victim is killed; the last Permit entry protects its address
	 *        as well as the first.
	 */
	public function test_every_permit_entry_spares_its_address(): void
	{
		$this->seedConfig([
			['aliasname' => 'permit', 'action' => 'Permit_Outbound', 'custom' => base64_encode(self::V4_PERMIT . "\r\n198.51.100.8")],
		]);
		$this->seedStates(
			$this->v4State(self::V4_PERMIT),
			$this->v4State('198.51.100.8', 54322),
			$this->v4State(self::V4_ADDR, 54323)
		);
		$this->seedTableMatches(self::V4_PERMIT, '198.51.100.8', self::V4_ADDR);

		$kills = $this->runRemoveStates();

		$this->assertSame([self::V4_ADDR], $this->killedHosts($kills), "kill log was:\n{$kills}");
	}

	/** A Permit custom list entry without a prefix length spares that one address, in either family. */
	public function test_permit_address_spares_no_neighbour(): void
	{
		$this->seedConfig(lists_v6: [['aliasname' => 'permit', 'action' => 'Permit_Outbound', 'custom' => base64_encode("3FFF:7::1\r\n3fff:8::/64")]]);
		$this->seedStates($this->v6InState('3fff:7::1'), $this->v6InState('3fff:7::2'), $this->v6InState('3fff:8::2'));
		$this->seedTableMatches('3fff:7::1', '3fff:7::2', '3fff:8::2');

		$this->assertSame(['3fff:7::2'], $this->killedHosts($this->runRemoveStates()));
	}

	/**
	 * Scenario — lines on other interfaces are counted, never taken as unrecognised.
	 *
	 * Given: one pfB-interface state and two lines on another interface: a
	 *        parsed one and one of an unrecognised shape.
	 * When:  pfb_remove_states() runs.
	 * Then:  the log counts 1 pfB-interface line and 2 lines on other interfaces
	 *        skipped, and reports no unrecognised line.
	 */
	public function test_log_counts_lines_on_other_interfaces(): void
	{
		$this->seedConfig();
		$this->seedStates(
			$this->v4State(self::V4_ADDR),
			'em9 tcp 198.51.100.77:5000 -> 198.51.100.78:80 SYN_SENT:CLOSED',
			'em9 tcp garbled'
		);

		$this->runRemoveStates();
		$log = $this->removalLog();

		$this->assertStringContainsString('Kill States examined [ 1 ] state line(s) on pfB interfaces', $log);
		$this->assertStringContainsString('[ 2 ] state line(s) on other interfaces skipped', $log);
		$this->assertStringNotContainsString('unrecognised format', $log);
	}

	/**
	 * Scenario — a Permit address spares only itself, not the rest of its line.
	 *
	 * Given: one state line whose LEFT address is on a Permit custom list and
	 *        whose right address is a table-matched victim.
	 * When:  pfb_remove_states() runs.
	 * Then:  the victim is killed and the Permit address is not.
	 */
	public function test_permit_address_does_not_spare_the_rest_of_its_line(): void
	{
		$this->seedConfig([
			['aliasname' => 'permit', 'action' => 'Permit_Outbound', 'custom' => base64_encode(self::V4_PERMIT)],
		]);
		$this->seedStates('em0 tcp ' . self::V4_PERMIT . ':5000 -> ' . self::V4_ADDR . ':80 SYN_SENT:CLOSED');
		$this->seedTableMatches(self::V4_PERMIT, self::V4_ADDR);

		$kills = $this->runRemoveStates();

		$this->assertSame([self::V4_ADDR], $this->killedHosts($kills), "kill log was:\n{$kills}");
	}

	/**
	 * Lines the state parser must refuse (counted as unrecognised, never killed).
	 *
	 * @return array<string, array{string}>
	 */
	public static function rejectedLineProvider(): array
	{
		return [
			'leading translation address' => ['em0 tcp (10.0.0.1:5) 198.51.100.9:80 -> 10.0.0.2:5 SYN_SENT:CLOSED'],
			'two translation addresses in a row' => ['em0 tcp 10.0.0.1:5 (10.0.0.3:5) (198.51.100.9:5) -> 10.0.0.2:5 X:Y'],
			'no arrow' => ['em0 tcp 10.0.0.1:5 198.51.100.9:80 SYN_SENT:CLOSED X'],
			'two arrows' => ['em0 tcp 10.0.0.1:5 -> 198.51.100.9:80 -> 10.0.0.2:5 X'],
			'5 fields' => ['em0 tcp 10.0.0.1:5 -> 198.51.100.9:80'],
			'9 fields' => ['em0 tcp 10.0.0.1:5 (10.0.0.3:5) <- 198.51.100.9:80 (10.0.0.4:5) X:Y extra'],
			'scoped IPv6' => ['em0 tcp fe80::1%em0[22] <- 3fff::9[5000] ESTABLISHED:ESTABLISHED'],
			'host name' => ['em0 tcp example.com:22 <- 198.51.100.9:5000 ESTABLISHED:ESTABLISHED'],
		];
	}

	/** Scenario — malformed state lines parse to NULL. */
	#[DataProvider('rejectedLineProvider')]
	public function test_state_line_parser_rejects_malformed_lines(string $line): void
	{
		$this->assertNull(pfb_state_line_addresses($line));
	}

	/** Scenario — a well-formed 8-field line yields all four addresses in order. */
	public function test_state_line_parser_returns_every_address(): void
	{
		$this->assertSame(
			['10.0.0.1', '198.51.100.9', '10.0.0.2', '10.0.0.3'],
			pfb_state_line_addresses("em0 tcp 10.0.0.1:80 (198.51.100.9:80) <- 10.0.0.2:5555\t(10.0.0.3:5555)  ESTABLISHED:ESTABLISHED\n")
		);
	}

	/**
	 * Scenario — a failed chunk stops the table test.
	 *
	 * Given: a missing table and 4 addresses with a chunk size of 2.
	 * When:  pfb_pfctl_table_test() runs.
	 * Then:  pfctl is forked once, the error is pfctl's message, nothing matched.
	 */
	public function test_failed_chunk_stops_the_table_test(): void
	{
		putenv('PFB_FAKE_MISSING_TABLE=pfB_pfbunit_v4');
		$this->seedTableMatches('198.51.100.1', '198.51.100.4');

		$result = pfb_pfctl_table_test('pfB_pfbunit_v4', ['198.51.100.1', '198.51.100.2', '198.51.100.3', '198.51.100.4'], $GLOBALS['pfb']['pfctl'], "{$this->root}/batch", 2);

		$this->assertSame("pfB_pfbunit_v4 2\n", $this->tableTests());
		$this->assertSame(['matched' => [], 'error' => 'pfctl: Table does not exist.'], $result);
	}

	/**
	 * Scenario — the log carries one escaped, capped sample of a skipped line.
	 *
	 * Given: two unrecognised pfB-interface lines, the first holding a control
	 *        byte and over 200 characters.
	 * When:  pfb_remove_states() runs.
	 * Then:  the log counts 2 skipped lines and shows the first one, its control
	 *        byte escaped and cut at 200 characters.
	 */
	public function test_log_samples_the_first_unrecognised_line(): void
	{
		$this->seedConfig();
		$first = "em0 tcp \x01" . str_repeat('x', 300);
		$this->seedStates($first, 'em0 tcp other');

		$this->runRemoveStates();
		$log = $this->removalLog();

		$this->assertStringContainsString(
			'[ 2 ] state line(s) of an unrecognised format skipped, first: em0 tcp \001' . str_repeat('x', 191) . "\n",
			$log
		);
		$this->assertStringNotContainsString("\x01", $log);
	}

	/** The hosts the kill log shows killed, in order, each once (source and destination kills fold). */
	private function killedHosts(string $kills): array
	{
		$hosts = [];
		foreach (preg_split('/\R/', trim($kills), -1, PREG_SPLIT_NO_EMPTY) as $argv) {
			$parts = explode(' ', $argv);
			$hosts[end($parts)] = TRUE;
		}
		return array_keys($hosts);
	}

	/** The fake pfctl's table-test log: one "<table> <address count>" line per fork. */
	private function tableTests(): string
	{
		$log = "{$this->root}/test.log";
		return is_file($log) ? (string) file_get_contents($log) : '';
	}
}
