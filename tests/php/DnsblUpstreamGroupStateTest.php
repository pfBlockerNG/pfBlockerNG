<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #3879: the built-in Upstream group is enabled in the DNSBL statistics (the widget's row) whenever the Update
 * runs with upstream-block detection active, and disabled otherwise. Issue #4303 removed the upstream observer, the only
 * detector, until #4346 restores it: every Update marks the row disabled, whether or not the Resolver forwards, and keeps
 * its block counter. Issue #3977: the Outpost apply writes these rows next to the groups Core published
 * (pfb_outpost_dnsbl_stats()), as the retired PHP Update did.
 */
#[CoversFunction('pfb_outpost_dnsbl_stats')]
#[CoversFunction('dnsbl_save_stats')]
final class DnsblUpstreamGroupStateTest extends TestCase
{
	private string $root;
	private array $priorPfb;
	private array $priorConfig;

	protected function setUp(): void
	{
		$this->priorPfb = $GLOBALS['pfb'];
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$GLOBALS['config'] = [];
		$this->root = sys_get_temp_dir() . '/pfb_dnsbl_upstream_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->root, 0700));
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'], [
			'dnsbl_info' => "{$this->root}/dnsbl.sqlite",
			'log' => "{$this->root}/pfblockerng.log",
			'errlog' => "{$this->root}/error.log",
			'metrics_lock' => "{$this->root}/metrics.lock",
			'sqlite_timeout' => 2000,
			// Every built-in feature is off unless a test turns it on.
			'dnsbl_idn' => PfbIdnMode::Off,
			'dnsbl_tld_allow' => PfbToggle::Off,
			'dnsbl_regex' => PfbToggle::Off,
		]);
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->priorPfb;
		$GLOBALS['config'] = $this->priorConfig;
		unset($GLOBALS['pfb_test_core_call']);
		rmdir_recursive($this->root);
	}

	/** Seed the statistics table as the gateway and an earlier Update left it, with the Upstream row in $upstreamEntries. */
	private function seed(string $upstreamEntries): void
	{
		$db = new SQLite3($GLOBALS['pfb']['dnsbl_info']);
		try {
			$this->assertTrue($db->exec('CREATE TABLE dnsbl (groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER)'));
			$stmt = $db->prepare("INSERT INTO dnsbl VALUES ('DNSBL_A', 'old', 5, 1), ('Upstream', 'old', :entries, 4)");
			$stmt->bindValue(':entries', $upstreamEntries, SQLITE3_TEXT);
			$this->assertNotFalse($stmt->execute(), $db->lastErrorMsg());
		} finally {
			$db->close();
		}
	}

	private function upstream(string $column): mixed
	{
		$db = new SQLite3($GLOBALS['pfb']['dnsbl_info'], SQLITE3_OPEN_READONLY);
		try {
			return $db->querySingle("SELECT {$column} FROM dnsbl WHERE groupname = 'Upstream'");
		} finally {
			$db->close();
		}
	}

	/** One Update over the seeded database: the Outpost apply writes the statistics of Core's one group, DNSBL_A. */
	private function update(): void
	{
		$this->assertTrue(pfb_outpost_dnsbl_stats([['name' => 'A', 'entries' => 5, 'changed' => FALSE]]), 'the statistics save succeeds');
	}

	private function entries(string $group): mixed
	{
		$db = new SQLite3($GLOBALS['pfb']['dnsbl_info'], SQLITE3_OPEN_READONLY);
		try {
			$stmt = $db->prepare('SELECT entries FROM dnsbl WHERE groupname = :group');
			$stmt->bindValue(':group', $group, SQLITE3_TEXT);
			$row = $stmt->execute()->fetchArray(SQLITE3_NUM);
			return $row === FALSE ? NULL : $row[0];
		} finally {
			$db->close();
		}
	}

	/**
	 * Scenario: a DNSBL group the person disabled. Core publishes no set for it, so its row is no group Core sends; the update
	 * pass marked such a group's row disabled (dnsbl_stats_update('disabled')), which the metrics export reads as "not an
	 * enabled group" and leaves out of pfblockerng_dnsbl_group_entries. Its block counter stays.
	 */
	public function testAnUpdateMarksTheRowOfADisabledGroupDisabled(): void
	{
		// Given groups A and B in the configuration, B disabled, and B's row as an earlier Update left it
		$this->seed('0');
		$db = new SQLite3($GLOBALS['pfb']['dnsbl_info']);
		$this->assertTrue($db->exec("INSERT INTO dnsbl VALUES ('DNSBL_B', 'old', 3, 2)"), $db->lastErrorMsg());
		$db->close();
		config_set_path('installedpackages/pfblockerngdnsbl/config', [['aliasname' => 'A', 'action' => 'unbound'],
			['aliasname' => 'B', 'action' => 'Disabled']]);
		$this->assertSame(3, $this->entries('DNSBL_B'), 'before: the B row counts its entries');

		// When the Update runs, Core sending A alone
		$this->update();

		// Then B's row is disabled and keeps its counter, and A's counts its entries
		$this->assertSame('disabled', $this->entries('DNSBL_B'), "a disabled group's row is disabled");
		$db = new SQLite3($GLOBALS['pfb']['dnsbl_info'], SQLITE3_OPEN_READONLY);
		$this->assertSame(2, $db->querySingle("SELECT counter FROM dnsbl WHERE groupname = 'DNSBL_B'"), "B's block counter is kept");
		$db->close();
		$this->assertSame(5, $this->entries('DNSBL_A'));
	}

	/**
	 * Scenario: a configuration the disabled-group marking cannot read. A disabled group with no name is no group: it gets
	 * no "DNSBL_" row. A DNSBL group list that is no array (a damaged <config> that holds text) marks nothing and warns
	 * nothing.
	 */
	public function testTheDisabledGroupMarkingSkipsANamelessGroupAndAListThatIsNoArray(): void
	{
		// Given a disabled group with an empty name beside A
		$this->seed('0');
		config_set_path('installedpackages/pfblockerngdnsbl/config', [['aliasname' => 'A', 'action' => 'unbound'],
			['aliasname' => '', 'action' => 'Disabled']]);

		// When the Update runs, Core sending A, Then no row is written for the nameless group
		$this->update();
		$this->assertNull($this->entries('DNSBL_'), 'a disabled group with no name gets no row');
		$this->assertSame(5, $this->entries('DNSBL_A'));

		// Given a group list that is a string, When the Update runs, Then A's row is still written (a warning fails the test)
		config_set_path('installedpackages/pfblockerngdnsbl/config', 'damaged');
		$this->update();
		$this->assertSame(5, $this->entries('DNSBL_A'));
	}

	/**
	 * Scenario: a DNSBL group the person deleted. The update pass proved the deletion from a complete configuration
	 * (alias_dnsbl_configured) and removed the group's statistics row and its metric incarnation, so its counters reset when
	 * a group of that name comes back. The apply that replaced the pass does the same, and keeps a configured group's row.
	 */
	public function testAnUpdateRemovesTheRowOfADeletedGroupAndKeepsAConfiguredOne(): void
	{
		// Given group A configured, and the rows of A and of a deleted group Gone as an earlier Update left them
		$this->seed('0');
		$db = new SQLite3($GLOBALS['pfb']['dnsbl_info']);
		$this->assertTrue($db->exec("INSERT INTO dnsbl VALUES ('DNSBL_Gone', 'old', 3, 2)"), $db->lastErrorMsg());
		$db->close();
		config_set_path('installedpackages/pfblockerngdnsbl/config', [['aliasname' => 'A', 'action' => 'unbound']]);
		$this->assertSame(3, $this->entries('DNSBL_Gone'), 'before: the deleted group still has its row');

		// When the Update runs, Core sending A
		$this->update();

		// Then the deleted group's row is gone and A's stays
		$this->assertNull($this->entries('DNSBL_Gone'), "a deleted group's row is removed");
		$this->assertSame(5, $this->entries('DNSBL_A'));
	}

	public function testAnUpdateWithTheResolverForwardingDisablesTheUpstreamRowWhileNothingDetectsUpstreamBlocks(): void
	{
		// Given an enabled row, and the Resolver forwarding: the upstream observer used to detect its blocks (#4303 removed it)
		$this->seed('0');
		$this->assertSame(0, $this->upstream('entries'), 'before: the Upstream row is enabled');
		config_set_path('unbound/forwarding', '');

		// When the Update runs
		$this->update();

		// Then the Upstream row is disabled, as nothing detects upstream blocks until #4346, and keeps its block counter
		$this->assertSame('disabled', $this->upstream('entries'), 'with forwarding on the Upstream row is disabled');
		$this->assertSame(4, $this->upstream('counter'), 'the Upstream block counter is kept');
	}

	public function testAnUpdateWithoutForwardingDisablesTheUpstreamRow(): void
	{
		// Given an enabled row, and the Resolver resolving itself (no upstream to detect blocks from)
		$this->seed('0');
		$this->assertSame(0, $this->upstream('entries'), 'before: the Upstream row is enabled');

		// When the Update runs
		$this->update();

		// Then the Upstream row is disabled and keeps its block counter
		$this->assertSame('disabled', $this->upstream('entries'), 'with forwarding off the Upstream row is disabled');
		$this->assertSame(4, $this->upstream('counter'), 'the Upstream block counter is kept');
	}

	public function testAnUpdateWritesTheRowsOfTheBuiltInFeaturesThatAreOn(): void
	{
		// Given IDN in All mode, TLD Allow with three TLDs, and the decider admitting two regexes
		$this->seed('0');
		$GLOBALS['pfb']['dnsbl_idn'] = PfbIdnMode::All;
		$GLOBALS['pfb']['dnsbl_tld_allow'] = PfbToggle::On;
		$GLOBALS['pfb']['dnsblconfig']['tld_allow_gtld'] = 'com,net';
		$GLOBALS['pfb']['dnsblconfig']['tld_allow_cctld'] = 'de';
		// Core reports the decider's loaded regex count (GetDNSStatus, issue #4459)
		$GLOBALS['pfb_test_core_call'] = static fn (string $method): array => $method === 'GetDNSStatus'
		    ? ['status' => 200, 'error' => NULL, 'body' => ['instance' => str_repeat('a', 32), 'generation' => 1,
		        'outcome' => ['state' => 'serving', 'generation' => 1], 'status' => NULL,
		        'dnsbl' => ['entries' => 5, 'regex' => 2, 'rejects' => [], 'ledger' => []]]]
		    : ['status' => 0, 'body' => NULL, 'error' => 'no Core here'];

		// When the Update runs
		$this->update();

		// Then each feature that is on has its row, with its count, beside Core's group
		$this->assertSame(1, $this->entries('DNSBL_IDN'), 'All-IDN keeps its DNSBL_IDN row');
		$this->assertSame(3, $this->entries('DNSBL_TLD_Allow'), 'TLD Allow counts its TLDs');
		$this->assertSame(2, $this->entries('DNSBL_Regex'), 'the regex row counts what the decider admitted');
		$this->assertSame(5, $this->entries('DNSBL_A'), "Core's group keeps its entries");
		$this->assertNull($this->entries('DNSBL_Homoglyph'), 'Confusable mode is off: no homoglyph row');
	}
}
