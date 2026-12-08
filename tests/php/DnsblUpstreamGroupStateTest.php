<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #3879: the built-in Upstream group is enabled in the DNSBL statistics (the widget's row) whenever the Update
 * runs with upstream-block detection active, and disabled otherwise. Issue #4303 removed the upstream observer, the only
 * detector, until #4346 restores it: every Update leaves the row disabled, whether or not the Resolver forwards, and keeps
 * its block counter. Issue #3977: the Outpost apply hands these rows to the statistics save next to the groups Core published
 * (pfb_outpost_dnsbl_stats()), as the retired PHP Update did. Issue #4449: Core writes them (SaveDNSBLStats); a group missing from
 * `active` keeps its row and counter marked disabled, and one missing from `configured` loses them
 * (go/pfb_core/dns_stats_write_test.go). Pinned here: what the apply hands Core.
 */
#[CoversFunction('pfb_outpost_dnsbl_stats')]
#[CoversFunction('dnsbl_save_stats')]
final class DnsblUpstreamGroupStateTest extends TestCase
{
	private string $root;
	private array $priorPfb;
	private array $priorConfig;
	/** @var ?array the last SaveDNSBLStats Core was asked for, its requestId left out */
	private ?array $saved = NULL;
	/** @var ?int the regex count Core reports the decider loaded (GetDNSStatus, issue #4459); NULL: Core reports nothing */
	private ?int $regex = NULL;

	protected function setUp(): void
	{
		$this->priorPfb = $GLOBALS['pfb'];
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$GLOBALS['config'] = [];
		$this->root = sys_get_temp_dir() . '/pfb_dnsbl_upstream_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->root, 0700));
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'], [
			'log' => "{$this->root}/pfblockerng.log",
			'errlog' => "{$this->root}/error.log",
			// Every built-in feature is off unless a test turns it on.
			'dnsbl_idn' => PfbIdnMode::Off,
			'dnsbl_tld_allow' => PfbToggle::Off,
			'dnsbl_regex' => PfbToggle::Off,
		]);
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params): array {
			if ($method === 'SaveDNSBLStats') {
				unset($params['requestId']);
				$this->saved = $params;
				return ['status' => 200, 'body' => [], 'error' => NULL];
			}
			return $method === 'GetDNSStatus' && $this->regex !== NULL
			    ? ['status' => 200, 'error' => NULL, 'body' => ['instance' => str_repeat('a', 32), 'generation' => 1,
			        'outcome' => ['state' => 'serving', 'generation' => 1], 'status' => NULL,
			        'dnsbl' => ['entries' => 5, 'regex' => $this->regex, 'rejects' => [], 'ledger' => []]]]
			    : ['status' => 0, 'body' => NULL, 'error' => 'no Core here'];
		};
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->priorPfb;
		$GLOBALS['config'] = $this->priorConfig;
		unset($GLOBALS['pfb_test_core_call']);
		rmdir_recursive($this->root);
	}

	/** One Update: the Outpost apply saves the statistics of Core's one group, DNSBL_A. */
	private function update(): void
	{
		$this->saved = NULL;
		$this->assertTrue(pfb_outpost_dnsbl_stats([['name' => 'A', 'entries' => 5, 'changed' => FALSE]]), 'the statistics save succeeds');
		$this->assertNotNull($this->saved, 'Core was asked to save the statistics');
	}

	/** @return array<string, string> each group the save hands Core => its entries */
	private function entries(): array
	{
		return array_column($this->saved['groups'], 'entries', 'name');
	}

	/**
	 * Scenario: a DNSBL group the person disabled. Core publishes no set for it, so it is no group Core sends; the update pass
	 * marked such a group's row disabled (it is in no `active`), which the metrics export reads as "not an enabled group" and
	 * leaves out of pfblockerng_dnsbl_group_entries. Its block counter stays.
	 */
	public function testAnUpdateHandsADisabledGroupToCoreAsInactive(): void
	{
		// Given groups A and B in the configuration, B disabled
		config_set_path('installedpackages/pfblockerngdnsbl/config', [['aliasname' => 'A', 'action' => 'unbound'],
			['aliasname' => 'B', 'action' => 'Disabled']]);

		// When the Update runs, Core sending A alone
		$this->update();

		// Then B is a configured group with a row and no entries, and not active, and A counts its entries
		$this->assertSame(['DNSBL_A' => '5', 'DNSBL_B' => '0'], $this->entries());
		$this->assertSame(['DNSBL_A'], $this->saved['active']);
		$this->assertContains('DNSBL_B', $this->saved['configured'], 'B is configured: Core keeps its history');
	}

	/**
	 * Scenario: a configuration the disabled-group marking cannot read. A disabled group with no name is no group: it gets
	 * no "DNSBL_" row. A DNSBL group list that is no array (a damaged <config> that holds text) marks nothing and warns
	 * nothing, and proves no deletion.
	 */
	public function testTheDisabledGroupMarkingSkipsANamelessGroupAndAListThatIsNoArray(): void
	{
		// Given a disabled group with an empty name beside A
		config_set_path('installedpackages/pfblockerngdnsbl/config', [['aliasname' => 'A', 'action' => 'unbound'],
			['aliasname' => '', 'action' => 'Disabled']]);

		// When the Update runs, Core sending A, Then no row is handed over for the nameless group
		$this->update();
		$this->assertSame(['DNSBL_A' => '5'], $this->entries(), 'a disabled group with no name gets no row');

		// Given a group list that is a string, When the Update runs, Then A's row is still handed over (a warning fails the test)
		config_set_path('installedpackages/pfblockerngdnsbl/config', 'damaged');
		$this->update();
		$this->assertSame(['DNSBL_A' => '5'], $this->entries());
		$this->assertNull($this->saved['configured'], 'a configuration that cannot be read proves no deletion');
	}

	/**
	 * Scenario: a DNSBL group the person deleted. The update pass proved the deletion from a complete configuration and removed
	 * the group's statistics row and its metric incarnation, so its counters reset when a group of that name comes back. The
	 * apply hands Core the configured groups, which leave the deleted one out.
	 */
	public function testAnUpdateHandsCoreTheConfiguredGroupsWithoutADeletedOne(): void
	{
		// Given group A configured, and nothing else
		config_set_path('installedpackages/pfblockerngdnsbl/config', [['aliasname' => 'A', 'action' => 'unbound']]);

		// When the Update runs, Core sending A
		$this->update();

		// Then the configuration Core gets is A alone: any other group, such as a deleted DNSBL_Gone, is configured no more
		$this->assertSame(['DNSBL_A'], $this->saved['configured']);
	}

	/** Nothing detects upstream blocks until #4346, whether or not the Resolver forwards: the Upstream row is never active. */
	public function testAnUpdateNeverHandsCoreTheUpstreamGroupAsActive(): void
	{
		foreach (['without forwarding' => FALSE, 'with forwarding' => TRUE] as $case => $forwarding) {
			if ($forwarding) {
				config_set_path('unbound/forwarding', '');
			}

			$this->update();

			$this->assertNotContains('Upstream', $this->saved['active'], $case);
			$this->assertArrayNotHasKey('Upstream', $this->entries(), $case);
		}
	}

	public function testAnUpdateHandsCoreTheRowsOfTheBuiltInFeaturesThatAreOn(): void
	{
		// Given IDN in All mode, TLD Allow with three TLDs, and the decider admitting two regexes
		$GLOBALS['pfb']['dnsbl_idn'] = PfbIdnMode::All;
		$GLOBALS['pfb']['dnsbl_tld_allow'] = PfbToggle::On;
		$GLOBALS['pfb']['dnsblconfig']['tld_allow_gtld'] = 'com,net';
		$GLOBALS['pfb']['dnsblconfig']['tld_allow_cctld'] = 'de';
		$this->regex = 2;

		// When the Update runs
		$this->update();

		// Then each feature that is on has its active row, with its count, beside Core's group; Confusable mode is off
		$this->assertSame(['DNSBL_A' => '5', 'DNSBL_IDN' => '1', 'DNSBL_TLD_Allow' => '3', 'DNSBL_Regex' => '2'], $this->entries());
		$this->assertSame(['DNSBL_A', 'DNSBL_IDN', 'DNSBL_TLD_Allow', 'DNSBL_Regex'], $this->saved['active']);
	}
}
