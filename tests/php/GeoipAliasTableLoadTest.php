<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * issue #5211: a GeoIP alias whose alias file changed, or whose table is empty, is loaded into its table in the same
 * update pass, as an IP-list alias is, also when no firewall rule changed and the pass launches no filter reload.
 *
 * Real update passes on a temp tree (UpdatePassTrait): the continent Africa as an Alias Deny group of the country file
 * ZZ_v4, beside the IP-list group Watch. Neither makes a firewall rule, so no pass here changes a rule.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class GeoipAliasTableLoadTest extends TestCase
{
	use UpdatePassTrait;

	private const CONTINENT = 'pfB_Africa_v4';
	private const ALIAS     = 'pfB_Watch_v4';

	private function africa(string $address): void
	{
		$GLOBALS['pfb']['ccdir']     = "{$this->dir}/cc";
		$GLOBALS['pfb']['geoip_tmp'] = "{$this->dir}/pfb_continent";
		@mkdir("{$this->dir}/cc");
		file_put_contents("{$this->dir}/cc/ZZ_v4.txt", "{$address}\n");
		config_set_path('installedpackages/pfblockerngafrica/config/0', ['action' => 'Alias_Deny', 'countries4' => 'ZZ', 'countries6' => '',
			'aliaslog' => 'enabled', 'stateremoval' => 'enabled', 'autoproto_in' => '', 'agateway_in' => 'default', 'aaddr_in' => '',
			'aports_in' => '', 'autoproto_out' => '', 'agateway_out' => 'default', 'aaddr_out' => '', 'aports_out' => '']);
	}

	/** pf lists $tables, and each of them holds $address. */
	private function tablesHold(string $address, string ...$tables): void
	{
		file_put_contents("{$this->dir}/tables", implode("\n", $tables) . "\n");
		$dir = escapeshellarg($this->dir);
		file_put_contents("{$this->dir}/bin/pfctl.sh", "#!/bin/sh\necho \"\$*\" >> {$dir}/pfctl.log\n"
			. "[ \"\$1\" = -s ] && cat {$dir}/tables 2>/dev/null\n"
			. "[ \"\$1\" = -t ] && [ \"\$4\" = show ] && grep -qx \"\$2\" {$dir}/tables 2>/dev/null && echo {$address}\nexit 0\n");
	}

	private function pfctlLog(): string
	{
		return (string) @file_get_contents("{$this->dir}/pfctl.log");
	}

	/** The pfctl call that loads the continent's table from its alias file. */
	private function continentLoad(): string
	{
		return '-t ' . self::CONTINENT . " -T replace -f {$this->dir}/aliastables/" . self::CONTINENT . '.txt';
	}

	private function log(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']);
	}

	public function testAChangedContinentIsLoadedIntoItsTableWhenNoRuleChanged(): void
	{
		$this->africa('192.0.2.8');
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$this->tablesHold('192.0.2.8', self::CONTINENT, self::ALIAS);
		$this->assertSame(0, $this->updatePass(TRUE, $group), 'before: nothing changed, no reload; log: ' . $this->log());
		$this->assertStringNotContainsString($this->continentLoad(), $this->pfctlLog(), 'before: an unchanged continent is not loaded again');

		file_put_contents("{$this->dir}/cc/ZZ_v4.txt", "192.0.2.9\n");
		$this->assertSame(0, $this->updatePass(TRUE, $group), 'given: no rule changed, so no filter reload; log: ' . $this->log());

		$this->assertSame('192.0.2.9', trim((string) file_get_contents("{$this->dir}/aliastables/" . self::CONTINENT . '.txt')),
		    'given: the pass wrote the changed continent file');
		$this->assertStringContainsString($this->continentLoad(), $this->pfctlLog(),
		    'the changed continent is loaded into its table in the same pass; log: ' . $this->log());
	}

	public function testAContinentWhoseTableIsEmptyIsLoadedWhenNoRuleChanged(): void
	{
		$this->africa('192.0.2.8');
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		// pf holds the group's table but not the continent's (flushed outside a pass).
		$this->tablesHold('192.0.2.1', self::ALIAS);

		$this->assertSame(0, $this->updatePass(TRUE, $group), 'given: no rule changed, so no filter reload; log: ' . $this->log());

		$this->assertStringContainsString($this->continentLoad(), $this->pfctlLog(),
		    'the continent\'s empty table is loaded from its alias file in the same pass; log: ' . $this->log());
	}
}
