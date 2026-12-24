<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * An empty pf table keeps a copy of its alias file only when the list is in a De-Duplication family.
 *
 * The alias-build region of sync_package_pfblockerng() runs extracted from the real source, from the family-member
 * test through the copy. A Permit list, and a Deny list with De-Duplication off, are not family members. A Deny list
 * with De-Duplication on is. The table pf shows is empty, so a copy would be recorded.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class AliasDedupLastSetScopeTest extends TestCase
{
	private const ALIAS = 'pfB_Probe_v4';

	private static string $region = '';

	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedPfb = [];
	private mixed $savedConfig = NULL;
	private bool $hadConfig = FALSE;

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		self::assertIsString($src);
		$start = strpos($src, 'if (pfb_ip_dedup_family_member($pfb[\'dup\'] === PfbToggle::On, $list)) {');
		$end = strpos($src, "// Add '[s]' to Alias descriptions", $start === FALSE ? 0 : $start);
		self::assertNotFalse($start, 'alias-build region start not found');
		self::assertNotFalse($end, 'alias-build region end not found');
		// The region starts at the family-member test and ends inside the non-empty else of the action check. Close both.
		self::$region = substr($src, $start, $end - $start) . "\n}\n}\n";
	}

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_last_set_' . getmypid() . '_' . uniqid();
		foreach (['deny', 'permit', 'aliases'] as $sub) {
			$this->assertTrue(mkdir("{$this->tmp}/{$sub}", 0777, TRUE));
		}
		foreach (['pfctl', 'aliasdir', 'dbdir', 'log', 'denydir', 'permitdir', 'matchdir', 'nativedir', 'origdir', 'dnsdir',
			'supp', 'supp_update', 'dup', 'save', 'reuse', 'reuse_dnsbl', 'script'] as $k) {
			$this->savedPfb[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		$this->hadConfig = array_key_exists('config', $GLOBALS);
		$this->savedConfig = $GLOBALS['config'] ?? NULL;

		// The table exists and holds nothing, so the pass records a last set when this list is in a family.
		$pfctl = "{$this->tmp}/pfctl.sh";
		file_put_contents($pfctl, "#!/bin/sh\nexit 0\n");
		$this->assertTrue(chmod($pfctl, 0755));
		$GLOBALS['pfb']['pfctl'] = $pfctl;
		$GLOBALS['pfb']['aliasdir'] = "{$this->tmp}/aliases";
		$GLOBALS['pfb']['dbdir'] = $this->tmp;
		$GLOBALS['pfb']['log'] = "{$this->tmp}/pfb.log";
		$GLOBALS['pfb']['denydir'] = "{$this->tmp}/deny";
		$GLOBALS['pfb']['permitdir'] = "{$this->tmp}/permit";
		$GLOBALS['pfb']['matchdir'] = "{$this->tmp}/deny";
		$GLOBALS['pfb']['nativedir'] = "{$this->tmp}/deny";
		$GLOBALS['pfb']['origdir'] = "{$this->tmp}/deny";
		$GLOBALS['pfb']['dnsdir'] = "{$this->tmp}/deny";
		$GLOBALS['pfb']['supp'] = PfbToggle::Off;
		$GLOBALS['pfb']['supp_update'] = FALSE;
		$GLOBALS['pfb']['save'] = FALSE;
		$GLOBALS['pfb']['reuse'] = '';
		$GLOBALS['pfb']['reuse_dnsbl'] = '';
		$GLOBALS['pfb']['script'] = "{$this->tmp}/pfctl.sh";
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		foreach ($this->savedPfb as $k => $prev) {
			if ($prev === FALSE) {
				unset($GLOBALS['pfb'][$k]);
			} else {
				$GLOBALS['pfb'][$k] = $prev;
			}
		}
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->savedConfig;
		} else {
			unset($GLOBALS['config']);
		}
		foreach (['deny', 'permit', 'aliases'] as $sub) {
			foreach (glob("{$this->tmp}/{$sub}/*") ?: [] as $f) {
				unlink($f);
			}
			rmdir("{$this->tmp}/{$sub}");
		}
		foreach (glob("{$this->tmp}/{,.}*", GLOB_BRACE) ?: [] as $f) {
			if (is_file($f)) {
				unlink($f);
			}
		}
		rmdir($this->tmp);
	}

	/** @return array<string, list<string>> alias => the set recorded for an empty table */
	private function lastSets(string $action, PfbToggle $dup): array
	{
		$GLOBALS['pfb']['dup'] = $dup;
		$folder = str_contains($action, 'Permit') ? "{$this->tmp}/permit" : "{$this->tmp}/deny";
		file_put_contents("{$folder}/Probe_custom_v4.txt", "192.0.2.8\n");
		file_put_contents("{$this->tmp}/aliases/" . self::ALIAS . '.txt', "192.0.2.9\n");

		$list = [
			'aliasname' => 'Probe', 'action' => $action, 'custom' => base64_encode("192.0.2.8\n"),
			'row' => [['format' => 'auto', 'state' => 'Disabled', 'url' => '', 'header' => '']],
			'autoproto_in' => '', 'autoproto_out' => '', 'agateway_in' => 'default', 'agateway_out' => 'default',
			'autoaddrnot_in' => '', 'autoaddrnot_out' => '',
		];
		config_set_path('installedpackages/pfblockernglistsv4/config/0', $list);

		$run = static function (array $list): array {
			global $pfb, $pfbarr;	// The list-detail call writes this global, as sync_package_pfblockerng() declares it.
			$vtype = '_v4';
			$ip_type = 'pfblockernglistsv4';
			$key = 0;
			$alias = 'pfB_' . $list['aliasname'] . $vtype;
			$pfb_dedup_families = [];
			$pfb_cross_list = FALSE;
			$final_alias_old = [];
			$pfbrunonce = TRUE;
			$pfb_recompute_ran_v4 = FALSE;
			$pfb_recompute_ran_v6 = FALSE;
			$pfb_alias_prev_sets = [];
			$pfb_alias_lists = [];
			$pfb_alias_last_sets = [];
			$pfb_alias_members_now = [];
			$pfb_alias_member_files_now = [];
			$pfb_alias_members_held = [];
			$pfb_ip_unwritten = [];
			foreach ([0] as $pfb_test_iter) {
				eval(self::$region);
			}
			return $pfb_alias_last_sets;
		};
		return $run($list);
	}

	/** @return array<string, array{string, PfbToggle}> */
	public static function outsideFamilyProvider(): array
	{
		return [
			'a Permit list, De-Duplication on'  => ['Permit_Inbound', PfbToggle::On],
			'a Deny list, De-Duplication off'   => ['Deny_Inbound', PfbToggle::Off],
		];
	}

	#[DataProvider('outsideFamilyProvider')]
	public function testAnEmptyTableOutsideAFamilyRecordsNoLastSet(string $action, PfbToggle $dup): void
	{
		$last = $this->lastSets($action, $dup);

		$this->assertArrayNotHasKey(self::ALIAS, $last, 'an empty table that is not in a De-Duplication family must not keep a copy of its alias file');
	}

	public function testAnEmptyFamilyTableRecordsItsLastAliasFile(): void
	{
		$last = $this->lastSets('Deny_Inbound', PfbToggle::On);

		$this->assertSame(['192.0.2.9'], $last[self::ALIAS] ?? NULL, 'a De-Duplication family table that is empty keeps the alias file it had');
	}
}
