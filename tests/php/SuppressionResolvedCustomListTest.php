<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5431 -- the Suppression list takes an address out of the ones a Deny group's Domain/AS Custom List resolved,
 * as it takes it out of a feed. An address the user typed into a Custom List stays, suppressed or not.
 *
 * The alias-build region runs extracted from the real source, up to the alias registration. IPv6 suppression is the
 * real pfb_suppress_file_v6(); the IPv4 'suppress' verb of pfblockerng.sh (its own specs cover it) is a stand-in that
 * removes the listed addresses, except from a list it is told is typed, and records each call.
 */
final class SuppressionResolvedCustomListTest extends TestCase
{
	private const LISTS = [
		'_v4' => ['suppressed' => '9.9.9.9', 'feed' => '45.66.77.88', 'custom' => '45.66.77.99'],
		'_v6' => ['suppressed' => '2620:fe::fe', 'feed' => '2a02:c207::1', 'custom' => '2a02:c207::2'],
	];

	private static string $region = '';

	private string $tmp;

	/** @var array<string,array{bool,mixed}> */
	private array $saved = [];

	public static function setUpBeforeClass(): void
	{
		$src = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		$start = strpos($src, "\t\t\t\t\t\$pfbupdate\t= FALSE;\n");
		$end = strpos($src, '// Define firewall rule settings', (int) $start);
		self::assertNotFalse($start, 'alias-build region start not found');
		self::assertNotFalse($end, 'alias-build region end not found');
		// The region ends inside the open else of the empty-alias check, after the alias registration; close it.
		self::$region = substr($src, $start, $end - $start) . "\n}\n";
	}

	protected function setUp(): void
	{
		foreach (['pfb', 'config'] as $g) {
			$this->saved[$g] = [array_key_exists($g, $GLOBALS), $GLOBALS[$g] ?? NULL];
		}
		$this->tmp = sys_get_temp_dir() . '/pfb_supp_resolved_' . getmypid() . '_' . uniqid();
		foreach (['deny', 'aliases', 'db'] as $dir) {
			$this->assertTrue(mkdir("{$this->tmp}/{$dir}", 0777, TRUE));
		}
		$this->script('pfctl.sh', 'exit 0');
		// suppress <header> <folder> <on|off> [typed]
		$this->script('pfblockerng.sh', <<<SH
			echo "\$1 \$2 \$4" >> '{$this->tmp}/calls'
			[ "\$2" = suppressheader ] && exit 0
			[ "\$5" = typed ] && exit 0
			grep -vxF -f '{$this->tmp}/supp_v4.txt' "\$3/\$2.txt" > "\$3/\$2.new"
			mv "\$3/\$2.new" "\$3/\$2.txt"
			SH);
		$GLOBALS['pfb'] = [
			'pfctl'       => "{$this->tmp}/pfctl.sh",
			'script'      => "{$this->tmp}/pfblockerng.sh",
			'aliasdir'    => "{$this->tmp}/aliases",
			'dbdir'       => "{$this->tmp}/db",
			'supptxt'     => "{$this->tmp}/supp_v4.txt",
			'supptxt_v6'  => "{$this->tmp}/supp_v6.txt",
			'log'         => "{$this->tmp}/pfblockerng.log",
			'errlog'      => "{$this->tmp}/error.log",
			'supp'        => PfbToggle::On,
			'supp_update' => TRUE,
			'dup'         => PfbToggle::Off,
			'weblocal'    => '/pfblockerng/pfblockerng.php',
		] + ($GLOBALS['pfb'] ?? []);
		unset($GLOBALS['pfb']['save']);
		$GLOBALS['config'] = [];

		foreach (self::LISTS as $vtype => $ip) {
			file_put_contents("{$this->tmp}/supp{$vtype}.txt", $ip['suppressed'] . ($vtype === '_v6' ? '/128' : '') . "\n");
			file_put_contents("{$this->tmp}/deny/feeda{$vtype}.txt", "{$ip['suppressed']}\n{$ip['feed']}\n");
			file_put_contents("{$this->tmp}/deny/Grp_custom{$vtype}.txt", "{$ip['suppressed']}\n{$ip['custom']}\n");
		}
	}

	protected function tearDown(): void
	{
		foreach ($this->saved as $g => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$g] = $value;
			} else {
				unset($GLOBALS[$g]);
			}
		}
		rmdir_recursive($this->tmp);
	}

	private function script(string $name, string $body): void
	{
		file_put_contents("{$this->tmp}/{$name}", "#!/bin/sh\n{$body}\n");
		$this->assertTrue(chmod("{$this->tmp}/{$name}", 0755));
	}

	/**
	 * Build the alias of one group with a feed and a Custom List, both holding the suppressed address, and return its
	 * members as bare addresses.
	 *
	 * @param array<string,mixed> $group settings that differ from a Deny group with a Domain/AS Custom List
	 * @param bool $pfbadv the loop's deny-table flag: FALSE for a Permit, Match or Native list, or an inverted Deny
	 * @return list<string>
	 */
	private function built(string $vtype, array $group = [], bool $pfbadv = TRUE, bool $changed = TRUE, bool $recomputed = FALSE): array
	{
		$list = $group + [
			'aliasname'     => 'Grp',
			'action'        => 'Deny_Both',
			'custom'        => 'eA==',
			'whois_convert' => 'on',
			'stateremoval'  => 'enabled',
			'row'           => [['header' => 'feeda', 'url' => '/x', 'state' => 'Enabled']],
		];
		$alias = "pfB_Grp{$vtype}";
		$run = static function (array $list, string $alias, string $vtype, string $pfbfolder, bool $pfbadv, bool $changed, bool $recomputed): void {
			global $pfb;
			$elog = '> /dev/null 2>&1';
			$pfb_cross_list = TRUE;
			$final_alias_old = $changed ? [$alias] : [];
			$pfbdescr = 'Deny';
			$new_aliases_list = $new_aliases = [];
			$pfbrunonce = TRUE;
			$pfb_recompute_ran_v4 = $recomputed && $vtype === '_v4';
			$pfb_recompute_ran_v6 = $recomputed && $vtype === '_v6';
			$pfb_alias_prev_sets = $pfb_alias_lists = [];
			$pfb_alias_members_now = $pfb_alias_members_held = $pfb_alias_member_files_now = [];
			foreach ([0] as $pfb_test_iter) {
				eval(self::$region);
			}
		};
		$run($list, $alias, $vtype, "{$this->tmp}/deny", $pfbadv, $changed, $recomputed);

		$members = file("{$this->tmp}/aliases/{$alias}.txt", FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
		$members = array_values(array_unique(preg_replace('#/(32|128)$#', '', $members)));
		sort($members);
		return $members;
	}

	/** @return list<string> the 'suppress' calls of the last build: "verb header dedup" */
	private function calls(): array
	{
		return @file("{$this->tmp}/calls", FILE_IGNORE_NEW_LINES) ?: [];
	}

	/** @return array<string, array{string}> */
	public static function familyProvider(): array
	{
		return ['IPv4' => ['_v4'], 'IPv6' => ['_v6']];
	}

	/**
	 * Scenario: one suppressed address is in a group's feed and in its Custom List.
	 *   When the Custom List is typed, Then the address stays in the table, because the user typed it,
	 *   When the Custom List holds what its domains and AS numbers resolve to, Then the address is in neither list.
	 */
	#[DataProvider('familyProvider')]
	public function testASuppressedAddressLeavesAResolvedCustomListAndStaysInATypedOne(string $vtype): void
	{
		$ip = self::LISTS[$vtype];
		$typed = [$ip['suppressed'], $ip['feed'], $ip['custom']];
		$resolved = [$ip['feed'], $ip['custom']];
		sort($typed);
		sort($resolved);

		$this->assertSame($typed, $this->built($vtype, ['whois_convert' => '']), 'before: a typed Custom List keeps the address');
		$this->assertSame($resolved, $this->built($vtype), 'a Domain/AS Custom List is suppressed like the feed beside it');
	}

	/** A group with no source, only a Domain/AS Custom List, is suppressed too. */
	#[DataProvider('familyProvider')]
	public function testAGroupWithOnlyAResolvedCustomListIsSuppressed(string $vtype): void
	{
		$this->assertSame([self::LISTS[$vtype]['custom']], $this->built($vtype, ['row' => []]));
		if ($vtype === '_v4') {
			$this->assertSame(['suppress suppressheader ', 'suppress Grp_custom_v4 off'], $this->calls(), 'with the header of the statistics first');
		} else {
			$log = (string) file_get_contents("{$this->tmp}/pfblockerng.log");
			$this->assertSame(1, substr_count($log, 'Suppression Stats (v6)'));
			$this->assertMatchesRegularExpression('/^Grp_custom_v6 +2 +1 *$/m', $log, 'the list is counted before and after');
		}
	}

	/** A recompute pass, run for another group's change, rebuilds this list from before Suppression: suppress it again. */
	#[DataProvider('familyProvider')]
	public function testAResolvedCustomListIsSuppressedAfterARecomputePass(string $vtype): void
	{
		$ip = self::LISTS[$vtype];
		$expected = [$ip['feed'], $ip['custom']];
		sort($expected);
		$this->assertSame($expected, $this->built($vtype, changed: FALSE, recomputed: TRUE));
	}

	/** With De-Duplication on, the script is told to update its master list, as for a feed. */
	public function testTheDeDuplicationSettingReachesTheResolvedCustomList(): void
	{
		$GLOBALS['pfb']['dup'] = PfbToggle::On;
		$this->built('_v4');
		$this->assertSame(['suppress suppressheader ', 'suppress feeda_v4 on', 'suppress Grp_custom_v4 on'], $this->calls());
	}

	/** @return array<string, array{string, array<string,string>, bool, bool, bool, bool}> */
	public static function keptProvider(): array
	{
		$rows = [];
		foreach (['_v4', '_v6'] as $vtype) {
			$rows["{$vtype}: Suppression off"]                      = [$vtype, [], TRUE, TRUE, FALSE, TRUE];
			$rows["{$vtype}: nothing on the Suppression list"]      = [$vtype, [], TRUE, TRUE, TRUE, FALSE];
			$rows["{$vtype}: a Permit list"]                        = [$vtype, ['action' => 'Permit_Both'], FALSE, TRUE, TRUE, TRUE];
			$rows["{$vtype}: a Deny list with Advanced Invert"]     = [$vtype, [], FALSE, TRUE, TRUE, TRUE];
			$rows["{$vtype}: a pass that did not change the alias"] = [$vtype, [], TRUE, FALSE, TRUE, TRUE];
		}
		return $rows;
	}

	/** A Domain/AS Custom List keeps the address whenever a feed of the same group keeps it. */
	#[DataProvider('keptProvider')]
	public function testAResolvedCustomListIsSuppressedOnlyWhenAFeedWouldBe(string $vtype, array $group, bool $pfbadv, bool $changed, bool $on, bool $listed): void
	{
		$GLOBALS['pfb']['supp'] = $on ? PfbToggle::On : PfbToggle::Off;
		if (!$listed) {
			file_put_contents("{$this->tmp}/supp{$vtype}.txt", '');
		}
		$ip = self::LISTS[$vtype];
		$all = [$ip['suppressed'], $ip['feed'], $ip['custom']];
		sort($all);

		$this->assertSame($all, $this->built($vtype, $group, $pfbadv, $changed));
		$this->assertSame("{$ip['suppressed']}\n{$ip['custom']}\n", file_get_contents("{$this->tmp}/deny/Grp_custom{$vtype}.txt"));
	}
}
