<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5746 -- Reputation makes a /24 of the rows a typed Custom List holds. Suppression takes the addresses of the
 * Suppression list out of it, except those typed into a Custom List.
 *
 * Each scenario runs the steps of an Update in order on real files: Max for a list that is parsed, the recompute (pMAX or
 * dMAX), the pMAX pass after dMAX, then the alias build, extracted from the real source, which starts the Suppression
 * step. The script it starts runs the functions of the real pfblockerng.sh with the paths of the scenario.
 * Addresses: RFC 5737.
 */
final class ReputationTypedCustomListSuppressionTest extends TestCase
{
	private const PKG = __DIR__ . '/../../src/usr/local/pkg/pfblockerng';
	private const PLACEHOLDER = '240.0.0.0';
	private const SUPPRESSED = '198.51.100.100';
	private const SIX = ['198.51.100.3', '198.51.100.41', '198.51.100.77', '198.51.100.130', '198.51.100.190', '198.51.100.222'];

	private static string $region = '';

	private string $root = '';

	/** De-Duplication: 'on' or 'off'. With it on, each Update also checks the masterfile. */
	private string $dedup = 'off';

	/** @var array<string,array{bool,mixed}> */
	private array $saved = [];

	public static function setUpBeforeClass(): void
	{
		$src = (string) file_get_contents(self::PKG . '/pfblockerng_apply.inc');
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
		if (trim((string) shell_exec('command -v iprange')) === '') {
			$this->markTestSkipped('iprange is not installed');
		}
		$this->root = sys_get_temp_dir() . '/pfb_rep_typed_' . getmypid() . '_' . uniqid();
		foreach (['deny', 'aliases', 'snap', 'gen'] as $dir) {
			$this->assertTrue(mkdir("{$this->root}/{$dir}", 0777, TRUE));
		}
		foreach (['master', 'mastercat', 'geo.mmdb'] as $file) {
			touch("{$this->root}/{$file}");
		}
		$this->suppress(self::SUPPRESSED . '/32');
		$this->script('pfctl.sh', 'exit 0');
		// CI has no grepcidr: use the stand-in of the shell specs, which test it themselves.
		$spec = (string) file_get_contents(dirname(__DIR__) . '/shell/pfblockerng_recompute_spec.sh');
		$this->assertSame(1, preg_match("/^make_grepcidr_stub\\(\\) .*?<<'EOF'\n#!\/bin\/sh\n(.*?)\nEOF$/ms", $spec, $grepcidr));
		$this->script('grepcidr', $grepcidr[1]);
		$this->script('geo.sh', "echo 'Could not find an entry for this IP address'");
		$r = $this->root;
		$this->script('pfblockerng-under-test.sh', "PFB_SOURCED=1; . '" . realpath(self::PKG) . "/pfblockerng.sh'\n" . <<<SH
			tmpdir="\$(mktemp -d '{$r}/tmp.XXXXXX')"
			alias="\$2"; max="\$3"; dedup="\$4"; cc=US; ccwhite=off; ccblack=block; now=now
			count=0; countb=0; countm=0; counts=0; countr=0
			pfbdeny='{$r}/deny/'; pfbsnap='{$r}/snap/'; pfbmatchgen='{$r}/gen/'; errorlog='{$r}/err.log'
			masterfile='{$r}/master'; mastercat='{$r}/mastercat'
			pfbcustomlists='{$r}/custom.lists'; pfbsuppression='{$r}/suppression.txt'
			tempfile="\$tmpdir/1"; tempfile2="\$tmpdir/2"; dupfile="\$tmpdir/3"; dedupfile="\$tmpdir/4"; addfile="\$tmpdir/5"
			matchfile="\$tmpdir/7"; tempmatchfile="\$tmpdir/8"
			ip_placeholder=240.0.0.0; ip_placeholder3=240.0.0
			pathgeoip='{$r}/geo.sh'; pathgeoipdat='{$r}/geo.mmdb'; pathaggregate="\$(command -v iprange)"
			pathgrepcidr='{$r}/grepcidr'
			case "\$1" in
				_rep) reputation_max ;;
				recompute) pfb_recompute "\$@" ;;
				pmax) reputation_pmax ;;
				closing) emptyfiles ;;
				suppress) suppress "\${5:-}" ;;
			esac
			SH);
		$GLOBALS['pfb'] = [
			'pfctl'       => "{$r}/pfctl.sh",
			'script'      => "{$r}/pfblockerng-under-test.sh",
			'aliasdir'    => "{$r}/aliases",
			'dbdir'       => $r,
			'snapdir'     => "{$r}/snap",
			'supptxt'     => "{$r}/suppression.txt",
			'supptxt_v6'  => "{$r}/suppression_v6.txt",
			'log'         => "{$r}/pfblockerng.log",
			'errlog'      => "{$r}/error.log",
			'supp'        => PfbToggle::On,
			'supp_update' => TRUE,
			'dup'         => PfbToggle::Off,
			'weblocal'    => '/pfblockerng/pfblockerng.php',
		] + ($GLOBALS['pfb'] ?? []);
		unset($GLOBALS['pfb']['save']);
		$GLOBALS['config'] = [];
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
		if ($this->root !== '') {
			rmdir_recursive($this->root);
		}
	}

	private function script(string $name, string $body): void
	{
		file_put_contents("{$this->root}/{$name}", "#!/bin/sh\n{$body}\n");
		$this->assertTrue(chmod("{$this->root}/{$name}", 0755));
	}

	private function dedup(string $dedup): void
	{
		$this->dedup = $dedup;
		$GLOBALS['pfb']['dup'] = $dedup === 'on' ? PfbToggle::On : PfbToggle::Off;
	}

	private function suppress(string ...$entries): void
	{
		file_put_contents("{$this->root}/suppression.txt", implode('', array_map(static fn(string $e): string => "{$e}\n", $entries)));
	}

	private function runScript(string $args): void
	{
		exec("{$this->root}/pfblockerng-under-test.sh {$args} 2>&1", $out, $rc);
		$this->assertSame(0, $rc, implode("\n", $out));
	}

	/**
	 * One Update of Deny groups that hold a Custom List only, in priority order.
	 *
	 * @param string $step 'max', 'pmax', 'dmax', 'dmax+pmax' (dMAX leaves the /24 to the pMAX pass after it) or 'dmax=pmax' (the same limit)
	 * @param array<string,list<string>> $groups each group's typed rows
	 * @param list<string> $parsed the groups this Update parses; the others keep what the last one left
	 * @param list<string> $resolved the groups with Enable Domain/AS
	 */
	private function update(string $step, array $groups, array $parsed, array $resolved = []): void
	{
		$r = $this->root;
		$lists = $members = '';
		foreach ($groups as $group => $rows) {
			$list = "{$group}_custom_v4";
			$lists .= $list . (in_array($group, $resolved, TRUE) ? ' resolved' : '') . "\n";
			$members .= "{$r}/snap/{$list}.snap\n";
			if (in_array($group, $parsed, TRUE)) {
				$text = implode("\n", $rows) . "\n";
				file_put_contents("{$r}/deny/{$list}.txt", $text);
				if (!in_array($group, $resolved, TRUE)) {
					file_put_contents("{$r}/snap/{$list}.typed", $text);
				}
				if ($step === 'max') {
					$this->runScript("_rep {$list} 5");
				}
				copy("{$r}/deny/{$list}.txt", "{$r}/snap/{$list}.snap");
			}
		}
		file_put_contents("{$r}/custom.lists", $lists);
		file_put_contents("{$r}/members", $members);
		$recomputed = $step !== 'max' || $this->dedup === 'on';
		if ($recomputed) {
			[$mode, $max] = ['max' => ['off', 0], 'pmax' => ['pmax', 5], 'dmax' => ['dmax', 5], 'dmax+pmax' => ['dmax', 50], 'dmax=pmax' => ['dmax', 5]][$step];
			$this->runScript("recompute v4 {$r}/members {$r}/counts {$this->dedup} {$mode} {$max} US off block");
		}
		if ($step === 'dmax+pmax' || $step === 'dmax=pmax') {
			$this->runScript('pmax x 5');
		}
		foreach (array_keys($groups) as $group) {
			$this->build($group, in_array($group, $resolved, TRUE), in_array($group, $parsed, TRUE), $recomputed);
		}
		if ($this->dedup === 'on') {
			$this->assertMasterfileHoldsTheDenyLists(array_keys($groups));
		}
		if ($recomputed) {
			$this->runScript('closing');
		}
	}

	/**
	 * The placeholder row of an empty list is left out, as in the sanity check of the closing report.
	 *
	 * @param list<string> $groups
	 */
	private function assertMasterfileHoldsTheDenyLists(array $groups): void
	{
		$rows = static fn(string $file): array => file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
		$expected = [];
		foreach ($groups as $group) {
			foreach ($rows("{$this->root}/deny/{$group}_custom_v4.txt") as $row) {
				$expected[] = "{$group}_custom_v4 {$row}";
			}
		}
		$listed = static fn(string $row): bool => !str_ends_with($row, ' ' . self::PLACEHOLDER);
		$expected = array_filter($expected, $listed);
		$this->assertNotEmpty($expected);
		$master = array_values(array_filter($rows("{$this->root}/master"), $listed));
		$this->assertEqualsCanonicalizing($expected, $master, 'the masterfile holds the rows of the deny lists');
		$this->assertSame(array_map(static fn(string $row): string => explode(' ', $row)[1], $master), array_values(array_diff($rows("{$this->root}/mastercat"), [self::PLACEHOLDER])));
	}

	/** The alias build of one group, as the Update runs it. */
	private function build(string $group, bool $resolved, bool $changed, bool $recomputed): void
	{
		$list = ['aliasname' => $group, 'action' => 'Deny_Both', 'custom' => 'eA==', 'whois_convert' => $resolved ? 'on' : '',
			'stateremoval' => 'enabled', 'row' => []];
		$alias = "pfB_{$group}_v4";
		$run = static function (array $list, string $alias, string $pfbfolder, bool $changed, bool $recomputed): void {
			global $pfb;
			$elog = '> /dev/null 2>&1';
			$vtype = '_v4';
			$pfbadv = TRUE;
			$pfb_cross_list = $recomputed;
			$final_alias_old = $changed ? [$alias] : [];
			$pfbdescr = 'Deny';
			$new_aliases_list = $new_aliases = [];
			$pfbrunonce = TRUE;
			$pfb_recompute_ran_v4 = $recomputed;
			$pfb_recompute_ran_v6 = FALSE;
			$pfb_alias_prev_sets = $pfb_alias_lists = [];
			$pfb_alias_members_now = $pfb_alias_members_held = $pfb_alias_member_files_now = [];
			foreach ([0] as $pfb_test_iter) {
				eval(self::$region);
			}
		};
		$run($list, $alias, "{$this->root}/deny", $changed, $recomputed);
	}

	/** Whether the table of $group blocks $ip. */
	private function blocks(string $group, string $ip): bool
	{
		foreach (file("{$this->root}/aliases/pfB_{$group}_v4.txt", FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $row) {
			[$net, $bits] = explode('/', $row) + [1 => '32'];
			$mask = -1 << (32 - (int) $bits);
			if ((ip2long($ip) & $mask) === (ip2long($net) & $mask)) {
				return TRUE;
			}
		}
		return FALSE;
	}

	/** @return array<string, array{string, string}> each Reputation step, with De-Duplication off and on */
	public static function stepProvider(): array
	{
		$cases = [];
		foreach (['Max' => 'max', 'pMAX' => 'pmax', 'dMAX' => 'dmax', 'pMAX after dMAX' => 'dmax+pmax'] as $name => $step) {
			$cases[$name] = [$step, 'off'];
			$cases["{$name}, De-Duplication on"] = [$step, 'on'];
		}
		return $cases;
	}

	/**
	 * Given a Custom List with six typed addresses of a /24, over the limit of 5, and a suppressed one that is not typed
	 * When  an Update parses the list, and the next one does not
	 * Then  after both the /24 is blocked without the suppressed address, and the second one leaves the list and the
	 *       alias file, which decides whether a table is loaded, with the same rows.
	 */
	#[DataProvider('stepProvider')]
	public function testTheRangeIsBlockedWithoutASuppressedAddressNobodyTyped(string $step, string $dedup): void
	{
		$this->dedup($dedup);
		$files = [];
		foreach ([['Grp'], []] as $n => $parsed) {
			$this->update($step, ['Grp' => self::SIX], $parsed);
			$files[$n] = [file_get_contents("{$this->root}/deny/Grp_custom_v4.txt"), file_get_contents("{$this->root}/aliases/pfB_Grp_v4.txt")];
			$this->assertTrue($this->blocks('Grp', '198.51.100.200'), "Update {$n}: Reputation blocks the rest of the /24");
			$this->assertTrue($this->blocks('Grp', self::SIX[0]), "Update {$n}: a typed address is blocked");
			$this->assertFalse($this->blocks('Grp', self::SUPPRESSED), "Update {$n}: nobody typed the suppressed address");
		}
		$this->assertSame($files[0], $files[1]);
	}

	/** A typed address stays blocked when it is suppressed, and a typed network stays whole inside a wider Suppression entry. */
	#[DataProvider('stepProvider')]
	public function testWhatIsTypedStaysBlockedWhole(string $step, string $dedup): void
	{
		$this->dedup($dedup);
		$this->suppress(self::SUPPRESSED . '/32', '198.51.100.128/25');
		$rows = [self::SUPPRESSED, '198.51.100.200/30', '198.51.100.3', '198.51.100.41', '198.51.100.77', '198.51.100.90'];
		foreach ([['Grp'], []] as $n => $parsed) {
			$this->update($step, ['Grp' => $rows], $parsed);
			$this->assertTrue($this->blocks('Grp', '198.51.100.50'), "Update {$n}: Reputation blocks the rest of the /24");
			$this->assertTrue($this->blocks('Grp', self::SUPPRESSED), "Update {$n}: the typed address stays");
			$this->assertTrue($this->blocks('Grp', '198.51.100.200'), "Update {$n}: the typed network stays from its first");
			$this->assertTrue($this->blocks('Grp', '198.51.100.203'), "Update {$n}: to its last address");
			$this->assertFalse($this->blocks('Grp', '198.51.100.204'), "Update {$n}: the suppressed rest is taken out");
		}
	}

	/** An entry removed from the Suppression list gives the address back at the next Update with Force: Parse, as for a feed. */
	#[DataProvider('stepProvider')]
	public function testARemovedSuppressionEntryGivesTheAddressBack(string $step, string $dedup): void
	{
		$this->dedup($dedup);
		$this->update($step, ['Grp' => self::SIX], ['Grp']);
		$this->assertFalse($this->blocks('Grp', self::SUPPRESSED), 'precondition: suppressed');

		$this->suppress('203.0.113.9/32');
		$this->update($step, ['Grp' => self::SIX], ['Grp']);
		$this->assertTrue($this->blocks('Grp', self::SUPPRESSED));
	}

	/** @return array<string, array{string, string}> */
	public static function crossListProvider(): array
	{
		return array_filter(self::stepProvider(), static fn(array $case): bool => $case[0] !== 'max');
	}

	/**
	 * Given two typed Custom Lists that share a /24, which goes to the first
	 * When  the suppressed address is typed into the second one at the second Update, so the first one does not change
	 * Then  the second list blocks it at that Update and at the next, and the first one, where it is not typed, does not.
	 */
	#[DataProvider('crossListProvider')]
	public function testAnAddressTypedInTheListThatGaveUpItsRowsStaysBlockedThere(string $step, string $dedup): void
	{
		$this->dedup($dedup);
		$first = array_slice(self::SIX, 0, 5);
		$this->update($step, ['Aone' => $first, 'Btwo' => [self::SIX[5]]], ['Aone', 'Btwo']);
		$this->assertTrue($this->blocks('Aone', self::SIX[5]), 'precondition: the /24 went to the first list');
		$this->assertFalse($this->blocks('Aone', self::SUPPRESSED));

		foreach ([['Btwo'], []] as $n => $parsed) {
			$this->update($step, ['Aone' => $first, 'Btwo' => [self::SIX[5], self::SUPPRESSED]], $parsed);
			$this->assertTrue($this->blocks('Btwo', self::SUPPRESSED), "Update {$n}: typed in this list");
			$this->assertFalse($this->blocks('Aone', self::SUPPRESSED), "Update {$n}: not typed in this list");
			$this->assertTrue($this->blocks('Aone', '198.51.100.200'), "Update {$n}: the /24 stays with the first list");
		}
	}

	/**
	 * Given two typed Custom Lists that share a /24, which goes to the first, and the only row of the second suppressed
	 * When  its entry leaves the Suppression list, or the list is emptied, and the Updates after that parse neither list
	 * Then  the typed address stays blocked.
	 */
	#[DataProvider('crossListProvider')]
	public function testATypedAddressStaysBlockedWhenItsSuppressionEntryIsRemoved(string $step, string $dedup): void
	{
		$this->dedup($dedup);
		$groups = ['Aone' => array_slice(self::SIX, 0, 5), 'Btwo' => [self::SUPPRESSED]];
		foreach ([['203.0.113.9/32'], []] as $n => $entries) {
			$this->suppress(self::SUPPRESSED . '/32');
			$this->update($step, $groups, ['Aone', 'Btwo']);
			$this->assertTrue($this->blocks('Btwo', self::SUPPRESSED), "List {$n}: precondition: blocked where it is typed");
			$this->assertFalse($this->blocks('Aone', self::SUPPRESSED), "List {$n}: precondition: suppressed in the /24");

			$this->suppress(...$entries);
			foreach ([1, 2] as $update) {
				$this->update($step, $groups, []);
				$this->assertTrue($this->blocks('Aone', self::SUPPRESSED) || $this->blocks('Btwo', self::SUPPRESSED), "List {$n}, Update {$update}: blocked by one of the lists");
				$this->assertTrue($this->blocks('Aone', self::SUPPRESSED), "List {$n}, Update {$update}: the /24 is whole again");
				$this->assertTrue($this->blocks('Aone', self::SIX[0]), "List {$n}, Update {$update}: and holds the other rows");
			}
		}
	}

	/** With the same limit for dMAX and pMAX, what Suppression left of a /24 is not counted as rows of the list: the /24 keeps its owner. */
	#[DataProvider('dedupProvider')]
	public function testTheRangeKeepsItsOwnerWhenPMaxRunsAfterDMax(string $dedup): void
	{
		$this->dedup($dedup);
		$groups = ['Zed' => self::SIX, 'Abc' => [self::SUPPRESSED]];
		foreach ([['Zed', 'Abc'], [], []] as $n => $parsed) {
			$this->update('dmax=pmax', $groups, $parsed);
			$this->assertTrue($this->blocks('Zed', '198.51.100.200'), "Update {$n}: the /24 stays with the first list");
			$this->assertFalse($this->blocks('Abc', '198.51.100.200'), "Update {$n}: and does not go to the other");
			$this->assertTrue($this->blocks('Zed', self::SIX[0]), "Update {$n}: a typed address is blocked");
			$this->assertTrue($this->blocks('Abc', self::SUPPRESSED), "Update {$n}: typed in this list");
			$this->assertFalse($this->blocks('Zed', self::SUPPRESSED), "Update {$n}: not typed in this list");
		}
	}

	/** @return array<string, array{string}> */
	public static function dedupProvider(): array
	{
		return ['De-Duplication off' => ['off'], 'De-Duplication on' => ['on']];
	}

	/** A list that gave up its rows holds the placeholder of an empty list, until Suppression gives a typed address back to it. */
	#[DataProvider('crossListProvider')]
	public function testAnAddressGivenBackReplacesThePlaceholder(string $step, string $dedup): void
	{
		$this->dedup($dedup);
		$groups = ['Aone' => array_slice(self::SIX, 0, 5), 'Btwo' => [self::SIX[5]]];
		$list = "{$this->root}/deny/Btwo_custom_v4.txt";
		foreach ([['Aone', 'Btwo'], [], []] as $n => $parsed) {
			$this->update($step, $groups, $parsed);
			$this->assertSame(self::PLACEHOLDER . "\n", file_get_contents($list), "Update {$n}: nothing is given back");
		}
		$built = (string) file_get_contents("{$this->root}/aliases/pfB_Btwo_v4.txt");

		$this->update($step, $groups, []);
		$this->assertSame($built, file_get_contents("{$this->root}/aliases/pfB_Btwo_v4.txt"), 'the next Update changes nothing');

		$this->suppress(self::SIX[5] . '/32');
		foreach ([1, 2] as $n) {
			$this->update($step, $groups, []);
			$this->assertSame(self::SIX[5] . "\n", file_get_contents($list), "Update {$n} with its address suppressed");
		}
	}

	/** What a Custom List with Enable Domain/AS resolves is not typed: a suppressed address leaves it, as before (issue #5431). */
	#[DataProvider('stepProvider')]
	public function testAResolvedCustomListLosesTheSuppressedAddress(string $step, string $dedup): void
	{
		$this->dedup($dedup);
		$rows = [self::SUPPRESSED, ...array_slice(self::SIX, 0, 5)];
		foreach ([['Grp'], []] as $n => $parsed) {
			$this->update($step, ['Grp' => $rows], $parsed, ['Grp']);
			$this->assertTrue($this->blocks('Grp', '198.51.100.200'), "Update {$n}: Reputation blocks the rest of the /24");
			$this->assertFalse($this->blocks('Grp', self::SUPPRESSED), "Update {$n}: suppressed");
		}
	}
}
