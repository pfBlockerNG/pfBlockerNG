<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * What the zero-downtime swap's pre-flip RAM gate charges, in step with the module's backstop
 * (tests/test_reload_gate_resident_maps.py runs the same numbers).
 *
 * The maps Unbound keeps resident beside the feed lists (whitelist and unlock, TOP1M names,
 * HSTS list, PSL rules) are part of the live set, which the module emits as pfb_py_resident_count;
 * the next build reads them again, so the new lists include them.
 *
 * An element-hiding line, which the build drops, costs a plain line. Any other ABP rule line costs
 * the ABP rule charge, also one whose options the build drops (an over-charge).
 */
#[CoversFunction('pfb_unbound_py_swap_fits_ram')]
#[CoversFunction('pfb_unbound_py_incoming_bytes')]
final class DnsblSwapFitsRamResidentMapsTest extends TestCase
{
	private const BYTES_PER_ENTRY = 320;
	private const HEADROOM = 64 * 1024 * 1024;
	private const KEYS = ['unbound_py_count', 'unbound_py_regex_count', 'unbound_py_resident_count', 'unbound_py_sources',
		'unbound_py_conf', 'unbound_py_hsts', 'unbound_py_psl'];

	private string $dir;
	/** @var array<string, array{0: bool, 1: mixed}> */
	private array $savedPfb = [];
	/** @var array{0: bool, 1: mixed} */
	private array $savedUsermem = [FALSE, NULL];

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_swap_fits_ram_resident_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0777, TRUE);
		foreach (self::KEYS as $key) {
			$this->savedPfb[$key] = [array_key_exists($key, $GLOBALS['pfb'] ?? []), $GLOBALS['pfb'][$key] ?? NULL];
		}
		$this->savedUsermem = [
			array_key_exists('hw.usermem', $GLOBALS['pfb_test_sysctl'] ?? []),
			$GLOBALS['pfb_test_sysctl']['hw.usermem'] ?? NULL,
		];
		$GLOBALS['pfb']['unbound_py_count'] = "{$this->dir}/pfb_py_count";
		$GLOBALS['pfb']['unbound_py_regex_count'] = "{$this->dir}/pfb_py_regex_count";
		$GLOBALS['pfb']['unbound_py_resident_count'] = "{$this->dir}/pfb_py_resident_count";
		$GLOBALS['pfb']['unbound_py_sources'] = "{$this->dir}/pfb_py_sources.json";
		$GLOBALS['pfb']['unbound_py_conf'] = "{$this->dir}/pfb_unbound.ini";
		$GLOBALS['pfb']['unbound_py_hsts'] = "{$this->dir}/pfb_py_hsts.txt";
		$GLOBALS['pfb']['unbound_py_psl'] = "{$this->dir}/dnsbl_psl";
		file_put_contents($GLOBALS['pfb']['unbound_py_count'], "0\n");
		$this->ini([]);
		$this->publish([]);
	}

	protected function tearDown(): void
	{
		foreach ($this->savedPfb as $key => [$existed, $value]) {
			if ($existed) {
				$GLOBALS['pfb'][$key] = $value;
			} else {
				unset($GLOBALS['pfb'][$key]);
			}
		}
		[$existed, $value] = $this->savedUsermem;
		if ($existed) {
			$GLOBALS['pfb_test_sysctl']['hw.usermem'] = $value;
		} else {
			unset($GLOBALS['pfb_test_sysctl']['hw.usermem']);
		}
		foreach (glob("{$this->dir}/*") ?: [] as $file) {
			@unlink($file);
		}
		@rmdir($this->dir);
	}

	/** @param array<string, string> $main the [MAIN] keys the module reads from its ini */
	private function ini(array $main): void
	{
		$body = "; pfBlockerNG DNSBL Unbound python configuration file\n[MAIN]\npython_enable\t= on\n";
		foreach ($main as $key => $value) {
			$body .= "{$key}\t= {$value}\n";
		}
		file_put_contents($GLOBALS['pfb']['unbound_py_conf'], $body);
	}

	/**
	 * @param array<string, string> $raws raw file name => content
	 * @param array<string, mixed> $config the manifest's config block
	 */
	private function publish(array $raws, array $config = []): void
	{
		$feeds = [];
		foreach (array_keys($raws) as $i => $raw) {
			file_put_contents("{$this->dir}/{$raw}", $raws[$raw]);
			$feeds[] = ['raw' => $raw, 'feed' => "F{$i}", 'group' => 'G', 'log_flag' => '1'];
		}
		file_put_contents($GLOBALS['pfb']['unbound_py_sources'],
			json_encode(['version' => 1, 'config' => (object) $config, 'feeds' => $feeds]));
	}

	/** @return list<string> */
	private static function names(int $count, string $prefix): array
	{
		$out = [];
		for ($i = 0; $i < $count; $i++) {
			$out[] = "{$prefix}{$i}.example.com";
		}
		return $out;
	}

	/** @param list<string> $lines */
	private static function text(array $lines): string
	{
		return implode('', array_map(static fn(string $line): string => "{$line}\n", $lines));
	}

	/** @param list<string> $rules */
	private static function psl(array $rules): string
	{
		return self::text(['// ===BEGIN ICANN DOMAINS===', ...$rules, '// ===END ICANN DOMAINS===',
			'// ===BEGIN PRIVATE DOMAINS===', '// ===END PRIVATE DOMAINS===']);
	}

	private function fitsWith(int $entries): bool
	{
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = (string) (self::HEADROOM + $entries * self::BYTES_PER_ENTRY);
		return pfb_unbound_py_swap_fits_ram();
	}

	// ---- the live side ----------------------------------------------------------

	public function testTheLiveResidentMapsTheModuleEmitsArePartOfTheLiveSet(): void
	{
		$this->publish(['a.txt' => self::text(self::names(3999, 'n'))]);
		file_put_contents($GLOBALS['pfb']['unbound_py_resident_count'], "1\n");
		$this->assertTrue($this->fitsWith(4000), 'one live resident entry plus 3999 new rows fit');
		file_put_contents($GLOBALS['pfb']['unbound_py_resident_count'], "2\n");
		$this->assertFalse($this->fitsWith(4000), 'two live resident entries plus 3999 new rows do not');
	}

	public function testNoEmittedResidentCountChargesNoResidentMaps(): void
	{
		// An older module emits no resident count, as before the regex count existed.
		$this->publish(['a.txt' => self::text(self::names(4000, 'n'))]);
		$this->assertTrue($this->fitsWith(4000), 'absent: nothing more than the 4000 rows');
		file_put_contents($GLOBALS['pfb']['unbound_py_resident_count'], "junk\n");
		$this->assertTrue($this->fitsWith(4000), 'not a count: nothing more either');
	}

	// ---- the incoming side ------------------------------------------------------

	public function testTheNewWhitelistAndUnlockListsAreCharged(): void
	{
		$raws = ['a.txt' => self::text(self::names(3998, 'n'))];
		$this->publish($raws, ['user_whitelist' => ['w0.example.com'], 'user_unlock' => ['u0.example.com']]);
		$this->assertTrue($this->fitsWith(4000), '3998 rows, one whitelist and one unlock entry fit');
		$this->publish($raws, ['user_whitelist' => self::names(2, 'w'), 'user_unlock' => ['u0.example.com']]);
		$this->assertFalse($this->fitsWith(4000), 'one more whitelist entry does not');
	}

	public function testTheHstsListIsChargedWhileHstsIsOn(): void
	{
		$this->publish(['a.txt' => self::text(self::names(3998, 'n'))]);
		file_put_contents($GLOBALS['pfb']['unbound_py_hsts'], self::text(['h0.example', 'h1.example', 'h2.example']));
		$this->ini(['python_hsts' => 'off']);
		$this->assertTrue($this->fitsWith(4000), 'HSTS off: the list is not read, so 3998 rows fit');
		$this->ini(['python_hsts' => 'on']);
		$this->assertFalse($this->fitsWith(4000), 'HSTS on: its three lines are read beside 3998 rows');
		// HSTS on, no list: the module skips a missing list, so the new rows are still measured
		// (one live entry and 3998 rows do not fit RAM for 3998) rather than unreadable.
		unlink($GLOBALS['pfb']['unbound_py_hsts']);
		file_put_contents($GLOBALS['pfb']['unbound_py_count'], "1\n");
		$this->assertFalse($this->fitsWith(3998), 'HSTS on, no list: nothing more is read, and the rows are measured');
	}

	/** @return array<string, array{0: string, 1: array<string, string>}> */
	public static function unsetPaths(): array
	{
		return [
			'the module ini' => ['unbound_py_conf', []],
			'the PSL authority while the build reads it' => ['unbound_py_psl', ['python_tld_wildcard' => 'on']],
			'the HSTS list while HSTS is on' => ['unbound_py_hsts', ['python_hsts' => 'on']],
			'the emitted regex count' => ['unbound_py_regex_count', []],
			'the emitted resident count' => ['unbound_py_resident_count', []],
			'the manifest' => ['unbound_py_sources', []],
		];
	}

	/** @param array<string, string> $main */
	#[DataProvider('unsetPaths')]
	public function testAnUnsetPathIsReadAsAbsentNotAsAnError(string $key, array $main): void
	{
		// 3999 new rows beside no live entry fit RAM for 4000. A path left unset reads as a file
		// that is not there: no resident maps, no count, or lists that cannot be measured (charged
		// as the live set again, here nothing).
		$this->publish(['a.txt' => self::text(self::names(3999, 'n'))]);
		$this->ini($main);
		$GLOBALS['pfb'][$key] = '';
		$this->assertTrue($this->fitsWith(4000));
		unset($GLOBALS['pfb'][$key]);
		$this->assertTrue($this->fitsWith(4000));
	}

	/** @return array<string, array{0: array<string, string>}> */
	public static function pslReaders(): array
	{
		return [
			'TLD wildcard' => [['python_tld_wildcard' => 'on']],
			'TLD Allow' => [['tld_allow' => 'on']],
			'feed PRIVATE policy' => [['psl_feed_private_policy' => 'apex']],
			'feed ICANN policy' => [['psl_feed_icann_policy' => 'ignore']],
		];
	}

	/** @param array<string, string> $main */
	#[DataProvider('pslReaders')]
	public function testThePslAuthorityIsChargedWhileTheBuildReadsIt(array $main): void
	{
		$this->publish(['a.txt' => self::text(self::names(3990, 'n'))]);
		// Four marker lines and seven rules: eleven lines.
		file_put_contents($GLOBALS['pfb']['unbound_py_psl'], self::psl(['p0', 'p1', 'p2', 'p3', 'p4', 'p5', 'p6']));
		$this->ini(['python_tld_wildcard' => 'off', 'tld_allow' => 'off', 'psl_feed_private_policy' => 'honor',
			'psl_feed_icann_policy' => 'honor']);
		$this->assertTrue($this->fitsWith(4000), 'every PSL gate off: the authority is not read');
		$this->ini($main);
		$this->assertFalse($this->fitsWith(4000), 'the build reads the authority\'s 11 lines');
	}

	// ---- lines the build drops cost a plain line ------------------------------------

	/** @return array<string, array{0: string}> */
	public static function droppedAbpLines(): array
	{
		$shapes = ['example%d.com##.banner', '##.ad-%d', 'example%d.com#@#.ad', 'example%d.com#?#div:has(.ad)'];
		return array_combine($shapes, array_map(static fn(string $shape): array => [$shape], $shapes));
	}

	#[DataProvider('droppedAbpLines')]
	public function testADroppedAbpLineIsChargedAsAPlainLine(string $shape): void
	{
		$this->assertTrue(pfb_dnsbl_is_abp_rule_line(sprintf($shape, 0)), 'the fixture line must be a captured ABP line');
		file_put_contents($GLOBALS['pfb']['unbound_py_count'], "1\n");
		$lines = [];
		for ($i = 0; $i < 4000; $i++) {
			$lines[] = sprintf($shape, $i);
		}
		$this->publish(['a.txt' => self::text(array_slice($lines, 0, 3999))]);
		$this->assertTrue($this->fitsWith(4000), '3999 dropped lines fit beside one live entry');
		$this->publish(['a.txt' => self::text($lines)]);
		$this->assertFalse($this->fitsWith(4000), 'a 4000th line does not');
	}

	/** @return array<string, array{0: string}> */
	public static function abpRuleLines(): array
	{
		$shapes = ['||n%d.example.com^$important', '||n%d.example.com^$badfilter', '@@||n%d.example.com^',
			"||n%d.example.com^\$\x0Cimportant", '/ads%d[0-9]+/', '@@/ads%d/$important', '/ads%d/$badfilter',
			// Rules whose options the build drops, and a bare '@@' line: no element-hiding marker, so
			// they are charged as ABP rules, an over-charge the gate accepts.
			'||n%d.example.com^$third-party', '||n%d.example.com^$script,domain=example.org', '@@||n%d.example.com^$elemhide',
			'/ads%d[0-9]+/$domain=example.org', '@@/ads%d/$popup', '@@example%d.com', "||n%d.example.com^\$important\x00"];
		return array_combine($shapes, array_map(static fn(string $shape): array => [$shape], $shapes));
	}

	#[DataProvider('abpRuleLines')]
	public function testAnAbpRuleLineWithoutACosmeticMarkerCostsTheAbpRuleCharge(string $shape): void
	{
		file_put_contents($GLOBALS['pfb']['unbound_py_count'], "1\n");
		$lines = [];
		for ($i = 0; $i < 1546; $i++) {
			$lines[] = sprintf($shape, $i);
		}
		// 1545 x 828 = 1,279,260 B fits the 1,279,680 B left beside one live entry; 1546 do not.
		$this->publish(['a.txt' => self::text(array_slice($lines, 0, 1545))]);
		$this->assertTrue($this->fitsWith(4000));
		$this->publish(['a.txt' => self::text($lines)]);
		$this->assertFalse($this->fitsWith(4000));
	}

	public function testTheHstsAndPslFilesAreChargedWithoutTheCallerNamingThem(): void
	{
		// The function collects the files the next build reads itself: no caller can leave them out.
		$this->publish(['a.txt' => self::text(self::names(10, 'n'))]);
		file_put_contents($GLOBALS['pfb']['unbound_py_hsts'], self::text(['h0.example', 'h1.example', 'h2.example']));
		file_put_contents($GLOBALS['pfb']['unbound_py_psl'], self::psl(['p0']));
		$this->ini(['python_hsts' => 'on', 'python_tld_wildcard' => 'on']);
		$this->assertSame((10 + 3 + 5) * self::BYTES_PER_ENTRY, pfb_unbound_py_incoming_bytes($GLOBALS['pfb']['unbound_py_sources']),
			'ten rows, three HSTS lines and five PSL lines');
		$this->assertSame(1, (new ReflectionFunction('pfb_unbound_py_incoming_bytes'))->getNumberOfParameters(),
			'the manifest path is the only parameter');
	}

	/** @return array<string, array{0: string}> */
	public static function unreadableInis(): array
	{
		return [
			'an empty ini' => [''],
			'an ini with no [MAIN] section' => ["; pfBlockerNG DNSBL Unbound python configuration file\n[noAAAA]\n0 = a.example,0\n"],
		];
	}

	#[DataProvider('unreadableInis')]
	public function testAnIniThatIsThereButHoldsNoSwitchesCannotBeMeasured(string $body): void
	{
		// The running module keeps the switches it read at start; an ini emptied since then says
		// nothing about them, so the resident files it may still rebuild cannot be measured.
		$this->publish(['a.txt' => self::text(self::names(10, 'n'))]);
		file_put_contents($GLOBALS['pfb']['unbound_py_hsts'], self::text(['h0.example', 'h1.example', 'h2.example']));
		file_put_contents($GLOBALS['pfb']['unbound_py_psl'], self::psl(['p0']));
		file_put_contents($GLOBALS['pfb']['unbound_py_conf'], $body);
		$this->assertNull(pfb_unbound_py_incoming_bytes($GLOBALS['pfb']['unbound_py_sources']));
		// Unmeasured new lists are charged as the live set again: 2000 live entries take 4000.
		file_put_contents($GLOBALS['pfb']['unbound_py_count'], "2000\n");
		$this->assertTrue($this->fitsWith(4000), 'the live set twice fits RAM for 4000');
		$this->assertFalse($this->fitsWith(3999), 'the ten measured rows are not what is charged');
	}

	public function testAMissingIniStillMeansNoResidentMaps(): void
	{
		// The module starts with every switch off when its ini is not there.
		$this->publish(['a.txt' => self::text(self::names(10, 'n'))]);
		file_put_contents($GLOBALS['pfb']['unbound_py_hsts'], self::text(['h0.example', 'h1.example', 'h2.example']));
		file_put_contents($GLOBALS['pfb']['unbound_py_psl'], self::psl(['p0']));
		unlink($GLOBALS['pfb']['unbound_py_conf']);
		$this->assertSame(10 * self::BYTES_PER_ENTRY, pfb_unbound_py_incoming_bytes($GLOBALS['pfb']['unbound_py_sources']),
			'the ten rows only');
	}

	public function testAnAnchorRuleCarryingACosmeticMarkerIsChargedAsAPlainLine(): void
	{
		// The build drops any line holding an element-hiding marker, an anchored one included.
		file_put_contents($GLOBALS['pfb']['unbound_py_count'], "1\n");
		$lines = [];
		for ($i = 0; $i < 3999; $i++) {
			$lines[] = "||n{$i}.example.com^##.ad";
		}
		$this->publish(['a.txt' => self::text($lines)]);
		$this->assertTrue($this->fitsWith(4000), '3999 such lines fit at 320 B');
	}
}
