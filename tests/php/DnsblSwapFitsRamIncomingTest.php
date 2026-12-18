<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The zero-downtime swap's pre-flip RAM gate charges the live set PLUS the lists about to be
 * built, the projection pfb_unbound.py's reload backstop uses. A FALSE verdict is what sends the
 * update to the restart, so a set that only fits as one copy still loads.
 *
 * A plain line costs 320 B: the 4.0 decider measured 294-302 B traced and 305-313 B of RSS per
 * plain entry, so the charge sits above the highest reading. An ABP rule line costs 828 B.
 */
#[CoversFunction('pfb_unbound_py_swap_fits_ram')]
#[CoversFunction('pfb_unbound_py_incoming_bytes')]
final class DnsblSwapFitsRamIncomingTest extends TestCase
{
	private const BYTES_PER_ENTRY = 320;
	private const ABP_LINE_BYTES = 828;
	private const HEADROOM = 64 * 1024 * 1024;

	private string $dir;
	/** @var array<string, array{0: bool, 1: mixed}> */
	private array $savedPfb = [];
	/** @var array{0: bool, 1: mixed} */
	private array $savedUsermem = [FALSE, NULL];

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_swap_fits_ram_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0777, TRUE);
		foreach (['unbound_py_count', 'unbound_py_regex_count', 'unbound_py_resident_count', 'unbound_py_sources', 'unbound_py_conf'] as $key) {
			$this->savedPfb[$key] = [array_key_exists($key, $GLOBALS['pfb'] ?? []), $GLOBALS['pfb'][$key] ?? NULL];
		}
		$this->savedUsermem = [
			array_key_exists('hw.usermem', $GLOBALS['pfb_test_sysctl'] ?? []),
			$GLOBALS['pfb_test_sysctl']['hw.usermem'] ?? NULL,
		];
		$GLOBALS['pfb']['unbound_py_count'] = "{$this->dir}/pfb_py_count";
		$GLOBALS['pfb']['unbound_py_regex_count'] = "{$this->dir}/pfb_py_regex_count";
		$GLOBALS['pfb']['unbound_py_sources'] = "{$this->dir}/pfb_py_sources.json";
		$GLOBALS['pfb']['unbound_py_resident_count'] = "{$this->dir}/pfb_py_resident_count";
		$GLOBALS['pfb']['unbound_py_conf'] = "{$this->dir}/pfb_unbound.ini";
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

	/**
	 * @param array<string, string> $raws raw file name => content
	 * @param list<string>|null $rows the manifest rows' raw names (default: each file once)
	 */
	private function publish(int $loaded, array $raws, ?array $rows = NULL, ?string $top1m = NULL, ?int $regex = NULL): void
	{
		file_put_contents($GLOBALS['pfb']['unbound_py_count'], "{$loaded}\n");
		if ($regex !== NULL) {
			file_put_contents($GLOBALS['pfb']['unbound_py_regex_count'], "{$regex}\n");
		}
		foreach ($raws as $name => $content) {
			file_put_contents("{$this->dir}/{$name}", $content);
		}
		$config = [];
		if ($top1m !== NULL) {
			$config['top1m_enabled'] = TRUE;
			file_put_contents("{$this->dir}/pfb_py_top1m.txt", $top1m);
		}
		$feeds = [];
		foreach ($rows ?? array_keys($raws) as $i => $raw) {
			$feeds[] = ['raw' => $raw, 'feed' => "F{$i}", 'group' => 'G', 'log_flag' => '1'];
		}
		file_put_contents($GLOBALS['pfb']['unbound_py_sources'], json_encode(['version' => 1, 'config' => $config, 'feeds' => $feeds]));
	}

	private static function lines(int $count, string $prefix = 'n'): string
	{
		$out = '';
		for ($i = 0; $i < $count; $i++) {
			$out .= "{$prefix}{$i}.example.com\n";
		}
		return $out;
	}

	private function fitsWith(int $entries): bool
	{
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = (string) (self::HEADROOM + $entries * self::BYTES_PER_ENTRY);
		return pfb_unbound_py_swap_fits_ram();
	}

	public function testTheLiveSetPlusTheNewListsIsTheProjection(): void
	{
		$this->publish(1, ['a.txt' => self::lines(2000)]);
		$this->assertTrue($this->fitsWith(2001), 'one live entry plus 2000 new rows fit RAM for 2001 entries');
		$this->assertFalse($this->fitsWith(2000), 'and do not fit RAM for 2000');
	}

	public function testAPlainLineIsChargedAboveItsMeasuredCost(): void
	{
		$this->publish(1, ['a.txt' => self::lines(2000)]);
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = (string) (self::HEADROOM + 2001 * 320 - 1);
		$this->assertFalse(pfb_unbound_py_swap_fits_ram(), 'a set that fits at the old 276 B per line but not at 320 B is refused');
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = (string) (self::HEADROOM + 2001 * 320);
		$this->assertTrue(pfb_unbound_py_swap_fits_ram(), 'and fits once RAM holds 320 B per line');
	}

	public function testTheLiveRegexCountIsPartOfTheLiveSet(): void
	{
		$this->publish(1999, ['a.txt' => self::lines(2000)], NULL, NULL, 2);
		$this->assertFalse($this->fitsWith(4000), 'the module charges the live regex too, so PHP must not flip what it declines');
		$this->assertTrue($this->fitsWith(4001), 'and fits once RAM holds it');
	}

	public function testARetiredInlineTop1mListIsChargedInsteadOfTheSidecar(): void
	{
		$this->publish(0, ['a.txt' => self::lines(1000)]);
		$manifest = json_decode((string) file_get_contents($GLOBALS['pfb']['unbound_py_sources']), TRUE);
		$manifest['config'] = ['top1m_enabled' => TRUE, 'top1m_list' => array_map(static fn(int $i): string => "t{$i}.example.com", range(1, 1000))];
		file_put_contents($GLOBALS['pfb']['unbound_py_sources'], json_encode($manifest));
		file_put_contents("{$this->dir}/pfb_py_top1m.txt", self::lines(1, 's'));
		$this->assertFalse($this->fitsWith(1999), 'the inline list is the TOP1M source the module builds');
		$this->assertTrue($this->fitsWith(2000), 'and the sidecar is not charged beside it');
	}

	public function testASmallUpdateGoesToTheRestartWhileTheLiveSetFillsRam(): void
	{
		$this->publish(1_000_000, ['a.txt' => self::lines(2000)]);
		$this->assertTrue($this->fitsWith(1_002_000), 'the live set and the new rows, both resident');
		$this->assertFalse($this->fitsWith(1_001_999), 'the live set alone is not the whole transient');
	}

	public function testEveryRawFileIsCountedAndARepeatedOneOnce(): void
	{
		$this->publish(0, ['a.txt' => self::lines(1500), 'b.txt' => self::lines(500)], ['a.txt', 'b.txt', 'a.txt']);
		$this->assertTrue($this->fitsWith(2000), 'two files, 1500 + 500 rows, the repeat counted once');
		$this->assertFalse($this->fitsWith(1999), 'both files are charged');
	}

	public function testTheTop1mSidecarIsCountedWhenItIsOn(): void
	{
		$this->publish(0, ['a.txt' => self::lines(1000)], NULL, self::lines(1000, 't'));
		$this->assertFalse($this->fitsWith(1999), 'TOP1M rows are part of the new lists');
		$this->assertTrue($this->fitsWith(2000), 'and only once');
	}

	public function testAnUnterminatedLastLineIsALine(): void
	{
		$this->publish(0, ['a.txt' => self::lines(1999) . 'last.example.com']);
		$this->assertFalse($this->fitsWith(1999), 'the unterminated last line is the 2000th row');
		$this->assertTrue($this->fitsWith(2000), 'and the gate counts no more than that');
	}

	public function testALineLongerThanItsRowChargeIsChargedItsBytes(): void
	{
		$record = '||' . str_repeat('a', 10_000) . "\n";
		$this->publish(0, ['a.txt' => $record]);
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = (string) (self::HEADROOM + strlen($record) - 1);
		$this->assertFalse(pfb_unbound_py_swap_fits_ram(), 'one row of 10,003 bytes is charged 10,003 bytes, not one row charge');
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = (string) (self::HEADROOM + strlen($record));
		$this->assertTrue(pfb_unbound_py_swap_fits_ram(), 'and fits once RAM holds those bytes');
	}

	public function testAnAbpRuleLineIsChargedTheAbpLineCost(): void
	{
		$rules = '';
		for ($i = 0; $i < 1000; $i++) {
			$rules .= "||n{$i}.example.com^\n";
		}
		$this->publish(0, ['abp.txt' => $rules, 'plain.txt' => self::lines(1)]);
		$need = self::HEADROOM + 1000 * self::ABP_LINE_BYTES + self::BYTES_PER_ENTRY;
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = (string) ($need - 1);
		$this->assertFalse(pfb_unbound_py_swap_fits_ram(), '1000 ABP rules at 828 B and one plain line at 320 B do not fit a byte less');
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = (string) $need;
		$this->assertTrue(pfb_unbound_py_swap_fits_ram(), 'and fit in it');
	}

	public function testASubdomainMaskRuleLineIsClassifiedWithoutItsLineEnd(): void
	{
		$rules = '';
		for ($i = 0; $i < 1000; $i++) {
			$rules .= ".n{$i}.example.com^\n";
		}
		$this->publish(0, ['abp.txt' => $rules]);
		$need = self::HEADROOM + 1000 * self::ABP_LINE_BYTES;
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = (string) ($need - 1);
		$this->assertFalse(pfb_unbound_py_swap_fits_ram(), "'.host^' is an ABP rule as the whole stripped line, as the build reads it");
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = (string) $need;
		$this->assertTrue(pfb_unbound_py_swap_fits_ram(), 'and 1000 of them cost 828 B each');
	}

	/**
	 * The charges and the headroom are one contract with the module's backstop: PHP holds them as
	 * named constants with the values of pfb_unbound.py's RELOAD_* constants, so no caller passes or
	 * copies them.
	 */
	public function testTheChargesAreConstantsThatMatchTheModule(): void
	{
		$module = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfb_unbound.py');
		$pairs = [
			'PFB_UNBOUND_PY_BYTES_PER_ENTRY' => ['RELOAD_BYTES_PER_ENTRY', self::BYTES_PER_ENTRY],
			'PFB_UNBOUND_PY_BYTES_PER_ABP_LINE' => ['RELOAD_BYTES_PER_ABP_LINE', self::ABP_LINE_BYTES],
			'PFB_UNBOUND_PY_RAM_HEADROOM_BYTES' => ['RELOAD_RAM_HEADROOM_BYTES', self::HEADROOM],
			'PFB_UNBOUND_PY_LINE_CLASSIFY_BYTES' => ['RELOAD_LINE_CLASSIFY_BYTES', 65536],
		];
		foreach ($pairs as $php => [$python, $expected]) {
			$this->assertTrue(defined($php), "{$php} is defined");
			$this->assertSame($expected, constant($php), "{$php} holds the charge");
			$this->assertSame(1, preg_match('/^' . $python . ' = (.+)$/m', $module, $m), "pfb_unbound.py defines {$python}");
			$this->assertSame($expected, (int) array_product(array_map('intval', explode('*', $m[1]))), "{$python} in pfb_unbound.py matches {$php}");
		}
		$this->assertSame(1, (new ReflectionFunction('pfb_unbound_py_incoming_bytes'))->getNumberOfParameters(),
			'the charges are not parameters: the manifest path is the only one');
	}

	/** @return array<string, array{0: callable(string): void}> */
	public static function unreadableLists(): array
	{
		return [
			'no manifest' => [static function (string $dir): void { unlink("{$dir}/pfb_py_sources.json"); }],
			'manifest is not JSON' => [static function (string $dir): void { file_put_contents("{$dir}/pfb_py_sources.json", '{'); }],
			'TOP1M on, sidecar missing' => [static function (string $dir): void {
				file_put_contents("{$dir}/pfb_py_sources.json", json_encode(['version' => 1, 'config' => ['top1m_enabled' => TRUE], 'feeds' => []]));
			}],
		];
	}

	/**
	 * The module's build fails closed on lists it cannot read and keeps the live set, while a
	 * restart would come up on nothing; so, as the module's backstop does, charge the live set again.
	 *
	 * @param callable(string): void $break
	 */
	#[DataProvider('unreadableLists')]
	public function testNewListsThatCannotBeMeasuredAreChargedAsTheLiveSetAgain(callable $break): void
	{
		$this->publish(1000, ['a.txt' => self::lines(1)]);
		$break($this->dir);
		$this->assertTrue($this->fitsWith(2000), 'the live set twice fits: swap, and the module keeps the live set');
		$this->assertFalse($this->fitsWith(1999), 'and does not fit with less');
	}
}
