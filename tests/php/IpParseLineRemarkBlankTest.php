<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5631: on an IPv6 list in the Auto format, a row with a blank before its '#' remark
 * ('2620:fe::9 # Quad9') loaded nothing. The row was cut at the '#' with the blank kept, pfSense's
 * is_ipaddrv6() accepts '2620:fe::9 ', the address check after it refused the text, and the row
 * returned with no entry and no parse failure.
 *
 * The test doubles check an address with filter_var(), which refuses the blank, so these rows run in a
 * fresh PHP process with is_ipaddrv6() in its appliance shape (fixtures/appliance_is_ipaddrv6.php).
 */
#[CoversFunction('pfb_ip_parse_line')]
final class IpParseLineRemarkBlankTest extends TestCase
{
	private const SALVAGE_SECONDS = 20;

	private string $dir = '';

	protected function setUp(): void
	{
		$dir = tempnam(sys_get_temp_dir(), 'pfbremark');
		$this->assertNotFalse($dir);
		$this->assertTrue(unlink($dir) && mkdir($dir, 0700));
		$this->dir = $dir;
	}

	protected function tearDown(): void
	{
		if ($this->dir !== '' && is_dir($this->dir)) {
			rmdir_recursive($this->dir);
		}
		$this->dir = '';
	}

	/**
	 * Parse each row on an IPv6 Auto list in a process whose is_ipaddrv6() has the appliance shape.
	 * @param list<string> $rows
	 * @return array{probe:bool,results:array<string,array{entries:list<string>,suppressed:bool,parse_fail_delta:int}>}
	 */
	private function parseOnAppliance(array $rows, string $suppression): array
	{
		$runner = "{$this->dir}/runner.php";
		$out = "{$this->dir}/out.json";
		file_put_contents($runner, "<?php\n"
			. 'require ' . var_export(__DIR__ . '/fixtures/appliance_is_ipaddrv6.php', TRUE) . ";\n"
			. 'require ' . var_export(__DIR__ . '/bootstrap.php', TRUE) . ";\n"
			. '$rows = ' . var_export($rows, TRUE) . ";\n"
			. "\$results = [];\n"
			. "foreach (\$rows as \$row) {\n"
			. "\t\$r = pfb_ip_parse_line(\$row, pfb_ip_regex_config() + ['vtype' => '_v6', 'pftype' => 'auto', 'custom' => FALSE,\n"
			. "\t\t'cidr_floor_v4' => 'Disabled', 'cidr_floor_v6' => 'Disabled', 'suppression' => " . var_export($suppression, TRUE) . "]);\n"
			. "\t\$results[\$row] = ['entries' => \$r['entries'], 'suppressed' => \$r['suppressed'], 'parse_fail_delta' => \$r['parse_fail_delta']];\n"
			. "}\n"
			. 'file_put_contents(' . var_export($out, TRUE) . ", json_encode(['probe' => is_ipaddrv6('2620:fe::9 '), 'results' => \$results]));\n");

		$output = [];
		$status = 0;
		$timeout = (string) ($GLOBALS['pfb']['timeout'] ?? '/usr/bin/timeout');
		exec(escapeshellarg($timeout) . ' -s TERM -k 2 ' . self::SALVAGE_SECONDS . ' ' .
			escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($runner) . ' 2>&1', $output, $status);
		$this->assertSame(0, $status, 'the runner must exit cleanly: ' . implode("\n", $output));
		$payload = json_decode((string) file_get_contents($out), TRUE);
		$this->assertIsArray($payload, 'the runner must write its result');
		return $payload;
	}

	/** @return array<string, array{string, list<string>}> row, entries */
	public static function remarkRows(): array
	{
		return [
			'blank before the remark'       => ['2620:fe::9 # Quad9', ['2620:fe::9']],
			'two-digit last group'          => ['2620:119:35::35 # OpenDNS', ['2620:119:35::35']],
			'three blanks before the remark' => ['2620:fe::9   # Quad9', ['2620:fe::9']],
			'no blank before the remark'    => ['2620:fe::9#Quad9', ['2620:fe::9']],
			'four-character last group'     => ['2606:4700:a4::4444 # remark', ['2606:4700:a4::4444']],
		];
	}

	/**
	 * Given an IPv6 Auto list row '<address> # <remark>',
	 * When it is parsed with Suppression off and on,
	 * Then the address loads as it does with no blank before the '#', and no parse failure is counted.
	 */
	public function testARowWithABlankBeforeItsRemarkLoadsItsAddress(): void
	{
		$rows = array_column(self::remarkRows(), 0);
		foreach (['off', 'on'] as $suppression) {
			$payload = $this->parseOnAppliance($rows, $suppression);
			$this->assertTrue($payload['probe'], 'is_ipaddrv6() must have the appliance shape in the runner');
			foreach (self::remarkRows() as $name => [$row, $entries]) {
				$this->assertSame(['entries' => $entries, 'suppressed' => FALSE, 'parse_fail_delta' => 0],
					$payload['results'][$row], "{$name}, Suppression {$suppression}: {$row}");
			}
		}
	}
}
