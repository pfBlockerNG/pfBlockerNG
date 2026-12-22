<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5372 -- processxlsx() lists a cell's network or range in place of the addresses it was read from. Under
 * every setting the list parser may then hold no address less than from the bare addresses, and about as many rows
 * as from a text list with the same entries, since De-Duplication and Reputation count rows.
 */
#[CoversNothing]
final class XlsxNetworksParseTest extends TestCase
{
	/** Each entry is a cell of its own. The first group are the edges the parser treats specially. */
	private const ENTRIES = [
		'8.8.8.0/0', '8.8.8.9/00', '8.0.0.0/7', '8.8.8.9/24', '8.8.8.9/16', '8.8.8.1/32', '008.008.004.004/24', '8.8.4.0/024', '8.8.4.0/08',
		'0.0.0.0/0', '10.0.0.0/8', '10.0.0.0/7', '127.0.0.0/8', '192.0.2.0/24', '100.0.0.0/6', '224.0.0.0/3', '198.18.0.0/15',
		'9.0.0.1-9.0.0.1', '9.0.0.2-9.0.0.2', '9.0.0.1-9.0.0.2', '9.0.0.2-9.0.0.3', '9.0.0.7-9.0.0.9', '9.0.0.9-9.0.0.7', '9.0.0.10-9.0.0.7',
		'9.0.0.0-9.0.0.255', '8.0.0.0-8.255.255.255', '10.0.0.0-11.255.255.255', '9.255.0.0-10.0.0.5', '9.0.0.0-11.0.0.5', '0.0.0.1-1.2.3.5',
		'172.0.0.0-172.31.255.255', '223.255.255.0-224.0.0.4',
		'5.5.5.0/29', '5.5.5.8/29', '5.5.5.16/29', '5.5.6.1/32', '5.5.6.2/32',
	];

	private static string $dir;
	/** @var list<string> */
	private static array $added;
	/** @var list<string> */
	private static array $addresses;

	public static function setUpBeforeClass(): void
	{
		self::$dir = sys_get_temp_dir() . '/pfbxlsx' . getmypid();
		mkdir(self::$dir . '/in/xl', 0700, TRUE);
		mkdir(self::$dir . '/tmp');
		mkdir(self::$dir . '/orig');
		file_put_contents(self::$dir . '/in/xl/sharedStrings.xml', '<sst><si><t>' . implode('</t></si><si><t>', self::ENTRIES) . '</t></si></sst>');
		$d = escapeshellarg(self::$dir);
		$sh = escapeshellarg(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng.sh');
		exec("cd {$d}/in && bsdtar -czf ../X.xlsx xl && cd .. && bsdtar -cf orig/X.raw X.xlsx && PFB_SOURCED=1 sh -c '. \"\$1\"; "
			. 'pathtar=$(command -v bsdtar); pfborig="$2/orig/"; alias=X; tmpxlsx="$2/tmp/"; errorlog="$2/err"; ip_placeholder2=x; processxlsx' . "' - {$sh} {$d} 2>&1", $out, $rc);
		self::assertSame(0, $rc, implode("\n", $out));
		self::$added = file(self::$dir . '/orig/X.orig', FILE_IGNORE_NEW_LINES);
		preg_match_all('/\d+\.\d+\.\d+\.\d+/', implode("\n", self::ENTRIES), $m);
		self::$addresses = array_values(array_unique($m[0]));
	}

	public static function tearDownAfterClass(): void
	{
		exec('rm -r ' . escapeshellarg(self::$dir));
	}

	/** @return list<string> the rows the list parser stages */
	private static function rows(array $lines, string $format, PfbToggle $suppression, string $limit): array
	{
		$data = '';
		$number = $failed = 0;
		$suppressed = FALSE;
		foreach ($lines as $line) {
			$result = pfb_ip_parse_line_replay("{$line}\n", ['vtype' => '_v4', 'pftype' => $format, 'custom' => FALSE, 'resolved' => FALSE,
				'cidr_floor_v4' => $limit, 'cidr_floor_v6' => 'Disabled', 'suppression' => $suppression] + pfb_ip_regex_config(),
				$number, $data, $suppressed, $failed);
			$number = $result['line_number'];
			$failed = $result['parse_fail'];
		}
		return array_values(array_filter(explode("\n", $data)));
	}

	private static function covers(array $rows, string $address): bool
	{
		foreach ($rows as $row) {
			[$net, $bits] = explode('/', $row) + [1 => '32'];
			$mask = ~((1 << (32 - (int) $bits)) - 1);
			if ((ip2long($address) & $mask) === (ip2long($net) & $mask)) {
				return TRUE;
			}
		}
		return FALSE;
	}

	/** @return array<string, array{string, PfbToggle, string}> */
	public static function settings(): array
	{
		$sets = [];
		foreach (['auto', 'regex'] as $format) {
			$sets["{$format}, Suppression off"] = [$format, PfbToggle::Off, 'Disabled'];
			foreach (['Disabled', '8', '24', '31', '32'] as $limit) {
				$sets["{$format}, Suppression on, CIDR Limit {$limit}"] = [$format, PfbToggle::On, $limit];
			}
		}
		return $sets;
	}

	#[DataProvider('settings')]
	public function testNoAddressTheBareListLoadsIsLost(string $format, PfbToggle $suppression, string $limit): void
	{
		$bare = self::rows(self::$addresses, $format, $suppression, $limit);
		$this->assertNotEmpty($bare);
		$rows = self::rows(self::$added, $format, $suppression, $limit);

		$this->assertSame([], array_values(array_filter($bare, static fn (string $a): bool => !self::covers($rows, $a))));
	}

	/**
	 * One row more than the text list only for a range whose last address is odd and for a /24 that does not end in .0:
	 * the parser may drop that address, so it stays listed beside the entry.
	 */
	#[DataProvider('settings')]
	public function testTheRowsAreThoseOfATextList(string $format, PfbToggle $suppression, string $limit): void
	{
		$rows = self::rows(self::$added, $format, $suppression, $limit);
		$text = self::rows(self::ENTRIES, $format, $suppression, $limit);
		$kept = self::rows(['8.8.8.9', '8.8.4.4', '9.0.0.3', '9.0.0.9', '9.0.0.255', '8.255.255.255', '11.255.255.255', '10.0.0.5', '11.0.0.5', '1.2.3.5', '172.31.255.255'], $format, $suppression, $limit);

		$this->assertEqualsCanonicalizing([...$text, ...$kept], $rows);
	}

	public function testThreeSmallNetworksOfOneBlockCountAsThree(): void
	{
		$rows = self::rows(self::$added, 'auto', PfbToggle::On, 'Disabled');

		$this->assertSame(3, count(preg_grep('/^5\.5\.5\./', $rows)));
		$this->assertSame(2, count(preg_grep('/^5\.5\.6\./', $rows)));
	}
}
