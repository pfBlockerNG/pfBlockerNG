<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5632: a range whose ends are written with a dotted IPv4 tail was misread.
 * pfSense's ip6_to_bin() reads the dotted tail as one hex group, so ip_range_to_subnet_array() got ends of
 * the wrong length: '2a01:4f8::198.51.100.0-2a01:4f8::198.51.100.255' raised a ValueError, and
 * '2a01:4f8::99.74.0.0-2a01:4f8::99.74.0.255' loaded 231 networks, 1000::/4 among them. A DShield
 * start<TAB>end<TAB>prefix row written that way, or with a zone, did the same on IPv4 and IPv6 lists.
 *
 * The test doubles read the address with inet_pton() and filter_var(), which get it right or refuse a zero-padded
 * octet, so these rows run in a fresh PHP process with ip6_to_bin() and is_ipaddrv6() as pfSense has them
 * (fixtures/appliance_ipv6_dotted_tail.php). A range with an end pfSense takes but inet_pton() refuses, such as one
 * with a zero-padded octet in its tail, is no range: it is searched as a row that is no range is. A tab row with
 * such an end is no DShield row: on an IPv6 list it is searched, on an IPv4 list it is left alone as an IPv6 row.
 */
#[CoversFunction('pfb_ip_parse_line')]
final class IpRangeDottedTailTest extends TestCase
{
	private const SALVAGE_SECONDS = 20;

	private string $dir = '';

	protected function setUp(): void
	{
		$dir = tempnam(sys_get_temp_dir(), 'pfbdotted');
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
	 * Parse each row on a list of the given family in a process whose ip6_to_bin() and is_ipaddrv6() are pfSense's.
	 * @param list<string> $rows
	 * @return array{probe:int,taken:array<string,bool>,results:array<string,array{entries:list<string>,suppressed:bool,parse_fail_delta:int}|array{error:string}>}
	 */
	private function parseOnAppliance(array $rows, string $pftype, string $suppression, string $vtype = '_v6'): array
	{
		$runner = "{$this->dir}/runner.php";
		$out = "{$this->dir}/out.json";
		file_put_contents($runner, "<?php\n"
			. 'require ' . var_export(__DIR__ . '/fixtures/appliance_ipv6_dotted_tail.php', TRUE) . ";\n"
			. 'require ' . var_export(__DIR__ . '/bootstrap.php', TRUE) . ";\n"
			. '$rows = ' . var_export($rows, TRUE) . ";\n"
			. "\$results = [];\n"
			. "foreach (\$rows as \$row) {\n"
			. "\ttry {\n"
			. "\t\t\$r = pfb_ip_parse_line(\$row, pfb_ip_regex_config() + ['vtype' => " . var_export($vtype, TRUE) . ", 'pftype' => " . var_export($pftype, TRUE) . ",\n"
			. "\t\t\t'custom' => FALSE, 'cidr_floor_v4' => 'Disabled', 'cidr_floor_v6' => 'Disabled', 'suppression' => " . var_export($suppression, TRUE) . "]);\n"
			. "\t\t\$results[\$row] = ['entries' => \$r['entries'], 'suppressed' => \$r['suppressed'], 'parse_fail_delta' => \$r['parse_fail_delta']];\n"
			. "\t} catch (\\Throwable \$e) {\n"
			. "\t\t\$results[\$row] = ['error' => get_class(\$e) . ': ' . \$e->getMessage()];\n"
			. "\t}\n"
			. "}\n"
			. 'file_put_contents(' . var_export($out, TRUE) . ", json_encode(['probe' => strlen(ip6_to_bin('2a01:4f8::198.51.100.0')),\n"
			. "\t'taken' => array_map(static fn(string \$row): bool => count(array_filter(array_map('trim', array_slice(explode('-', \$row), 0, 2)), 'is_ipaddrv6')) === 2,\n"
			. "\t\tarray_combine(\$rows, \$rows)), 'results' => \$results]));\n");

		$output = [];
		$status = 0;
		$timeout = (string) ($GLOBALS['pfb']['timeout'] ?? '/usr/bin/timeout');
		exec(escapeshellarg($timeout) . ' -s TERM -k 2 ' . self::SALVAGE_SECONDS . ' ' .
			escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($runner) . ' 2>&1', $output, $status);
		$this->assertSame(0, $status, 'the runner must exit cleanly: ' . implode("\n", $output));
		$payload = json_decode((string) file_get_contents($out), TRUE);
		$this->assertIsArray($payload, 'the runner must write its result');
		// 96 bits for six groups and 33 for '198.51.100.0' read as hex: the runner has pfSense's reading.
		$this->assertSame(129, $payload['probe'], 'ip6_to_bin() must be pfSense\'s in the runner');
		return $payload;
	}

	/** @return array<string, array{string, string, ?list<string>, list<string>}> dotted row, hex row, entries (NULL: not pinned), formats */
	public static function dottedRows(): array
	{
		return [
			'range'                   => ['2a01:4f8::198.51.100.0-2a01:4f8::198.51.100.255', '2a01:4f8::c633:6400-2a01:4f8::c633:64ff',
				['2a01:4f8::c633:6400/120'], ['auto', 'regex']],
			'range, short tail read'  => ['2a01:4f8::99.74.0.0-2a01:4f8::99.74.0.255', '2a01:4f8::634a:0-2a01:4f8::634a:ff',
				['2a01:4f8::634a:0/120'], ['auto', 'regex']],
			'IPv4-mapped range'       => ['::ffff:1.2.3.0-::ffff:1.2.3.255', '::ffff:102:300-::ffff:102:3ff', NULL, ['auto', 'regex']],
			'translation prefix range' => ['64:ff9b::1.2.3.0-64:ff9b::1.2.3.255', '64:ff9b::102:300-64:ff9b::102:3ff', NULL, ['auto', 'regex']],
			'single address'          => ['2a01:4f8::198.51.100.7', '2a01:4f8::c633:6407', ['2a01:4f8::c633:6407'], ['auto', 'regex']],
			'network'                 => ['2a01:4f8::198.51.100.0/120', '2a01:4f8::c633:6400/120', ['2a01:4f8::c633:6400/120'], ['auto', 'regex']],
			'blanks around the hyphen' => ['2a01:4f8::198.51.100.0 - 2a01:4f8::198.51.100.255', '2a01:4f8::c633:6400 - 2a01:4f8::c633:64ff',
				['2a01:4f8::c633:6400/120'], ['auto', 'regex']],
			'one blank after the hyphen' => ['2a01:4f8::198.51.100.0- 2a01:4f8::198.51.100.255', '2a01:4f8::c633:6400- 2a01:4f8::c633:64ff',
				['2a01:4f8::c633:6400/120'], ['auto', 'regex']],
			'range, then a remark'    => ['2a01:4f8::198.51.100.0-2a01:4f8::198.51.100.255 # note', '2a01:4f8::c633:6400-2a01:4f8::c633:64ff # note',
				NULL, ['auto', 'regex']],
			'upper-case range'        => ['2A01:4F8::198.51.100.0-2A01:4F8::198.51.100.255', '2A01:4F8::C633:6400-2A01:4F8::C633:64FF', NULL, ['auto', 'regex']],
		];
	}

	/**
	 * Given an IPv6 list row whose addresses end in a dotted IPv4 tail,
	 * When it is parsed with Suppression off and on,
	 * Then it loads what the same row written in hex loads, with no error and no parse failure: a range loads
	 *   the network that covers it.
	 */
	public function testARowWithDottedTailsLoadsWhatItsHexSpellingLoads(): void
	{
		foreach (['auto', 'regex'] as $pftype) {
			foreach (['off', 'on'] as $suppression) {
				$rows = [];
				foreach (self::dottedRows() as [$dotted, $hex, , $formats]) {
					if (in_array($pftype, $formats, TRUE)) {
						array_push($rows, $dotted, $hex);
					}
				}
				$results = $this->parseOnAppliance($rows, $pftype, $suppression)['results'];
				foreach (self::dottedRows() as $name => [$dotted, $hex, $entries, $formats]) {
					if (!in_array($pftype, $formats, TRUE)) {
						continue;
					}
					$where = "{$name}, {$pftype}, Suppression {$suppression}";
					$this->assertSame($results[$hex], $results[$dotted], "{$where}: {$dotted}");
					if ($entries !== NULL) {
						$this->assertSame(['entries' => $entries, 'suppressed' => FALSE, 'parse_fail_delta' => 0],
							$results[$hex], "{$where}: {$hex}");
					}
				}
			}
		}
	}

	/** @return array<string, array{string, list<string>}> row, entries */
	public static function spellingsOnlyPfSenseTakes(): array
	{
		return [
			'zero-padded octets'         => ['2a01:4f8::198.051.100.000-2a01:4f8::198.051.100.255', []],
			'one zero-padded end'        => ['2a01:4f8::198.51.100.00-2a01:4f8::198.51.100.255', ['2a01:4f8::c633:64ff']],
			'text after the tail'        => ['2a01:4f8::198.51.100.0_1-2a01:4f8::198.51.100.255_1', []],
			'text after a short tail'    => ['2a01:4f8::99.74.0.0_z-2a01:4f8::99.74.0.255_z', []],
			'an _ before the tail'       => ['2a01:4f8:0:0:0:0_198.51.100.0:1-2a01:4f8:0:0:0:0_198.51.100.255:1', []],
			'an _ before a short tail'   => ['2a01:4f8:0:0:0:0_99.74.0.0:1-2a01:4f8:0:0:0:0_99.74.0.255:1', []],
			'eight groups, _ and a dot'  => ['2a01:4f8:0:0:0:0:0:0_:.1-2a01:4f8:0:0:0:0:0:1_:.1', []],
			'an _ after one tail'        => ['::1.2.3.0_-::1.2.3.255', ['::1.2.3.255']],
			'one end in hex'             => ['2a01:4f8::18.51.100.0_1 - 2a01:4f8::c633:6400', ['2a01:4f8::c633:6400']],
		];
	}

	/**
	 * Given a range whose ends pfSense's is_ipaddrv6() takes but inet_pton() refuses (a zero-padded octet in the
	 *   tail, text after the tail, an '_' before the tail, or eight groups, an '_'
	 *   and a dot),
	 * When it is parsed on an IPv6 list,
	 * Then no error ends the run and it is no range: it is searched, so only an end inet_pton() reads loads.
	 */
	public function testARangeOnlyPfSenseTakesForAddressesIsSearched(): void
	{
		$rows = array_column(self::spellingsOnlyPfSenseTakes(), 0);
		foreach (['auto', 'regex'] as $pftype) {
			$payload = $this->parseOnAppliance($rows, $pftype, 'off');
			foreach (self::spellingsOnlyPfSenseTakes() as $name => [$row, $entries]) {
				$this->assertTrue($payload['taken'][$row], "is_ipaddrv6() must take both ends in the runner: {$name}");
				$this->assertSame(['entries' => $entries, 'suppressed' => FALSE, 'parse_fail_delta' => 0], $payload['results'][$row],
					"{$name}, {$pftype}: {$row}");
			}
		}
	}

	/** @return array<string, array{string, list<string>, list<string>}> row, entries on an IPv6 list, on an IPv4 list */
	public static function tabRowsWithAnEndNoRangeReads(): array
	{
		$dotted = "2a01:4f8::198.51.100.0\t2a01:4f8::198.51.100.255";
		$split = "2a01:4f8:0:0:0:0_198.51.100.0:1\t2a01:4f8:0:0:0:0_198.51.100.255:1";
		return [
			'dotted tails'                 => ["{$dotted}\t120", ['2a01:4f8::c633:6400', '2a01:4f8::c633:64ff'], []],
			'dotted tails, then a remark'  => ["{$dotted}\t120 # note", ['2a01:4f8::c633:6400', '2a01:4f8::c633:64ff'], []],
			'dotted tails, then a word'    => ["{$dotted}\t120 note", ['2a01:4f8::c633:6400', '2a01:4f8::c633:64ff'], []],
			'dotted tails, then a #'       => ["{$dotted}\t120#note", ['2a01:4f8::c633:6400', '2a01:4f8::c633:64ff'], []],
			'dotted tails, a blank, a tab' => ["{$dotted}\t120 \tfoo", ['2a01:4f8::c633:6400', '2a01:4f8::c633:64ff'], []],
			'short tails'                  => ["2a01:4f8::99.74.0.0\t2a01:4f8::99.74.0.255\t120", ['2a01:4f8::634a:0', '2a01:4f8::634a:ff'], []],
			'short tails, then a remark'   => ["2a01:4f8::99.74.0.0\t2a01:4f8::99.74.0.255\t120 # note", ['2a01:4f8::634a:0', '2a01:4f8::634a:ff'], []],
			'zero-padded octets'           => ["2a01:4f8::198.051.100.000\t2a01:4f8::198.051.100.255\t120", [], []],
			'text after the tail'          => ["2a01:4f8::198.51.100.0_1\t2a01:4f8::198.51.100.255_1\t120", [], []],
			'text after the tail, remark'  => ["2a01:4f8::198.51.100.0_1\t2a01:4f8::198.51.100.255_1\t120 # note", [], []],
			'an _ before the tail'         => ["{$split}\t120", [], []],
			'an _ before the tail, remark' => ["{$split}\t120 # note", [], []],
			'eight groups, _ and a dot'    => ["2a01:4f8:0:0:0:0:0:0_:.1\t2a01:4f8:0:0:0:0:0:1_:.1\t127 # note", [], []],
			'zones'                        => ["fe80::6400%eth0\tfe80::64ff%eth0\t120", [], []],
			'zones and dotted tails'       => ["fe80::198.51.100.0%eth0\tfe80::198.51.100.255%eth0\t120", [], []],
			'IPv4-mapped'                  => ["::ffff:1.2.3.0\t::ffff:1.2.3.255\t120", ['::ffff:1.2.3.0', '::ffff:1.2.3.255'], ['1.2.3.0', '1.2.3.255']],
			'IPv4-mapped, then a remark'   => ["::ffff:1.2.3.0\t::ffff:1.2.3.255\t120 # note", ['::ffff:1.2.3.0', '::ffff:1.2.3.255'], ['1.2.3.0', '1.2.3.255']],
			'IPv4-mapped, one address'     => ["::ffff:1.2.3.4\t::ffff:1.2.3.4\t128", ['::ffff:1.2.3.4'], ['1.2.3.4']],
			'IPv4-mapped, then hex'        => ["::ffff:1.2.3.4\t2a01:4f8::c633:6400\t120", ['::ffff:1.2.3.4', '2a01:4f8::c633:6400'], ['1.2.3.4']],
			'hex, then IPv4-mapped'        => ["2a01:4f8::c633:6400\t::ffff:1.2.3.4\t120", ['2a01:4f8::c633:6400', '::ffff:1.2.3.4'], ['1.2.3.4']],
			'dotted, then IPv4-mapped'     => ["2a01:4f8::198.51.100.0\t::ffff:1.2.3.4\t120", ['2a01:4f8::c633:6400', '::ffff:1.2.3.4'], []],
			'one address, dotted'          => ["2a01:4f8::198.51.100.0\t2a01:4f8::198.51.100.0\t128", ['2a01:4f8::c633:6400'], []],
		];
	}

	/**
	 * Given a DShield start<TAB>end<TAB>prefix row whose IPv6 ends ip_range_to_subnet_array() cannot read (a dotted
	 *   tail, a spelling only pfSense takes, or a zone), with or without a remark after the prefix,
	 * When it is parsed in the Auto format on an IPv6 and on an IPv4 list,
	 * Then no error ends the run: on an IPv6 list it is searched for addresses; on an IPv4 list nothing loads from
	 *   it, as from an IPv6 DShield row written in hex, unless each end with a dot is IPv4-mapped (::ffff:a.b.c.d):
	 *   then the IPv4 addresses it holds load.
	 */
	public function testATabRowWithAnEndNoRangeReadsEndsNoRun(): void
	{
		$rows = array_column(self::tabRowsWithAnEndNoRangeReads(), 0);
		$v6 = $this->parseOnAppliance($rows, 'auto', 'off')['results'];
		$v4 = $this->parseOnAppliance($rows, 'auto', 'off', '_v4')['results'];
		foreach (self::tabRowsWithAnEndNoRangeReads() as $name => [$row, $entries, $entries_v4]) {
			$this->assertSame(['entries' => $entries, 'suppressed' => FALSE, 'parse_fail_delta' => 0], $v6[$row], "{$name}, IPv6 list: {$row}");
			$this->assertSame(['entries' => $entries_v4, 'suppressed' => FALSE, 'parse_fail_delta' => 0], $v4[$row], "{$name}, IPv4 list: {$row}");
		}
	}

	/** @return array<string, array{string, string, list<string>}> row, list family, entries */
	public static function tabRowsThatStay(): array
	{
		return [
			'IPv4, ports'                  => ["1.2.3.4:80\t5.6.7.8:443\t6", '_v4', ['1.2.3.4', '5.6.7.8']],
			'IPv4, URLs'                   => ["http://1.2.3.4/a\thttp://5.6.7.8/b\t200", '_v4', ['1.2.3.4', '5.6.7.8']],
			'IPv4, URL and name'           => ["http://198.51.100.1/bad\thttps://example.com/ref\t404", '_v4', ['198.51.100.1']],
			'IPv4, time stamp first'       => ["2026-01-01 12:00:00\t1.2.3.4:80\t100", '_v4', ['1.2.3.4']],
			'IPv4, key:value'              => ["src:1.2.3.4\tdst:5.6.7.8\t80", '_v4', ['1.2.3.4', '5.6.7.8']],
			'IPv4, range in a column'      => ["Org:1.2.3.0-1.2.3.255\tref:foo\t1", '_v4', ['1.2.3.0/24']],
			'IPv4, mapped then a URL'      => ["::ffff:1.2.3.4\thttp://example.com\t80", '_v4', ['1.2.3.4']],
			'IPv4, hex literal URL'        => ["http://0x01020304/a\thttp://example.com\t200", '_v4', ['1.2.3.4']],
			'IPv4, range after a name'     => ["Host 00:11:22:33:44:55:1.2.3.0-1.2.3.255\t# note", '_v4', ['1.2.3.0/24']],
			'IPv4, mapped then a word'     => ["::ffff:1.2.3.4\tmalware", '_v4', ['1.2.3.4']],
			'IPv4, DShield'                => ["198.51.100.0\t198.51.100.255\t24", '_v4', ['198.51.100.0/24']],
			'IPv4, DShield and remark'     => ["198.51.100.0\t198.51.100.255\t24 # note", '_v4', ['198.51.100.0/24']],
			'IPv4, IPv6 DShield in hex'    => ["2a01:4f8::c633:6400\t2a01:4f8::c633:64ff\t120", '_v4', []],
			'IPv6, address and URL'        => ["2001:db8::1\thttp://example.com/\t80", '_v6', ['2001:db8::1']],
			'IPv6, URLs'                   => ["http://[2001:db8::1]/bad.js\thttps://example.com/ref\t200", '_v6', ['2001:db8::1']],
			'IPv6, time stamp after'       => ["2a01:4f8::1\t2026-01-01T12:00:00.000Z\t80", '_v6', ['2a01:4f8::1']],
			'IPv6, time stamp first'       => ["2026-01-01T12:00:00.000Z\t2a01:4f8::1\t80", '_v6', ['2a01:4f8::1']],
			'IPv6, DShield in hex'         => ["2a01:4f8::c633:6400\t2a01:4f8::c633:64ff\t120", '_v6', ['2a01:4f8::c633:6400/120']],
			'IPv6, DShield, remark'        => ["2a01:4f8::c633:6400\t2a01:4f8::c633:64ff\t120 # note", '_v6', ['2a01:4f8::c633:6400', '2a01:4f8::c633:64ff']],
			'IPv6, one end with a zone'    => ["2a01:4f8::c633:6400%em0\t2a01:4f8::c633:64ff\t120", '_v6', ['2a01:4f8::c633:64ff']],
		];
	}

	/**
	 * Given a row with a tab that is no DShield row whose ends ip_range_to_subnet_array() cannot read,
	 * When it is parsed in the Auto format,
	 * Then it loads what it loads on release/4.0 before this fix.
	 */
	public function testATabRowThatIsNoSuchRowLoadsAsBefore(): void
	{
		foreach (['_v4', '_v6'] as $vtype) {
			$cases = array_filter(self::tabRowsThatStay(), static fn(array $case): bool => $case[1] === $vtype);
			$results = $this->parseOnAppliance(array_column($cases, 0), 'auto', 'off', $vtype)['results'];
			foreach ($cases as $name => [$row, , $entries]) {
				$this->assertSame(['entries' => $entries, 'suppressed' => FALSE, 'parse_fail_delta' => 0], $results[$row], "{$name}: {$row}");
			}
		}
	}

	/** @return array<string, array{string, list<string>}> row, entries */
	public static function rowsThatAreNoRange(): array
	{
		return [
			'address, then a name with a hyphen'  => ['2001:db8::5 mail-server.example.com', ['2001:db8::5']],
			'network, then a remark with one'     => ['2001:db8::/32 ; SBL-123 example.org', ['2001:db8::/32']],
			'range, then a name'                  => ['2001:db8::10-2001:db8::1f example.com', ['2001:db8::10', '2001:db8::1f']],
			'address, then a remark with one'     => ['2001:db8::5 # mail-server.example.com', ['2001:db8::5']],
			'two networks with dotted tails'      => ['2001:db8::1.2.3.0/120-2001:db8::1.2.4.0/120', ['2001:db8::102:300/120', '2001:db8::102:400/120']],
			'two networks, one octet padded'      => ['2001:db8::1.2.3.000/120-2001:db8::1.2.4.0/120', ['2001:db8::102:400/120']],
			'a name in the first group'           => ['x::1.2.3.0-x::1.2.3.255', []],
		];
	}

	/**
	 * Given an IPv6 list row with one hyphen and a '.' whose halves are no two addresses, or are two networks,
	 * When it is parsed in the Auto and Regex formats,
	 * Then it loads what it loads on release/4.0 before this fix: it is searched for addresses, as a row that is
	 *   no range is (issue #5449), and two networks load as such.
	 */
	public function testARowWithOneHyphenAndADotThatIsNoRangeLoadsAsBefore(): void
	{
		$rows = array_column(self::rowsThatAreNoRange(), 0);
		foreach (['auto', 'regex'] as $pftype) {
			$results = $this->parseOnAppliance($rows, $pftype, 'off')['results'];
			foreach (self::rowsThatAreNoRange() as $name => [$row, $entries]) {
				$this->assertSame(['entries' => $entries, 'suppressed' => FALSE, 'parse_fail_delta' => 0], $results[$row], "{$name}, {$pftype}: {$row}");
			}
		}
	}

	/**
	 * Given an IPv6 list row whose halves hold a dotted tail with a group after it, which is no address,
	 * When it is parsed in the Auto format,
	 * Then it fails to parse, as on release/4.0 before this fix: the tail is not written in hex.
	 */
	public function testATailWithAGroupAfterItIsNotRewritten(): void
	{
		$row = '::1.2.3.0:1-::1.2.3.255:1';
		$results = $this->parseOnAppliance([$row], 'auto', 'off')['results'];
		$this->assertSame(['entries' => [], 'suppressed' => FALSE, 'parse_fail_delta' => 1], $results[$row]);
	}

	/**
	 * Given an IPv6 list row near the line length a feed may have, of ':' and then the start of a dotted tail,
	 * When it is parsed,
	 * Then no error ends the run and nothing loads from it.
	 */
	public function testAVeryLongRowOfColonsBeforeADottedTailEndsNoRun(): void
	{
		$row = str_repeat(':', 1048000) . '1.2.3';
		$results = $this->parseOnAppliance([$row], 'auto', 'off')['results'];
		$this->assertArrayNotHasKey('error', $results[$row]);
		$this->assertSame([], $results[$row]['entries'] ?? NULL);
	}
}
