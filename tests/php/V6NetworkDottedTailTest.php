<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5650: an IPv6 network in ::/96 or ::ffff:0:0/96 was misread by the IPv6 Suppression carve and by the IP log
 * lookup. inet_ntop() writes an address there with a dotted IPv4 tail, and pfSense's ip6_to_bin() and Net_IPv6 read
 * that tail as one hex group (as in #5632). So pfb_cidr_subtract_v6(['::ffff:102:300/120'], []) gave 37 networks,
 * and pfb_match_reported_cidr() did not find ::102:301 in a list line '::1.2.3.0/120'.
 *
 * The test doubles read addresses with inet_pton(), which gets the tail right, so these calls run in a fresh PHP
 * process with ip6_to_bin(), is_ipaddrv6(), gen_subnetv6(), bin_to_compressed_ip6() and Net_IPv6 as pfSense has them
 * (fixtures/appliance_ipv6_dotted_tail.php). A network gives the same result whether it is written in hex or with a
 * dotted tail.
 */
#[CoversFunction('pfb_cidr_subtract_v6')]
#[CoversFunction('pfb_match_reported_cidr')]
final class V6NetworkDottedTailTest extends TestCase
{
	private const SALVAGE_SECONDS = 20;

	private string $dir = '';

	protected function setUp(): void
	{
		$dir = tempnam(sys_get_temp_dir(), 'pfbv6net');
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
	 * Run each call in a process whose pfSense functions are pfSense's: ['carve', cidrs, holes] gives
	 * pfb_cidr_subtract_v6()'s networks, ['lookup', list lines, address] gives pfb_match_reported_cidr()'s line.
	 * @param list<array{string, list<string>, list<string>|string}> $calls
	 * @return list<mixed>
	 */
	private function runOnAppliance(array $calls): array
	{
		$runner = "{$this->dir}/runner.php";
		$out = "{$this->dir}/out.json";
		file_put_contents($runner, "<?php\n"
			. 'require ' . var_export(__DIR__ . '/fixtures/appliance_ipv6_dotted_tail.php', TRUE) . ";\n"
			. 'require ' . var_export(__DIR__ . '/bootstrap.php', TRUE) . ";\n"
			. '$calls = ' . var_export($calls, TRUE) . ";\n"
			. "\$results = [];\n"
			. "foreach (\$calls as [\$kind, \$a, \$b]) {\n"
			. "\ttry {\n"
			. "\t\t\$results[] = \$kind === 'carve' ? pfb_cidr_subtract_v6(\$a, \$b) : pfb_match_reported_cidr(\$a, \$b, FALSE);\n"
			. "\t} catch (\\Throwable \$e) {\n"
			. "\t\t\$results[] = ['error' => get_class(\$e) . ': ' . \$e->getMessage()];\n"
			. "\t}\n"
			. "}\n"
			. 'file_put_contents(' . var_export($out, TRUE) . ", json_encode(['probe' => strlen(ip6_to_bin('::ffff:1.2.3.0')),\n"
			. "\t'lookup' => Net_IPv6::isInNetmask('::102:301', '::1.2.3.0/120'), 'results' => \$results]));\n");

		$output = [];
		$status = 0;
		$timeout = (string) ($GLOBALS['pfb']['timeout'] ?? '/usr/bin/timeout');
		exec(escapeshellarg($timeout) . ' -s TERM -k 2 ' . self::SALVAGE_SECONDS . ' ' .
			escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($runner) . ' 2>&1', $output, $status);
		$this->assertSame(0, $status, 'the runner must exit cleanly: ' . implode("\n", $output));
		$payload = json_decode((string) file_get_contents($out), TRUE);
		$this->assertIsArray($payload, 'the runner must write its result');
		// Seven groups, '1.2.3.0' read as the hex number 1230, and no match for the dotted network: the runner
		// has pfSense's reading.
		$this->assertSame(112, $payload['probe'], 'ip6_to_bin() must be pfSense\'s in the runner');
		$this->assertFalse($payload['lookup'], 'Net_IPv6::isInNetmask() must be pfSense\'s in the runner');
		$this->assertCount(count($calls), $payload['results']);
		return $payload['results'];
	}

	/** @return array<string, array{list<string>, list<string>, list<string>}> entries, holes, networks left */
	public static function carves(): array
	{
		$mapped = ['::ffff:102:300/124', '::ffff:102:320/123', '::ffff:102:340/122', '::ffff:102:380/121'];
		$compat = ['::102:300/124', '::102:320/123', '::102:340/122', '::102:380/121'];
		return [
			'IPv4-mapped network'                  => [['::ffff:102:300/120'], [], ['::ffff:102:300/120']],
			'IPv4-mapped network, dotted'          => [['::ffff:1.2.3.0/120'], [], ['::ffff:102:300/120']],
			'IPv4-mapped network, a hole'          => [['::ffff:102:300/120'], ['::ffff:102:310/124'], $mapped],
			'IPv4-mapped network, a dotted hole'   => [['::ffff:1.2.3.0/120'], ['::ffff:1.2.3.16/124'], $mapped],
			'IPv4-compatible network'              => [['::102:300/120'], [], ['::102:300/120']],
			'IPv4-compatible network, dotted'      => [['::1.2.3.0/120'], [], ['::102:300/120']],
			'IPv4-compatible network, a hole'      => [['::102:300/120'], ['::102:310/124'], $compat],
			'IPv4-mapped /96'                      => [['::ffff:0:0/96'], [], ['::ffff:0:0/96']],
			'IPv4-mapped /96, a /128 hole'         => [['::ffff:0:0/112'], ['::ffff:0:1/128'],
				['::ffff:0.0.0.0/128', '::ffff:0:2/127', '::ffff:0:4/126', '::ffff:0:8/125', '::ffff:0:10/124', '::ffff:0:20/123',
				'::ffff:0:40/122', '::ffff:0:80/121', '::ffff:0:100/120', '::ffff:0:200/119', '::ffff:0:400/118',
				'::ffff:0:800/117', '::ffff:0:1000/116', '::ffff:0:2000/115', '::ffff:0:4000/114', '::ffff:0:8000/113']],
			'a network outside ::/96'              => [['2001:db8::/120'], ['2001:db8::10/124'],
				['2001:db8::/124', '2001:db8::20/123', '2001:db8::40/122', '2001:db8::80/121']],
			'translation prefix network'           => [['64:ff9b::102:300/120'], ['64:ff9b::102:310/124'],
				['64:ff9b::102:300/124', '64:ff9b::102:320/123', '64:ff9b::102:340/122', '64:ff9b::102:380/121']],
			// One address, a whole entry or what a hole leaves of one, is written as inet_ntop() writes it, as before.
			'one IPv4-mapped address'              => [['::ffff:102:304/128'], [], ['::ffff:1.2.3.4/128']],
			'one address outside ::/96'            => [['2001:db8::1/128'], [], ['2001:db8::1/128']],
		];
	}

	/**
	 * Given an IPv6 member network, which may be in ::/96 or ::ffff:0:0/96 or written with a dotted IPv4 tail,
	 *   and the Suppression networks to carve out of it,
	 * When pfb_cidr_subtract_v6() carves it with pfSense's ip_range_to_subnet_array(),
	 * Then the networks left are the ones the same network written in hex leaves.
	 * @param list<string> $cidrs
	 * @param list<string> $holes
	 * @param list<string> $expected
	 */
	#[DataProvider('carves')]
	public function testTheCarveReadsANetworkInTheIpv4Ranges(array $cidrs, array $holes, array $expected): void
	{
		[$left] = $this->runOnAppliance([['carve', $cidrs, $holes]]);

		$this->assertSame($expected, $left);
	}

	/** @return array<string, array{string, string, bool}> list line network, logged address, found */
	public static function lookups(): array
	{
		return [
			'IPv4-compatible, dotted network'      => ['::1.2.3.0/120', '::102:301', TRUE],
			'IPv4-compatible, hex network'         => ['::102:300/120', '::102:301', TRUE],
			'IPv4-compatible, dotted host bits'    => ['::1.2.3.7/120', '::102:301', TRUE],
			'IPv4-mapped, dotted network'          => ['::ffff:1.2.3.0/120', '::ffff:102:301', TRUE],
			'IPv4-mapped, hex network'             => ['::ffff:102:300/120', '::ffff:102:301', TRUE],
			'IPv4-mapped, dotted address'          => ['::ffff:102:300/120', '::ffff:1.2.3.1', TRUE],
			'IPv4-mapped, both dotted'             => ['::ffff:1.2.3.0/120', '::ffff:1.2.3.1', TRUE],
			'IPv4-mapped /96'                      => ['::ffff:0.0.0.0/96', '::ffff:c633:6407', TRUE],
			'translation prefix, dotted network'   => ['64:ff9b::198.51.100.0/120', '64:ff9b::c633:6407', TRUE],
			'IPv4-compatible network, mapped address' => ['::1.2.3.0/120', '::ffff:102:301', FALSE],
			'IPv4-mapped network, compatible address' => ['::ffff:1.2.3.0/120', '::102:301', FALSE],
			'dotted network, address outside it'   => ['::ffff:1.2.3.0/120', '::ffff:102:401', FALSE],
			'a network outside ::/96'              => ['2001:db8::/32', '2001:db8::7', TRUE],
			'a network outside ::/96, no match'    => ['2001:db8::/32', '2001:db9::7', FALSE],
			// The logged address of a link-local host may carry its zone: it is the address on that interface.
			'a logged address with a zone'         => ['fe80::/10', 'fe80::1%eth0', TRUE],
			'a logged address with a zone, no match' => ['2001:db8::/32', 'fe80::1%eth0', FALSE],
			'a zone and no address'                => ['fe80::/10', '%eth0', FALSE],
		];
	}

	/**
	 * Given an IPv6 list line whose network may be in ::/96 or ::ffff:0:0/96 or written with a dotted IPv4 tail,
	 *   and a logged address that may be written either way too,
	 * When the line that covers the address is looked up with pfSense's gen_subnetv6() and Net_IPv6,
	 * Then it is found as the same network written in hex is found.
	 */
	#[DataProvider('lookups')]
	public function testTheLookupReadsANetworkInTheIpv4Ranges(string $network, string $ip, bool $found): void
	{
		$line = ['/var/db/pfblockerng/deny/Feed.txt:' . $network];

		[$match] = $this->runOnAppliance([['lookup', $line, $ip]]);

		$this->assertSame($found ? ['Feed', $network] : NULL, $match);
	}

	/** @return array<string, array{string, string}> list line network inet_pton() cannot read, address pfSense reads in it */
	public static function networksNoAddressReads(): array
	{
		return [
			'a zero-padded octet'                 => ['::ffff:1.2.3.000/120', '::1f:fff2:3000'],
			'zero-padded octets'                  => ['::ffff:001.002.003.000/104', '::ffff:8000:0'],
			'text after the tail'                 => ['::ffff:1.2.3.0_1/120', '::1:ffff:2301'],
			'a zero-padded octet outside ::/96'   => ['2001:db8::1.2.3.000/120', '4:21:b700::12:3000'],
		];
	}

	/**
	 * Given an IPv6 list line whose network pfSense takes but inet_pton() cannot read, such as a zero-padded octet,
	 *   followed by a line with the logged address alone,
	 * When the line that covers an address pfSense would read in the first network is looked up,
	 * Then the first line is no network and the second line is returned.
	 */
	#[DataProvider('networksNoAddressReads')]
	public function testALineNoAddressReadsIsNoNetwork(string $network, string $ip): void
	{
		$lines = ['/var/db/pfblockerng/deny/BadFeed.txt:' . $network, "/var/db/pfblockerng/deny/GoodFeed.txt:{$ip}/128"];

		[$match] = $this->runOnAppliance([['lookup', $lines, $ip]]);

		$this->assertSame(['GoodFeed', "{$ip}/128"], $match);
	}

	/**
	 * Given a logged address that inet_pton() cannot read, and a list line with the network pfSense would read it in,
	 * When the line that covers the address is looked up,
	 * Then no line is returned.
	 */
	public function testAnAddressNoAddressReadsIsInNoNetwork(): void
	{
		[$match] = $this->runOnAppliance([['lookup', ['/var/db/pfblockerng/deny/Feed.txt:::ffff:9180:0/112'], '::ffff:1.2.3.000']]);

		$this->assertNull($match);
	}
}
