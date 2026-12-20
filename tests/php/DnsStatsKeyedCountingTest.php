<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * DNS Reply / DNSBL Stats count every logged value under a keyed digest drawn once per request, never in a PHP array
 * keyed by the logged string: a table keyed by the strings can make a pass slow for some sets of strings. That
 * cost can only be told apart by timing, which a test must not assert (testing.md "Synchronize"), so this pins the
 * counting key instead. The function body runs in a namespace of its own, where hash(), random_int() and count() record
 * their calls and hand them to the real functions; nothing else about the body changes. Each counting table is counted
 * when its rows are returned, so its keys are seen: they must be the integer digests of its values under the pass's key.
 */
final class DnsStatsKeyedCountingTest extends TestCase
{
	private const PROBE = 'PfbStatsKeyedProbe';

	protected function setUp(): void
	{
		if (!function_exists(self::PROBE . '\\pfb_dns_stats')) {
			$reflection = new ReflectionFunction('pfb_dns_stats');
			$source = file((string) $reflection->getFileName());
			$body = implode('', array_slice($source, $reflection->getStartLine() - 1,
				$reflection->getEndLine() - $reflection->getStartLine() + 1));
			eval('namespace ' . self::PROBE . ';
				function hash(string $algo, string $data, bool $binary = FALSE, array $options = []): string {
					$GLOBALS["pfb_stats_probe"]["hash"][] = [$algo, $data, $options];
					return \hash($algo, $data, $binary, $options);
				}
				function count(\Countable|array $value, int $mode = COUNT_NORMAL): int {
					if (is_array($value)) {
						$GLOBALS["pfb_stats_probe"]["counted"][] = array_keys($value);
					}
					return \count($value, $mode);
				}
				function random_int(int $min, int $max): int {
					$seed = array_shift($GLOBALS["pfb_stats_probe"]["seeds"]);
					$GLOBALS["pfb_stats_probe"]["drawn"][] = $seed;
					return $seed;
				}
				' . $body);
		}
		$GLOBALS['pfb_stats_probe'] = ['hash' => [], 'seeds' => [], 'drawn' => [], 'counted' => []];
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_stats_probe']);
	}

	// Scenario: a reply log with two names, two sources and two reply types. Given two passes that draw different keys,
	// when the stats are counted, each pass draws one key, every distinct logged value of every table is digested with
	// that pass's key, each table is keyed by those integer digests and never by the logged strings, and both passes
	// return what the shipped function returns.
	public function testEveryLoggedValueIsCountedUnderTheKeyDrawnForThePass(): void
	{
		$path = tempnam(sys_get_temp_dir(), 'keyed-');
		try {
			file_put_contents($path, "DNS-reply,2031-02-15 09:00:00,NXDOMAIN,A,A,0,a.test,192.0.2.1,198.51.100.1,US\n"
				. "DNS-reply,2031-02-15 09:00:00,NXDOMAIN,A,A,0,a.test,192.0.2.1,198.51.100.1,US\n"
				. "DNS-reply,2031-02-15 09:00:00,NOERROR,A,A,0,b.test,192.0.2.2,198.51.100.1,US\n");
			$map = ['replytype' => 3, 'replydomain' => 7, 'replysrcip' => 8];
			$expected = pfb_dns_stats($path, $map, 'Unknown');
			$this->assertSame(['NXDOMAIN' => 2, 'NOERROR' => 1], $expected['stats']['replytype']);

			foreach ([11, 22] as $pass => $seed) {
				$GLOBALS['pfb_stats_probe']['hash'] = $GLOBALS['pfb_stats_probe']['counted'] = [];
				$GLOBALS['pfb_stats_probe']['seeds'] = [$seed];
				$this->assertSame($expected, (new ReflectionFunction(self::PROBE . '\\pfb_dns_stats'))->invoke($path, $map, 'Unknown'), "pass {$pass}: the output must not depend on the key");

				$digested = [];
				foreach ($GLOBALS['pfb_stats_probe']['hash'] as [$algo, $data, $options]) {
					$this->assertSame(['xxh64', ['seed' => $seed]], [$algo, $options], "pass {$pass}: a value digested without the pass's key");
					$digested[$data] = TRUE;
				}
				foreach (['NXDOMAIN', 'NOERROR', 'a.test', 'b.test', '192.0.2.1', '192.0.2.2'] as $value) {
					$this->assertArrayHasKey($value, $digested, "pass {$pass}: '{$value}' was counted without the keyed digest");
				}
				$this->assertSame([$seed], array_slice($GLOBALS['pfb_stats_probe']['drawn'], $pass), "pass {$pass}: one key drawn");

				$counted = $GLOBALS['pfb_stats_probe']['counted'];
				foreach ([['NXDOMAIN', 'NOERROR'], ['a.test', 'b.test'], ['192.0.2.1', '192.0.2.2']] as $values) {
					$digests = array_map(static fn (string $value): int
						=> unpack('q', hash('xxh64', $value, TRUE, ['seed' => $seed]))[1], $values);
					$this->assertContains($digests, $counted, "pass {$pass}: no table keyed by the digests of " . implode(', ', $values));
					$this->assertNotContains($values, $counted, "pass {$pass}: a table keyed by " . implode(', ', $values));
				}
			}
		} finally {
			unlink($path);
		}
	}
}
