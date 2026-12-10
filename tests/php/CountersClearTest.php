<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * A counters clear by hand (the widget, `pfblockerng.php clearip|cleardnsbl`, issue #4449) clears the platform's half, then asks Core
 * to clear its statistics. A Core that does not clear them is the caller's failure, which the CLI's exit status reports, and it is
 * logged; pf's counters are cleared either way. The wizard's reset of pfBlockerNG's contents clears the DNS statistics the same way,
 * and asks Core to clear the lists (issue #4450).
 */
#[CoversFunction('pfb_counters_clear')]
#[CoversFunction('pfb_clear_contents')]
final class CountersClearTest extends TestCase
{
	private string $dir;
	/** @var array<string, mixed> */
	private array $prior;
	/** @var list<array{string, array<string, mixed>}> */
	private array $calls = [];

	protected function setUp(): void
	{
		$this->prior = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_counters_clear_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir));
		file_put_contents("{$this->dir}/pfctl", "#!/bin/sh\nprintf '%s\\n' \"\$*\" >> {$this->dir}/pfctl.log\n");
		chmod("{$this->dir}/pfctl", 0755);
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'], ['pfctl' => "{$this->dir}/pfctl", 'log' => "{$this->dir}/pfblockerng.log"]);
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_core_call']);
		$GLOBALS['pfb'] = $this->prior;
		rmdir_recursive($this->dir);
	}

	/** Core answers ClearDNSCounters with $answer, and every call is recorded */
	private function core(array $answer): void
	{
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params) use ($answer): array {
			$this->calls[] = [$method, $params];
			return $answer;
		};
	}

	private function log(): string
	{
		return is_file("{$this->dir}/pfblockerng.log") ? (string) file_get_contents("{$this->dir}/pfblockerng.log") : '';
	}

	public function testACoreThatClearsIsSuccessAndLogsNothing(): void
	{
		$this->core(['status' => 200, 'body' => [], 'error' => NULL]);

		$this->assertNull(pfb_counters_clear(TRUE, FALSE));

		$this->assertSame(['-z'], file("{$this->dir}/pfctl.log", FILE_IGNORE_NEW_LINES), 'pf counters are the platform half');
		$this->assertCount(1, $this->calls);
		[$method, $params] = $this->calls[0];
		$this->assertSame('ClearDNSCounters', $method);
		$this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $params['requestId']);
		$this->assertSame(['ip' => TRUE, 'dnsbl' => FALSE], array_diff_key($params, ['requestId' => 0]));
		$this->assertStringNotContainsString('Core did not clear', $this->log());
	}

	public function testACoreThatDoesNotClearIsAFailureThatIsLogged(): void
	{
		$this->core(['status' => 503, 'body' => ['error' => ['code' => 'unavailable', 'message' => 'the DNS statistics cannot be cleared: database is locked']], 'error' => NULL]);

		$failure = pfb_counters_clear(TRUE, TRUE);

		$this->assertSame('unavailable: the DNS statistics cannot be cleared: database is locked', $failure);
		$this->assertStringContainsString("Core did not clear the DNS statistics: {$failure}", $this->log());
		$this->assertSame(['-z'], file("{$this->dir}/pfctl.log", FILE_IGNORE_NEW_LINES), 'pf counters are cleared whatever Core answers');
	}

	public function testAResetOfTheContentsClearsTheDnsStatistics(): void
	{
		$this->core(['status' => 200, 'body' => [], 'error' => NULL]);
		$keys = ['dbdir', 'outpostdir', 'supptxt', 'supptxt_v6', 'dnsbl_supptxt', 'dnsbl_cache', 'asn_cache', 'ip_cache', 'origdir', 'snapdir',
		    'matchdir', 'permitdir', 'denydir', 'nativedir', 'etdir', 'dnsdir', 'dnsorigdir'];
		foreach ($keys as $key) {
			$GLOBALS['pfb'][$key] = "{$this->dir}/{$key}";
		}

		pfb_clear_contents();

		$this->assertSame([['ClearDNSCounters', ['ip' => FALSE, 'dnsbl' => TRUE]]],
		    array_map(fn(array $call): array => [$call[0], array_diff_key($call[1], ['requestId' => 0])],
		    array_values(array_filter($this->calls, fn(array $call): bool => $call[0] === 'ClearDNSCounters'))));
	}

	/** issue #4450: the lists are Core's to clear (ClearFeedData); root removes nothing in Core's database folder. */
	public function testAResetOfTheContentsAsksCoreToClearTheLists(): void
	{
		$this->core(['status' => 200, 'body' => [], 'error' => NULL]);
		foreach (['dnsbl_cache', 'asn_cache', 'ip_cache'] as $key) {
			$GLOBALS['pfb'][$key] = "{$this->dir}/{$key}";
		}
		$GLOBALS['pfb']['dbdir'] = "{$this->dir}/db";
		foreach (['origdir' => 'original', 'snapdir' => 'snapshot', 'matchdir' => 'match', 'permitdir' => 'permit', 'denydir' => 'deny',
		    'nativedir' => 'native', 'etdir' => 'ET', 'dnsdir' => 'dnsbl', 'dnsorigdir' => 'dnsblorig'] as $key => $sub) {
			$GLOBALS['pfb'][$key] = "{$this->dir}/db/{$sub}";
			$this->assertTrue(mkdir($GLOBALS['pfb'][$key], 0755, TRUE));
			file_put_contents("{$GLOBALS['pfb'][$key]}/list.txt", "192.0.2.1\n");
		}
		foreach (['masterfile', 'mastercat'] as $file) {
			file_put_contents("{$this->dir}/db/{$file}", "x\n");
		}

		pfb_clear_contents();

		$this->assertSame('ClearFeedData', $this->calls[0][0] ?? NULL, 'Core is asked first');
		$this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $this->calls[0][1]['requestId']);
		foreach (['original', 'snapshot', 'match', 'permit', 'deny', 'native', 'ET', 'dnsbl', 'dnsblorig'] as $sub) {
			$this->assertFileExists("{$this->dir}/db/{$sub}/list.txt", "root removed Core's {$sub}");
		}
		$this->assertFileExists("{$this->dir}/db/masterfile");
		$this->assertFileExists("{$this->dir}/db/mastercat");
	}

	/** A Core that does not clear (an Update runs, Core is down) is logged; the reset goes on, and root still removes nothing of Core's. */
	public function testACoreThatDoesNotClearTheListsIsLogged(): void
	{
		$answers = [
			'conflict: an Update is running' => ['status' => 409, 'body' => ['error' => ['code' => 'conflict', 'message' => 'an Update is running']], 'error' => NULL],
			'Core is not running' => ['status' => 0, 'body' => NULL, 'error' => 'Core is not running'],
		];
		foreach ($answers as $logged => $answer) {
			$this->calls = [];
			@unlink("{$this->dir}/pfblockerng.log");
			$this->core($answer);
			foreach (['dnsbl_cache', 'asn_cache', 'ip_cache'] as $key) {
				$GLOBALS['pfb'][$key] = "{$this->dir}/{$key}";
				file_put_contents($GLOBALS['pfb'][$key], 'cache');
			}
			$GLOBALS['pfb']['dbdir'] = "{$this->dir}/db";
			$GLOBALS['pfb']['denydir'] = "{$this->dir}/db/deny";
			@mkdir($GLOBALS['pfb']['denydir'], 0755, TRUE);
			file_put_contents("{$GLOBALS['pfb']['denydir']}/list.txt", "192.0.2.1\n");

			pfb_clear_contents();

			$this->assertStringContainsString("Core did not clear the lists: {$logged}", $this->log());
			foreach (['dnsbl_cache', 'asn_cache', 'ip_cache'] as $key) {
				$this->assertFileDoesNotExist($GLOBALS['pfb'][$key], "the reset stopped before the driver's {$key}");
			}
			$this->assertSame([['ClearDNSCounters', ['ip' => FALSE, 'dnsbl' => TRUE]]],
			    array_map(fn(array $call): array => [$call[0], array_diff_key($call[1], ['requestId' => 0])],
			    array_values(array_filter($this->calls, fn(array $call): bool => $call[0] === 'ClearDNSCounters'))),
			    'the reset stopped before the DNS statistics');
			$this->assertSame("192.0.2.1\n", file_get_contents("{$GLOBALS['pfb']['denydir']}/list.txt"), "root removed Core's list");
		}
	}
}
