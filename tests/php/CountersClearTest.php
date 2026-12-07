<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * A counters clear by hand (the widget, `pfblockerng.php clearip|cleardnsbl`, issue #4449) clears the platform's half, then asks Core
 * to clear its statistics. A Core that does not clear them is the caller's failure, which the CLI's exit status reports, and it is
 * logged; pf's counters are cleared either way.
 */
#[CoversFunction('pfb_counters_clear')]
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
}
