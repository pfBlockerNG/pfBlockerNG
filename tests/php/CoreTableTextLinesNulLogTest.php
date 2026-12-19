<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Core's settings projection reads its text-area lists (the DNSBL whitelist, the TLD lists, the IP
 * suppression lists, noAAAA, the group policy bypass list) through pfb_core_table_text_lines(), not through
 * pfb_text_area_decode(). A stored row holding a NUL is dropped there too, and that read logs the drop the same way:
 * one line to the pfBlockerNG log and the error log, with the count only.
 */
#[CoversFunction('pfb_core_table_text_lines')]
final class CoreTableTextLinesNulLogTest extends TestCase
{
	private string $tmp = '';

	/** @var array<string, mixed> the log paths as the run had them; other tests' log checks rely on them */
	private array $savedPfb = [];

	protected function setUp(): void
	{
		global $pfb;

		$this->savedPfb = array_intersect_key((array) $pfb, ['log' => TRUE, 'errlog' => TRUE]);
		$this->tmp = sys_get_temp_dir() . '/pfb_table_text_nul_' . getmypid() . '_' . bin2hex(random_bytes(6));
		mkdir($this->tmp, 0777, TRUE);
		$pfb['log']    = "{$this->tmp}/pfblockerng.log";
		$pfb['errlog'] = "{$this->tmp}/pfblockerng_error.log";
		file_put_contents($pfb['log'], '');
		file_put_contents($pfb['errlog'], '');
	}

	protected function tearDown(): void
	{
		global $pfb;

		unset($pfb['log'], $pfb['errlog']);
		$pfb = array_merge((array) $pfb, $this->savedPfb);
		exec('rm -rf ' . escapeshellarg($this->tmp));
	}

	/** @return list<string> the non-empty lines of a log file */
	private static function lines(string $path): array
	{
		return array_values(array_filter(explode("\n", (string) file_get_contents($path)), static fn (string $l): bool => $l !== ''));
	}

	/**
	 * Scenario: a stored list holds two rows with a NUL byte among rows without one.
	 * Given the base64 text as config.xml stores it,
	 * when the settings projection reads its lines,
	 * then the two rows are dropped, the others are kept, and one line in each log counts the dropped rows.
	 */
	public function testAProjectionReadThatDropsNulRowsWritesOneLogLine(): void
	{
		global $pfb;

		$stored = base64_encode("a.com\nb\0ad.com\r\nc.com\nd\0.com");
		$this->assertSame(['a.com', 'c.com'], pfb_core_table_text_lines($stored));

		$log = self::lines($pfb['log']);
		$this->assertCount(1, $log, 'one line per read, not one per row');
		$this->assertStringContainsString('dropped 2 stored list rows holding a NUL', $log[0]);
		$this->assertStringNotContainsString("\0", $log[0], 'the log line never carries the row bytes');
		$this->assertSame($log, self::lines($pfb['errlog']));
	}

	public function testAProjectionReadWithoutANulWritesNoLogLine(): void
	{
		global $pfb;

		$this->assertSame(['a.com', 'b.com'], pfb_core_table_text_lines(base64_encode("a.com\r\nb\x07.com")));
		$this->assertSame([], self::lines($pfb['log']));
		$this->assertSame([], self::lines($pfb['errlog']));
	}
}
