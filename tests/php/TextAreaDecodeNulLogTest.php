<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * pfb_text_area_decode() drops a stored row that holds a NUL byte on every read. The drop changes what a list
 * enforces (a whitelist blocks more, a blocklist less), so it is not silent: each read that drops rows writes
 * one line to the pfBlockerNG log and the error log. The stored text is not rewritten.
 */
#[CoversFunction('pfb_text_area_decode')]
final class TextAreaDecodeNulLogTest extends TestCase
{
	private string $tmp = '';

	/** @var array<string, mixed> the log paths as the run had them; other tests' log checks rely on them */
	private array $savedPfb = [];

	protected function setUp(): void
	{
		global $pfb;

		$this->savedPfb = array_intersect_key((array) $pfb, ['log' => TRUE, 'errlog' => TRUE]);
		$this->tmp = sys_get_temp_dir() . '/pfb_text_area_nul_' . getmypid() . '_' . bin2hex(random_bytes(6));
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
	 * when the list is read,
	 * then the two rows are dropped, the others are kept, and one line in each log counts the dropped rows.
	 */
	public function testAReadThatDropsNulRowsWritesOneLogLine(): void
	{
		global $pfb;

		$stored = base64_encode("a.com\nb\0ad.com\r\nc.com\nd\0.com");
		$this->assertSame("a.com\nc.com\n", pfb_text_area_decode($stored));

		$log = self::lines($pfb['log']);
		$this->assertCount(1, $log, 'one line per read, not one per row');
		$this->assertStringContainsString('dropped 2 stored list rows holding a NUL', $log[0]);
		$this->assertStringNotContainsString("\0", $log[0], 'the log line never carries the row bytes');
		$this->assertSame($log, self::lines($pfb['errlog']));
	}

	public function testOneDroppedRowIsNamedInTheSingular(): void
	{
		global $pfb;

		$this->assertSame(['a.com'], pfb_text_area_decode(base64_encode("a.com\nb\0.com"), TRUE, FALSE));
		$this->assertStringContainsString('dropped 1 stored list row holding a NUL', implode("\n", self::lines($pfb['log'])));
	}

	public function testAReadWithoutANulWritesNoLogLine(): void
	{
		global $pfb;

		$this->assertSame("a.com\nb.com\n", pfb_text_area_decode(base64_encode("a.com\r\nb\x07.com")));
		$this->assertSame([], self::lines($pfb['log']));
		$this->assertSame([], self::lines($pfb['errlog']));
	}
}
