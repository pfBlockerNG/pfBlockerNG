<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The version check in the background (issue #6430): the quarter-hour maintenance asks for it, and it reads the repository at most once
 * an hour, as each read refreshes the catalogue over the network.
 */
final class SoftwareBackgroundCheckTest extends TestCase
{
	private const NOW = 1800000000;

	private string $dir = '';
	private mixed $savedPfb;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_6430_' . bin2hex(random_bytes(6));
		mkdir($this->dir, 0755, TRUE);
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
		$GLOBALS['pfb']['outpostdir'] = $this->dir;
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	/** @return array<string, array{array<string, mixed>|null, bool}> what the last check left, and whether the next run checks */
	public static function lastChecks(): array
	{
		return [
			'never checked' => [NULL, TRUE],
			'a check without a read (the package manager was busy, no DNS)' => [['latest' => '1.0'], TRUE],
			'read in this very second' => [['last_checked' => self::NOW], FALSE],
			'read less than an hour ago' => [['last_checked' => self::NOW - 3599], FALSE],
			'read an hour ago' => [['last_checked' => self::NOW - 3600], TRUE],
			'failed less than an hour ago, after an older read' => [['last_checked' => self::NOW - 90000, 'last_failed' => self::NOW - 60], FALSE],
			'failed an hour ago' => [['last_checked' => self::NOW - 90000, 'last_failed' => self::NOW - 3600], TRUE],
			'a time that is not one' => [['last_checked' => 'soon'], TRUE],
			'a time after now (the clock was set back)' => [['last_checked' => self::NOW + 7200], TRUE],
			'a failure after now' => [['last_checked' => self::NOW - 90000, 'last_failed' => self::NOW + 1], TRUE],
			'a time beyond any clock' => [['last_checked' => 1e30], TRUE],
		];
	}

	#[DataProvider('lastChecks')]
	public function testTheRepositoryIsReadAtMostOnceAnHour(?array $cache, bool $checks): void
	{
		if ($cache !== NULL) {
			file_put_contents("{$this->dir}/software_update.json", json_encode($cache));
		}
		$checked = 0;
		pfb_software_update_background(static function () use (&$checked): void {
			$checked++;
		}, self::NOW);
		$this->assertSame($checks ? 1 : 0, $checked);
	}
}
