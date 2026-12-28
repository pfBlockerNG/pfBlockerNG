<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_stats.inc';

/**
 * issue #5166: a Reports page read while a log is trimmed shows the rows of its time range that the trim keeps.
 *
 * The page looks for the place where its range starts, and reads from there. The trim makes the file shorter in place.
 * The log is read through a stream that hands every call to the real file and trims it, once, right after that place was
 * found: that is when the page closes its first handle.
 */
final class StatsReadDuringLogTrimTest extends TestCase
{
	private const SINCE = '2030-01-15 12:00:00';
	private const IN_RANGE = 50;

	private string $log = '';

	protected function setUp(): void
	{
		$this->log = (string) tempnam(sys_get_temp_dir(), 'trimread');
		stream_wrapper_register('pfbtrimmedlog', TrimmedLogStream::class);
	}

	protected function tearDown(): void
	{
		TrimmedLogStream::$onFirstClose = NULL;
		stream_wrapper_unregister('pfbtrimmedlog');
		unlink($this->log);
	}

	/** 5000 rows before the range and 50 in it; the trim keeps the last 100. */
	private function logTrimmedDuringTheRead(string $before, string $within): string
	{
		file_put_contents($this->log, str_repeat($before, 5000) . str_repeat($within, self::IN_RANGE));
		TrimmedLogStream::$onFirstClose = function (): void {
			pfb_log_trim_one($this->log, 100, 0, 'dnsreplylog', '0');
			clearstatcache();
			$this->assertCount(100, file($this->log), 'the log was not trimmed');
		};
		return "pfbtrimmedlog://{$this->log}";
	}

	public function testDnsStatisticsCountTheRowsTheTrimKept(): void
	{
		$path = $this->logTrimmedDuringTheRead(
			"DNS-reply,2030-01-14 08:00:00,reply,A,A,60,old.example.com,10.0.0.1,192.0.2.1,US\n",
			"DNS-reply,2030-01-15 13:00:00,reply,A,A,60,new.example.com,10.0.0.1,192.0.2.1,US\n"
		);

		$stats = pfb_dns_stats($path, ['replychart' => 2, 'replydomain' => 7], 'Unknown', self::SINCE);

		$this->assertNull(TrimmedLogStream::$onFirstClose, 'the trim did not run during the read');
		$this->assertSame(self::IN_RANGE, $stats['count']);
		$this->assertSame(['new.example.com' => self::IN_RANGE], $stats['stats']['replydomain']);
		$this->assertSame(['2030-01-15 13' => self::IN_RANGE], $stats['chart']);
	}

	public function testIpStatisticsCopyTheRowsTheTrimKept(): void
	{
		$within = "2030-01-15 13:00:00,1770000000,igb0,WAN,block,4,6,TCP-S,198.51.100.1,192.0.2.1\n";
		$path = $this->logTrimmedDuringTheRead(
			"2030-01-14 08:00:00,1770000000,igb0,WAN,block,4,6,TCP-S,198.51.100.2,192.0.2.1\n",
			$within
		);

		$copy = pfb_stats_window_log($path, self::SINCE);

		$this->assertNull(TrimmedLogStream::$onFirstClose, 'the trim did not run during the read');
		$this->assertIsString($copy);
		$rows = (string) file_get_contents($copy);
		unlink($copy);
		$this->assertSame(str_repeat($within, self::IN_RANGE), $rows);
	}
}

/** The real file behind pfbtrimmedlog://<path>, which runs $onFirstClose once when a first handle on it is closed. */
final class TrimmedLogStream
{
	/** @var resource|null */
	public $context;
	public static ?Closure $onFirstClose = NULL;
	/** @var resource|null */
	private $file = NULL;

	public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool
	{
		$file = fopen(substr($path, strlen('pfbtrimmedlog://')), $mode);
		if ($file === FALSE) {
			return FALSE;
		}
		stream_set_read_buffer($file, 0);
		$this->file = $file;
		return TRUE;
	}

	public function stream_read(int $count): string|false
	{
		return fread($this->file, $count);
	}

	public function stream_eof(): bool
	{
		return feof($this->file);
	}

	public function stream_tell(): int
	{
		return (int) ftell($this->file);
	}

	public function stream_seek(int $offset, int $whence): bool
	{
		return fseek($this->file, $offset, $whence) === 0;
	}

	/** @return array<int|string,int>|false */
	public function stream_stat(): array|false
	{
		return fstat($this->file);
	}

	public function stream_lock(int $operation): bool
	{
		return flock($this->file, $operation);
	}

	public function stream_close(): void
	{
		fclose($this->file);
		$run = self::$onFirstClose;
		self::$onFirstClose = NULL;
		if ($run !== NULL) {
			$run();
		}
	}
}
