<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #4737: a trim must not drop or tear a row the filter-log daemon appends
 * while the candidate is built and written back.
 *
 * The daemon writes with pfb_log_append() (LOCK_EX). pfb_log_mgmt() is the
 * scheduled trim. A row the appender managed to write, and which the cap still
 * keeps, has to be in the log afterwards, whole.
 */
final class LogTrimAppendRaceTest extends TestCase
{
	/** A line-cap trim holds the daemon's lock from its read to its copy-back: an append in between waits, and is told no. */
	public function testAnAppendDuringALineCapTrimIsRefusedByTheLock(): void
	{
		$path = $this->logOf("old\n", 400);
		$appended = NULL;
		pfb_log_trim_one($path, 80, 7, 'ip_blocklog', '0', static function () use ($path, &$appended): bool {
			$appended = pfb_log_append($path, "NEW\n", 0.05);
			return TRUE;
		});

		$this->assertFalse($appended, 'the log is locked while its trimmed copy is made');
		$this->assertTrue(pfb_log_append($path, "NEW\n", 0.05), 'the lock is free after the trim');
		$this->assertSame(str_repeat("old\n", 80) . "NEW\n", file_get_contents($path));
	}

	/** An age trim of a log without a line cap makes its copy without the lock: a row that arrives then is added before the copy-back. */
	public function testARowAppendedDuringAnAgeTrimIsKept(): void
	{
		$path = $this->logOf("old\n", 400);
		$appended = NULL;
		pfb_log_trim_one($path, 'nolimit', 7, 'ip_blocklog', '0', static function (string $temp) use ($path, &$appended): bool {
			$appended = pfb_log_append($path, "NEW\n", 0.05);
			return file_put_contents($temp, "kept\n") !== FALSE;
		});

		$this->assertTrue($appended, 'the daemon is not held up while the copy is made');
		$this->assertSame("kept\nNEW\n", file_get_contents($path), 'the row that arrived during the trim');
	}

	public function testALineCapTrimKeepsEveryRowAppendedWithTheDaemonLock(): void
	{
		$this->seedMinimalConfig();
		$this->setLogCaps('ip_blocklog', '80', '0');
		$this->setMarginPct('0');
		$path = $this->logPath('ip_blocklog');
		$this->ensureLogDir();
		$prefill = '';
		for ($i = 0; $i < 400; $i++) {
			$prefill .= 'PRE' . $i . "\n";
		}
		file_put_contents($path, $prefill);
		$inode = fileinode($path);

		$result = $this->trimWhileAppending($path, 'row', static function (): void {
			for ($pass = 0; $pass < 8; $pass++) {
				pfb_log_mgmt();
			}
		});

		clearstatcache(TRUE, $path);
		$body = (string) file_get_contents($path);
		$this->assertSame($inode, fileinode($path), 'the log is truncated in place (a syslog shipper keys on the inode)');
		$this->assertSame(0, $result['failed'], "the daemon gave up waiting for the log lock\n" . $result['stderr']);
		$this->assertNotEmpty($result['recorded'], "the appender wrote nothing
" . $result['stderr']);
		$this->assertNoTornLines($body, '/^(?:PRE\d+|ROW\d+)$/');
		$this->assertKeptRowsHaveNoGaps($body, $result['recorded']);
	}

	public function testAnAgeTrimKeepsRowsAppendedWhileTheCandidateIsCopied(): void
	{
		$this->seedMinimalConfig();
		$this->setLogCaps('ip_blocklog', 'nolimit', '7');
		$this->setMarginPct('0');
		$path = $this->logPath('ip_blocklog');
		$this->ensureLogDir();
		$old = date('Y-m-d H:i:s', time() - 40 * 86400);
		$fh = fopen($path, 'wb');
		$this->assertNotFalse($fh);
		for ($i = 0; $i < 8000; $i++) {
			fwrite($fh, "{$old},old\n");
		}
		fclose($fh);
		$inode = fileinode($path);

		$result = $this->trimWhileAppending($path, 'age', static function (): void {
			pfb_log_mgmt();
		});

		clearstatcache(TRUE, $path);
		$body = (string) file_get_contents($path);
		$this->assertSame($inode, fileinode($path), 'the log is truncated in place (a syslog shipper keys on the inode)');
		$this->assertSame(0, $result['failed'], "the daemon gave up waiting for the log lock\n" . $result['stderr']);
		$this->assertNotEmpty($result['recorded'], "the appender wrote nothing
" . $result['stderr']);
		$this->assertSame(0, substr_count($body, ',old'), 'expired rows are removed');
		$this->assertNoTornLines($body, '/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},ROW\d+$/');
		preg_match_all('/,ROW(\d+)/', $body, $found);
		$kept = array_fill_keys(array_map('intval', $found[1]), TRUE);
		$missing = [];
		foreach ($result['recorded'] as $id) {
			if (!isset($kept[$id])) {
				$missing[] = $id;
			}
		}
		$this->assertSame(
			0,
			count($missing),
			'lost ' . count($missing) . ' rows appended during the age trim, first '
			. implode(',', array_slice($missing, 0, 12))
			. '; kept ' . count($kept) . ' of ' . count($result['recorded'])
		);
	}

	// Clear Log shrinks the live file while the age scan runs. The candidate must not replace it.
	public function testAnAgeTrimLeavesALogThatShrankDuringTheTrim(): void
	{
		$this->ensureLogDir();
		$path = $this->logPath('ip_blocklog');
		$old = date('Y-m-d H:i:s', time() - 40 * 86400);
		file_put_contents($path, "{$old},old\n");
		$this->assertStringContainsString(',old', (string) file_get_contents($path), 'before-state: the log still holds the expired row');
		$inode = fileinode($path);
		$cleared = "cleared\n";

		pfb_log_trim_one($path, 'nolimit', 7, 'ip_blocklog', '0', static function (string $temp, int $days, string $logtype) use ($path, $cleared): bool {
			$fh = fopen($path, 'r+');
			if ($fh === FALSE) {
				return FALSE;
			}
			ftruncate($fh, 0);
			fwrite($fh, $cleared);
			fclose($fh);
			return pfb_log_age_trim_temp($temp, $days, $logtype);
		});

		clearstatcache(TRUE, $path);
		$this->assertSame($inode, fileinode($path), 'Clear Log shrinks the log in place');
		$this->assertSame($cleared, (string) file_get_contents($path), 'a log that shrank during the age trim is left alone');
		$this->assertStringContainsString('left untouched', (string) file_get_contents($GLOBALS['pfb']['log']));
	}

	/**
	 * Run $trim while another process appends with pfb_log_append().
	 *
	 * @param callable():void $trim
	 * @return array{recorded: list<int>, failed: int, stderr: string}
	 */
	private function trimWhileAppending(string $path, string $kind, callable $trim): array
	{
		$dir = sys_get_temp_dir() . '/pfb_trim_race_' . getmypid() . '_' . bin2hex(random_bytes(4));
		mkdir($dir, 0700);
		$script = "{$dir}/append.php";
		$idFile = "{$dir}/ids";
		$stop = "{$dir}/stop";
		$ready = "{$dir}/ready";
		$stdout = "{$dir}/out";
		$stderr = "{$dir}/err";
		file_put_contents($script, <<<'PHP'
<?php
$args = $argv;
require $args[1];
$path = $args[2];
$idFile = $args[3];
$stop = $args[4];
$ready = $args[5];
$kind = $args[6];
$ids = fopen($idFile, 'w');
$n = 1;
$failed = 0;
while (!file_exists($stop)) {
	$line = ($kind === 'age')
		? date('Y-m-d H:i:s') . ',ROW' . $n . "\n"
		: 'ROW' . $n . "\n";
	if (pfb_log_append($path, $line)) {
		fwrite($ids, $n . "\n");
		if ($n === 1) {
			file_put_contents($ready, "1\n");
		}
		$n++;
	} else {
		$failed++;
	}
}
fclose($ids);
file_put_contents($idFile . '.failed', (string) $failed);
PHP);
		$proc = proc_open(
			[PHP_BINARY, $script, __DIR__ . '/bootstrap.php', $path, $idFile, $stop, $ready, $kind],
			[1 => ['file', $stdout, 'w'], 2 => ['file', $stderr, 'w']],
			$pipes
		);
		$this->assertIsResource($proc, 'could not start the appender');
		try {
			$deadline = microtime(TRUE) + 15.0;
			while (!file_exists($ready) && microtime(TRUE) < $deadline) {
				usleep(1000);
			}
			$this->assertFileExists($ready, "the appender wrote no row\n" . (string) @file_get_contents($stderr));
			$trim();
		} finally {
			file_put_contents($stop, "1\n");
			proc_close($proc);
		}

		$recorded = array_values(array_filter(
			array_map('intval', explode("\n", (string) file_get_contents($idFile))),
			static fn (int $id): bool => $id > 0
		));

		return [
			'recorded' => $recorded,
			'failed'   => (int) @file_get_contents($idFile . '.failed'),
			'stderr'   => (string) @file_get_contents($stderr),
		];
	}

	/** @param list<int> $recorded */
	private function assertKeptRowsHaveNoGaps(string $body, array $recorded): void
	{
		preg_match_all('/^ROW(\d+)$/m', $body, $found);
		$keptIds = array_map('intval', $found[1]);
		$this->assertNotEmpty($keptIds, 'the trim kept none of the appended rows; the log is: ' . substr($body, 0, 200));
		$have = array_fill_keys($keptIds, TRUE);
		$min = min($keptIds);
		$missing = [];
		foreach ($recorded as $id) {
			if ($id >= $min && !isset($have[$id])) {
				$missing[] = $id;
			}
		}
		$top = max($keptIds);
		for ($id = $min; $id <= $top; $id++) {
			if (!isset($have[$id]) && !in_array($id, $missing, TRUE)) {
				$missing[] = $id;
			}
		}
		$this->assertSame(
			0,
			count($missing),
			'lost ' . count($missing) . ' rows inside the window the trim kept, first '
			. implode(',', array_slice($missing, 0, 12))
			. "; window {$min}..{$top}, appended " . count($recorded)
		);
	}

	/** An ip_block.log of $count rows without a time stamp, so the age trim always runs. */
	private function logOf(string $row, int $count): string
	{
		$this->seedMinimalConfig();
		$this->ensureLogDir();
		$path = $this->logPath('ip_blocklog');
		file_put_contents($path, str_repeat($row, $count));
		return $path;
	}

	private function assertNoTornLines(string $body, string $pattern): void
	{
		$this->assertStringNotContainsString("\0", $body, 'the trim left a hole in the log');
		$torn = [];
		foreach (explode("\n", $body) as $line) {
			if ($line !== '' && preg_match($pattern, $line) !== 1) {
				$torn[] = substr($line, 0, 80);
			}
		}
		$this->assertSame([], $torn, 'torn rows: ' . implode(' | ', array_slice($torn, 0, 5)));
	}

	private function seedMinimalConfig(): void
	{
		$GLOBALS['config'] = [];
		$gen   = 'installedpackages/pfblockerng/config/0';
		$ip    = 'installedpackages/pfblockerngipsettings/config/0';
		$dnsbl = 'installedpackages/pfblockerngdnsblsettings/config/0';

		config_set_path("{$gen}/pfb_min",        '0');
		config_set_path("{$gen}/pfb_hour",       '0');
		config_set_path("{$gen}/pfb_dailystart", '0');
		config_set_path("{$gen}/skipfeed",       '0');

		config_set_path("{$ip}/suppression",     '');
		config_set_path("{$ip}/database_cc",     '');
		config_set_path("{$ip}/maxmind_locale",  'en');
		config_set_path("{$ip}/asn_reporting",   'disabled');
		config_set_path("{$ip}/asn_token",       '');
		config_set_path("{$ip}/maxmind_account", '');
		config_set_path("{$ip}/maxmind_key",     '');

		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');

		config_set_path("{$dnsbl}/pfb_dnsvip4",     '');
		config_set_path("{$dnsbl}/pfb_dnsvip6",     '');
		config_set_path("{$dnsbl}/pfb_dnsport",     '8081');
		config_set_path("{$dnsbl}/pfb_dnsport_ssl", '8443');
		config_set_path("{$dnsbl}/top1m_enable",    '');
		config_set_path("{$dnsbl}/pfb_py_reply",    '');
		config_set_path("{$dnsbl}/pfb_regex",       '');
		config_set_path("{$dnsbl}/pfb_regex_list",  '');
		config_set_path("{$dnsbl}/pfb_cname",       '');
		config_set_path("{$dnsbl}/tld_allow",       '');
		config_set_path("{$dnsbl}/pfb_py_nolog",    '');
		config_set_path("{$dnsbl}/pfb_noaaaa",      '');
		config_set_path("{$dnsbl}/pfb_noaaaa_list", '');
		config_set_path("{$dnsbl}/pfb_gp",          '');
		config_set_path("{$dnsbl}/pfb_gp_bypass_list", '');

		if (!isset($GLOBALS['g']['unbound_chroot_path'])) {
			$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
		}
	}

	private function setLogCaps(string $logtype, string $maxLines, string $maxDays): void
	{
		$gen = 'installedpackages/pfblockerng/config/0';
		config_set_path("{$gen}/log_max_{$logtype}", $maxLines);
		config_set_path("{$gen}/log_max_days_{$logtype}", $maxDays);
	}

	private function setMarginPct(string $pct): void
	{
		config_set_path('installedpackages/pfblockerng/config/0/pfb_log_trim_margin_pct', $pct);
	}

	private function logPath(string $logtype): string
	{
		return $GLOBALS['pfb'][$logtype];
	}

	private function ensureLogDir(): void
	{
		$logdir = $GLOBALS['pfb']['logdir'];
		if (!is_dir($logdir)) {
			mkdir($logdir, 0755, TRUE);
		}
	}
}
