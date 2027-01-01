<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #5800: removing the package ends the IPinfo download iptoasn() runs in the background, and no other nested pass.
 *
 * Real processes with pfb_reentry()'s command lines; timeout(1) is a script in a temp dir that waits on its input, so
 * only this test's own processes match.
 */
final class AsnDownloadStopTest extends TestCase
{
	private string $dir = '';

	private mixed $savedTimeout = NULL;

	protected function setUp(): void
	{
		$this->savedTimeout = $GLOBALS['pfb']['timeout'] ?? NULL;
		$this->dir = sys_get_temp_dir() . '/pfb_asn_stop_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir, 0700));
		file_put_contents("{$this->dir}/timeout", "#!/bin/sh\necho up\nread -r _\n");
		chmod("{$this->dir}/timeout", 0755);
		$GLOBALS['pfb']['timeout'] = "{$this->dir}/timeout";
	}

	protected function tearDown(): void
	{
		if ($this->savedTimeout === NULL) {
			unset($GLOBALS['pfb']['timeout']);
		} else {
			$GLOBALS['pfb']['timeout'] = $this->savedTimeout;
		}
		rmdir_recursive($this->dir);
	}

	public function testOnlyTheAsnDownloadIsEnded(): void
	{
		$procs = $pipes = [];
		foreach (['asn' => ['asn'], 'shell' => ['asn_shell', 'scheduled'], 'country' => ['bu', 'scheduled']] as $name => $verb) {
			$procs[$name] = proc_open(
				["{$this->dir}/timeout", '-s', 'TERM', '-k', '5', '1800', '/usr/local/bin/php', '/usr/local/www/pfblockerng/pfblockerng.php', ...$verb],
				[0 => ['pipe', 'r'], 1 => ['pipe', 'w']],
				$pipes[$name]
			);
			$this->assertSame("up\n", fgets($pipes[$name][1]), "fixture: the {$name} pass runs");
		}

		pfb_asn_download_stop();

		// The others end when their input does: exit 0 or 1 of their own, not a signal.
		$ended = [];
		foreach ($procs as $name => $proc) {
			if ($name !== 'asn') {
				fwrite($pipes[$name][0], "\n");
			}
			stream_get_contents($pipes[$name][1]);
			while (($status = proc_get_status($proc))['running']) {
				usleep(1000);
			}
			$ended[$name] = $status['signaled'] ? $status['termsig'] : 0;
			proc_close($proc);
		}
		$this->assertSame(['asn' => 15, 'shell' => 0, 'country' => 0], $ended, 'the signal that ended each pass');
	}

	/** The removal ends the download before it waits for the lock the download holds. */
	public function testTheRemovalEndsTheDownloadBeforeItWaitsForTheLock(): void
	{
		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$body = substr($source, (int) strpos($source, 'function pfblockerng_php_pre_deinstall_command'));
		$keep = strpos($body, 'return TRUE;');
		$stop = strpos($body, 'pfb_asn_download_stop();');
		$hold = strpos($body, 'pfb_feed_pass_acquire(');

		$this->assertIsInt($stop, 'the removal ends the download');
		$this->assertGreaterThan($keep, $stop, 'an upgrade leaves it running');
		$this->assertIsInt($hold, 'the removal takes the lock');
		$this->assertLessThan($hold, $stop);
	}
}
