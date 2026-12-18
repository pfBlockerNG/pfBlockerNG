<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Country conversion keeps its per-country work files in a directory this run
 * creates itself, mode 0700, beside the GeoIP generation it stages, and never
 * reuses whatever already exists at a fixed shared temp path.
 */
final class GeoipCountryWorkDirTest extends TestCase
{
	private string $dir;

	public static function setUpBeforeClass(): void
	{
		if (!function_exists('pfblockerng_uc_countries')) {
			$source = file_get_contents(__DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng.php');
			$start = strpos($source, 'function pfblockerng_uc_countries');
			self::assertNotFalse($start);
			eval(substr($source, $start));
		}
	}

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_geoip_workdir_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
		$this->dir = realpath($this->dir);
	}

	protected function tearDown(): void
	{
		@unlink($this->dir . '/shared-tmp');
		rmdir_recursive($this->dir);
	}

	public function testConversionWorksInItsOwnDirectoryAndLeavesSharedTempPathAlone(): void
	{
		$live = $this->dir . '/live';
		$share = $this->dir . '/share';
		$log = $this->dir . '/log';
		$target = $this->dir . '/target';
		foreach ([$live, $share, $log, $target] as $path) {
			mkdir($path, 0700);
		}
		file_put_contents($target . '/RW_v4.txt', "left over\n");
		// An existing object at the old fixed work path.
		$shared = $this->dir . '/shared-tmp';
		symlink($target, $shared);

		file_put_contents(
			$share . '/GeoLite2-Country-Locations-en.csv',
			"geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name\n"
			. "49518,en,EU,Europe,RW,Rwanda\n"
		);
		foreach (['4' => '192.0.2.0/24', '6' => '2001:db8::/32'] as $type => $network) {
			file_put_contents(
				$share . "/GeoLite2-Country-Blocks-IPv{$type}.csv",
				"network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider\n"
				. "{$network},49518,49518,,0,0\n"
			);
		}

		// The cat stand-in records the directory each per-country file is read from, and its mode at that moment.
		$catLog = $this->dir . '/cat.log';
		$cat = $this->dir . '/cat';
		file_put_contents($cat, "#!/bin/sh\nd=\$(dirname \"\$1\")\n"
			. "printf '%s %s\\n' \"\$d\" \"\$(ls -ld \"\$d\" | cut -c1-10)\" >> " . escapeshellarg($catLog) . "\n"
			. "exec /bin/cat \"\$1\"\n");
		chmod($cat, 0700);

		$oldPfb = $GLOBALS['pfb'];
		$GLOBALS['pfb'] = array_merge($oldPfb, [
			'dbdir' => $this->dir . '/db', 'logdir' => $log, 'ccdir' => $live,
			'ccdir_tmp' => $shared, 'geoipshare' => $share,
			'geoip_isos' => $this->dir . '/geoip_isos', 'maxmind_locale' => 'en',
			'grep' => '/usr/bin/grep', 'cut' => '/usr/bin/cut', 'cat' => $cat,
		]);
		try {
			pfblockerng_uc_countries();
		} finally {
			$GLOBALS['pfb'] = $oldPfb;
		}

		$this->assertTrue(is_link($shared), 'the object at the shared temp path must be left in place');
		$this->assertSame("left over\n", file_get_contents($target . '/RW_v4.txt'), 'the shared path target must be untouched');

		$this->assertFileExists($catLog, 'the per-country file must have been read');
		$seen = array_unique(array_filter(explode("\n", file_get_contents($catLog))));
		$this->assertNotEmpty($seen);
		foreach ($seen as $row) {
			[$workDir, $mode] = explode(' ', $row, 2);
			$this->assertSame($this->dir, dirname($workDir), "work directory {$workDir} must sit beside the generation");
			$this->assertStringStartsWith('live.work.', basename($workDir), "work directory {$workDir} must be this run's own");
			$this->assertSame('drwx------', $mode, "work directory {$workDir} must be the run's own (mode 0700)");
			$this->assertDirectoryDoesNotExist($workDir, "work directory {$workDir} must be removed after the run");
		}
	}
}
