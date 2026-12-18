<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Files root both reads and writes back by a fixed name live in root-owned
 * package directories, never under a shared temp directory where the name
 * may already exist: the Alerts Lock/Unlock stores, which
 * decide what is unblocked, the GeoIP alias scratch file, which becomes the
 * alias, and the debug log.
 */
final class RootStorePathsTest extends TestCase
{
	/** @return array<string,mixed> the package paths as pfblockerng.inc defines them, plus the debug log after one level-5 write */
	private function packagePaths(): array
	{
		// A fresh interpreter, so no other test's changes to $pfb leak in.
		$code = 'require ' . var_export(__DIR__ . '/bootstrap.php', TRUE) . ';'
			. ' @mkdir($pfb["logdir"], 0755, TRUE);'
			. ' pfb_logger("debug-probe\n", 5);'
			. ' echo json_encode(["dbdir" => $pfb["dbdir"], "logdir" => $pfb["logdir"], "ip_unlock" => $pfb["ip_unlock"],'
			. ' "dnsbl_unlock" => $pfb["dnsbl_unlock"], "geoip_tmp" => $pfb["geoip_tmp"], "debuglog" => $pfb["debuglog"] ?? NULL,'
			. ' "debug" => isset($pfb["debuglog"]) ? @file_get_contents($pfb["debuglog"]) : NULL]);';
		$out = shell_exec(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($code) . ' 2>&1');
		$paths = json_decode((string) $out, TRUE);
		$this->assertIsArray($paths, "could not read the package paths: {$out}");
		return $paths;
	}

	public function testUnlockStoresAndGeoipAliasScratchLiveInPackageDatabaseDirectory(): void
	{
		$paths = $this->packagePaths();
		foreach (['ip_unlock', 'dnsbl_unlock', 'geoip_tmp'] as $store) {
			$this->assertSame($paths['dbdir'], dirname($paths[$store]), "{$store} file {$paths[$store]} must sit in {$paths['dbdir']}");
		}
	}

	public function testDebugLogLivesInPackageLogDirectory(): void
	{
		$paths = $this->packagePaths();
		$this->assertIsString($paths['debuglog'], 'the debug log path must be a package path');
		$this->assertSame($paths['logdir'], dirname($paths['debuglog']));
		$this->assertStringContainsString('debug-probe', (string) $paths['debug'], 'a level-5 message must land in the debug log');
	}
}
