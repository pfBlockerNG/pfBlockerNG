<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #5634 -- saving an IPinfo token on the IP page removes the ASN download marker, so the next ASN lookup tries
 * the download at once instead of waiting out the hour. A save with the token field left blank keeps the marker.
 *
 * pfblockerng_ip.php cannot be require()d off-appliance (#993): this class runs the page's own code between its
 * config write and its pending-changes mark. The live save flow is tests/smoke/ui/test_ip_asn_token_retry.py.
 */
final class IpPageAsnTokenRetryTest extends TestCase
{
	private const IP_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_ip.php';

	private string $dir = '';

	/** @var array<string,mixed> */
	private array $savedPfb = [];

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		$this->dir = sys_get_temp_dir() . '/pfb_ip_asn_retry_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
		$GLOBALS['pfb']['asn_retry'] = "{$this->dir}/asn.retry";
		touch($GLOBALS['pfb']['asn_retry']);
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	/** Run the page's code after its config write for a save that posted $token. */
	private function afterSave(string $token): void
	{
		$src = (string) file_get_contents(self::IP_PHP);
		$start = strpos($src, "write_config('[pfBlockerNG] save IP settings');");
		$end = strpos($src, 'pfb_mark_pending_changes();', (int) $start);
		$this->assertNotFalse($start, 'the IP save write_config() call not found');
		$this->assertNotFalse($end, 'the IP save pending-changes mark not found');
		$region = substr($src, $start + strlen("write_config('[pfBlockerNG] save IP settings');"), $end - $start
		    - strlen("write_config('[pfBlockerNG] save IP settings');"));
		$run = static function (string $region, string $pfb_asn_token_post): void {
			global $pfb;
			eval($region);
		};
		$run($region, $token);
	}

	public function testSavingATokenRemovesTheAsnDownloadMarker(): void
	{
		$this->assertFileExists($GLOBALS['pfb']['asn_retry'], 'before: the marker of an earlier download try');

		$this->afterSave('abcdef0123456789');

		$this->assertFileDoesNotExist($GLOBALS['pfb']['asn_retry'], 'a saved token lets the next lookup try at once');
	}

	public function testASaveWithTheTokenFieldBlankKeepsTheMarker(): void
	{
		$this->afterSave('');

		$this->assertFileExists($GLOBALS['pfb']['asn_retry'], 'no new token: the hourly limit stays');
	}
}
