<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsblNatWriterSeedTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #6066 — pfb_create_dnsbl_cert() says whether the certificate of the DNSBL web server was created, and
 * neither Update nor the package installer reports one that was not. A file written in part is removed: Update
 * creates the certificate only when the file does not exist, so a partial one would stay for good.
 */
#[CoversFunction('pfb_create_dnsbl_cert')]
#[CoversFunction('pfb_create_dnsbl')]
final class DnsblCertificateFailureTest extends TestCase
{
	use DnsblNatWriterSeedTrait;

	private const PAIR = ['prv' => "-----KEY-----\n", 'crt' => "-----CERT-----\n"];
	private const CREATED = 'New DNSBL certificate created';
	private const NOT_CREATED = 'DNSBL certificate could not be created';

	private string $dir;
	/** @var array<string,mixed> */
	private array $saved;

	protected function setUp(): void
	{
		$this->saved = ['config' => $GLOBALS['config'] ?? NULL, 'pfb' => $GLOBALS['pfb'] ?? NULL, 'g' => $GLOBALS['g'] ?? NULL];
		$this->dir   = sys_get_temp_dir() . '/pfb_dnsbl_cert_' . bin2hex(random_bytes(6));
		mkdir($this->dir, 0700);
		$this->seedDnsblNatWriter($this->dir, []);
		unlink($GLOBALS['pfb']['dnsbl_cert']);
		$GLOBALS['pfb']['log']    = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb_test_cert_create']    = self::PAIR;
		$GLOBALS['pfb_test_service_calls']  = [];
		$GLOBALS['pfb_test_status_updates'] = [];
		$GLOBALS['pfb_test_logger_calls']   = [];
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->dir);
		foreach ($this->saved as $name => $value) {
			if ($value === NULL) {
				unset($GLOBALS[$name]);
			} else {
				$GLOBALS[$name] = $value;
			}
		}
		unset(
			$GLOBALS['pfb_test_cert_create'], $GLOBALS['pfb_test_service_calls'], $GLOBALS['pfb_test_status_updates'],
			$GLOBALS['pfb_test_logger_calls'], $GLOBALS['pfb_test_vip_list']
		);
	}

	private function logged(string $which): string
	{
		$file = $GLOBALS['pfb'][$which];
		return is_file($file) ? (string) file_get_contents($file) : '';
	}

	/** @return array<string,array{string}> */
	public static function failures(): array
	{
		return ['cert_create() fails' => ['create'], 'the file cannot be written' => ['write']];
	}

	/** Every arranged failure works for root too: no file modes. */
	private function arrangeFailure(string $failure): void
	{
		if ($failure === 'create') {
			$GLOBALS['pfb_test_cert_create'] = FALSE;
		} else {
			$GLOBALS['pfb']['dnsbl_cert'] = "{$this->dir}/no-such-directory/cert.pem";
		}
	}

	private function runInstallCertificateStep(): string
	{
		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');
		$from   = strpos($source, 'update_status("Creating DNSBL Certificate...");');
		$to     = strpos($source, 'update_status("Starting DNSBL Service...");');
		$this->assertIsInt($from, 'the install certificate step lost its start anchor');
		$this->assertIsInt($to, 'the install certificate step lost its end anchor');
		$code = substr($source, $from, $to - $from);
		(function () use ($code): void {
			global $pfb;
			eval($code);
		})();
		return implode('', $GLOBALS['pfb_test_status_updates']);
	}

	public function testACreatedCertificateIsWrittenAndReported(): void
	{
		// GIVEN no certificate and a working cert_create()
		$this->assertFileDoesNotExist($GLOBALS['pfb']['dnsbl_cert'], 'before-state: no certificate');

		// WHEN Update applies DNSBL
		$this->applyDnsblEnabled();

		// THEN the key and the certificate are in the file, Update says so, and there is no error
		$this->assertSame(self::PAIR['prv'] . self::PAIR['crt'], file_get_contents($GLOBALS['pfb']['dnsbl_cert']));
		$this->assertStringContainsString(self::CREATED, $this->logged('log'));
		$this->assertStringNotContainsString(self::NOT_CREATED, $this->logged('log'));
		$this->assertStringNotContainsString(self::NOT_CREATED, $this->logged('errlog'));
	}

	#[DataProvider('failures')]
	public function testUpdateLogsAnErrorWhenNoCertificateWasCreated(string $failure): void
	{
		// GIVEN no certificate, and one step of its creation that fails
		$this->arrangeFailure($failure);
		$this->assertFileDoesNotExist($GLOBALS['pfb']['dnsbl_cert'], 'before-state: no certificate');

		// WHEN Update applies DNSBL
		$this->applyDnsblEnabled();

		// THEN there is no certificate, and the main log and the error log say so
		$this->assertFileDoesNotExist($GLOBALS['pfb']['dnsbl_cert']);
		$this->assertStringNotContainsString(self::CREATED, $this->logged('log'));
		$this->assertStringContainsString(self::NOT_CREATED, $this->logged('log'));
		$this->assertStringContainsString(self::NOT_CREATED, $this->logged('errlog'));
	}

	public function testTheFunctionReportsSuccess(): void
	{
		$this->assertTrue(pfb_create_dnsbl_cert());
	}

	#[DataProvider('failures')]
	public function testTheFunctionReportsFailure(string $failure): void
	{
		$this->arrangeFailure($failure);
		$this->assertFalse(pfb_create_dnsbl_cert());
	}

	public function testACertificateWrittenInPartIsAFailureAndIsRemoved(): void
	{
		// GIVEN a certificate path that opens but takes no data, as on a full disk
		$cert = $GLOBALS['pfb']['dnsbl_cert'];
		symlink('/dev/full', $cert);
		$this->assertTrue(is_link($cert), 'before-state: the path can be opened');

		// WHEN the certificate is created
		$created = pfb_create_dnsbl_cert();

		// THEN it is a failure and nothing stays that a later Update would take for a certificate
		$this->assertFalse($created);
		$this->assertFalse(is_link($cert), 'the partial file must be removed');
	}

	public function testTheInstallerReportsACreatedCertificateAsDone(): void
	{
		$this->assertSame("Creating DNSBL Certificate... done.\n", $this->runInstallCertificateStep());
	}

	#[DataProvider('failures')]
	public function testTheInstallerReportsAFailedCertificateAsFailed(string $failure): void
	{
		$this->arrangeFailure($failure);
		$this->assertSame("Creating DNSBL Certificate... failed.\n", $this->runInstallCertificateStep());
	}
}
