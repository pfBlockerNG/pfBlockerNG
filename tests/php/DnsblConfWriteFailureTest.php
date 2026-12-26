<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsblNatWriterSeedTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #6072 — neither Update nor the package installer reports a DNSBL web server configuration as saved that was
 * not. A failed write leaves the previous configuration as it was, and no file when there was none: the rc script
 * starts the web server whenever the file exists, whatever is in it.
 */
#[CoversFunction('pfb_dnsbl_conf_write')]
#[CoversFunction('pfb_create_dnsbl')]
final class DnsblConfWriteFailureTest extends TestCase
{
	use DnsblNatWriterSeedTrait;

	private const SAVED = 'Saving new DNSBL web server configuration to port [ 8081 and 8443 ]';
	private const NOT_SAVED = 'DNSBL web server configuration could not be saved';
	private const PREVIOUS = "previous configuration\n";
	private const NAT_WRITE = 'pfBlockerNG: saving DNSBL changes';
	/** Less than the configuration, more than the log lines of one run. */
	private const FILE_LIMIT = 1200;

	private string $dir;
	/** @var array<string,mixed> */
	private array $saved;

	protected function setUp(): void
	{
		$this->saved = ['config' => $GLOBALS['config'] ?? NULL, 'pfb' => $GLOBALS['pfb'] ?? NULL, 'g' => $GLOBALS['g'] ?? NULL];
		$this->dir   = sys_get_temp_dir() . '/pfb_dnsbl_conf_' . bin2hex(random_bytes(6));
		mkdir("{$this->dir}/unbound", 0700, TRUE);
		$this->seedDnsblNatWriter($this->dir, []);
		$GLOBALS['pfb']['dnsbl_conf'] = "{$this->dir}/unbound/lighty.conf";
		$GLOBALS['pfb']['log']        = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog']     = "{$this->dir}/error.log";
		pfb_global();	// Update and the installer have both run it by then
		$GLOBALS['pfb_test_service_calls']      = [];
		$GLOBALS['pfb_test_service_running']    = ['pfb_dnsbl' => TRUE];
		$GLOBALS['pfb_test_status_updates']     = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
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
			$GLOBALS['pfb_test_service_calls'], $GLOBALS['pfb_test_service_running'], $GLOBALS['pfb_test_status_updates'],
			$GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_vip_list']
		);
	}

	private function logged(string $which): string
	{
		$file = $GLOBALS['pfb'][$which];
		return is_file($file) ? (string) file_get_contents($file) : '';
	}

	/** Run $step while no file can grow past FILE_LIMIT, so the configuration is written in part, as on a full disk; root too. */
	private function withShortWrites(callable $step): void
	{
		$limits  = posix_getrlimit(POSIX_RLIMIT_FSIZE);
		$hard    = $limits[1] === 'unlimited' ? POSIX_RLIMIT_INFINITY : $limits[1];
		$soft    = $limits[0] === 'unlimited' ? POSIX_RLIMIT_INFINITY : $limits[0];
		$handler = pcntl_signal_get_handler(SIGXFSZ);
		pcntl_signal(SIGXFSZ, SIG_IGN);
		$this->assertTrue(posix_setrlimit(POSIX_RLIMIT_FSIZE, self::FILE_LIMIT, $hard));
		try {
			$step();
		} finally {
			posix_setrlimit(POSIX_RLIMIT_FSIZE, $soft, $hard);
			pcntl_signal(SIGXFSZ, $handler);
		}
	}

	/** @return list<string> what is in the directory of the configuration */
	private function files(): array
	{
		return array_values(array_diff((array) scandir("{$this->dir}/unbound"), ['.', '..']));
	}

	/** @return list<string> */
	private function restarts(): array
	{
		return array_column(array_filter($GLOBALS['pfb_test_service_calls'], static fn (array $call): bool => $call[0] === 'restart_service'), 1);
	}

	private function assertReportedAsNotSaved(): void
	{
		$this->assertStringNotContainsString(self::SAVED, $this->logged('log'));
		$this->assertStringContainsString(self::NOT_SAVED, $this->logged('log'));
		$this->assertStringContainsString(self::NOT_SAVED, $this->logged('errlog'));
	}

	private function runInstallConfStep(): string
	{
		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');
		$from   = strpos($source, 'update_status("Creating DNSBL web server config ...");');
		$to     = strpos($source, "unlink_if_exists(\$pfb['dnsbl_cert']);");
		$this->assertIsInt($from, 'the install configuration step lost its start anchor');
		$this->assertIsInt($to, 'the install configuration step lost its end anchor');
		$code = substr($source, $from, $to - $from);
		(function () use ($code): void {
			global $pfb;
			eval($code);
		})();
		return implode('', $GLOBALS['pfb_test_status_updates']);
	}

	/** The start script ends the running server first and starts nothing without a configuration. */
	public function testARunningWebServerIsLeftAloneWhenItsConfigurationIsMissingAndCannotBeSaved(): void
	{
		$GLOBALS['pfb']['dnsbl_conf'] = "{$this->dir}/missing/lighty.conf";
		unlink($GLOBALS['pfb']['dnsbl_cert']);	// a new certificate alone would restart the server

		$this->applyDnsblEnabled();

		$this->assertFileExists($GLOBALS['pfb']['dnsbl_cert']);
		$this->assertSame([], $this->restarts());
	}

	/** @return array<string,array{?string}> */
	public static function previousStates(): array
	{
		return ['a previous configuration' => [self::PREVIOUS], 'no configuration yet' => [NULL]];
	}

	private function arrangePrevious(?string $previous): void
	{
		if ($previous !== NULL) {
			file_put_contents($GLOBALS['pfb']['dnsbl_conf'], $previous);
		}
		$this->assertGreaterThan(self::FILE_LIMIT, strlen(pfb_create_lighttpd()), 'before-state: the configuration does not fit the limit');
	}

	private function assertPreviousStateKept(?string $previous): void
	{
		$this->assertSame($previous === NULL ? [] : ['lighty.conf'], $this->files(), 'no partial or temporary file may stay');
		if ($previous !== NULL) {
			$this->assertSame($previous, file_get_contents($GLOBALS['pfb']['dnsbl_conf']));
		}
	}

	#[DataProvider('previousStates')]
	public function testASavedConfigurationIsReportedAndTheWebServerRestarted(?string $previous): void
	{
		// GIVEN a web server configuration that is missing or outdated
		$this->arrangePrevious($previous);

		// WHEN Update applies DNSBL
		$this->applyDnsblEnabled();

		// THEN the new one is in place with mode 0600, reported once as saved, and the web server restarted with it
		$this->assertSame(['lighty.conf'], $this->files());
		$this->assertSame(pfb_create_lighttpd(), file_get_contents($GLOBALS['pfb']['dnsbl_conf']));
		$this->assertSame(0600, fileperms($GLOBALS['pfb']['dnsbl_conf']) & 0777);
		$this->assertStringContainsString(self::SAVED, $this->logged('log'));
		$this->assertStringNotContainsString(self::NOT_SAVED, $this->logged('log') . $this->logged('errlog'));
		$this->assertSame(['pfb_dnsbl'], $this->restarts());
	}

	#[DataProvider('previousStates')]
	public function testAConfigurationWrittenInPartIsAnErrorAndThePreviousStateStays(?string $previous): void
	{
		// GIVEN a disk that takes only a part of the new configuration
		$this->arrangePrevious($previous);

		// WHEN Update applies DNSBL
		$this->withShortWrites(fn () => $this->applyDnsblEnabled());

		// THEN both logs say so, and the previous configuration, or none, is on disk
		$this->assertReportedAsNotSaved();
		$this->assertPreviousStateKept($previous);
	}

	public function testAConfigurationThatCannotBeWrittenAtAllIsAnError(): void
	{
		// GIVEN a directory that is not there
		rmdir("{$this->dir}/unbound");

		// WHEN Update applies DNSBL
		$this->applyDnsblEnabled();

		// THEN both logs say so
		$this->assertReportedAsNotSaved();
		$this->assertFileDoesNotExist($GLOBALS['pfb']['dnsbl_conf']);
	}

	public function testAConfigurationThatCannotBeRenamedIntoPlaceIsAFailure(): void
	{
		// GIVEN a directory with a file in it where the configuration goes: writing beside it works, the rename does not
		mkdir($GLOBALS['pfb']['dnsbl_conf']);
		touch("{$GLOBALS['pfb']['dnsbl_conf']}/file");

		// WHEN the configuration is written
		$written = pfb_dnsbl_conf_write(pfb_create_lighttpd());

		// THEN it is a failure and no temporary file stays
		$this->assertFalse($written);
		$this->assertSame(['lighty.conf'], $this->files());
	}

	public function testAFailedWriteAloneNeitherSavesConfigXmlNorRestartsTheWebServerAndTheNextUpdateTriesAgain(): void
	{
		// GIVEN a web server that runs, its NAT rules in place, and an outdated configuration
		$this->applyDnsblEnabled();
		file_put_contents($GLOBALS['pfb']['dnsbl_conf'], self::PREVIOUS);
		$GLOBALS['pfb_test_service_calls']      = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];

		// WHEN Update cannot write the new one
		$this->withShortWrites(fn () => $this->applyDnsblEnabled());

		// THEN nothing changed, so nothing is saved or restarted
		$this->assertSame(self::PREVIOUS, file_get_contents($GLOBALS['pfb']['dnsbl_conf']));
		$this->assertSame([], $this->restarts());
		$this->assertNotContains(self::NAT_WRITE, $GLOBALS['pfb_test_write_config_calls']);

		// AND WHEN the next Update can
		$this->applyDnsblEnabled();

		// THEN the new configuration is in service
		$this->assertSame(pfb_create_lighttpd(), file_get_contents($GLOBALS['pfb']['dnsbl_conf']));
		$this->assertSame(['pfb_dnsbl'], $this->restarts());
	}

	public function testTheInstallerReportsASavedConfigurationAsDone(): void
	{
		$this->assertSame("Creating DNSBL web server config ... done.\n", $this->runInstallConfStep());
		$this->assertSame(pfb_create_lighttpd(), file_get_contents($GLOBALS['pfb']['dnsbl_conf']));
	}

	#[DataProvider('previousStates')]
	public function testTheInstallerReportsAConfigurationWrittenInPartAsFailed(?string $previous): void
	{
		$this->arrangePrevious($previous);
		$status = '';
		$this->withShortWrites(function () use (&$status): void {
			$status = $this->runInstallConfStep();
		});
		$this->assertSame("Creating DNSBL web server config ... failed.\n", $status);
		$this->assertPreviousStateKept($previous);
	}
}
