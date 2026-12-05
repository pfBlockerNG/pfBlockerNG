<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyCertificateFixtures.php';

require_once __DIR__ . '/DnsProxyReadySeedTrait.php';
require_once __DIR__ . '/SyncPrereqSeedTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #3515 -- package removal and pfB-DNS (issue #4303: config.xml never records the Resolver moved, so there is nothing to put
 * back): the removal drops the certificate the gateway served with, keeps it when the removal stops, and the removal hook runs that
 * step on both sides of the disable pass.
 */
#[CoversFunction('pfb_dns_proxy_deinstall')]
final class DnsProxyLifecycleTest extends TestCase
{
	use DnsProxyReadySeedTrait;
	use SyncPrereqSeedTrait;

	private const GLOBALS = [
		'pfb', 'config', 'pfb_test_service_calls', 'pfb_test_service_hook', 'pfb_test_write_config_calls',
		'pfb_test_unbound_configure_calls', 'pfb_test_file_notices', 'pfb_test_rcfiles', 'pfb_test_rcfile_writes',
		'pfb_test_valid_pids', 'pfb_test_try_lock_fail', 'pfb_test_lock_held', 'pfb_test_lock_events',
		'pfb_test_mwexec', 'pfb_test_mwexec_hook', 'pfb_test_rcfile_dir',
	];

	private string $tmp;
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (self::GLOBALS as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
			unset($GLOBALS[$name]);
		}
		$this->tmp = sys_get_temp_dir() . '/pfb_dns_proxy_life_' . uniqid('', TRUE);
		mkdir($this->tmp, 0777, TRUE);
		$GLOBALS['pfb'] = array_merge($this->savedGlobals['pfb'][1] ?? [], [
			'logdir' => $this->tmp,
			'log'    => "{$this->tmp}/pfb.log",
			'errlog' => "{$this->tmp}/pfb.err",
		]);
		$GLOBALS['config'] = [];
		$this->seedSyncPrereqs();	// a stopped removal's recovery runs pfb_global()
		$GLOBALS['pfb_test_service_calls'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_calls'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
		$GLOBALS['pfb_test_valid_pids'] = [];
		// Core hosts pfB-DNS (#4303): the script Core is restarted from says whether the restart starts or stops it
		$GLOBALS['pfb_test_rcfile_dir'] = dirname(PFB_DNS_PROXY_RCFILE);
		@unlink(PFB_DNS_PROXY_RCFILE);
		DnsProxyCertificateFixtures::seedResolver($this->tmp);
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_core_call'], $GLOBALS['pfb_test_core_restarts']);
		$this->clearProxyFiles();
		@unlink(PFB_DNS_PROXY_RCFILE);
		foreach ($this->savedGlobals as $name => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		$this->savedGlobals = [];
		rmdir_recursive($this->tmp);
	}

	/** The user's Resolver. */
	private static function originalResolver(): array
	{
		return [
			'enable'           => '',
			'sslcertref'       => 'cert123',
			'tlsport'          => '853',
			'port'             => '53',
			'active_interface' => 'lan,opt1',
			'enablessl'        => '',
			'custom_options'   => base64_encode("do-ip6: no\nprefetch: yes"),
		];
	}

	/** @return list<array{string,string}> service calls (function, service) in order */
	private function serviceCalls(): array
	{
		return $GLOBALS['pfb_test_service_calls'];
	}

	public function testRemovalLeavesNoCertificateKeyBehindOnceTheProxyIsGone(): void
	{
		// Given a box that ran pfB-DNS and a gateway certificate file (certificate and key) on disk
		$GLOBALS['config']['unbound'] = self::originalResolver();
		mkdir(dirname($GLOBALS['pfb']['dns_proxy_cert']), 0700, TRUE);
		file_put_contents($GLOBALS['pfb']['dns_proxy_cert'], "certificate and key\n");

		// When the package is removed
		$this->assertTrue(pfb_dns_proxy_deinstall());

		// Then the key is not left on the disk for a service that no longer exists
		$this->assertFileDoesNotExist($GLOBALS['pfb']['dns_proxy_cert']);
	}

	public function testAStoppedRemovalKeepsTheCertificate(): void
	{
		// Given a removal whose disable pass could not take Unbound's python settings out of config.xml, and the certificate file the
		// proxy serves DoT with
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$GLOBALS['pfb']['python_removal_failed'] = TRUE;
		mkdir(dirname($GLOBALS['pfb']['dns_proxy_cert']), 0700, TRUE);
		file_put_contents($GLOBALS['pfb']['dns_proxy_cert'], "certificate and key\n");

		// When the removal stops
		$this->assertFalse(pfb_dns_proxy_deinstall());

		// Then the proxy, which keeps serving, keeps its certificate
		$this->assertFileExists($GLOBALS['pfb']['dns_proxy_cert']);
	}

	public function testRemovalChangesNothingButTheCertificate(): void
	{
		$GLOBALS['config']['unbound'] = self::originalResolver();

		$this->assertTrue(pfb_dns_proxy_deinstall(), 'the removal goes on');

		// pfSense's removal of the package services stops Core, which hosts the proxy (#4303)
		$this->assertSame([], $this->serviceCalls());
		$this->assertSame([], $GLOBALS['pfb_test_mwexec'] ?? []);
		$this->assertSame([], $GLOBALS['pfb_test_unbound_configure_calls'], 'nothing to regenerate');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
	}

	/** The removal hook runs pfB-DNS's removal step before the disable pass, and once more after it, whatever the pass returned. */
	public function testThePreDeinstallHookRunsTheRemovalStepAfterTheDisablePassWhateverItReturns(): void
	{
		$source = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$start = strpos($source, 'function pfblockerng_php_pre_deinstall_command');
		$this->assertNotFalse($start, 'pre-deinstall controller must remain defined');
		$hook = substr($source, (int) $start);

		$gate = strpos($hook, 'if (!pfb_dns_proxy_deinstall()) {');
		$pass = strpos($hook, 'pfb_outpost_disable_pass();');
		$restore = strpos($hook, 'if (!pfb_dns_proxy_deinstall()) {', (int) $pass);
		$this->assertNotFalse($pass, 'the disable pass is a plain statement: its result is not consulted');
		$this->assertNotFalse($gate, 'package removal runs its pfB-DNS step before the disable pass tears anything down');
		$this->assertLessThan($pass, $gate, 'the first step precedes the disable pass');
		$this->assertNotFalse($restore, 'and the removal runs it once more after the pass');
		$this->assertGreaterThan($pass, $restore, 'the second step follows the disable pass');
		$between = substr($hook, (int) $pass, (int) $restore - (int) $pass);
		$this->assertDoesNotMatchRegularExpression('~\bif\b|\{|\}|\breturn\b|\belse\b~', $between,
			'nothing conditional or early between the pass and the step: it runs whatever the pass returned');
	}
}
