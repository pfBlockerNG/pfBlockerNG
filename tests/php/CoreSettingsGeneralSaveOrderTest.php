<?php

declare(strict_types=1);

require_once __DIR__ . '/support/ProcessRunner.php';
require_once __DIR__ . '/PageStatementLoader.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #3913: General asks Core's dry run before the client-IP metrics privacy change: a refused save leaves the stored client
 * identities alone.
 */
#[CoversFunction('pfb_core_settings_validate')]
final class CoreSettingsGeneralSaveOrderTest extends TestCase
{
	private string $dir;
	private ?array $standIn = NULL;
	private array $priorConfig;
	private array $priorPfb;
	private array $priorPost;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->priorPost = $_POST;
		$this->dir = sys_get_temp_dir() . '/pfb_core_order_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['core_socket'] = "{$this->dir}/api.sock";
		$GLOBALS['pfb']['core_settings_failed'] = "{$this->dir}/core_settings_failed";
		$GLOBALS['pfb']['metrics_lock'] = "{$this->dir}/metrics.lock";
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['runlog'] = '';
	}

	protected function tearDown(): void
	{
		if ($this->standIn !== NULL) {
			[$process, $pipes] = $this->standIn;
			proc_terminate($process);
			fclose($pipes[1]);
			fclose($pipes[2]);
			proc_close($process);
		}
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		$_POST = $this->priorPost;
		unset($GLOBALS['pfb_test_write_config_calls']);
		rmdir_recursive($this->dir);
	}

	public function testACoreRefusedGeneralSaveLeavesTheStoredClientIdentities(): void
	{
		// Given: client-IP metrics are on, with client identities stored in Core's statistics
		config_set_path(PFB_SECTIONS['gen'] . '/pfb_metrics_client_ip', 'on');
		$this->standIn = pfb_test_start_process([PHP_BINARY, __DIR__ . '/support/CoreSettingsStandIn.php', "{$this->dir}/api.sock", "{$this->dir}/requests",
			json_encode(['ValidateSettings' => [400, ['error' => ['code' => 'invalid_argument', 'message' => 'refused',
				'fieldErrors' => [['field' => 'changes.dns.metricsClientIp', 'message' => 'refused by the stand-in']]]]]], JSON_THROW_ON_ERROR)]);
		$deadline = hrtime(TRUE) + 10_000_000_000;
		for ($out = ''; !str_contains($out, 'ready'); usleep(1000)) {
			$out .= (string) stream_get_contents($this->standIn[1][1]);
			if (hrtime(TRUE) > $deadline) {
				throw new RuntimeException('STUCK/ENVIRONMENT: the stand-in never listened');
			}
		}

		// When: General is saved with client-IP metrics off and Core refuses it
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$scope = pfb_test_general_save(['pfb_metrics_client_ip' => '']);

		// Then: nothing is saved, and Core is never asked to purge the stored identities
		$this->assertSame(['DNS settings: metricsClientIp: refused by the stand-in'], $scope['input_errors']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'nothing is written');
		$methods = array_map(static fn (string $line): string => json_decode($line, TRUE, 512, JSON_THROW_ON_ERROR)['method'],
			@file("{$this->dir}/requests", FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: []);
		$this->assertContains('ValidateSettings', $methods, 'the save reached Core');
		$this->assertNotContains('MetricsClientReconcile', $methods, 'a refused save must not purge stored client identities');
	}

	/**
	 * Issue #4672: pfB-DNS was on with pfBlockerNG off. The save that turns pfBlockerNG on names the Resolver hook in the same write, so
	 * that Core, told right after it, can move Unbound; the save that turns it off takes the name out, so Unbound gets port 53 back.
	 */
	public function testTheSaveThatTurnsPfblockerngOnOrOffNamesTheResolverHookInTheSameWrite(): void
	{
		$GLOBALS['pfb']['dnsbldir'] = $this->dir;
		$GLOBALS['pfb']['pfb_dns'] = $GLOBALS['pfb']['unbound_state'] = PfbToggle::On;
		$GLOBALS['pfb']['enable'] = PfbToggle::Off;
		config_set_path('unbound', ['enable' => '', 'port' => '53']);
		$written = [];
		$GLOBALS['pfb_test_write_config_hook'] = static function () use (&$written): void {
			$written[] = config_get_path('unbound/python_script', '');
		};
		// the page's $pfb is the global one, which the package's functions read
		$region = pfb_test_page_region(PFB_TEST_GENERAL_PAGE, PFB_TEST_GENERAL_SAVE_FROM, '} elseif (!$pfb_core_errors) {');
		$save = static function (string $on) use ($region): array {
			$vars = pfb_test_general_save_vars($region, ['enable_cb' => $on]);
			$GLOBALS['pfb']['gconfig'] = $vars['pfb']['gconfig'];
			return pfb_test_page_eval("global \$pfb;\n{$region}\n}\n}", array_diff_key($vars, ['pfb' => 1]))['input_errors'];
		};
		try {
			$this->assertSame([], $save('on'));
			$this->assertSame('pfb_core', $written[0] ?? NULL, 'turned on');
			$written = [];
			$this->assertSame([], $save(''));
			$this->assertSame('', $written[0] ?? NULL, 'turned off');
		} finally {
			unset($GLOBALS['pfb_test_write_config_hook']);
		}
	}
}
