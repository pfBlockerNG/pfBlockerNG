<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyReadySeedTrait.php';
require_once __DIR__ . '/support/PfbFlockClockFixture.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #3515 -- the DNS proxy is READY when its listener can handle queries, which is not the same as ALIVE.
 *
 * Core reports pfB-DNS serving only once its sockets are bound and its matcher initialised (GetDNSStatus, #4459). A Core that
 * lives while its gateway never comes up (a listener that failed to bind or to initialise) is launched, not ready.
 *
 * Core is the fake of support/CoreHostsDns.php; Unbound's pidfile is a real file and only process liveness is the isvalidpid()
 * double. The await is the production wait, loaded onto a virtual clock (clockedAwait()): it spends its budget in ticks, and
 * never sleeps for real.
 */
#[CoversFunction('pfb_dns_proxy_ready')]
#[CoversFunction('pfb_dns_proxy_await_ready')]
#[CoversFunction('pfb_dns_proxy_upstream_ready')]
#[CoversFunction('pfb_dns_proxy_serving_ready')]
#[CoversFunction('pfb_dns_proxy_backend_problem')]
final class DnsProxyReadinessTest extends TestCase
{
	use DnsProxyReadySeedTrait;

	private const INC = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng.inc';

	/** The wait's budget in seconds: the suite's former real one, which is now ten 100 ms ticks of the virtual clock. */
	private const BUDGET_S = 1;

	private array $savedValidPids = [];
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (['pfb', 'config', 'pfb_test_interface_ip', 'pfb_test_rcfile_dir', 'pfb_test_rcfile_writes', 'pfb_test_rcfiles'] as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
		}
		$GLOBALS['pfb_test_interface_ip'] = ['lo0' => '127.0.0.1'];
		$GLOBALS['pfb_test_rcfile_dir'] = dirname(PFB_DNS_PROXY_RCFILE);
		$this->savedValidPids = $GLOBALS['pfb_test_valid_pids'] ?? [];
		$GLOBALS['pfb_test_valid_pids'] = [];
		$this->clearProxyFiles();
		$this->setUpUpstreamFixture();
	}

	protected function tearDown(): void
	{
		$this->tearDownUpstreamFixture();
		$this->clearProxyFiles();
		$GLOBALS['pfb_test_valid_pids'] = $this->savedValidPids;
		foreach ($this->savedGlobals as $name => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		$this->savedGlobals = [];
	}

	public function testACoreThatLivesWhileItsGatewayNeverServesIsAliveAndNotReady(): void
	{
		// Given pfB-DNS in Unbound mode, which Core serves (#4303), and a Core that lives while its gateway never comes up (a listener
		// that cannot bind)
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['enable'] = $GLOBALS['pfb']['pfb_dns'] = $GLOBALS['pfb']['unbound_state'] = PfbToggle::On;
		$this->proxyLivesButNeverServes('4242');
		$this->assertTrue(pfb_dns_proxy_unbound_serves(), 'before: pfB-DNS serves in Unbound mode');

		// Then it is launched (Status shows it starting), not running (Core serves no gateway, so the apply starts it), and not ready
		$this->assertSame(TRUE, pfb_dns_proxy_launched(), 'launched: Core lives and serves pfB-DNS in Unbound mode');
		$this->assertSame(FALSE, pfb_dns_proxy_running(), 'not running: Core says its gateway serves nothing');
		$this->assertSame(FALSE, pfb_dns_proxy_ready(), 'a live Core whose gateway still starts is not a serving listener');
	}

	/** A gateway that serves, its status forwarding to 127.0.0.1:5353. */
	private function servingGateway(): void
	{
		$this->proxyServes();
		$this->seedRunningGateway();
	}

	/**
	 * Issue #4352: the backend is Unbound running, nothing more. Nobody's sockets are looked at, so who listens on the gateway's upstream
	 * does not decide whether pfB-DNS serves.
	 */
	public function testAReadyGatewayServesWhileUnboundRunsWhateverListensOnItsUpstream(): void
	{
		// Given a ready gateway that answers its applied status, Unbound's pidfile naming a live process, and no socket listed on any port
		$this->servingGateway();

		// Then pfB-DNS serves, and the status has no backend problem to name
		$this->assertTrue(pfb_dns_proxy_upstream_ready(), 'Unbound runs');
		$this->assertTrue(pfb_dns_proxy_serving_ready(), 'a ready gateway in front of a running Unbound serves');
		$this->assertNull(pfb_dns_proxy_backend_problem(['upstream' => '127.0.0.1:5353']), 'a running Unbound is no backend problem');
	}

	/** Issue #4459: the serving predicate asks Core for its DNS status once per check, not once per part of it. */
	public function testTheServingPredicateReadsCoresDnsStatusOnce(): void
	{
		// Given a ready gateway in front of a running Unbound, and a fake Core that counts the GetDNSStatus calls it answers
		$this->servingGateway();
		$calls = 0;
		$inner = $GLOBALS['pfb_test_core_call'];
		$GLOBALS['pfb_test_core_call'] = static function (string $method, array $params) use (&$calls, $inner): array {
			$calls += (int) ($method === 'GetDNSStatus');
			return $inner($method, $params);
		};

		// Then one check serves on one status read
		$this->assertTrue(pfb_dns_proxy_serving_ready(), 'a ready gateway in front of a running Unbound serves');
		$this->assertSame(1, $calls, 'GetDNSStatus calls in one serving check');
	}

	public function testAnUnboundThatIsNotRunningIsTheBackendProblemTheStatusAndTheNoticeName(): void
	{
		// Given an enabled Resolver and a ready gateway whose Unbound pidfile names no live process
		$this->servingGateway();
		$GLOBALS['config']['unbound'] = ['enable' => ''];
		$GLOBALS['pfb_test_valid_pids'][$this->unboundPidfile()] = FALSE;

		// Then the gateway is ready but does not serve, and the reason says Unbound is not running and what clients get meanwhile
		$this->assertTrue(pfb_dns_proxy_ready(), 'readiness is the gateway alone, as #3566 keeps it');
		$this->assertFalse(pfb_dns_proxy_upstream_ready());
		$this->assertFalse(pfb_dns_proxy_serving_ready(), 'serving also needs the Unbound backend');
		$this->assertSame('the DNS Resolver is not running, so pfB-DNS forwards to the fallback DNS servers', pfb_dns_proxy_backend_problem(['upstream' => '127.0.0.1:5353']));
		$this->assertSame('Resolver backend not answering: the DNS Resolver is not running, so pfB-DNS forwards to the fallback DNS servers',
			pfb_dns_status_service(['upstream' => '127.0.0.1:5353'], TRUE));

		// ... and a disabled Resolver is named as the reason instead: nothing starts Unbound then
		unset($GLOBALS['config']['unbound']['enable']);
		$this->assertSame('the DNS Resolver is disabled', pfb_dns_proxy_backend_problem(['upstream' => '127.0.0.1:5353']));
	}

	/** @return array<string,array{?string}> */
	public static function unusableUnboundPids(): array
	{
		return ['missing' => [NULL], 'empty' => [''], 'zero' => ["0\n"], 'leading zero' => ["05151\n"], 'trailing text' => ["5151 unbound\n"]];
	}

	#[DataProvider('unusableUnboundPids')]
	public function testUnboundNeedsADecimalPidfile(?string $pid): void
	{
		$this->servingGateway();
		$this->assertTrue(pfb_dns_proxy_serving_ready(), 'before: the seeded Unbound pidfile serves');
		if ($pid === NULL) {
			unlink($this->unboundPidfile());
		} else {
			file_put_contents($this->unboundPidfile(), $pid);
		}

		$this->assertFalse(pfb_dns_proxy_serving_ready(), 'unusable Unbound pidfile: ' . var_export($pid, TRUE));
	}

	public function testTheAwaitReturnsOnTheTickTheBackendStartsServing(): void
	{
		$this->servingGateway();
		$GLOBALS['pfb_test_valid_pids'][$this->unboundPidfile()] = FALSE;
		[$clock, $await] = $this->clockedAwait();
		$clock->setOnSleep(function () use ($clock): void {
			if (count($clock->sleeps) === 3) {
				$this->seedUnbound();
			}
		});

		$this->assertTrue($await(), 'Unbound runs from tick three');
		$this->assertSame([100000, 100000, 100000], $clock->sleeps, 'gateway readiness alone must not finish the wait');
	}

	public function testTheAwaitSpendsItsFullControlledBudgetWhenTheBackendNeverServes(): void
	{
		$this->servingGateway();
		$GLOBALS['pfb_test_valid_pids'][$this->unboundPidfile()] = FALSE;
		[$clock, $await] = $this->clockedAwait();

		$this->assertFalse($await(), 'a live gateway is not success without the backend');
		$this->assertSame(self::fullBudget(), $clock->sleeps, 'the backend gets the existing full startup budget');
	}

	/** @return array{PfbFlockClockFixture,string} the virtual clock the wait sleeps on, and the wait's name in the namespace it was loaded into */
	private function clockedAwait(): array
	{
		$clock = new PfbFlockClockFixture();
		$namespace = $clock->loadChain(['pfb_dns_proxy_await_ready'], ['PFB_DNS_PROXY_START_WAIT' => self::BUDGET_S]);
		return [$clock, $namespace . '\\pfb_dns_proxy_await_ready'];
	}

	/** The sleeps of a wait that spent its whole budget: one 100 ms tick per poll, as the production loop sleeps. */
	private static function fullBudget(): array
	{
		return array_fill(0, self::BUDGET_S * 10, 100000);
	}

	public function testTheAwaitReturnsAsSoonAsTheGatewayServes(): void
	{
		// Given a gateway that Core reports serving from the second tick of the wait, so the third poll finds it
		$this->proxyLivesButNeverServes();
		$this->seedRunningGateway();
		[$clock, $await] = $this->clockedAwait();
		$clock->setOnSleep(static function () use ($clock): void {
			if (count($clock->sleeps) === 2) {
				pfb_test_dns_set(['state' => 'serving']);
			}
		});

		// When the activation waits for it
		$ready = $await();

		// Then it returns ready on the third poll, two 100 ms ticks in, not after the whole budget
		$this->assertSame(TRUE, $ready, 'the wait ends ready once the gateway serves');
		$this->assertSame([100000, 100000], $clock->sleeps, 'the wait slept two ticks of 100 ms, then returned');
	}

	public function testTheAwaitGivesUpOnAProcessThatLivesButNeverServes(): void
	{
		// Given a Core that lives and whose gateway never serves
		$this->proxyLivesButNeverServes('4242');
		[$clock, $await] = $this->clockedAwait();

		// When the activation waits for it
		$ready = $await();

		// Then the wait gives up once its whole budget has passed on the virtual clock
		$this->assertSame(FALSE, $ready, 'a listener that never serves is not ready');
		$this->assertSame(self::fullBudget(), $clock->sleeps, 'the wait gave up after its whole budget, tick by tick');
	}

	public function testTheDefaultBudgetIsSixtySecondsAndTheDefaultsPointAtTheRealFiles(): void
	{
		$source = (string) file_get_contents(self::INC);

		// issue #4302: the gateway loads the DNSBL data before it is ready, which takes longer with large lists than Unbound's 30 s
		$this->assertMatchesRegularExpression(
			"/if \\(!defined\\('PFB_DNS_PROXY_START_WAIT'\\)\\) \\{\\n\\tdefine\\('PFB_DNS_PROXY_START_WAIT', 60\\);\\n\\}/",
			$source,
			'the wait for a proxy is 60 s of its own, longer than the Unbound startup budget (30 s)'
		);
		$this->assertMatchesRegularExpression("/define\\('PFB_UNBOUND_START_WAIT', 30\\);/", $source);
		$this->assertMatchesRegularExpression("/\\\$pfb\\['dns_proxy_pidfile'\\]\\s*=\\s*PFB_DNS_PROXY_PIDFILE;/", $source,
			'the readiness check reads the child pidfile the rc script writes');
	}

	public function testThePidfileOnlyAwaitIsReplacedEverywhere(): void
	{
		$this->assertSame(FALSE, function_exists('pfb_dns_proxy_await_running'), 'no alias is kept for the pidfile-only wait');

		$root = dirname(__DIR__, 2);
		$files = (string) shell_exec('grep -rl "pfb_dns_proxy_await_running" ' . escapeshellarg("{$root}/src") . ' ' . escapeshellarg("{$root}/docs") . ' 2>/dev/null');
		$this->assertSame('', trim($files), 'every caller and document names the readiness wait');
	}
}
