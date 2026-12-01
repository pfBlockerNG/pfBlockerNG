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
 * The proxy writes its own PID to the --ready-file marker only once its sockets are bound, its privileges dropped and its
 * matcher initialised. PHP therefore calls it ready only when (a) its child pidfile names a live process and (b) the marker
 * holds that same decimal PID. A live process that never published the marker (a listener that failed to bind or to
 * initialise, restarted by its supervisor every few seconds), a marker left by an earlier incarnation, a live supervisor
 * with no child, and a marker with no live child are all NOT ready. Liveness (pfb_dns_proxy_running(), pidfile only) stays
 * what it was: it answers "is the module host up?", readiness answers "did the activation work?".
 *
 * The marker and the pidfile are real files; only process liveness is the isvalidpid() double. The await is the production
 * wait, loaded onto a virtual clock (clockedAwait()): it spends its budget in ticks, and never sleeps for real.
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

	public function testTheMarkerNamingTheLiveChildIsReady(): void
	{
		$this->proxyServes('4242');

		$this->assertSame(TRUE, pfb_dns_proxy_ready(), 'the marker names the live child');
	}

	public function testAProcessThatLivesButNeverPublishedTheMarkerIsAliveAndNotReady(): void
	{
		// Given a moved Resolver, which Core serves (#4303), and a child that lives (the supervisor keeps restarting a listener that cannot
		// bind) and no marker
		$keys = ['active_interface' => ['present' => TRUE, 'value' => 'lan'], 'enablessl' => ['present' => FALSE, 'value' => NULL], 'custom_options' => ['present' => FALSE, 'value' => NULL]];
		$GLOBALS['config'] = [];
		config_set_path('installedpackages/pfblockerngdns/config/0/pfb_dns_saved', base64_encode((string) json_encode($keys)));
		$this->proxyLivesButNeverServes('4242');
		$this->assertNotNull(pfb_dns_proxy_saved(), 'before: the Resolver is moved');

		// Then it is launched (Status shows it starting), not running (Core serves no gateway, so the apply starts it), and not ready
		$this->assertSame(TRUE, pfb_dns_proxy_launched(), 'launched: Core lives and serves the moved Resolver');
		$this->assertSame(FALSE, pfb_dns_proxy_running(), 'not running: Core says its gateway serves nothing');
		$this->assertSame(FALSE, pfb_dns_proxy_ready(), 'a live pid without the marker is not a serving listener');
	}

	public function testAMarkerLeftByAnEarlierIncarnationIsNotReady(): void
	{
		// Given the supervisor restarted the child as 4243, and 4242's marker is still on disk
		$this->seedProxy('4243', "4242\n");

		$this->assertSame(FALSE, pfb_dns_proxy_ready(), 'the marker names another pid than the current child');
	}

	public function testALiveSupervisorAloneIsNotReady(): void
	{
		// Given the supervisor lives (its pid is in the marker's place by mistake) and the child pidfile is gone
		file_put_contents($this->proxyMarker(), "1001\n");
		$GLOBALS['pfb_test_valid_pids']['/var/run/pfb_core_daemon.pid'] = TRUE;

		$this->assertSame(FALSE, pfb_dns_proxy_ready(), 'a live supervisor with no child is not readiness');
	}

	public function testAMarkerWithoutALiveChildIsNotReady(): void
	{
		// Given a marker and a child pidfile that agree, and a child that has exited
		$this->seedProxy('4242', "4242\n", FALSE);

		$this->assertSame(FALSE, pfb_dns_proxy_ready(), 'a marker alone is not readiness');
	}

	/** @return array<string,array{string}> */
	public static function malformedMarkers(): array
	{
		return [
			'empty'                   => [''],
			'only a newline'          => ["\n"],
			'not a number'            => ["abc\n"],
			'the pid with trailing text' => ["4242 listening\n"],
			'the pid with a prefix'   => ["pid=4242\n"],
			'zero'                    => ["0\n"],
			'a leading zero'          => ["04242\n"],
			'negative'                => ["-4242\n"],
			'two lines'               => ["4242\n4242\n"],
			'surrounding spaces'      => [" 4242 \n"],
			'hex'                     => ["0x1092\n"],
		];
	}

	#[DataProvider('malformedMarkers')]
	public function testAMalformedMarkerIsNotReadyEvenWhenTheChildLives(string $marker): void
	{
		$this->seedProxy('4242', $marker);

		$this->assertSame(FALSE, pfb_dns_proxy_ready(), 'a malformed marker is not readiness, even with a live child');
	}

	public function testAMalformedChildPidfileIsNotReady(): void
	{
		file_put_contents($this->proxyPidfile(), "4242 garbage\n");
		file_put_contents($this->proxyMarker(), "4242\n");
		$GLOBALS['pfb_test_valid_pids'][$this->proxyPidfile()] = TRUE;

		$this->assertSame(FALSE, pfb_dns_proxy_ready(), 'a malformed child pidfile is not readiness');
	}

	/** @return array<string,array{string}> a malformed pid that BOTH files can carry, so the two agreeing proves nothing */
	public static function malformedPidsBothFilesCarry(): array
	{
		return [
			'zero'                     => ['0'],
			'a leading zero'           => ['04242'],
			'the pid with trailing text' => ['4242 listening'],
			'hex'                      => ['0x1092'],
			'negative'                 => ['-4242'],
		];
	}

	#[DataProvider('malformedPidsBothFilesCarry')]
	public function testAMalformedPidIsNotReadyEvenWhenThePidfileAndTheMarkerAgreeOnIt(string $pid): void
	{
		$this->seedProxy($pid, "{$pid}\n");

		$this->assertSame(FALSE, pfb_dns_proxy_ready(), 'a malformed pid that both files agree on is not readiness');
	}

	public function testTheMarkerWithoutATrailingNewlineIsStillTheSamePid(): void
	{
		$this->seedProxy('4242', '4242');

		$this->assertSame(TRUE, pfb_dns_proxy_ready(), 'a decimal pid is a decimal pid, with or without its newline');
	}

	/** A gateway that serves: child live and marked, its status forwarding to 127.0.0.1:5353. */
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

	public function testAnUnboundThatIsNotRunningIsTheBackendProblemTheStatusAndTheNoticeName(): void
	{
		// Given an enabled Resolver and a ready gateway whose Unbound pidfile names no live process
		$this->servingGateway();
		$GLOBALS['config']['unbound'] = ['enable' => ''];
		$GLOBALS['pfb_test_valid_pids'][$this->unboundPidfile()] = FALSE;

		// Then the gateway is ready but does not serve, and the reason says Unbound is not running and what clients get meanwhile
		$this->assertTrue(pfb_dns_proxy_ready(), 'readiness is the gateway alone: its child pidfile and ready marker, as #3566 keeps it');
		$this->assertFalse(pfb_dns_proxy_upstream_ready());
		$this->assertFalse(pfb_dns_proxy_serving_ready(), 'serving also needs the Unbound backend');
		$this->assertSame('Unbound is not running, so pfB-DNS forwards to the fallback DNS servers', pfb_dns_proxy_backend_problem(['upstream' => '127.0.0.1:5353']));
		$this->assertSame('Resolver backend not answering: Unbound is not running, so pfB-DNS forwards to the fallback DNS servers',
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

	public function testTheAwaitReturnsAsSoonAsTheMarkerAppears(): void
	{
		// Given a proxy whose marker appears during the second tick of the wait, so the third poll finds it
		$GLOBALS['pfb_test_valid_pids'][$this->proxyPidfile()] = TRUE;
		file_put_contents($this->proxyPidfile(), "4242\n");
		$this->seedRunningGateway();
		[$clock, $await] = $this->clockedAwait();
		$clock->setOnSleep(function () use ($clock): void {
			if (count($clock->sleeps) === 2) {
				file_put_contents($this->proxyMarker(), "4242\n");
			}
		});

		// When the activation waits for it
		$ready = $await();

		// Then it returns ready on the third poll, two 100 ms ticks in, not after the whole budget
		$this->assertSame(TRUE, $ready, 'the wait ends ready once the marker is there');
		$this->assertSame(3, count($clock->sleeps) + 1, 'one poll per tick, stopping at the poll that found the marker');
		$this->assertSame([100000, 100000], $clock->sleeps, 'the wait slept two ticks of 100 ms, then returned');
	}

	public function testTheAwaitGivesUpWhenOnlyTheSupervisorLives(): void
	{
		// Given a child that never lives past its pidfile, and a supervisor that does
		file_put_contents($this->proxyPidfile(), "4242\n");
		$GLOBALS['pfb_test_valid_pids']['/var/run/pfb_core_daemon.pid'] = TRUE;
		[$clock, $await] = $this->clockedAwait();

		// When the activation waits for it
		$ready = $await();

		// Then the wait gives up once its whole budget has passed on the virtual clock: a live supervisor is not readiness
		$this->assertSame(FALSE, $ready, 'a live supervisor is not readiness');
		$this->assertSame(self::fullBudget(), $clock->sleeps, 'the wait gave up after its whole budget, tick by tick');
	}

	public function testTheAwaitGivesUpOnAProcessThatLivesButNeverServes(): void
	{
		// Given a process that lives and never publishes its marker
		$this->proxyLivesButNeverServes('4242');
		[$clock, $await] = $this->clockedAwait();

		// When the activation waits for it
		$ready = $await();

		// Then the wait gives up once its whole budget has passed on the virtual clock
		$this->assertSame(FALSE, $ready, 'a listener that never publishes its marker is not ready');
		$this->assertSame(self::fullBudget(), $clock->sleeps, 'the wait gave up after its whole budget, tick by tick');
	}

	public function testTheAwaitFollowsTheProcessTheSupervisorRestartedAsNewChild(): void
	{
		// Given child 4241 with the marker of an earlier incarnation (4242), a supervisor that replaces the child by 4243
		// after the first poll, and the new child's marker landing after the third
		$this->seedProxy('4241', "4242\n");
		$this->seedRunningGateway('4243');
		[$clock, $await] = $this->clockedAwait();
		$clock->setOnSleep(function () use ($clock): void {
			if (count($clock->sleeps) === 1) {
				file_put_contents($this->proxyPidfile(), "4243\n");
			}
			if (count($clock->sleeps) === 3) {
				file_put_contents($this->proxyMarker(), "4243\n");
			}
		});

		// Then the wait ends only once the marker names the child the pidfile names at that moment, on the fourth poll
		$this->assertSame(TRUE, $await(), 'the marker of the new child ends the wait');
		$this->assertSame(4, count($clock->sleeps) + 1, 'the marker of the earlier incarnation did not end the wait');
		$this->assertSame([100000, 100000, 100000], $clock->sleeps, 'three ticks of 100 ms, then ready');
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
		$this->assertMatchesRegularExpression("/\\\$pfb\\['dns_proxy_ready'\\]\\s*=\\s*'\\/var\\/unbound\\/pfb_dns_ready';/", $source,
			'the marker lives in the Unbound chroot directory, where the proxy already writes as `unbound`');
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
