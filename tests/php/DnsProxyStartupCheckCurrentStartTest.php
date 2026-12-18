<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyCertificateFixtures.php';
require_once __DIR__ . '/DnsProxyReadySeedTrait.php';
require_once __DIR__ . '/support/LiveListenerStandIn.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issues #3538, #3625 -- the startup check judges the gateway as it is NOW, never an older start.
 *
 * A ready gateway is asked which listeners it serves (its applied status): what it lists at the moment of the check is what
 * is judged, so a listener it took or dropped live (issue #3599) counts at once, and a gateway that gives no list judges nothing: no
 * problem is filed and nothing is closed.
 *
 * Every wait here is the production loop on the virtual clock (PfbFlockClockFixture): no test sleeps.
 */
#[CoversFunction('pfb_dns_proxy_startup_check')]
#[CoversFunction('pfb_dns_proxy_confirm_ready')]
#[CoversFunction('pfb_dns_proxy_restart')]
#[CoversFunction('pfb_dns_proxy_ensure_running')]
final class DnsProxyStartupCheckCurrentStartTest extends TestCase
{
	use DnsProxyReadySeedTrait;
	use LiveListenerStandIn;

	private const ID = 'pfBlockerNG DNS Proxy startup';
	private const URL = '/pfblockerng/pfblockerng_dns_general.php';

	private const PLAIN = ['udp+tcp 192.0.2.1:53', 'udp+tcp 127.0.0.1:53', 'udp+tcp [::1]:53'];
	private const DOT = ['dot 192.0.2.1:853', 'dot 127.0.0.1:853', 'dot [::1]:853'];
	private const DOT_LOOPBACK = ['dot 127.0.0.1:853', 'dot [::1]:853'];
	private const DOT_MISSING = 'DoT is not served on 192.0.2.1:853: bind: address already in use.';

	private const GLOBALS = [
		'pfb', 'config', 'pfb_test_file_notices', 'pfb_test_valid_pids', 'pfb_test_rcfile_dir', 'pfb_test_rcfile_writes', 'pfb_test_rcfiles',
		'pfb_test_interface_ip', 'pfb_test_interface_info', 'pfb_test_configured_ipv6', 'pfb_test_configured_ip_addresses',
		'pfb_test_interfaces', 'pfb_test_try_lock_fail', 'pfb_test_lock_held', 'pfb_test_lock_events', 'pfb_test_service_calls',
		'pfb_test_service_hook', 'pfb_test_mwexec', 'pfb_test_mwexec_hook',
	];

	private string $dir = '';
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (self::GLOBALS as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
			unset($GLOBALS[$name]);
		}
		$this->dir = sys_get_temp_dir() . '/pfb_dns_current_start_' . bin2hex(random_bytes(6));
		mkdir($this->dir, 0777, TRUE);
		$GLOBALS['pfb'] = array_merge($this->savedGlobals['pfb'][1] ?? [], [
			'logdir' => $this->dir,
			'log' => "{$this->dir}/pfb.log",
			'errlog' => "{$this->dir}/pfb.err",
			'dns_proxy_cert' => "{$this->dir}/etc/pfb_dns/tls.pem",
			'dns_proxy_cert_legacy' => "{$this->dir}/chroot/pfb_dns_cert.pem",
		]);
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
		$GLOBALS['pfb_test_valid_pids'] = [];
		$GLOBALS['pfb_test_service_calls'] = [];
		$GLOBALS['pfb_test_rcfile_dir'] = dirname(PFB_DNS_PROXY_RCFILE);
		@unlink(PFB_DNS_PROXY_RCFILE);
		$this->clearProxyFiles();
		$this->setUpUpstreamFixture();
	}

	protected function tearDown(): void
	{
		$this->standInsStop();
		$this->tearDownUpstreamFixture();
		$this->clearProxyFiles();
		foreach ($this->savedGlobals as $name => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		$this->savedGlobals = [];
		@unlink(PFB_DNS_PROXY_RCFILE);
		rmdir_recursive($this->dir);
	}

	// -----------------------------------------------------------------------
	// fixtures
	// -----------------------------------------------------------------------

	/** A box serving pfB-DNS in Unbound mode (issue #4303) with DoT on lan (192.0.2.1) and loopback: Core serves plain DNS and DoT on both. */
	private function box(): void
	{
		$GLOBALS['pfb']['enable'] = $GLOBALS['pfb']['pfb_dns'] = $GLOBALS['pfb']['unbound_state'] = PfbToggle::On;
		$GLOBALS['config']['unbound'] = ['enable' => '', 'active_interface' => 'lan'];
		$GLOBALS['config']['cert'] = [DnsProxyCertificateFixtures::certEntry('cert1', DnsProxyCertificateFixtures::shared())];
		$settings = [
			'pfb_dns_interface' => 'lan', 'pfb_dns_sslcertref' => 'cert1',
			'pfb_dns_name' => 'fw.example.lan',
			'pfb_dns_dot' => 'on', 'pfb_dns_dot_interface' => 'lan', 'pfb_dns_dot_port' => '853',
		];
		foreach ($settings as $key => $value) {
			config_set_path(PFB_SECTIONS[explode('/', pfb_dns_config_key($key), 2)[0]] . '/' . $key, $value);
		}
		$GLOBALS['pfb_test_interface_ip'] = ['lan' => '192.0.2.1'];
		$GLOBALS['pfb_test_configured_ipv6'] = [];
		$GLOBALS['pfb_test_interface_info'] = ['lan' => ['status' => 'up', 'enable' => TRUE]];
		$GLOBALS['pfb_test_interfaces'] = ['lan' => ''];
		pfb_core_service();
		// A started proxy is ready (child pidfile and marker agree); what the gateway reports is then judged on its control socket
		$this->proxyServes();
		$this->seedRunningGateway();
	}

	/** The gateway lists every listener of the box: plain DNS and DoT, on lan and loopback. */
	private function gatewayServesEverything(): void
	{
		$this->gatewayServes([...self::PLAIN, ...self::DOT]);
	}

	/** The gateway serves DoT on loopback only: it could not bind DoT on lan. */
	private function gatewayRefusesDotOnLan(): void
	{
		$this->gatewayServes([...self::PLAIN, ...self::DOT_LOOPBACK], ['dot 192.0.2.1:853' => 'bind: address already in use']);
	}

	/** @return list<array{string,string}> the (id, text) of each notice standing, in queue order */
	private function standing(): array
	{
		return array_values(array_map(
			static fn (array $notice): array => [$notice['id'], $notice['notice']],
			$GLOBALS['pfb_test_file_notices']
		));
	}

	/** @return list<string> the text of every standing notice of the startup id */
	private function startupTexts(): array
	{
		return array_values(array_map(
			static fn (array $notice): string => $notice['notice'],
			array_filter($GLOBALS['pfb_test_file_notices'], static fn (array $notice): bool => $notice['id'] === self::ID)
		));
	}

	private function problemText(string ...$sentences): string
	{
		return 'pfB-DNS started with problems: ' . implode(' ', $sentences) .
			' Correct the settings on "DNS" > "General" or the cause named, then save "DNS" > "General" again.';
	}

	private function fileStandingNotice(): void
	{
		file_notice(self::ID, 'pfB-DNS started with problems: DoT is not served on 192.0.2.1:853: old.', 'pfBlockerNG', self::URL, 2);
	}

	/**
	 * The production functions on a virtual clock, with the budget set to one second: 100 ms ticks, so a wait that runs out is ten.
	 *
	 * @param list<string> $entries the entry points, loaded together with the wait and the check they reach
	 * @return array{PfbFlockClockFixture,string} the clock, and the namespace the functions were loaded into
	 */
	private function onVirtualClock(array $entries): array
	{
		$clock = new PfbFlockClockFixture();
		$namespace = $clock->loadChain(
			array_values(array_unique([...$entries, 'pfb_dns_proxy_confirm_started', 'pfb_dns_proxy_confirm_ready', 'pfb_dns_proxy_await_ready', 'pfb_dns_proxy_startup_check'])),
			['PFB_DNS_PROXY_START_WAIT' => 1]
		);

		return [$clock, $namespace];
	}

	// -----------------------------------------------------------------------
	// What the gateway serves now is what is judged
	// -----------------------------------------------------------------------

	public function testAListenerTheGatewayTookLiveIsServedAndTheStandingNoticeIsClosed(): void
	{
		// Given a gateway that lacks DoT on lan, its problem standing
		$this->box();
		$this->gatewayRefusesDotOnLan();
		pfb_dns_proxy_startup_check(TRUE);
		$this->assertSame([$this->problemText(self::DOT_MISSING)], $this->startupTexts(), 'before: the gateway lacks DoT on lan');

		// When Core binds that listener live (issue #3599: its address came up) and the check asks again
		$this->gatewayServesEverything();
		pfb_dns_proxy_startup_check(TRUE);

		// Then the added listener counts as served: no problem, and the notice is closed
		$this->assertSame([], $this->startupTexts());
	}

	public function testACheckJudgesTheGatewaysListAtOnce(): void
	{
		// Given a gateway that lacks DoT on lan
		$this->box();
		$this->gatewayRefusesDotOnLan();
		[$clock, $namespace] = $this->onVirtualClock(['pfb_dns_proxy_startup_check']);

		// When the check judges that start
		($namespace . '\\pfb_dns_proxy_startup_check')(TRUE);

		// Then it judged at once, with nothing waited for
		$this->assertSame([], $clock->sleeps);
		$this->assertSame([$this->problemText(self::DOT_MISSING)], $this->startupTexts());
	}

	public function testAListThatIsNotKnownIsNeverWaitedForAndJudgesNothing(): void
	{
		// Given a standing notice and no Core to ask
		$this->box();
		pfb_test_dns_set(['state' => 'down']);
		$this->fileStandingNotice();
		$before = $this->standing();
		[$clock, $namespace] = $this->onVirtualClock(['pfb_dns_proxy_startup_check']);

		($namespace . '\\pfb_dns_proxy_startup_check')(TRUE);

		// Then nothing was waited for and nothing was judged: the standing notice stays
		$this->assertSame([], $clock->sleeps);
		$this->assertSame($before, $this->standing());
	}

	// -----------------------------------------------------------------------
	// Wiring: a start is judged once it is made
	// -----------------------------------------------------------------------

	public function testTheConfirmationJudgesTheStartByTheGatewaysListAtOnce(): void
	{
		// Given a proxy that is ready, and a gateway that lacks DoT on lan
		$this->box();
		$this->proxyServes();
		$this->seedRunningGateway();
		$this->gatewayRefusesDotOnLan();
		[$clock, $namespace] = $this->onVirtualClock(['pfb_dns_proxy_confirm_ready']);

		$ready = ($namespace . '\\pfb_dns_proxy_confirm_ready')();

		// Then it is ready, nothing was waited for, and the refused listener is a notice
		$this->assertTrue($ready);
		$this->assertSame([], $clock->sleeps);
		$this->assertSame([$this->problemText(self::DOT_MISSING)], $this->startupTexts());
	}

	public function testARestartJudgesTheStartItMadeByTheGatewaysList(): void
	{
		// Given a proxy that is ready the moment it restarts, and a gateway that lacks DoT on lan
		$this->box();
		$this->proxyServes();
		$this->seedRunningGateway();
		$this->gatewayRefusesDotOnLan();
		[$clock, $namespace] = $this->onVirtualClock(['pfb_dns_proxy_restart']);
		pfb_test_core_restart_as_service_call();

		$ready = ($namespace . '\\pfb_dns_proxy_restart')();

		// Then it restarted, nothing was waited for, and the refused listener is a notice
		$this->assertTrue($ready);
		$this->assertSame([['restart', 'pfb_core']], $GLOBALS['pfb_test_service_calls'] ?? [], 'Core, which hosts the proxy, restarted it (#4303)');
		$this->assertSame([], $clock->sleeps);
		$this->assertSame([$this->problemText(self::DOT_MISSING)], $this->startupTexts());
	}

	/** @return array<string,array{string,bool}> the call the apply makes, and whether Core is live (it is then told to reconfigure pfB-DNS) */
	public static function activations(): array
	{
		return [
			'a start (Core is not running)' => ['rc start', FALSE],
			'a reconfigure (Core runs and is told its settings changed)' => ['restart', TRUE],
		];
	}

	#[DataProvider('activations')]
	public function testAnApplyJudgesTheStartItMadeByTheGatewaysList(string $call, bool $live): void
	{
		// Given, for a reconfigure, a live proxy, and a gateway that could not bind DoT on lan
		$this->box();
		if ($live) {
			$this->proxyServes();
			$this->seedRunningGateway();
		} else {
			// box() proxies a live child; a proxy that is not running has no supervisor, child, marker or status
			$this->clearProxyFiles();
		}
		$this->gatewayRefusesDotOnLan();
		[$clock, $namespace] = $this->onVirtualClock(['pfb_dns_proxy_ensure_running']);
		// Core's start, or its restart of the proxy (#4303), is what makes the proxy ready
		pfb_test_core_restart_as_service_call();
		$GLOBALS['pfb_test_service_hook'] = function (): void {
			$this->proxyServes();
			$this->seedRunningGateway();
		};

		$ready = ($namespace . '\\pfb_dns_proxy_ensure_running')();

		// Then it made the call, waited for nothing, and the refused listener is a notice
		$this->assertTrue($ready);
		$this->assertSame([[$call, 'pfb_core']], $GLOBALS['pfb_test_service_calls'] ?? [], "the {$call} is Core's");
		$this->assertSame([], $clock->sleeps);
		$this->assertSame([$this->problemText(self::DOT_MISSING)], $this->startupTexts());
	}

	public function testAnApplyThatActedOnNothingStartsNothingAndWaitsForNothing(): void
	{
		// Given a live proxy whose script is unchanged, and no gateway answering on the control socket
		$this->box();
		$this->proxyServes();
		$this->seedRunningGateway();
		[$clock, $namespace] = $this->onVirtualClock(['pfb_dns_proxy_ensure_running']);

		$ready = ($namespace . '\\pfb_dns_proxy_ensure_running')();

		// Then nothing was started, and nothing was waited for
		$this->assertTrue($ready);
		$this->assertSame([], $GLOBALS['pfb_test_service_calls']);
		$this->assertSame([], $clock->sleeps);
	}
}
