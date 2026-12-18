<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyCertificateFixtures.php';
require_once __DIR__ . '/DnsProxyReadySeedTrait.php';
require_once __DIR__ . '/support/LiveListenerStandIn.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #3538 -- pfB-DNS startup problems become one GUI notice.
 *
 * After every start (an apply, the boot start) and on the cron tick while the proxy is meant to serve,
 * pfb_dns_proxy_startup_check() raises ONE notice, id `pfBlockerNG DNS Proxy startup`, naming every problem, and a check that
 * finds none closes the standing notice of that id. Three kinds of problem, in this order: the proxy never became ready (with the
 * gateway's last error from its log); a listener Core asked for that the running gateway could not bind, as the gateway itself
 * lists them on its control socket (issue #3625; issue #4303: Core derives the listeners from its settings), with the reason it gave;
 * and a setting skipped, or an interface that adds no listener. A gateway that gives no list judges nothing: no
 * listener problem, and nothing closed. The notices `pfBlockerNG DNS Proxy` (the Resolver's) and `pfBlockerNG DNS Proxy certificate` are
 * never closed or replaced by it.
 *
 * pfSense's close_notice($id) removes ONE row per call (the one keyed $id, else the oldest row of that id), and file_notice()
 * appends a row for every changed text, so "closed" here means every row of the id, which the double mirrors.
 *
 * The gateway is what the fake Core reports (GetDNSStatus, support/CoreHostsDns.php); the log is a real file in the shape the
 * gateway writes, read only for the error of a start that never became ready; no test waits: an explicit $ready, or the production
 * wait on the virtual clock.
 */
#[CoversFunction('pfb_dns_proxy_startup_check')]
#[CoversFunction('pfb_dns_proxy_plain_listen')]
#[CoversFunction('pfb_dns_proxy_log_lines')]
#[CoversFunction('pfb_dns_proxy_confirm_ready')]
final class DnsProxyStartupCheckTest extends TestCase
{
	use DnsProxyReadySeedTrait;
	use LiveListenerStandIn;

	private const ID = 'pfBlockerNG DNS Proxy startup';
	private const URL = '/pfblockerng/pfblockerng_dns_general.php';

	private const HEAD = 'pfB-DNS started with problems: ';
	private const TAIL = ' Correct the settings on "DNS" > "General" or the cause named, then save "DNS" > "General" again.';

	private const DOT_ON = ['pfb_dns_dot' => 'on', 'pfb_dns_dot_interface' => 'lan', 'pfb_dns_dot_port' => '853'];
	private const DOH_ON = ['pfb_dns_doh' => 'on', 'pfb_dns_doh_interface' => 'lan', 'pfb_dns_doh_port' => '443'];
	private const DOQ_ON = ['pfb_dns_doq' => 'on', 'pfb_dns_doq_interface' => 'lan', 'pfb_dns_doq_port' => '8853'];

	private const PLAIN = ['udp+tcp 192.0.2.1:53', 'udp+tcp 127.0.0.1:53', 'udp+tcp [::1]:53'];
	private const DOT = ['dot 192.0.2.1:853', 'dot 127.0.0.1:853', 'dot [::1]:853'];
	private const DOT_LOOPBACK = ['dot 127.0.0.1:853', 'dot [::1]:853'];
	private const DOQ_ON_853 = ['pfb_dns_doq' => 'on', 'pfb_dns_doq_interface' => 'lan', 'pfb_dns_doq_port' => '853'];

	private const GLOBALS = [
		'pfb', 'config', 'pfb_test_file_notices', 'pfb_test_valid_pids', 'pfb_test_rcfile_dir', 'pfb_test_rcfile_writes', 'pfb_test_rcfiles',
		'pfb_test_interface_ip', 'pfb_test_interface_info', 'pfb_test_configured_ipv6', 'pfb_test_configured_ip_addresses',
		'pfb_test_interfaces', 'pfb_test_try_lock_fail', 'pfb_test_lock_held', 'pfb_test_lock_events', 'pfb_test_service_calls',
	];

	private string $dir = '';
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (self::GLOBALS as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
			unset($GLOBALS[$name]);
		}
		$this->dir = sys_get_temp_dir() . '/pfb_dns_startup_' . bin2hex(random_bytes(6));
		mkdir($this->dir, 0777, TRUE);
		$GLOBALS['pfb'] = array_merge($this->savedGlobals['pfb'][1] ?? [], [
			'logdir' => $this->dir,
			'log' => "{$this->dir}/pfb.log",
			'errlog' => "{$this->dir}/pfb.err",
			'dns_proxy_log' => "{$this->dir}/dns_proxy.log",
			'dns_proxy_cert' => "{$this->dir}/etc/pfb_dns/tls.pem",
			'dns_proxy_cert_legacy' => "{$this->dir}/chroot/pfb_dns_cert.pem",
			// pfB-DNS off unless a test serves it in Unbound mode (box())
			'pfb_dns' => PfbToggle::Off,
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

	/**
	 * A box serving pfB-DNS in Unbound mode (pfBlockerNG, pfB-DNS and the Resolver on, issue #4303) with these pfB-DNS settings (interface list `lan` unless given): lan has
	 * 192.0.2.1, and what the caller adds. Plain DNS is on lan and loopback, port 53; each transport that is on is on lan and loopback.
	 *
	 * @param array<string,string> $settings
	 * @param array<string,?string> $v4 interface => address (NULL: configured, no address)
	 * @param array<string,string> $v6
	 * @param list<string> $down interfaces that are configured and down
	 */
	private function box(array $settings = [], array $v4 = ['lan' => '192.0.2.1'], array $v6 = [], array $down = []): void
	{
		$GLOBALS['pfb']['enable'] = $GLOBALS['pfb']['pfb_dns'] = $GLOBALS['pfb']['unbound_state'] = PfbToggle::On;
		$GLOBALS['config']['unbound'] = ['enable' => '', 'active_interface' => 'lan'];
		$GLOBALS['config']['cert'] = [DnsProxyCertificateFixtures::certEntry('cert1', DnsProxyCertificateFixtures::shared())];
		foreach ($settings + ['pfb_dns_interface' => 'lan', 'pfb_dns_sslcertref' => 'cert1', 'pfb_dns_name' => 'fw.example.lan'] as $key => $value) {
			config_set_path(PFB_SECTIONS[explode('/', pfb_dns_config_key($key), 2)[0]] . '/' . $key, $value);
		}
		$names = array_keys($v4 + $v6);
		$GLOBALS['pfb_test_interface_ip'] = $v4;
		$GLOBALS['pfb_test_configured_ipv6'] = $v6;
		$GLOBALS['pfb_test_interface_info'] = [];
		foreach ($names as $name) {
			$GLOBALS['pfb_test_interface_info'][$name] = ['status' => in_array($name, $down, TRUE) ? 'down' : 'up', 'enable' => TRUE];
		}
		$GLOBALS['pfb_test_interfaces'] = array_fill_keys($names, '');
		pfb_core_service();
		// A started proxy is ready (child pidfile and marker agree); what the gateway reports is then judged on its control socket
		$this->proxyServes();
		$this->seedRunningGateway();
	}

	/**
	 * The gateway's log: these lines, each ended by a newline. An argument is one line, or a list of them.
	 *
	 * @param string|list<string> ...$lines
	 */
	private function log(string|array ...$lines): void
	{
		file_put_contents($GLOBALS['pfb']['dns_proxy_log'], implode("\n", array_merge(...array_map(static fn (string|array $part): array => (array) $part, $lines))) . "\n");
	}

	/** The gateway lists every listener of the default box with DoT on: plain DNS and DoT, on lan and loopback. */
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
		return self::HEAD . implode(' ', $sentences) . self::TAIL;
	}

	private function fileOther(string $id, string $text): void
	{
		file_notice($id, $text, 'pfBlockerNG', self::URL, 2);
	}

	// -----------------------------------------------------------------------
	// Row 1 -- the proxy never became ready
	// -----------------------------------------------------------------------

	public function testAStartTheRefusedMovesNoticeExplainsFilesNoSecondNotice(): void
	{
		// Given a refused Resolver move whose notice stands, and the start it made the gateway fail
		$this->box();
		$this->fileOther(PFB_DNS_MOVE_NOTICE, 'pfB-DNS: the DNS Resolver cannot be moved');
		$this->log('pfb_dns_gateway: no address could be bound: the DNS Resolver cannot be moved');

		// When the check runs after that start, which never became ready
		pfb_dns_proxy_startup_check(FALSE);

		// Then the move's notice is the one notice that says why: no startup notice repeats it
		$this->assertSame([PFB_DNS_MOVE_NOTICE], array_column($GLOBALS['pfb_test_file_notices'], 'id'));
	}

	public function testAStartThatNeverBecameReadyIsFiledWithTheLastGatewayErrorOfTheLog(): void
	{
		// Given a box serving in Unbound mode and a log with two gateway errors
		$this->box();
		$this->log('pfb_dns_gateway: first error', 'cannot listen on 192.0.2.1:53: bind: address already in use', 'pfb_dns_gateway: cannot start: second error');

		// When the check runs after a start that never became ready
		pfb_dns_proxy_startup_check(FALSE);

		// Then one notice names the failure and quotes the LAST gateway error only
		$this->assertSame([self::ID], array_column($GLOBALS['pfb_test_file_notices'], 'id'));
		$notice = $GLOBALS['pfb_test_file_notices'][0];
		$this->assertSame(
			$this->problemText('pfB-DNS is not serving: the DNS proxy did not become ready within ' . PFB_DNS_PROXY_START_WAIT . ' s (last gateway error: pfb_dns_gateway: cannot start: second error).'),
			$notice['notice']
		);
		$this->assertSame(self::URL, $notice['url']);
		$this->assertSame('pfBlockerNG', $notice['category']);
		$this->assertSame(2, $notice['priority']);
	}

	// -----------------------------------------------------------------------
	// Row 1b -- issue #4671: a start still loading after the wait is a warning, not a failure
	// -----------------------------------------------------------------------

	private static function stillStartingText(): string
	{
		// no duration: a check after a start this pass did not make (an apply's Core restart) waited for none
		return 'pfB-DNS is still starting: the DNS proxy has not finished its start, which loading a large DNSBL can take. ' .
		    'It serves once the start completes; a start that fails is reported here.';
	}

	public function testAStartCoreStillReportsStartingWithNoGatewayErrorIsAWarningNotAProblem(): void
	{
		// Given a box serving in Unbound mode whose start Core still reports `starting`, and a log with no gateway error
		$this->box();
		pfb_test_dns_set(['state' => 'starting']);
		$this->log('listening udp+tcp 127.0.0.1:53');

		// When the check runs after the wait ran out
		pfb_dns_proxy_startup_check(FALSE);

		// Then the one startup notice says pfB-DNS is still starting, not that it is not serving
		$this->assertSame([self::stillStartingText()], $this->startupTexts());
	}

	public function testAStartingCoreWhoseStartLoggedAGatewayErrorIsStillAProblem(): void
	{
		// Given a start Core reports `starting` again after one that failed (its retry), so the log holds that failure
		$this->box();
		pfb_test_dns_set(['state' => 'starting']);
		$this->log('starting pid 4242', 'pfb_dns_gateway: decider did not boot within 5m0s');

		pfb_dns_proxy_startup_check(FALSE);

		// Then it is not called slow: the failure is the problem it names
		$this->assertSame(
			[$this->problemText('pfB-DNS is not serving: the DNS proxy did not become ready within ' . PFB_DNS_PROXY_START_WAIT . ' s (last gateway error: pfb_dns_gateway: decider did not boot within 5m0s).')],
			$this->startupTexts()
		);
	}

	public function testTheStillStartingWarningIsClosedOnceTheProxyServesEveryListener(): void
	{
		// Given the warning a start still loading after the wait left
		$this->box(self::DOT_ON);
		pfb_test_dns_set(['state' => 'starting']);
		pfb_dns_proxy_startup_check(FALSE);
		$this->assertSame([self::stillStartingText()], $this->startupTexts());

		// When a later check finds the start complete and the gateway serving every listener
		pfb_test_dns_set(['state' => 'serving']);
		$this->gatewayServesEverything();
		pfb_dns_proxy_startup_check(TRUE);

		// Then no startup notice stands
		$this->assertSame([], $this->startupTexts());
	}

	public function testARetryAfterAFailureOfThisStartIsStillAProblemNotASlowStart(): void
	{
		// Given this start failed and Core retries it (a new `starting pid`, outcome `starting` again): it may be stuck, not slow
		$this->box();
		pfb_test_dns_set(['state' => 'starting']);
		$this->log('starting pid 4242', 'pfb_dns_gateway: no address could be bound', 'starting pid 4242');

		pfb_dns_proxy_startup_check(FALSE);

		// Then the failure stays the problem it names
		$this->assertSame(
			[$this->problemText('pfB-DNS is not serving: the DNS proxy did not become ready within ' . PFB_DNS_PROXY_START_WAIT . ' s (last gateway error: pfb_dns_gateway: no address could be bound).')],
			$this->startupTexts()
		);
	}

	public function testAnErrorOfAnEarlierStartThatLaterServedDoesNotMakeASlowStartAFailure(): void
	{
		// Given an old failure, a later start that served (its `ready upstream` line), and the start Core runs now
		$this->box();
		pfb_test_dns_set(['state' => 'starting']);
		$this->log('starting pid 4242', 'pfb_dns_gateway: no address could be bound', 'starting pid 4242',
		    'ready upstream 127.0.0.1:5353 pid 4242', 'starting pid 4242');

		// When a check with no start of its own (an apply's Core restart) reads the whole tail
		pfb_dns_proxy_startup_check(FALSE);

		// Then the old failure is not blamed: the start is still starting
		$this->assertSame([self::stillStartingText()], $this->startupTexts());
	}

	public function testAFailureThatFollowsTheStillStartingWarningReplacesIt(): void
	{
		// Given the warning a slow start left
		$this->box();
		pfb_test_dns_set(['state' => 'starting']);
		pfb_dns_proxy_startup_check(FALSE);
		$this->assertSame([self::stillStartingText()], $this->startupTexts());

		// When a later check finds that start failed
		pfb_test_dns_set(['state' => 'failed']);
		$this->log('starting pid 4242', 'pfb_dns_gateway: decider did not boot within 5m0s');
		pfb_dns_proxy_startup_check(FALSE);

		// Then the failure stands alone: no row still says the start is in progress
		$this->assertSame(
			[$this->problemText('pfB-DNS is not serving: the DNS proxy did not become ready within ' . PFB_DNS_PROXY_START_WAIT . ' s (last gateway error: pfb_dns_gateway: decider did not boot within 5m0s).')],
			$this->startupTexts()
		);
	}

	public function testARefusedResolverMoveClosesTheStillStartingWarning(): void
	{
		// Given the warning a slow start left, then a refused Resolver move whose own notice says why the start failed
		$this->box();
		pfb_test_dns_set(['state' => 'starting']);
		pfb_dns_proxy_startup_check(FALSE);
		$this->assertSame([self::stillStartingText()], $this->startupTexts());
		$this->fileOther(PFB_DNS_MOVE_NOTICE, 'pfB-DNS: the DNS Resolver cannot be moved');

		// When a later check finds the start not ready
		pfb_test_dns_set(['state' => 'failed']);
		pfb_dns_proxy_startup_check(FALSE);

		// Then the move's notice is the one that stands: no row still says the start is in progress
		$this->assertSame([PFB_DNS_MOVE_NOTICE], array_column($GLOBALS['pfb_test_file_notices'], 'id'));
	}

	public function testAnErrorLoggedWhileCoreStillReportsStartingIsSeen(): void
	{
		// Given a start that fails while the check asks Core: Core logs the error before it publishes `failed`
		$this->box();
		pfb_test_dns_set(['state' => 'starting']);
		$log = $GLOBALS['pfb']['dns_proxy_log'];
		$this->log('starting pid 4242');
		$GLOBALS['pfb_test_core_call'] = static function (string $method, array $params) use ($log): array {
			if ($method === 'GetDNSStatus') {
				file_put_contents($log, "pfb_dns_gateway: no address could be bound\n", FILE_APPEND);
			}
			return pfb_test_core_default_call($method, $params);
		};

		pfb_dns_proxy_startup_check(FALSE);

		// Then the error the start logged is the problem named, not a slow start
		$this->assertSame(
			[$this->problemText('pfB-DNS is not serving: the DNS proxy did not become ready within ' . PFB_DNS_PROXY_START_WAIT . ' s (last gateway error: pfb_dns_gateway: no address could be bound).')],
			$this->startupTexts()
		);
	}

	public function testAReadyProxyClosesTheStillStartingWarningEvenWhenItsListenerListIsUnknown(): void
	{
		// Given the warning a slow start left
		$this->box();
		pfb_test_dns_set(['state' => 'starting']);
		pfb_dns_proxy_startup_check(FALSE);
		$this->assertSame([self::stillStartingText()], $this->startupTexts());

		// When a later check finds the proxy ready but gets no listener list it can judge
		pfb_test_dns_set(['state' => 'serving']);
		$this->gatewayAnswers(['version' => 1, 'ready' => TRUE]);
		pfb_dns_proxy_startup_check(TRUE);

		// Then the start is over: no row still says it is in progress
		$this->assertSame([], $this->startupTexts());
	}

	public function testTurningPfbDnsOffClosesTheStillStartingWarning(): void
	{
		// Given the warning a slow start left
		$this->box();
		pfb_test_dns_set(['state' => 'starting']);
		pfb_dns_proxy_startup_check(FALSE);
		$this->assertSame([self::stillStartingText()], $this->startupTexts());

		// When pfB-DNS is turned off and a later check runs
		$GLOBALS['pfb']['pfb_dns'] = PfbToggle::Off;
		pfb_dns_proxy_startup_check(TRUE);

		// Then no row says a start is in progress
		$this->assertSame([], $this->startupTexts());
	}

	public function testASlowStartAfterAFailedOneReplacesTheFailure(): void
	{
		// Given the problem notice an earlier failed start left
		$this->box();
		pfb_test_dns_set(['state' => 'failed']);
		$this->log('starting pid 4242', 'pfb_dns_gateway: no address could be bound');
		pfb_dns_proxy_startup_check(FALSE);
		$this->assertCount(1, $this->startupTexts());

		// When the admin corrects it and the next start is slow
		pfb_test_dns_set(['state' => 'starting']);
		pfb_dns_proxy_startup_check(FALSE, (int) filesize($GLOBALS['pfb']['dns_proxy_log']));

		// Then the one row says the start is in progress
		$this->assertSame([self::stillStartingText()], $this->startupTexts());
	}

	public function testAReadyCheckThatFindsAProblemReplacesTheStillStartingWarning(): void
	{
		// Given the warning a slow start left, on a box with DoT on
		$this->box(self::DOT_ON);
		pfb_test_dns_set(['state' => 'starting']);
		pfb_dns_proxy_startup_check(FALSE);
		$this->assertSame([self::stillStartingText()], $this->startupTexts());

		// When the start completes with DoT refused on lan
		pfb_test_dns_set(['state' => 'serving']);
		$this->gatewayRefusesDotOnLan();
		pfb_dns_proxy_startup_check(TRUE);

		// Then only the problem stands
		$this->assertSame([$this->problemText('DoT is not served on 192.0.2.1:853: bind: address already in use.')], $this->startupTexts());
	}

	public function testConfirmingAStartCoreStillReportsStartingIsNotReadyAndWarnsThatItIsStillStarting(): void
	{
		// Given a start Core still reports `starting`
		$this->box();
		pfb_test_dns_set(['state' => 'starting']);

		// When the start is confirmed after its wait
		$ready = pfb_dns_proxy_confirm_ready();

		// Then it is not ready, and the warning says it is still starting
		$this->assertFalse($ready, 'a start Core still runs is not ready');
		$this->assertSame([self::stillStartingText()], $this->startupTexts());
	}

	public function testInStandaloneModeTheStillStartingWarningIsClosedOnceTheProxyServes(): void
	{
		// Given Standalone mode, and the warning a start still loading after the wait left
		$this->box();
		PfbConfig::write('dns/pfb_dns_mode', 'standalone');
		config_set_path('system/dnsserver', ['192.0.2.53']);
		$this->assertTrue(pfb_dns_proxy_standalone_serves(), 'before: Core serves Standalone');
		pfb_test_dns_set(['state' => 'starting']);
		pfb_dns_proxy_startup_check(FALSE);
		$this->assertSame([self::stillStartingText()], $this->startupTexts());

		// When a later check finds the start complete
		pfb_test_dns_set(['state' => 'serving']);
		pfb_dns_proxy_startup_check(TRUE);

		// Then no startup notice stands
		$this->assertSame([], $this->startupTexts());
	}

	public function testAStartStillStartingWithASettingWarningNamesBothAsProblems(): void
	{
		// Given a start Core still reports `starting`, and a selected interface with no address
		$this->box(['pfb_dns_interface' => 'lan,opt1'], ['lan' => '192.0.2.1', 'opt1' => NULL]);
		pfb_test_dns_set(['state' => 'starting']);

		pfb_dns_proxy_startup_check(FALSE);

		// Then the warning to correct is not hidden behind "still starting": one problem notice says both, not "not serving"
		$this->assertSame(
			[$this->problemText(
				'the DNS proxy is still starting.',
				'plain DNS interface opt1 has no usable address; it adds no listener.'
			)],
			$this->startupTexts()
		);
	}

	/** @return array<string,array{?string}> a log that says nothing about a gateway error: none, empty, unreadable (a directory), or only other lines */
	public static function logsWithoutAGatewayError(): array
	{
		return [
			'no log file' => [NULL],
			'an empty log' => [''],
			'a log that is a directory' => ['<dir>'],
			'only other lines' => ["cannot listen on 192.0.2.1:53: bind: address already in use\nlistening udp+tcp 127.0.0.1:53\n"],
		];
	}

	#[DataProvider('logsWithoutAGatewayError')]
	public function testANotReadyStartWithNoGatewayErrorInTheLogQuotesNone(?string $content): void
	{
		$this->box();
		$path = $GLOBALS['pfb']['dns_proxy_log'];
		if ($content === '<dir>') {
			mkdir($path);
		} elseif ($content !== NULL) {
			file_put_contents($path, $content);
		}

		pfb_dns_proxy_startup_check(FALSE);

		$this->assertSame(
			[$this->problemText('pfB-DNS is not serving: the DNS proxy did not become ready within ' . PFB_DNS_PROXY_START_WAIT . ' s.')],
			$this->startupTexts()
		);
	}

	public function testANotReadyStartDoesNotCompareListenersButStillReportsTheWarnings(): void
	{
		// Given a gateway that serves nothing (a probe of it would name every listener), a last log error, and a selected interface with no address
		$this->box(['pfb_dns_interface' => 'lan,opt1'], ['lan' => '192.0.2.1', 'opt1' => NULL]);
		$this->gatewayServes([]);
		$this->log('pfb_dns_gateway: gone');

		pfb_dns_proxy_startup_check(FALSE);

		// Then the not-ready sentence, then the warning; no "is not served on" (nothing to compare)
		$this->assertSame(
			[$this->problemText(
				'pfB-DNS is not serving: the DNS proxy did not become ready within ' . PFB_DNS_PROXY_START_WAIT . ' s (last gateway error: pfb_dns_gateway: gone).',
				'plain DNS interface opt1 has no usable address; it adds no listener.'
			)],
			$this->startupTexts()
		);
	}

	public function testANotReadyStartOutsideUnboundModeStillNamesTheFailure(): void
	{
		// Given pfB-DNS not serving in Unbound mode (pfB-DNS off)
		$this->log('pfb_dns_gateway: bind failed');

		pfb_dns_proxy_startup_check(FALSE);

		$this->assertSame(
			[$this->problemText('pfB-DNS is not serving: the DNS proxy did not become ready within ' . PFB_DNS_PROXY_START_WAIT . ' s (last gateway error: pfb_dns_gateway: bind failed).')],
			$this->startupTexts()
		);
	}

	public function testAHostileGatewayErrorIsQuotedVerbatimAndRaisesNothing(): void
	{
		$this->box();
		$this->log('pfb_dns_gateway: <script>alert(1)</script>');

		pfb_dns_proxy_startup_check(FALSE);

		$this->assertStringContainsString('(last gateway error: pfb_dns_gateway: <script>alert(1)</script>).', $this->startupTexts()[0], 'file_notice() encodes it itself: never pre-escape');
	}

	/** @return array<string,array{list<string>,list<string>,?int,string}> log before the size is taken, lines appended after it, how far past the log's end the size is (NULL: no size is taken), and the error quoted */
	public static function logWindowsOfANotReadyStart(): array
	{
		// 70,000 bytes of another writer's lines: more than the 64 KiB the log is read within
		$chatter = array_fill(0, 700, str_repeat('f', 99));
		return [
			'an error older than the last 64 KiB of the log' => [['pfb_dns_gateway: too old', ...$chatter], [], NULL, ''],
			'an error inside the last 64 KiB of the log' => [[...$chatter, 'pfb_dns_gateway: recent'], [], NULL, 'pfb_dns_gateway: recent'],
			'an error of the start, after the size taken before it' => [['pfb_dns_gateway: before the start'], ['pfb_dns_gateway: of the start'], 0, 'pfb_dns_gateway: of the start'],
			'a log rotated to less than the size taken before the start' => [['pfb_dns_gateway: rotated'], [], 4096, 'pfb_dns_gateway: rotated'],
			// 65,516 bytes follow the error line's tail, so the read (from one byte before the window) starts exactly at `pfb_dns_gateway:`
			'an error line the 64 KiB window starts inside of' => [[str_repeat('f', 10) . 'pfb_dns_gateway: cut', ...array_fill(0, 655, str_repeat('f', 99)), str_repeat('f', 15)], [], NULL, ''],
		];
	}

	/**
	 * @param list<string> $before
	 * @param list<string> $after
	 */
	#[DataProvider('logWindowsOfANotReadyStart')]
	public function testANotReadyStartQuotesOnlyAGatewayErrorInsideTheWindowItIsJudgedBy(array $before, array $after, ?int $past, string $quote): void
	{
		// Given a box serving in Unbound mode, a log of $before, and the size taken after it by the caller that made the start (none: a tick that made no start)
		$this->box();
		$this->log($before);
		$since = ($past === NULL) ? NULL : pfb_dns_proxy_log_size() + $past;
		if ($after !== []) {
			file_put_contents($GLOBALS['pfb']['dns_proxy_log'], implode("\n", $after) . "\n", FILE_APPEND);
		}

		// When the check judges the start as not ready
		pfb_dns_proxy_startup_check(FALSE, $since);

		// Then only an error inside the last 64 KiB, and after the size when one was taken, is quoted
		$this->assertSame(
			[$this->problemText('pfB-DNS is not serving: the DNS proxy did not become ready within ' . PFB_DNS_PROXY_START_WAIT . ' s' . ($quote === '' ? '' : " (last gateway error: {$quote})") . '.')],
			$this->startupTexts()
		);
	}

	// -----------------------------------------------------------------------
	// Rows 2, 3 -- a listener the gateway could not bind
	// -----------------------------------------------------------------------

	/** @return array<string,array{string,string,string}> the kind the gateway refused, the kind it serves on the same host:port, and the refused one's label */
	public static function kindsOnOneAddress(): array
	{
		return [
			'DoT refused, DoQ served on the same address' => ['dot', 'doq', 'DoT'],
			'DoQ refused, DoT served on the same address' => ['doq', 'dot', 'DoQ'],
		];
	}

	#[DataProvider('kindsOnOneAddress')]
	public function testAListenerTheGatewayRefusedIsNamedWithItsReasonAndNotTheOtherKindOnTheSameAddress(string $refused, string $served, string $label): void
	{
		// Given DoT and DoQ both on port 853 of lan + loopback, one kind refused on lan with its reason and the other served there
		$this->box(self::DOT_ON + self::DOQ_ON_853);
		$this->gatewayServes(
			[...self::PLAIN, "{$refused} 127.0.0.1:853", "{$refused} [::1]:853", "{$served} 192.0.2.1:853", "{$served} 127.0.0.1:853", "{$served} [::1]:853"],
			["{$refused} 192.0.2.1:853" => "bind: can't assign requested address"]
		);

		pfb_dns_proxy_startup_check(TRUE);

		// Then one sentence names the refused kind with its reason, and nothing is said about the other
		$this->assertSame(
			[$this->problemText("{$label} is not served on 192.0.2.1:853: bind: can't assign requested address.")],
			$this->startupTexts()
		);
		$this->assertSame(self::URL, $GLOBALS['pfb_test_file_notices'][0]['url']);
	}

	public function testEveryTransportIsNamedByItsLabelAndEveryRefusedListenerAlone(): void
	{
		// Given plain DNS, DoT, DoH and DoQ on lan + loopback, and a gateway that lists only loopback, refusing each on lan
		$this->box(self::DOT_ON + self::DOH_ON + self::DOQ_ON);
		$this->gatewayServes(
			[
				'udp+tcp 127.0.0.1:53', 'udp+tcp [::1]:53', 'dot 127.0.0.1:853', 'dot [::1]:853',
				'doh 127.0.0.1:443', 'doh [::1]:443', 'doq 127.0.0.1:8853', 'doq [::1]:8853',
			],
			[
				'doq 192.0.2.1:8853' => 'listen udp 192.0.2.1:8853: bind: permission denied',
				'doh 192.0.2.1:443' => 'listen tcp 192.0.2.1:443: bind: permission denied',
				'dot 192.0.2.1:853' => 'listen tcp 192.0.2.1:853: bind: permission denied',
				'udp+tcp 192.0.2.1:53' => 'listen tcp 192.0.2.1:53: bind: address already in use',
			]
		);

		pfb_dns_proxy_startup_check(TRUE);

		// Then one sentence for each address refused, in the order plain, DoT, DoH, DoQ whatever order the list gives; the ones served are not named
		$this->assertSame(
			[$this->problemText(
				'Plain DNS is not served on 192.0.2.1:53: listen tcp 192.0.2.1:53: bind: address already in use.',
				'DoT is not served on 192.0.2.1:853: listen tcp 192.0.2.1:853: bind: permission denied.',
				'DoH is not served on 192.0.2.1:443: listen tcp 192.0.2.1:443: bind: permission denied.',
				'DoQ is not served on 192.0.2.1:8853: listen udp 192.0.2.1:8853: bind: permission denied.'
			)],
			$this->startupTexts()
		);
	}

	// -----------------------------------------------------------------------
	// Row 4 -- a gateway that serves every listener closes the standing notice
	// -----------------------------------------------------------------------

	public function testAGatewayThatServesEveryListenerClosesTheStandingStartupNotice(): void
	{
		// Given a standing startup notice from an earlier start
		$this->box(self::DOT_ON);
		$this->fileOther(self::ID, 'pfB-DNS started with problems: DoT is not served on 192.0.2.1:853: old.');
		$this->assertCount(1, $this->startupTexts(), 'before: the notice stands');
		$this->gatewayServesEverything();

		// When the check asks the gateway, which lists every listener
		pfb_dns_proxy_startup_check(TRUE);

		// Then the notice is gone
		$this->assertSame([], $this->standing());
	}

	// -----------------------------------------------------------------------
	// Row 5 -- a healthy start closes its own notice and nothing else
	// -----------------------------------------------------------------------

	public function testAHealthyStartClosesTheStartupNoticeAndLeavesTheOtherTwoByteIdentical(): void
	{
		// Given three standing notices
		$this->box(self::DOT_ON);
		$this->fileOther(self::ID, 'pfB-DNS started with problems: DoT is not served on 192.0.2.1:853: old.');
		$this->fileOther('pfBlockerNG DNS Proxy', 'pfB-DNS: the DNS proxy did not become ready; <rolled back> & "restored".');
		$this->fileOther('pfBlockerNG DNS Proxy certificate', 'pfB-DNS: DoT, DoH and DoQ got no new certificate: no certificate is selected.');
		$before = get_notices();
		$this->assertCount(3, $before, 'before: all three stand');
		$this->assertSame([self::ID, 'pfBlockerNG DNS Proxy', 'pfBlockerNG DNS Proxy certificate'], array_column(array_values($before), 'id'));
		$this->gatewayServesEverything();

		// When the next start is healthy
		pfb_dns_proxy_startup_check(TRUE);

		// Then the startup notice is gone and the other two are the very rows that stood
		$after = get_notices();
		$this->assertIsArray($after);
		$this->assertSame(['pfBlockerNG DNS Proxy', 'pfBlockerNG DNS Proxy certificate'], array_column(array_values($after), 'id'));
		unset($before[array_key_first($before)]);
		$this->assertSame(json_encode($before), json_encode($after));
	}

	public function testAHealthyStartWithNothingStandingWritesNothing(): void
	{
		$this->box(self::DOT_ON);
		$this->gatewayServesEverything();

		pfb_dns_proxy_startup_check(TRUE);

		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
		$this->assertFalse(is_file("{$this->dir}/pfb.err") && str_contains((string) file_get_contents("{$this->dir}/pfb.err"), 'started with problems'), 'and no problem was logged');
	}

	// -----------------------------------------------------------------------
	// Rows 6, 7 -- what the settings warn about
	// -----------------------------------------------------------------------

	public function testASelectedInterfaceWithNoAddressIsNamedBesideAHealthyStart(): void
	{
		// Given every listener serves, and one selected interface has no address
		$this->box(['pfb_dns_interface' => 'lan,opt1'] + self::DOT_ON, ['lan' => '192.0.2.1', 'opt1' => NULL]);
		$this->gatewayServesEverything();

		pfb_dns_proxy_startup_check(TRUE);

		$this->assertSame([$this->problemText('plain DNS interface opt1 has no usable address; it adds no listener.')], $this->startupTexts());
	}

	public function testASelectedInterfaceThatIsDownRaisesNoNoticeAndClosesTheStandingOne(): void
	{
		// Given a standing startup notice, every listener served, and a selected interface whose link is down (issue #3627)
		$this->box(['pfb_dns_interface' => 'lan,opt1'] + self::DOT_ON, ['lan' => '192.0.2.1', 'opt1' => '198.51.100.1'], [], ['opt1']);
		$this->fileOther(self::ID, 'pfB-DNS started with problems: plain DNS interface opt1 is down or disabled; it adds no listener.');
		$this->gatewayServesEverything();

		pfb_dns_proxy_startup_check(TRUE);

		// Then a down link is nothing to correct: no notice stands
		$this->assertSame([], $this->standing());
	}

	public function testANotReadyStartDoesNotNameASelectedInterfaceThatIsDown(): void
	{
		// Given a start that did not become ready and a selected interface whose link is down
		$this->box(['pfb_dns_interface' => 'lan,opt1'], ['lan' => '192.0.2.1', 'opt1' => '198.51.100.1'], [], ['opt1']);
		$this->gatewayServes([]);

		pfb_dns_proxy_startup_check(FALSE);

		// Then the notice names the failure alone
		$this->assertSame(
			[$this->problemText('pfB-DNS is not serving: the DNS proxy did not become ready within ' . PFB_DNS_PROXY_START_WAIT . ' s.')],
			$this->startupTexts()
		);
	}

	public function testAnUnknownSelectedInterfaceIsNamedAsStored(): void
	{
		$this->box(['pfb_dns_interface' => 'lan,wan9'] + self::DOT_ON);
		$this->gatewayServesEverything();

		pfb_dns_proxy_startup_check(TRUE);

		$this->assertSame([$this->problemText('plain DNS interface "wan9" is not a configured interface; it is skipped.')], $this->startupTexts());
	}

	public function testAStoredDotPortTheGatewayCouldNotParseIsNamed(): void
	{
		// Given DoT on with a stored port that is no port: Core serves no DoT at all
		$this->box(['pfb_dns_dot' => 'on', 'pfb_dns_dot_interface' => 'lan', 'pfb_dns_dot_port' => 'abc']);
		$this->gatewayServes(self::PLAIN);

		pfb_dns_proxy_startup_check(TRUE);

		$this->assertSame(
			[$this->problemText('the stored DoT port is not a whole number from 1 to 65535; DoT is not served.')],
			$this->startupTexts()
		);
	}

	public function testAPlainListThatNamesNoInterfaceSaysPlainDnsIsServedOnLoopbackOnly(): void
	{
		// Given a stored plain list of separators only: loopback still serves, and the sentence says so
		$this->box(['pfb_dns_interface' => ',']);
		$this->gatewayServes(['udp+tcp 127.0.0.1:53', 'udp+tcp [::1]:53']);

		pfb_dns_proxy_startup_check(TRUE);

		$this->assertSame(
			[$this->problemText('the stored plain DNS interface list names no interface; plain DNS is served on loopback only.')],
			$this->startupTexts()
		);
	}

	public function testTheListenersComeBeforeTheWarningsInTheNotice(): void
	{
		$this->box(['pfb_dns_interface' => 'lan,opt1'] + self::DOT_ON, ['lan' => '192.0.2.1', 'opt1' => NULL]);
		$this->gatewayRefusesDotOnLan();

		pfb_dns_proxy_startup_check(TRUE);

		$this->assertSame(
			[$this->problemText(
				'DoT is not served on 192.0.2.1:853: bind: address already in use.',
				'plain DNS interface opt1 has no usable address; it adds no listener.'
			)],
			$this->startupTexts()
		);
	}

	// -----------------------------------------------------------------------
	// Row 8 -- an IPv6 address is matched in the form the gateway prints
	// -----------------------------------------------------------------------

	public function testTheReasonOfAnIpv6ListenerIsFoundByItsBracketedCompressedForm(): void
	{
		// Given an address pfSense spells in full, and the gateway lists and refuses it in the form it prints
		$this->box(self::DOT_ON, ['lan' => '192.0.2.1'], ['lan' => '2001:0db8::0001']);
		$this->gatewayServes(
			[
				'udp+tcp 192.0.2.1:53', 'udp+tcp [2001:db8::1]:53', 'udp+tcp 127.0.0.1:53', 'udp+tcp [::1]:53',
				'dot 192.0.2.1:853', 'dot 127.0.0.1:853', 'dot [::1]:853',
			],
			['dot [2001:db8::1]:853' => 'bind: cannot assign requested address']
		);

		pfb_dns_proxy_startup_check(TRUE);

		$this->assertSame(
			[$this->problemText('DoT is not served on [2001:db8::1]:853: bind: cannot assign requested address.')],
			$this->startupTexts()
		);
	}

	// -----------------------------------------------------------------------
	// Rows 9, 10 -- a gateway that gives no list judges nothing; the log is not what a listener is judged by
	// -----------------------------------------------------------------------

	/** @return array<string,array{array<string,mixed>}> what the fake Core is made to answer (pfb_test_dns_set()) when it gives no list */
	public static function unknownListenerLists(): array
	{
		return [
			'Core does not answer' => [['state' => 'down']],
			'a malformed status' => [['raw' => ['version' => 1, 'listeners' => 'garbage']]],
		];
	}

	#[DataProvider('unknownListenerLists')]
	public function testAListThatIsNotKnownFilesNothingAndClosesNothing(array $dns): void
	{
		// Given no warning, a startup notice from an earlier start, and a gateway that gives no list
		$this->box(self::DOT_ON);
		$this->fileOther(self::ID, 'pfB-DNS started with problems: DoT is not served on 192.0.2.1:853: old.');
		$before = $this->standing();
		pfb_test_dns_set($dns);

		pfb_dns_proxy_startup_check(TRUE);

		// Then nothing was judged: the old notice stays (not closed) and none is added
		$this->assertSame($before, $this->standing());
		$this->assertCount(1, $this->startupTexts(), 'the old notice still stands, alone');
	}

	#[DataProvider('unknownListenerLists')]
	public function testAListThatIsNotKnownStillReportsAWarning(array $dns): void
	{
		$this->box(['pfb_dns_interface' => 'lan,opt1'], ['lan' => '192.0.2.1', 'opt1' => NULL]);
		pfb_test_dns_set($dns);

		pfb_dns_proxy_startup_check(TRUE);

		$this->assertSame([$this->problemText('plain DNS interface opt1 has no usable address; it adds no listener.')], $this->startupTexts());
	}

	/** @return array<string,array{bool}> issue #3550: a start the log's last 64 KiB cannot hold whole */
	public static function startsTheLogWindowCannotHold(): array
	{
		return ['a start more than 64 KiB back' => [FALSE], 'a window that cuts inside the start' => [TRUE]];
	}

	#[DataProvider('startsTheLogWindowCannotHold')]
	public function testAGatewayThatListsEveryListenerIsNotJudgedByWhatTheLogHoldsOfItsStart(bool $cutsInside): void
	{
		// Given a standing notice, a log of a start that its last 64 KiB cannot hold whole (more than 64 KiB of chatter after it,
		// or in the middle of it), and a gateway that lists every listener
		$this->box(self::DOT_ON);
		$this->fileOther(self::ID, 'pfB-DNS started with problems: DoT is not served on 192.0.2.1:853: old.');
		$start = ['starting pid 4242', ...array_map(static fn (string $at): string => "listening {$at}", [...self::PLAIN, ...self::DOT]), 'ready upstream 127.0.0.1:5353 pid 4242'];
		$chatter = array_fill(0, 900, 'pfb_dns_proxy warning: no reply from Unbound for 1.2.0.192.in-addr.arpa. PTR');
		$this->log($cutsInside ? [...array_slice($start, 0, 3), ...$chatter, ...array_slice($start, 3)] : [...$start, ...$chatter]);
		$window = pfb_dns_proxy_log_lines();
		$this->assertGreaterThan(65536, pfb_dns_proxy_log_size(), 'before: the log is longer than its window');
		$this->assertNotContains('starting pid 4242', $window, 'before: the start\'s first line is outside the window');
		$this->assertSame($cutsInside, in_array(end($start), $window, TRUE), 'before: the ready line is inside the window only when the cut is inside the start');
		$this->gatewayServesEverything();

		// When the cron tick checks it (no start was made: no size)
		pfb_dns_proxy_startup_check(TRUE);

		// Then no problem is filed and the standing notice is closed
		$this->assertSame([], $this->standing());
	}

	// -----------------------------------------------------------------------
	// Rows 10, 13 -- the notice follows the starts
	// -----------------------------------------------------------------------

	public function testAHealthyStartAfterAFailedOneClosesTheNoticeTheFailedOneFiled(): void
	{
		$this->box(self::DOT_ON);
		$this->gatewayServes([...self::PLAIN, ...self::DOT_LOOPBACK], ['dot 192.0.2.1:853' => 'bind: address already in use']);

		pfb_dns_proxy_startup_check(TRUE);
		$this->assertCount(1, $this->startupTexts(), 'the failed start filed one notice');

		$this->gatewayServesEverything();
		pfb_dns_proxy_startup_check(TRUE);

		$this->assertSame([], $this->standing(), 'the healthy start closed it');
	}

	public function testTheSameProblemTwiceIsOneNotice(): void
	{
		$this->box(self::DOT_ON);
		$this->gatewayRefusesDotOnLan();

		pfb_dns_proxy_startup_check(TRUE);
		pfb_dns_proxy_startup_check(TRUE);

		$this->assertCount(1, $this->startupTexts());
	}

	public function testAChangedProblemFilesAgainAndTheHealthyStartClosesEveryRowOfTheId(): void
	{
		// Given two starts that failed differently: pfb_dns_proxy_notify() files a row for each text
		$this->box(self::DOT_ON);
		$this->fileOther('pfBlockerNG DNS Proxy', 'resolver notice text');
		$this->gatewayRefusesDotOnLan();
		pfb_dns_proxy_startup_check(TRUE);
		$this->gatewayServes([...self::PLAIN, 'dot [::1]:853'], ['dot 192.0.2.1:853' => 'bind: address already in use', 'dot 127.0.0.1:853' => 'bind: permission denied']);
		pfb_dns_proxy_startup_check(TRUE);
		$this->assertCount(2, $this->startupTexts(), 'before: two rows of the startup id stand');

		// When a start is healthy
		$this->gatewayServesEverything();
		pfb_dns_proxy_startup_check(TRUE);

		// Then no row of the id is left (close_notice() removes one row per call), and the Resolver notice row is untouched
		$this->assertSame([['pfBlockerNG DNS Proxy', 'resolver notice text']], $this->standing());
	}

	// -----------------------------------------------------------------------
	// Row 11 -- nothing is meant to serve
	// -----------------------------------------------------------------------

	/** @return array<string,array{bool}> */
	public static function readyWhileNothingIsMeantToServe(): array
	{
		return ['ready' => [TRUE]];
	}

	#[DataProvider('readyWhileNothingIsMeantToServe')]
	public function testOutsideUnboundModeWithNoFailureNothingIsFiledOrClosed(bool $ready): void
	{
		// Given pfB-DNS not serving in Unbound mode, a standing notice and a healthy log: only the early return keeps the notice (a check that went on would close it)
		$this->fileOther(self::ID, 'pfB-DNS started with problems: old.');
		$before = $this->standing();
		$this->gatewayServesEverything();

		pfb_dns_proxy_startup_check($ready);

		$this->assertSame($before, $this->standing());
	}

	/** @return array{PfbFlockClockFixture,string} the virtual clock, and the check's name in the namespace it was loaded into together with the production wait */
	private function clockedCheck(): array
	{
		$clock = new PfbFlockClockFixture();
		$namespace = $clock->loadChain(['pfb_dns_proxy_startup_check', 'pfb_dns_proxy_await_ready'], ['PFB_DNS_PROXY_START_WAIT' => 1]);
		return [$clock, $namespace . '\\pfb_dns_proxy_startup_check'];
	}

	public function testNothingMeantToServeNeverWaits(): void
	{
		[$clock, $check] = $this->clockedCheck();

		$check(TRUE);

		$this->assertSame([], $clock->sleeps, 'nothing serves: the bounded wait is not even started');
		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
	}

	public function testANotReadyStartIsReportedAtOnceWithoutAnyWaitInTheCheck(): void
	{
		// Given a box serving in Unbound mode whose proxy never became ready (the caller waited for it, and gave up)
		$this->box();
		[$clock, $check] = $this->clockedCheck();

		// When the check is told the proxy is not ready
		$check(FALSE);

		// Then it spent no wait of its own, and reports the one problem
		$this->assertSame([], $clock->sleeps, 'the readiness wait belongs to the caller, never to the check');
		$this->assertSame(
			[$this->problemText('pfB-DNS is not serving: the DNS proxy did not become ready within 1 s.')],
			$this->startupTexts()
		);
	}

	public function testAReadyStartIsJudgedOnTheGatewaysListWithoutAnyTick(): void
	{
		$this->box(self::DOT_ON);
		$this->gatewayRefusesDotOnLan();
		[$clock, $check] = $this->clockedCheck();

		$check(TRUE);

		$this->assertSame([], $clock->sleeps, 'already ready: no tick');
		$this->assertSame(
			[$this->problemText('DoT is not served on 192.0.2.1:853: bind: address already in use.')],
			$this->startupTexts()
		);
	}

	// -----------------------------------------------------------------------
	// Row 12 -- pfb_dns_proxy_confirm_ready() runs the check
	// -----------------------------------------------------------------------

	/** @return array{PfbFlockClockFixture,string} */
	private function clockedConfirm(): array
	{
		$clock = new PfbFlockClockFixture();
		$namespace = $clock->loadChain(['pfb_dns_proxy_confirm_ready', 'pfb_dns_proxy_await_ready'], ['PFB_DNS_PROXY_START_WAIT' => 1]);
		return [$clock, $namespace . '\\pfb_dns_proxy_confirm_ready'];
	}

	public function testAReadyProxyIsCheckedOnTheGatewaysListByTheConfirmation(): void
	{
		// Given a proxy that is ready and a start that lacks DoT on lan
		$this->box(self::DOT_ON);
		$this->proxyServes();
		$this->seedRunningGateway();
		$this->gatewayRefusesDotOnLan();
		[$clock, $confirm] = $this->clockedConfirm();

		// When the activation confirms it
		$ready = $confirm();

		// Then it is ready, and the check ran: the refused listener is a notice
		$this->assertTrue($ready);
		$this->assertSame([], $clock->sleeps, 'already ready: the confirmation waited for nothing');
		$this->assertSame(
			[$this->problemText('DoT is not served on 192.0.2.1:853: bind: address already in use.')],
			$this->startupTexts()
		);
	}

	public function testAProxyThatNeverBecameReadyIsDiagnosedWhetherOrNotConfigXmlIsLocked(): void
	{
		// Given a box serving in Unbound mode whose proxy never becomes ready, with the config lock taken by another save: nothing here needs the lock
		$this->box();
		// Lives and never publishes its marker: not ready, whatever applied identity the box seeded
		$this->proxyLivesButNeverServes();
		$GLOBALS['pfb_test_try_lock_fail'] = TRUE;
		$this->log('pfb_dns_gateway: cannot start: boom');
		[$clock, $confirm] = $this->clockedConfirm();

		// When the activation confirms it
		$ready = $confirm();

		// Then the wait ran out, and the startup notice names the gateway's last error
		$this->assertFalse($ready);
		$this->assertSame(array_fill(0, 10, 100000), $clock->sleeps);
		$this->assertSame(['pfBlockerNG DNS Proxy startup'], array_column($GLOBALS['pfb_test_file_notices'], 'id'), 'the startup notice only');
		$this->assertStringContainsString('boom', implode("\n", array_column($GLOBALS['pfb_test_file_notices'], 'notice')));
	}

}
