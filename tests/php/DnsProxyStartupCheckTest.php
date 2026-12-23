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
 * gateway's last error from its log); a listener the rc script's command names that the running gateway does not serve, as the
 * gateway itself lists them on its control socket (issue #3625), with the reason it refused that listener when it did; and a setting
 * skipped, or an interface that adds no listener, while the command line was built. A gateway that gives no list judges nothing: no
 * listener problem, and nothing closed. The notices `pfBlockerNG DNS Proxy` (rollback) and `pfBlockerNG DNS Proxy certificate` are
 * never closed or replaced by it.
 *
 * pfSense's close_notice($id) removes ONE row per call (the one keyed $id, else the oldest row of that id), and file_notice()
 * appends a row for every changed text, so "closed" here means every row of the id, which the double mirrors.
 *
 * The rc script is the real generator's output (pfb_dns_proxy_service()); the gateway is a stand-in process on a real Unix socket
 * that answers the listener list as the real one does (support/ListenerControlServer.php); the log is a real file in the shape the
 * gateway writes, read only for the error of a start that never became ready; readiness is a seeded marker; no test waits: an
 * explicit $ready, or the production wait on the virtual clock.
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
	private const URL = '/pfblockerng/pfblockerng_dns.php';
	private const SAVED = 'installedpackages/pfblockerngdns/config/0/pfb_dns_saved';

	private const HEAD = 'pfB-DNS started with problems: ';
	private const TAIL = ' Correct the settings on "DNS" > "pfB-DNS" or the cause named, then use "Run Now" on "Update".';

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
			'dns_proxy_ctl' => "{$this->dir}/ctl.sock",
			'dns_proxy_start_child' => "{$this->dir}/start_child",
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
	 * A moved box whose rc script is generated from these pfB-DNS settings (interface list `lan` unless given): lan has
	 * 192.0.2.1, and what the caller adds. Plain DNS is on lan and loopback, port 53; each transport that is on is on lan and loopback.
	 *
	 * @param array<string,string> $settings
	 * @param array<string,?string> $v4 interface => address (NULL: configured, no address)
	 * @param array<string,string> $v6
	 * @param list<string> $down interfaces that are configured and down
	 */
	private function box(array $settings = [], array $v4 = ['lan' => '192.0.2.1'], array $v6 = [], array $down = []): void
	{
		$keys = [
			'active_interface' => ['present' => TRUE, 'value' => 'lan'],
			'enablessl'        => ['present' => FALSE, 'value' => NULL],
			'custom_options'   => ['present' => FALSE, 'value' => NULL],
		];
		config_set_path(self::SAVED, base64_encode((string) json_encode($keys)));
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
		pfb_dns_proxy_service();
		$this->assertFileExists(PFB_DNS_PROXY_RCFILE, 'the generator wrote the rc script the check reads');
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

	/** The gateway serves DoT on loopback only: DoT on lan is neither listed nor refused. */
	private function gatewayLacksDotOnLan(): void
	{
		$this->gatewayServes([...self::PLAIN, ...self::DOT_LOOPBACK]);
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

	/** issue #4671: the warning a start the gateway is still making gets in place of a not-serving problem */
	private function stillStartingText(): string
	{
		return 'pfB-DNS is still starting: the DNS proxy has not finished its start, which loading a large DNSBL can take. ' .
		    'It serves once the start completes; a start that fails is reported here.';
	}

	private function fileOther(string $id, string $text): void
	{
		file_notice($id, $text, 'pfBlockerNG', self::URL, 2);
	}

	// -----------------------------------------------------------------------
	// Row 1 -- the proxy never became ready
	// -----------------------------------------------------------------------

	public function testAStartThatNeverBecameReadyIsFiledWithTheLastGatewayErrorOfTheLog(): void
	{
		// Given a moved box and a log with two gateway errors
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

	public function testANotReadyStartWithNoSnapshotStillNamesTheFailure(): void
	{
		// Given no snapshot (nothing stored: the rollback of this very start may already have consumed it)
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
			'a log cut to less than the size taken before the start (a trim or a rotation)' => [['pfb_dns_gateway: before the cut'], [], 4096, ''],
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
		// Given a moved box, a log of $before, and the size taken after it by the caller that made the start (none: a tick that made no start)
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
	// Rows 2, 3 -- a listener the command names that the gateway does not serve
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

	public function testADohListenerTheGatewayNeverReportedIsNamedWithoutAReason(): void
	{
		$this->box(self::DOH_ON);
		$this->gatewayServes([...self::PLAIN, 'doh 127.0.0.1:443', 'doh [::1]:443']);

		pfb_dns_proxy_startup_check(TRUE);

		$this->assertSame(
			[$this->problemText('DoH is not served on 192.0.2.1:443: the gateway did not report it listening.')],
			$this->startupTexts()
		);
	}

	public function testARefusalOfAnotherKindOnTheSameAddressIsNeverBorrowed(): void
	{
		// Given DoT and DoQ on port 853, DoQ refused on lan, and DoT on lan neither listed nor refused
		$this->box(self::DOT_ON + self::DOQ_ON_853);
		$this->gatewayServes([...self::PLAIN, ...self::DOT_LOOPBACK, 'doq 127.0.0.1:853', 'doq [::1]:853'], ['doq 192.0.2.1:853' => 'bind: address already in use']);

		pfb_dns_proxy_startup_check(TRUE);

		// Then DoT on lan is not said to be refused for DoQ's reason, and DoQ keeps its own
		$this->assertSame(
			[$this->problemText(
				'DoT is not served on 192.0.2.1:853: the gateway did not report it listening.',
				'DoQ is not served on 192.0.2.1:853: bind: address already in use.'
			)],
			$this->startupTexts()
		);
	}

	public function testEveryTransportIsNamedByItsLabelAndEveryMissingListenerAlone(): void
	{
		// Given plain DNS, DoT, DoH and DoQ on lan + loopback, and a gateway that lists only loopback, refusing plain DNS on lan
		$this->box(self::DOT_ON + self::DOH_ON + self::DOQ_ON);
		$this->gatewayServes(
			[
				'udp+tcp 127.0.0.1:53', 'udp+tcp [::1]:53', 'dot 127.0.0.1:853', 'dot [::1]:853',
				'doh 127.0.0.1:443', 'doh [::1]:443', 'doq 127.0.0.1:8853', 'doq [::1]:8853',
			],
			['udp+tcp 192.0.2.1:53' => 'listen tcp 192.0.2.1:53: bind: address already in use']
		);

		pfb_dns_proxy_startup_check(TRUE);

		// Then one sentence for each address that is missing, in the order plain, DoT, DoH, DoQ; the ones served are not named
		$this->assertSame(
			[$this->problemText(
				'Plain DNS is not served on 192.0.2.1:53: listen tcp 192.0.2.1:53: bind: address already in use.',
				'DoT is not served on 192.0.2.1:853: the gateway did not report it listening.',
				'DoH is not served on 192.0.2.1:443: the gateway did not report it listening.',
				'DoQ is not served on 192.0.2.1:8853: the gateway did not report it listening.'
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

		// When the check asks the gateway, which lists every listener of the command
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
	// Rows 6, 7 -- what building the command line warned about
	// -----------------------------------------------------------------------

	public function testASelectedInterfaceWithNoAddressIsNamedBesideAHealthyStart(): void
	{
		// Given every listener of the command serves, and one selected interface has no address
		$this->box(['pfb_dns_interface' => 'lan,opt1'] + self::DOT_ON, ['lan' => '192.0.2.1', 'opt1' => NULL]);
		$this->gatewayServesEverything();

		pfb_dns_proxy_startup_check(TRUE);

		$this->assertSame([$this->problemText('plain DNS interface opt1 has no usable address; it adds no listener.')], $this->startupTexts());
	}

	public function testASelectedInterfaceThatIsDownRaisesNoNoticeAndClosesTheStandingOne(): void
	{
		// Given a standing startup notice, every listener of the command served, and a selected interface whose link is down (issue #3627)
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
		// Given DoT on with a stored port that is no port: the command has no DoT at all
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
		$this->gatewayLacksDotOnLan();

		pfb_dns_proxy_startup_check(TRUE);

		$this->assertSame(
			[$this->problemText(
				'DoT is not served on 192.0.2.1:853: the gateway did not report it listening.',
				'plain DNS interface opt1 has no usable address; it adds no listener.'
			)],
			$this->startupTexts()
		);
	}

	// -----------------------------------------------------------------------
	// Row 8 -- an IPv6 address is matched in the form the gateway prints
	// -----------------------------------------------------------------------

	/** @return array<string,array{string}> how the rc script may spell the address pfSense reported */
	public static function ipv6Spellings(): array
	{
		return ['compressed' => ['2001:db8::1'], 'zero padded' => ['2001:0db8::0001'], 'upper case, expanded' => ['2001:DB8:0:0:0:0:0:1']];
	}

	#[DataProvider('ipv6Spellings')]
	public function testAnIpv6ListenerIsMatchedAgainstTheBracketedCompressedFormTheGatewayPrints(string $spelling): void
	{
		$this->box(self::DOT_ON, ['lan' => '192.0.2.1'], ['lan' => $spelling]);
		$this->assertStringContainsString("--dot-listen '{$spelling}'", (string) file_get_contents(PFB_DNS_PROXY_RCFILE), 'before: the command names it as given');
		$this->gatewayServes([
			'udp+tcp 192.0.2.1:53', 'udp+tcp [2001:db8::1]:53', 'udp+tcp 127.0.0.1:53', 'udp+tcp [::1]:53',
			'dot 192.0.2.1:853', 'dot [2001:db8::1]:853', 'dot 127.0.0.1:853', 'dot [::1]:853',
		]);

		pfb_dns_proxy_startup_check(TRUE);

		$this->assertSame([], $this->startupTexts(), 'no problem: the same listener, spelled the other way');
	}

	public function testTheReasonOfAnIpv6ListenerIsFoundByItsBracketedCompressedForm(): void
	{
		// Given the rc script spells the address in full, and the gateway lists and refuses it in the form it prints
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

	/** @return array<string,array{bool,?string}> whether a gateway listens, and what it answers a list request with (NULL: it hangs up) */
	public static function unknownListenerLists(): array
	{
		return [
			'no gateway socket' => [FALSE, NULL],
			'an older gateway answers a bad message length' => [TRUE, "error: a message of 4294967292 bytes is not between 1 and 65536\n"],
			'a gateway that hangs up' => [TRUE, NULL],
			'a malformed reply' => [TRUE, "listening dot garbage\nok\n"],
		];
	}

	#[DataProvider('unknownListenerLists')]
	public function testAListThatIsNotKnownFilesNothingAndClosesNothing(bool $gateway, ?string $reply): void
	{
		// Given no warning, a startup notice from an earlier start, and a gateway that gives no list
		$this->box(self::DOT_ON);
		$this->fileOther(self::ID, 'pfB-DNS started with problems: DoT is not served on 192.0.2.1:853: old.');
		$before = $this->standing();
		if ($gateway) {
			$this->gatewayAnswers($reply);
		}

		pfb_dns_proxy_startup_check(TRUE);

		// Then nothing was judged: the old notice stays (not closed) and none is added
		$this->assertSame($before, $this->standing());
		$this->assertCount(1, $this->startupTexts(), 'the old notice still stands, alone');
	}

	#[DataProvider('unknownListenerLists')]
	public function testAListThatIsNotKnownStillReportsAWarning(bool $gateway, ?string $reply): void
	{
		$this->box(['pfb_dns_interface' => 'lan,opt1'], ['lan' => '192.0.2.1', 'opt1' => NULL]);
		if ($gateway) {
			$this->gatewayAnswers($reply);
		}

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

	public function testAMissingRcScriptNamesNoMissingListener(): void
	{
		// Given a moved box whose rc script is gone, and a start that reports only loopback
		$this->box(self::DOT_ON);
		unlink(PFB_DNS_PROXY_RCFILE);
		$this->gatewayServes(['udp+tcp 127.0.0.1:53']);

		pfb_dns_proxy_startup_check(TRUE);

		$this->assertSame([], $this->startupTexts(), 'nothing is expected, so nothing is missing');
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
		$this->gatewayLacksDotOnLan();

		pfb_dns_proxy_startup_check(TRUE);
		pfb_dns_proxy_startup_check(TRUE);

		$this->assertCount(1, $this->startupTexts());
	}

	public function testAChangedProblemFilesAgainAndTheHealthyStartClosesEveryRowOfTheId(): void
	{
		// Given two starts that failed differently: pfb_dns_proxy_notify() files a row for each text
		$this->box(self::DOT_ON);
		$this->fileOther('pfBlockerNG DNS Proxy', 'rollback text');
		$this->gatewayLacksDotOnLan();
		pfb_dns_proxy_startup_check(TRUE);
		$this->gatewayServes([...self::PLAIN, 'dot [::1]:853']);
		pfb_dns_proxy_startup_check(TRUE);
		$this->assertCount(2, $this->startupTexts(), 'before: two rows of the startup id stand');

		// When a start is healthy
		$this->gatewayServesEverything();
		pfb_dns_proxy_startup_check(TRUE);

		// Then no row of the id is left (close_notice() removes one row per call), and the rollback row is untouched
		$this->assertSame([['pfBlockerNG DNS Proxy', 'rollback text']], $this->standing());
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
	public function testWithNoSnapshotAndNoFailureNothingIsFiledOrClosed(bool $ready): void
	{
		// Given no snapshot, a standing notice and a healthy log: only the early return keeps the notice (a check that went on would close it)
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

		$this->assertSame([], $clock->sleeps, 'no snapshot: the bounded wait is not even started');
		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
	}

	public function testANotReadyStartIsReportedAtOnceWithoutAnyWaitInTheCheck(): void
	{
		// Given a moved box whose proxy never became ready (the caller waited for it, and gave up)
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
		$this->proxyServes();
		$this->gatewayLacksDotOnLan();
		[$clock, $check] = $this->clockedCheck();

		$check(TRUE);

		$this->assertSame([], $clock->sleeps, 'already ready: no tick');
		$this->assertSame(
			[$this->problemText('DoT is not served on 192.0.2.1:853: the gateway did not report it listening.')],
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
		$this->gatewayLacksDotOnLan();
		[$clock, $confirm] = $this->clockedConfirm();

		// When the activation confirms it
		$ready = $confirm();

		// Then it is ready, and the check ran: the missing listener is a notice
		$this->assertTrue($ready);
		$this->assertSame([], $clock->sleeps, 'already ready: the confirmation waited for nothing');
		$this->assertSame(
			[$this->problemText('DoT is not served on 192.0.2.1:853: the gateway did not report it listening.')],
			$this->startupTexts()
		);
	}

	public function testAProxyThatNeverBecameReadyWhileConfigXmlIsLockedIsNotDiagnosedAsAStartupFailure(): void
	{
		// Given a moved box whose proxy never becomes ready, and a rollback that cannot turn pfB-DNS off (the config lock stays
		// taken): ownership is not validated, so nothing about this start is diagnosed from this process's copy
		$this->box();
		$GLOBALS['pfb_test_try_lock_fail'] = TRUE;
		$this->log('pfb_dns_gateway: cannot start: boom');
		[$clock, $confirm] = $this->clockedConfirm();

		// When the activation confirms it
		$ready = $confirm();

		// Then the wait ran out, and the only notice is the rollback's recovery failure: no startup diagnosis is filed
		$this->assertFalse($ready);
		$this->assertSame(array_fill(0, 10, 100000), $clock->sleeps);
		$this->assertSame(['pfBlockerNG DNS Proxy'], array_column($GLOBALS['pfb_test_file_notices'], 'id'), 'the recovery failure only');
		$this->assertStringNotContainsString('boom', implode("\n", array_column($GLOBALS['pfb_test_file_notices'], 'notice')));
	}

	// -----------------------------------------------------------------------
	// issue #4671 -- a start the gateway is still making is slow, not failed
	// -----------------------------------------------------------------------

	public function testAStartStillLoadingAfterTheWaitIsAWarningAndIsNotRolledBack(): void
	{
		// Given a moved box whose gateway lives, has logged no error since its start, and is still loading its DNSBL
		$this->box();
		$GLOBALS['pfb_test_try_lock_fail'] = TRUE;
		$this->proxyLivesButNeverServes();
		$this->log('starting pid 4242', 'acl: loaded 23 entries from 5 files starting at /var/unbound/unbound.conf');
		$saved = (string) config_get_path(self::SAVED);
		[$clock, $confirm] = $this->clockedConfirm();

		// When the activation that made the start confirms it and the wait runs out
		$ready = $confirm(pfb_dns_proxy_log_size());

		// Then it is not ready, nothing is rolled back, and the one notice says it is still starting
		$this->assertFalse($ready);
		$this->assertSame(array_fill(0, 10, 100000), $clock->sleeps, 'the wait still runs out first');
		$this->assertSame([[self::ID, $this->stillStartingText()]], $this->standing(), 'no rollback notice: the start goes on');
		$this->assertSame($saved, (string) config_get_path(self::SAVED), 'the snapshot is kept');
		$this->assertTrue(pfb_dns_proxy_running(), 'the loading gateway is not stopped');
	}

	public function testAStillStartingStartWithASettingWarningNamesBothAsProblems(): void
	{
		$this->box(['pfb_dns_interface' => 'lan,opt1'], ['lan' => '192.0.2.1', 'opt1' => NULL]);
		$this->proxyLivesButNeverServes();
		$this->log('starting pid 4242');

		pfb_dns_proxy_startup_check(FALSE, NULL, TRUE);

		$this->assertSame(
			[$this->problemText('the DNS proxy is still starting.', 'plain DNS interface opt1 has no usable address; it adds no listener.')],
			$this->startupTexts()
		);
	}

	public function testTheStillStartingWarningIsClosedOnceTheProxyServesEveryListener(): void
	{
		$this->box(self::DOT_ON);
		$this->proxyLivesButNeverServes();
		$this->log('starting pid 4242');
		pfb_dns_proxy_startup_check(FALSE, NULL, TRUE);
		$this->assertSame([$this->stillStartingText()], $this->startupTexts());

		$this->proxyServes();
		$this->gatewayServesEverything();
		pfb_dns_proxy_startup_check(TRUE);

		$this->assertSame([], $this->startupTexts());
	}

	public function testAReadyProxyClosesTheStillStartingWarningEvenWhenItsListenerListIsUnknown(): void
	{
		$this->box();
		$this->proxyLivesButNeverServes();
		$this->log('starting pid 4242');
		pfb_dns_proxy_startup_check(FALSE, NULL, TRUE);

		// The gateway serves, but gives no list: nothing is judged, yet its start is over
		$this->proxyServes();
		pfb_dns_proxy_startup_check(TRUE);

		$this->assertSame([], $this->startupTexts());
	}

	public function testAReadyCheckThatFindsAProblemReplacesTheStillStartingWarning(): void
	{
		$this->box(self::DOT_ON);
		$this->proxyLivesButNeverServes();
		$this->log('starting pid 4242');
		pfb_dns_proxy_startup_check(FALSE, NULL, TRUE);

		$this->proxyServes();
		$this->gatewayLacksDotOnLan();
		pfb_dns_proxy_startup_check(TRUE);

		$this->assertSame([$this->problemText('DoT is not served on 192.0.2.1:853: the gateway did not report it listening.')], $this->startupTexts());
	}

	public function testAFailureThatFollowsTheStillStartingWarningReplacesIt(): void
	{
		$this->box();
		$this->proxyLivesButNeverServes();
		$this->log('starting pid 4242');
		pfb_dns_proxy_startup_check(FALSE, NULL, TRUE);

		$this->log('starting pid 4242', 'pfb_dns_gateway: decider not ready within 5m0s');
		pfb_dns_proxy_startup_check(FALSE);

		$this->assertSame(
			[$this->problemText('pfB-DNS is not serving: the DNS proxy did not become ready within ' . PFB_DNS_PROXY_START_WAIT . ' s (last gateway error: pfb_dns_gateway: decider not ready within 5m0s).')],
			$this->startupTexts()
		);
	}

	public function testASlowStartAfterAFailedOneReplacesTheFailure(): void
	{
		// Given the notice of an earlier start that failed (its gateway dead)
		$this->box();
		$this->log('pfb_dns_gateway: bind failed');
		pfb_dns_proxy_startup_check(FALSE);
		$this->assertCount(1, $this->startupTexts());

		// When a new start, after the size taken before it, is still loading
		$since = pfb_dns_proxy_log_size();
		file_put_contents($GLOBALS['pfb']['dns_proxy_log'], "starting pid 4242\n", FILE_APPEND);
		$this->proxyLivesButNeverServes();
		pfb_dns_proxy_startup_check(FALSE, $since, TRUE);

		// Then only the warning stands: the earlier start's row is over
		$this->assertSame([$this->stillStartingText()], $this->startupTexts());
	}

	public function testAStillStartingStartBesideADownInterfaceIsTheWarningAlone(): void
	{
		// Given a selected interface that is down (its warning is no problem: its link coming back restores it) and a start still loading
		$this->box(['pfb_dns_interface' => 'lan,opt1'], ['lan' => '192.0.2.1', 'opt1' => '198.51.100.1'], [], ['opt1']);
		$this->proxyLivesButNeverServes();
		$this->log('starting pid 4242');

		pfb_dns_proxy_startup_check(FALSE, NULL, TRUE);

		// Then the one row is the still-starting warning, word for word
		$this->assertSame([$this->stillStartingText()], $this->startupTexts());
	}

	public function testAStillStartingRowThatAlsoNamesASettingIsReplacedOnceTheProxyIsReady(): void
	{
		// Given a start still loading beside a selected interface with no address: one row names both
		$this->box(['pfb_dns_interface' => 'lan,opt1'], ['lan' => '192.0.2.1', 'opt1' => NULL]);
		$this->proxyLivesButNeverServes();
		$this->log('starting pid 4242');
		pfb_dns_proxy_startup_check(FALSE, NULL, TRUE);
		$setting = 'plain DNS interface opt1 has no usable address; it adds no listener.';
		$this->assertSame([$this->problemText('the DNS proxy is still starting.', $setting)], $this->startupTexts());

		// When the proxy then serves every listener, the setting still unfixed
		$this->proxyServes();
		$this->gatewayServes(self::PLAIN);
		pfb_dns_proxy_startup_check(TRUE);

		// Then only the setting stands: nothing still says the proxy is starting
		$this->assertSame([$this->problemText($setting)], $this->startupTexts());
	}

	public function testAStillStartingRowThatAlsoNamesASettingReplacesAnEarlierStartsFailure(): void
	{
		// Given the notice of an earlier start that failed (its gateway dead), beside a selected interface with no address
		$this->box(['pfb_dns_interface' => 'lan,opt1'], ['lan' => '192.0.2.1', 'opt1' => NULL]);
		$this->log('pfb_dns_gateway: bind failed');
		pfb_dns_proxy_startup_check(FALSE);
		$this->assertCount(1, $this->startupTexts());

		// When a new start, after the size taken before it, is still loading
		$since = pfb_dns_proxy_log_size();
		file_put_contents($GLOBALS['pfb']['dns_proxy_log'], "starting pid 4242\n", FILE_APPEND);
		$this->proxyLivesButNeverServes();
		pfb_dns_proxy_startup_check(FALSE, $since, TRUE);

		// Then only the row of this start stands: the earlier start's failure is over
		$this->assertSame(
			[$this->problemText('the DNS proxy is still starting.', 'plain DNS interface opt1 has no usable address; it adds no listener.')],
			$this->startupTexts()
		);
	}

	/** The supervisor replaces the child after $after liveness probes of its pidfile: the pidfile then names 4243, live and not ready either */
	private function childReplacedAfter(int $after): void
	{
		$calls = 0;
		$pidfile = $this->proxyPidfile();
		$GLOBALS['pfb_test_valid_pids'][$pidfile] = static function () use (&$calls, $after, $pidfile): bool {
			if (++$calls === $after) {
				file_put_contents($pidfile, "4243\n");
			}
			return TRUE;
		};
	}

	public function testAChildTheSupervisorReplacedDuringTheWaitIsAFailedStart(): void
	{
		// Given a start whose gateway exits during the wait and is started again by daemon(8): a new child, which logs no error
		$this->box();
		$GLOBALS['pfb_test_try_lock_fail'] = TRUE;
		$this->proxyLivesButNeverServes();
		$this->childReplacedAfter(5);
		$this->log('starting pid 4242');
		[$clock, $confirm] = $this->clockedConfirm();

		// When the activation that made the start confirms it
		$ready = $confirm(pfb_dns_proxy_log_size());

		// Then the start failed: the rollback runs (it cannot take the config lock here, so its notice is all it files)
		$this->assertFalse($ready);
		$this->assertSame(array_fill(0, 10, 100000), $clock->sleeps);
		$this->assertSame(['pfBlockerNG DNS Proxy'], array_column($GLOBALS['pfb_test_file_notices'], 'id'));
	}

	public function testAGatewayErrorLineInTheLogDoesNotFailAStartWhoseChildIsUnchanged(): void
	{
		// Given a start whose one child lives through the whole wait, not ready, and a log that holds a gateway error line
		$this->box();
		$GLOBALS['pfb_test_try_lock_fail'] = TRUE;
		$this->proxyLivesButNeverServes();
		$since = pfb_dns_proxy_log_size();
		$this->log('starting pid 4242', 'pfb_dns_gateway: decider exited');
		[$clock, $confirm] = $this->clockedConfirm();

		// When the activation confirms it
		$ready = $confirm($since);

		// Then a log line decides nothing: the start is still being made
		$this->assertFalse($ready);
		$this->assertSame(array_fill(0, 10, 100000), $clock->sleeps);
		$this->assertSame([[self::ID, $this->stillStartingText()]], $this->standing());
	}

	public function testATickJudgesAStartStillLoadingByItsChildNotByTheLog(): void
	{
		// Given a start the activation confirmed as still starting
		$this->box();
		$GLOBALS['pfb_test_try_lock_fail'] = TRUE;
		$this->proxyLivesButNeverServes();
		$this->log('starting pid 4242');
		[$clock, $confirm] = $this->clockedConfirm();
		$this->assertFalse($confirm(pfb_dns_proxy_log_size()));
		$this->assertSame([[self::ID, $this->stillStartingText()]], $this->standing());

		// When the log then gains a gateway error line, and the cron tick (no start of its own) confirms the same child
		file_put_contents($GLOBALS['pfb']['dns_proxy_log'], "pfb_dns_gateway: an error line\n", FILE_APPEND);
		$ready = $confirm();

		// Then it is still starting, and nothing is rolled back
		$this->assertFalse($ready);
		$this->assertSame([[self::ID, $this->stillStartingText()]], $this->standing());
	}

	public function testATickWhoseLiveChildIsNotTheStartsChildRollsBack(): void
	{
		// Given a start the activation confirmed as still starting with child 4242
		$this->box();
		$GLOBALS['pfb_test_try_lock_fail'] = TRUE;
		$this->proxyLivesButNeverServes();
		$this->log('starting pid 4242');
		[$clock, $confirm] = $this->clockedConfirm();
		$this->assertFalse($confirm(pfb_dns_proxy_log_size()));

		// When daemon(8) has since replaced that child (the gateway exited: a failure, or its 300 s ready bound), with no log line
		file_put_contents($this->proxyPidfile(), "4243\n");
		$ready = $confirm();

		// Then the tick rolls the failed start back
		$this->assertFalse($ready);
		$this->assertContains('pfBlockerNG DNS Proxy', array_column($GLOBALS['pfb_test_file_notices'], 'id'));
	}

	public function testATickWithNoStartOnRecordRollsBackAProxyThatIsNotReady(): void
	{
		// Given a live gateway that is not ready, which no confirmed start recorded (a start made outside the activation)
		$this->box();
		$GLOBALS['pfb_test_try_lock_fail'] = TRUE;
		$this->proxyLivesButNeverServes();
		$this->log('starting pid 4242');
		[$clock, $confirm] = $this->clockedConfirm();

		// When the cron tick confirms it
		$ready = $confirm();

		// Then nothing says it is still being made: it is rolled back as before
		$this->assertFalse($ready);
		$this->assertSame(['pfBlockerNG DNS Proxy'], array_column($GLOBALS['pfb_test_file_notices'], 'id'));
	}

	public function testAStalePidfileOfADeadChildIsNotTakenAsTheStartsChild(): void
	{
		// Given a start whose wait begins while the pidfile still names a dead earlier child (the boot hook runs the start and its
		// check side by side, and the start removes the stale pidfile only after its lock), and whose new child then loads, live
		$this->box();
		$GLOBALS['pfb_test_try_lock_fail'] = TRUE;
		$this->proxyLivesButNeverServes('4100');
		$calls = 0;
		$pidfile = $this->proxyPidfile();
		$probe = static function () use (&$calls, $pidfile): bool {
			if (++$calls === 1) {
				return FALSE;
			}
			file_put_contents($pidfile, "4242\n");
			return TRUE;
		};
		$GLOBALS['pfb_test_valid_pids'][$pidfile] = $probe;
		$GLOBALS['pfb_test_valid_pids'][PFB_DNS_PROXY_PIDFILE] = $probe;
		[$clock, $confirm] = $this->clockedConfirm();

		// When the activation that made the start confirms it
		$ready = $confirm(pfb_dns_proxy_log_size());

		// Then the dead PID is not the start's child: the live one still loading is, so it is still starting
		$this->assertFalse($ready);
		$this->assertSame([[self::ID, $this->stillStartingText()]], $this->standing());
	}

	public function testTheStartsChildIsRecordedOnceItsWaitSeesItNotWhenTheWaitEnds(): void
	{
		// Given a start whose live child loads through the whole wait, and a look at the record while that wait still runs (where a
		// cron tick confirming meanwhile would judge the start)
		$this->box();
		$GLOBALS['pfb_test_try_lock_fail'] = TRUE;
		$this->proxyLivesButNeverServes();
		$record = (string) $GLOBALS['pfb']['dns_proxy_start_child'];
		$seen = [];
		$calls = 0;
		$probe = static function () use (&$calls, &$seen, $record): bool {
			if (++$calls === 4) {
				$seen[] = trim((string) @file_get_contents($record));
			}
			return TRUE;
		};
		$GLOBALS['pfb_test_valid_pids'][$this->proxyPidfile()] = $probe;
		$GLOBALS['pfb_test_valid_pids'][PFB_DNS_PROXY_PIDFILE] = $probe;
		[$clock, $confirm] = $this->clockedConfirm();

		// When the activation that made the start confirms it
		$this->assertFalse($confirm(pfb_dns_proxy_log_size()));

		// Then the record already named its child during the wait
		$this->assertSame(['4242'], $seen);
		$this->assertSame([[self::ID, $this->stillStartingText()]], $this->standing());
	}

	// -----------------------------------------------------------------------
	// issue #4671 -- the follow-up judges a still-starting start within the gateway's own ready bound
	// -----------------------------------------------------------------------

	/** The follow-up, its 1 s polls on the virtual clock, with a bound of 3 s */
	private function clockedFollow(): array
	{
		$clock = new PfbFlockClockFixture();
		$namespace = $clock->loadChain(['pfb_dns_proxy_follow_start'], ['PFB_DNS_PROXY_LOAD_WAIT' => 3]);
		return [$clock, $namespace . '\\pfb_dns_proxy_follow_start'];
	}

	/** A start a confirmation found still starting: its live child 4242, not ready, on record */
	private function startOnRecord(): void
	{
		$this->box();
		$GLOBALS['pfb_test_try_lock_fail'] = TRUE;
		$this->proxyLivesButNeverServes();
		file_put_contents((string) $GLOBALS['pfb']['dns_proxy_start_child'], "4242\n");
	}

	public function testAStillStartingStartLaunchesOneBoundedFollowUpInTheBackground(): void
	{
		// Given a start that is still loading when its wait runs out
		$this->box();
		$GLOBALS['pfb_test_try_lock_fail'] = TRUE;
		$this->proxyLivesButNeverServes();
		$GLOBALS['pfb_test_mwexec_bg'] = [];
		$this->log("pfb_dns_gateway: an earlier start's error");
		$since = pfb_dns_proxy_log_size();
		[$clock, $confirm] = $this->clockedConfirm();

		// When the activation that made the start confirms it
		$this->assertFalse($confirm($since));

		// Then one follow-up runs detached, capped by timeout(1) in --foreground mode (a rollback restarts Unbound, which must outlive
		// it), told the log's size from before the start, so that its rollback quotes only this start's own error, and the child it
		// began with, so that it never takes a newer start's child for its own
		$this->assertCount(1, $GLOBALS['pfb_test_mwexec_bg']);
		$this->assertMatchesRegularExpression(
			'#^/usr/bin/timeout --foreground -s TERM -k 5 [1-9][0-9]* /usr/local/bin/php -f /usr/local/pkg/pfblockerng/pfblockerng\.inc dns_follow ' . $since . ' 4242$#',
			$GLOBALS['pfb_test_mwexec_bg'][0]
		);
	}

	public function testATickThatFindsTheStartStillLoadingLaunchesNoSecondFollowUp(): void
	{
		// Given a start on record, still loading
		$this->startOnRecord();
		$GLOBALS['pfb_test_mwexec_bg'] = [];
		[$clock, $confirm] = $this->clockedConfirm();

		// When the cron tick, which made no start, confirms it
		$this->assertFalse($confirm());

		// Then the follow-up of the start is the one that watches it
		$this->assertSame([], $GLOBALS['pfb_test_mwexec_bg']);
	}

	public function testTheFollowUpRollsBackAsSoonAsTheStartsChildIsReplaced(): void
	{
		// Given a start on record whose gateway exits after two polls (its own ready bound, or a failure) and is started again
		$this->startOnRecord();
		$calls = 0;
		$pidfile = $this->proxyPidfile();
		$probe = static function () use (&$calls, $pidfile): bool {
			if (++$calls >= 3) {
				file_put_contents($pidfile, "4243\n");
			}
			return TRUE;
		};
		$GLOBALS['pfb_test_valid_pids'][$pidfile] = $probe;
		$GLOBALS['pfb_test_valid_pids'][PFB_DNS_PROXY_PIDFILE] = $probe;
		[$clock, $follow] = $this->clockedFollow();

		// When the follow-up watches it
		$follow(NULL, 4242);

		// Then it rolls back at the replacement, before its bound
		$this->assertLessThan(3, count($clock->sleeps), 'the rollback does not wait for the bound');
		$this->assertSame(['pfBlockerNG DNS Proxy'], array_column($GLOBALS['pfb_test_file_notices'], 'id'));
	}

	public function testTheFollowUpRollsBackAtOnceWhenTheStartsChildIsDead(): void
	{
		// Given a start on record whose child is gone, its pidfile still naming it (daemon(8) has not started the next one yet)
		$this->startOnRecord();
		$GLOBALS['pfb_test_valid_pids'][$this->proxyPidfile()] = FALSE;
		$GLOBALS['pfb_test_valid_pids'][PFB_DNS_PROXY_PIDFILE] = FALSE;
		[$clock, $follow] = $this->clockedFollow();

		// When the follow-up watches it
		$follow(NULL, 4242);

		// Then it rolls back without waiting
		$this->assertSame([], $clock->sleeps);
		$this->assertSame(['pfBlockerNG DNS Proxy'], array_column($GLOBALS['pfb_test_file_notices'], 'id'));
	}

	public function testTheFollowUpClosesTheWarningOnceTheStartServes(): void
	{
		// Given a start on record, warned as still starting, whose gateway serves after two polls
		$this->startOnRecord();
		pfb_dns_proxy_startup_check(FALSE, NULL, TRUE);
		$this->assertSame([[self::ID, $this->stillStartingText()]], $this->standing());
		$calls = 0;
		$probe = function () use (&$calls): bool {
			if (++$calls === 3) {
				$this->proxyServes();
				$this->seedRunningGateway();
				$this->gatewayServesEverything();
			}
			return TRUE;
		};
		$GLOBALS['pfb_test_valid_pids'][$this->proxyPidfile()] = $probe;
		$GLOBALS['pfb_test_valid_pids'][PFB_DNS_PROXY_PIDFILE] = $probe;
		[$clock, $follow] = $this->clockedFollow();

		// When the follow-up watches it
		$follow(NULL, 4242);

		// Then nothing is rolled back and the warning is closed
		$this->assertSame([], $this->standing());
		$this->assertNotContains('pfBlockerNG DNS Proxy', array_column($GLOBALS['pfb_test_file_notices'], 'id'));
	}

	public function testTheFollowUpRollsBackAStartStillNotReadyAtItsBound(): void
	{
		// Given a start on record whose child lives through the whole bound and never serves
		$this->startOnRecord();
		[$clock, $follow] = $this->clockedFollow();

		// When the follow-up watches it
		$follow(NULL, 4242);

		// Then it waits out its bound, then rolls back
		$this->assertSame(array_fill(0, 3, 1000000), $clock->sleeps);
		$this->assertSame(['pfBlockerNG DNS Proxy'], array_column($GLOBALS['pfb_test_file_notices'], 'id'));
	}

	public function testAFollowUpWhoseStartANewerStartSupersededEndsWithoutARollback(): void
	{
		// Given a start on record whose follow-up is watching it, when an apply restarts the proxy: the rc stop removes the record, the
		// child goes, and the new start records its own child
		$this->startOnRecord();
		$calls = 0;
		$pidfile = $this->proxyPidfile();
		$record = (string) $GLOBALS['pfb']['dns_proxy_start_child'];
		$probe = static function () use (&$calls, $pidfile, $record): bool {
			if (++$calls === 3) {
				@unlink($record);
				return FALSE;
			}
			if ($calls > 3) {
				file_put_contents($pidfile, "4300\n");
				file_put_contents($record, "4300\n");
			}
			return $calls < 3;
		};
		$GLOBALS['pfb_test_valid_pids'][$pidfile] = $probe;
		$GLOBALS['pfb_test_valid_pids'][PFB_DNS_PROXY_PIDFILE] = $probe;
		[$clock, $follow] = $this->clockedFollow();

		// When the old follow-up sees its child gone
		$follow(NULL, 4242);

		// Then it ends: the newer start is not rolled back (its own confirmation judges it)
		$this->assertNotContains('pfBlockerNG DNS Proxy', array_column($GLOBALS['pfb_test_file_notices'], 'id'));
	}

	public function testAFollowUpLaunchedAfterAStopRemovedItsStartsRecordEndsWithoutARollback(): void
	{
		// Given a follow-up that starts only after an apply's rc stop removed its start's record, while the newer start is still
		// loading and not yet on record
		$this->startOnRecord();
		@unlink((string) $GLOBALS['pfb']['dns_proxy_start_child']);
		[$clock, $follow] = $this->clockedFollow();

		// When it runs
		$follow(NULL, 4242);

		// Then it has no start to follow and ends: the newer start is not rolled back (its own confirmation judges it)
		$this->assertNotContains('pfBlockerNG DNS Proxy', array_column($GLOBALS['pfb_test_file_notices'], 'id'));
	}

	public function testAFollowUpLaunchedAfterANewerStartRecordedItsChildEndsWithoutARollback(): void
	{
		// Given a follow-up for the start of child 4242 that runs only after an apply restarted the proxy and the newer start recorded
		// its own child 4300, still loading
		$this->startOnRecord();
		$this->proxyLivesButNeverServes('4300');
		file_put_contents((string) $GLOBALS['pfb']['dns_proxy_start_child'], "4300\n");
		[$clock, $follow] = $this->clockedFollow();

		// When it runs
		$follow(NULL, 4242);

		// Then the newer start is not its own: it ends at once, and nothing is rolled back (that start's own confirmation judges it)
		$this->assertSame([], $clock->sleeps);
		$this->assertNotContains('pfBlockerNG DNS Proxy', array_column($GLOBALS['pfb_test_file_notices'], 'id'));
	}

	public function testAFollowUpKeepsWatchingAReadyGatewayWhileUnboundRestartsAndClosesTheWarningOnceItServes(): void
	{
		// Given a start on record, warned as still starting, whose gateway publishes READY while Unbound is restarting (no upstream
		// sockets yet), and serves once Unbound is back two polls later
		$this->startOnRecord();
		pfb_dns_proxy_startup_check(FALSE, NULL, TRUE);
		$this->proxyServes();
		$calls = 0;
		$probe = function () use (&$calls): bool {
			if (++$calls === 6) {
				$this->seedRunningGateway();
				$this->gatewayServesEverything();
			}
			return TRUE;
		};
		$GLOBALS['pfb_test_valid_pids'][$this->proxyPidfile()] = $probe;
		$GLOBALS['pfb_test_valid_pids'][PFB_DNS_PROXY_PIDFILE] = $probe;
		[$clock, $follow] = $this->clockedFollow();

		// When the follow-up watches it
		$follow(NULL, 4242);

		// Then a gateway that is READY but not serving yet is not rolled back before the bound, and the warning is closed
		$this->assertNotContains('pfBlockerNG DNS Proxy', array_column($GLOBALS['pfb_test_file_notices'], 'id'));
		$this->assertSame([], $this->standing());
	}

	public function testTheRcStopRemovesTheStartRecordBeforeItSignalsTheProxy(): void
	{
		// Given the generated rc script
		$this->box();
		$rc = (string) file_get_contents(PFB_DNS_PROXY_RCFILE);

		// Then its stop removes the start record before its first signal: any intentional stop or restart, from PHP or Status >
		// Services, ends the start a follow-up watches before the follow-up can see its child gone
		$this->assertSame(1, preg_match(
			'#/bin/rm -f \'?' . preg_quote((string) $GLOBALS['pfb']['dns_proxy_start_child'], '#') . '\'?\n#',
			$rc, $removed, PREG_OFFSET_CAPTURE
		));
		$signal = strpos($rc, '/bin/kill -TERM');
		$this->assertNotFalse($signal);
		$this->assertLessThan($signal, $removed[0][1]);

		// And the pidfiles are still removed once the proxy is gone
		$this->assertMatchesRegularExpression(
			'#/bin/rm -f ' . preg_quote(PFB_DNS_PROXY_DAEMON_PIDFILE, '#') . ' ' . preg_quote(PFB_DNS_PROXY_PIDFILE, '#') . '\n#',
			$rc
		);
	}

}
