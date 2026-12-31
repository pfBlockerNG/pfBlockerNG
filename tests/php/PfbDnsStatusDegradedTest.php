<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyCertificateFixtures.php';
require_once __DIR__ . '/DnsProxyReadySeedTrait.php';
require_once __DIR__ . '/support/LiveListenerStandIn.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #3848 -- pfB-DNS never fails to start, so the status says exactly what is lost. The Service line is `Running` only while the
 * gateway's applied status is readable and Unbound runs; with the gateway ready and Unbound not, it says why (the Resolver is disabled,
 * or Unbound is not running, issue #4352); a gateway that is running and
 * not ready says the error Core reports its start failed with (issue #4707), else `Starting`; a gateway that is not running is `Stopped`. Every part the
 * gateway reports `degraded` is a row of the panel under Service and a line of the widget's hover; DNSBL not blocking changes the mode;
 * no usable certificate turns every listening DoT, DoH and DoQ row into not served.
 *
 * The rc script is the real generator's output (pfb_core_service()); the gateway is what the fake Core reports (GetDNSStatus,
 * support/CoreHostsDns.php); Unbound's sockets are the sockstat double.
 */
#[CoversFunction('pfb_dns_status')]
#[CoversFunction('pfb_dns_status_panel')]
#[CoversFunction('pfb_dns_proxy_backend_problem')]
#[CoversFunction('pfb_dns_status_service')]
final class PfbDnsStatusDegradedTest extends TestCase
{
	use DnsProxyReadySeedTrait;
	use LiveListenerStandIn;


	private const ALL_ON = [
		'pfb_dns_dot' => 'on', 'pfb_dns_dot_interface' => 'lan', 'pfb_dns_dot_port' => '853',
		'pfb_dns_doh' => 'on', 'pfb_dns_doh_interface' => 'lan', 'pfb_dns_doh_port' => '443',
		'pfb_dns_doq' => 'on', 'pfb_dns_doq_interface' => 'lan', 'pfb_dns_doq_port' => '8853',
	];

	private const PLAIN = ['udp+tcp 192.0.2.1:53', 'udp+tcp 127.0.0.1:53', 'udp+tcp [::1]:53'];
	private const DOT = ['dot 192.0.2.1:853', 'dot 127.0.0.1:853', 'dot [::1]:853'];
	private const DOH = ['doh 192.0.2.1:443', 'doh 127.0.0.1:443', 'doh [::1]:443'];
	private const DOQ = ['doq 192.0.2.1:8853', 'doq 127.0.0.1:8853', 'doq [::1]:8853'];

	private const MODE_WITH_DNSBL = 'On, with DNSBL: pfB-DNS answers blocked names and forwards everything else';

	private const GLOBALS = [
		'pfb', 'config', 'pfb_test_file_notices', 'pfb_test_valid_pids', 'pfb_test_rcfile_dir', 'pfb_test_rcfile_writes', 'pfb_test_rcfiles',
		'pfb_test_interface_ip', 'pfb_test_interface_info', 'pfb_test_configured_ipv6', 'pfb_test_configured_ip_addresses',
		'pfb_test_interfaces',
	];

	private string $dir;

	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (self::GLOBALS as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
			unset($GLOBALS[$name]);
		}
		$this->dir = sys_get_temp_dir() . '/pfb_dns_status_degraded_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0777, TRUE);
		$GLOBALS['pfb'] = array_merge($this->savedGlobals['pfb'][1] ?? [], [
			'enable' => PfbToggle::On, 'dnsbl' => PfbToggle::On, 'pfb_dns' => PfbToggle::On, 'unbound_state' => PfbToggle::On,
			'dns_proxy_pidfile' => "{$this->dir}/pfb_dns_proxy.pid",
			'logdir' => $this->dir, 'log' => "{$this->dir}/pfb.log", 'errlog' => "{$this->dir}/pfb.err",
			'dns_proxy_cert' => "{$this->dir}/etc/pfb_dns/tls.pem",
			'dns_proxy_cert_legacy' => "{$this->dir}/chroot/pfb_dns_cert.pem",
		]);
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
		$GLOBALS['pfb_test_valid_pids'] = [];
		$GLOBALS['pfb_test_rcfile_dir'] = dirname(PFB_DNS_PROXY_RCFILE);
		@unlink(PFB_DNS_PROXY_RCFILE);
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
		@unlink(PFB_DNS_PROXY_RCFILE);
		rmdir_recursive($this->dir);
	}

	/**
	 * A box where pfB-DNS serves in Unbound mode (issue #4303) with DNSBL on, the Resolver enabled and these settings of its own (plain DNS on lan; the rc script the
	 * generator writes for them). $up: the gateway is ready and Unbound serves it; else the gateway is not running.
	 *
	 * @param array<string,string> $settings
	 */
	private function box(array $settings = [], bool $up = TRUE): void
	{
		config_set_path('unbound/active_interface', 'lan');
		config_set_path('unbound/enable', '');
		PfbConfig::write('dns/pfb_dns_name', 'fw.example.lan');
		$GLOBALS['pfb_test_interface_ip'] = ['lan' => '192.0.2.1'];
		$GLOBALS['pfb_test_configured_ipv6'] = [];
		$GLOBALS['pfb_test_interface_info'] = ['lan' => ['status' => 'up', 'enable' => TRUE]];
		$GLOBALS['pfb_test_interfaces'] = ['lan' => 'LAN'];
		$GLOBALS['config']['cert'] = [DnsProxyCertificateFixtures::certEntry('cert1', DnsProxyCertificateFixtures::shared())];
		foreach ($settings + ['pfb_dns_interface' => 'lan', 'pfb_dns_sslcertref' => 'cert1'] as $key => $value) {
			config_set_path(PFB_SECTIONS[explode('/', pfb_dns_config_key($key), 2)[0]] . '/' . $key, $value);
		}
		pfb_core_service();
		$this->seedProxy('4242', TRUE, $up);
		$this->seedRunningGateway('4242');
	}

	/** Unbound is gone: its pidfile names a dead process, and the Resolver is enabled or not. */
	private function unboundDead(bool $resolverEnabled = TRUE): void
	{
		$GLOBALS['pfb_test_valid_pids'][$this->unboundPidfile()] = FALSE;
		if (!$resolverEnabled) {
			config_del_path('unbound/enable');
		}
	}

	/** The gateway reports these parts degraded. @param list<array{part:string,reason:string}> $degraded */
	private function degrade(array $degraded): void
	{
		$this->gatewayStatus(['degraded' => $degraded]);
	}

	private function panel(?array $status = NULL): DOMXPath
	{
		$document = new DOMDocument();
		$previous = libxml_use_internal_errors(TRUE);
		$loaded = $document->loadXML('<root>' . pfb_dns_status_panel($status ?? pfb_dns_status()) . '</root>');
		$errors = array_map(static fn (LibXMLError $error): string => trim($error->message), libxml_get_errors());
		libxml_clear_errors();
		libxml_use_internal_errors($previous);
		$this->assertTrue($loaded, 'the panel is well-formed markup: ' . implode('; ', $errors));

		return new DOMXPath($document);
	}

	/**
	 * @return array{state:string,rows:list<array<string,mixed>>} a transport on loopback and lan, every row in $state for $reason
	 */
	private static function served(string $port, string $state = 'listening', string $reason = ''): array
	{
		return ['state' => 'rows', 'rows' => [
			['interface' => 'Localhost', 'addresses' => ["127.0.0.1:{$port}", "[::1]:{$port}"], 'state' => $state, 'reason' => $reason],
			['interface' => 'LAN', 'addresses' => ["192.0.2.1:{$port}"], 'state' => $state, 'reason' => $reason],
		]];
	}

	// -----------------------------------------------------------------------
	// Service
	// -----------------------------------------------------------------------

	/** @return array<string,array{string,string}> how the backend is lost, and what the Service line says of it */
	public static function lostBackends(): array
	{
		return [
			'the Resolver is disabled' => ['disabled', 'Resolver backend not answering: the DNS Resolver is disabled'],
			'Unbound is not running' => ['dead', 'Resolver backend not answering: the DNS Resolver is not running, so pfB-DNS forwards to the fallback DNS servers'],
		];
	}

	#[DataProvider('lostBackends')]
	public function testAReadyGatewayWhoseBackendIsLostSaysWhyInsteadOfStartingOrRunning(string $loss, string $service): void
	{
		// Given a ready gateway, and Unbound serving it
		$this->box();
		$this->assertSame('Running', pfb_dns_status()['service'], 'before: the gateway and Unbound serve');

		// When the backend is lost
		match ($loss) {
			'disabled' => $this->unboundDead(FALSE),
			'dead' => $this->unboundDead(),
		};
		$status = pfb_dns_status();

		// Then the gateway is still ready, the Service line names the loss, and the panel and the widget's title say the same
		$this->assertTrue(pfb_dns_proxy_ready(), 'the gateway is ready');
		$this->assertFalse(pfb_dns_proxy_serving_ready(), 'the backend is not');
		$this->assertSame($service, $status['service']);
		$this->assertSame($service, $this->panel($status)->evaluate("string(//tr[@id='pfb-dns-status-service']/td)"));
		$this->assertStringStartsWith("{$service}: ", pfb_dns_widget_status($status)[0]['title']);
	}

	/** @return array<string,array{array<string,mixed>,string}> what Core reports of a gateway that is running and not ready, and the Service line */
	public static function outcomesOfAGatewayThatIsNotReady(): array
	{
		return [
			'the start failed' => [['state' => 'failed', 'error' => 'decider: python_enable is off'], 'Not serving: decider: python_enable is off'],
			'the start failed with no error' => [['state' => 'failed'], 'Starting'],
			'the start runs' => [['state' => 'starting'], 'Starting'],
			'the retry of a failed start runs' => [['state' => 'starting', 'error' => 'decider: python_enable is off'], 'Starting'],
			'an error that is no text' => [['state' => 'failed', 'error' => ['x']], 'Starting'],
			'Core does not answer' => [['state' => 'down'], 'Starting'],
		];
	}

	/** @param array<string,mixed> $outcome */
	#[DataProvider('outcomesOfAGatewayThatIsNotReady')]
	public function testARunningGatewayThatIsNotReadySaysTheErrorItsStartFailedWithElseStarting(array $outcome, string $service): void
	{
		// Given a gateway that lives and does not serve, as Core reports it
		$this->box();
		$this->seedProxy('4242', FALSE);
		pfb_test_dns_set($outcome);

		// Then the Service line is what Core says of the start
		$this->assertTrue(pfb_dns_proxy_launched(), 'the gateway was launched');
		$this->assertFalse(pfb_dns_proxy_ready(), 'and is not ready');
		$this->assertSame($service, pfb_dns_status()['service']);
	}

	public function testTheErrorOfAFailedStartIsEscapedOnceInThePanel(): void
	{
		$this->box();
		$this->seedProxy('4242', FALSE);
		pfb_test_dns_set(['error' => '<b>boom</b> & "quoted"']);

		$panel = $this->panel();

		$this->assertSame('Not serving: <b>boom</b> & "quoted"', $panel->evaluate("string(//tr[@id='pfb-dns-status-service']/td)"));
		$this->assertSame(0, $panel->query("//tr[@id='pfb-dns-status-service']//b")->length, 'the error is text, never markup');
	}

	// -----------------------------------------------------------------------
	// degraded
	// -----------------------------------------------------------------------

	public function testAGatewayThatReportsNoDegradedFieldHasNothingDegraded(): void
	{
		// Given a gateway older than the field
		$this->box();

		$status = pfb_dns_status();

		// Then nothing is degraded, the panel has no degraded row, and the mode is the healthy one
		$this->assertSame([], $status['degraded']);
		$this->assertSame(self::MODE_WITH_DNSBL, $status['mode']);
		$this->assertSame(0, $this->panel($status)->query("//tr[starts-with(@id, 'pfb-dns-status-degraded-')]")->length);
	}

	/** @return array<string,array{string,string}> every part the gateway can report, and the one line the panel and the notice say of it */
	public static function degradedParts(): array
	{
		return [
			'dnsbl' => ['dnsbl', 'DNSBL is not blocking: boot timeout'],
			'dnsbl_settings' => ['dnsbl_settings', 'The DNSBL settings are not applied: boot timeout'],
			'dns_name' => ['dns_name', 'DNS Name answers are not served: boot timeout'],
			'ddr' => ['ddr', 'DDR is off: boot timeout'],
			'tls_certificate' => ['tls_certificate', 'DoT, DoH and DoQ are not served: no usable certificate: boot timeout'],
			'statistics' => ['statistics', 'DNSBL statistics are not recorded: boot timeout'],
		];
	}

	#[DataProvider('degradedParts')]
	public function testEachDegradedPartIsARowOfThePanelUnderServiceAndStaysRunning(string $part, string $text): void
	{
		// Given a healthy box with a gateway that serves everything
		$this->box();
		$this->assertSame([], pfb_dns_status()['degraded'], 'before: nothing is degraded');

		// When the gateway reports the part degraded
		$this->degrade([['part' => $part, 'reason' => 'boot timeout']]);
		$status = pfb_dns_status();
		$panel = $this->panel($status);

		// Then the service still runs, the status lists the part, and the panel has its row right under Service
		$this->assertSame('Running', $status['service']);
		$this->assertSame([['part' => $part, 'reason' => 'boot timeout']], $status['degraded']);
		$this->assertSame("pfb-dns-status-degraded-{$part}", $panel->evaluate("string(//tr[@id='pfb-dns-status-service']/following-sibling::tr[1]/@id)"));
		$this->assertSame('Degraded', $panel->evaluate("string(//tr[@id='pfb-dns-status-degraded-{$part}']/th)"));
		$this->assertSame($text, $panel->evaluate("string(//tr[@id='pfb-dns-status-degraded-{$part}']/td)"));
		$this->assertSame(1, $panel->query("//tr[starts-with(@id, 'pfb-dns-status-degraded-')]")->length, 'one row for one part');
	}

	/** issue #3870: the decider's reason for a missing pfb_unbound.ini passes the status check and is the panel's dnsbl row. */
	public function testAMissingIniIsTheDnsblRowWithTheDecidersReason(): void
	{
		$this->box();
		$this->degrade([['part' => 'dnsbl', 'reason' => 'Failed to load ini configuration. Ini file missing.']]);

		$this->assertSame(
			'DNSBL is not blocking: Failed to load ini configuration. Ini file missing.',
			$this->panel(pfb_dns_status())->evaluate("string(//tr[@id='pfb-dns-status-degraded-dnsbl']/td)")
		);
	}

	public function testSeveralDegradedPartsAreRowsInTheOrderTheGatewayGaveThem(): void
	{
		$this->box();
		$this->degrade([['part' => 'dnsbl', 'reason' => 'a'], ['part' => 'ddr', 'reason' => 'b'], ['part' => 'statistics', 'reason' => 'c']]);

		$ids = [];
		foreach ($this->panel()->query("//tr[starts-with(@id, 'pfb-dns-status-degraded-')]") as $row) {
			$ids[] = $row->getAttribute('id');
		}

		$this->assertSame(['pfb-dns-status-degraded-dnsbl', 'pfb-dns-status-degraded-ddr', 'pfb-dns-status-degraded-statistics'], $ids);
	}

	public function testADegradedReasonIsEscapedOnceAndNeverMarkup(): void
	{
		$this->box();
		$this->degrade([['part' => 'statistics', 'reason' => '<b>x</b> & "q"']]);

		$panel = $this->panel();

		$this->assertSame(
			'DNSBL statistics are not recorded: <b>x</b> & "q"',
			$panel->evaluate("string(//tr[@id='pfb-dns-status-degraded-statistics']/td)")
		);
		$this->assertSame(0, $panel->query("//tr[@id='pfb-dns-status-degraded-statistics']//b")->length);
	}

	public function testDnsblNotBlockingChangesTheModeAndNoOtherPartDoes(): void
	{
		// Given a healthy box: the mode says the proxy answers DNSBL blocks
		$this->box();
		$this->assertSame(self::MODE_WITH_DNSBL, pfb_dns_status()['mode']);

		// When another part is degraded, the mode is unchanged
		$this->degrade([['part' => 'ddr', 'reason' => 'no usable name']]);
		$this->assertSame(self::MODE_WITH_DNSBL, pfb_dns_status()['mode']);

		// When DNSBL is degraded, the mode says it does not block, and why, and that the proxy only forwards
		$this->degrade([['part' => 'dnsbl', 'reason' => 'No DNSBL snapshot -- DNSBL not loaded: open /usr/local/etc/pfb_core/dnsbl.snapshot: no such file or directory']]);
		$this->assertSame(
			'On, with DNSBL: DNSBL is not blocking: No DNSBL snapshot -- DNSBL not loaded: open /usr/local/etc/pfb_core/dnsbl.snapshot: no such file or directory; pfB-DNS forwards every query',
			pfb_dns_status()['mode']
		);
	}

	/** @return array<string, array{string}> why the DNSBL served is not what the last Update built, while clients are not answered unfiltered */
	public static function filteredReasons(): array
	{
		return ['the previous snapshot' => ['dnsbl_snapshot_previous'], 'none that loads' => ['dnsbl_snapshot_unusable'], 'no settings' => ['dnsbl_settings_missing']];
	}

	/** issue #4986: neither the row nor the mode says that clients are answered unfiltered when they are not. */
	#[DataProvider('filteredReasons')]
	public function testADnsblThatIsNotServedAsBuiltIsNotSaidToForwardEveryQuery(string $code): void
	{
		$this->box();
		$this->degrade([self::coded('dnsbl', $code)]);
		$reason = pfb_core_reason_text(['code' => $code, 'params' => self::DETAILS]);

		$status = pfb_dns_status();
		$this->assertSame("On, with DNSBL: {$reason}", $status['mode']);
		$this->assertSame("DNSBL: {$reason}", $this->panel($status)->evaluate("string(//tr[@id='pfb-dns-status-degraded-dnsbl']/td)"));
	}

	private const DETAILS = ['detail' => 'truncated', 'previous' => 'digest mismatch', 'database' => 'stats.sqlite'];

	/** A row as Core sends it (issue #6462): the code of the reason stands beside Core's words. */
	private static function coded(string $part, string $code): array
	{
		return ['part' => $part, 'reason' => 'as Core says it', 'reasonCode' => $code, 'reasonParams' => self::DETAILS];
	}

	/** @return array<string, array{string, string, string}> each code of a part, and the text it stands in */
	public static function codes(): array
	{
		return [
			'no lists yet'      => ['dnsbl', 'dnsbl_snapshot_missing', 'dns.degraded.dnsbl'],
			'the previous ones' => ['dnsbl', 'dnsbl_snapshot_previous', 'dns.degraded.dnsbl_filtered'],
			'none that loads'   => ['dnsbl', 'dnsbl_snapshot_unusable', 'dns.degraded.dnsbl_filtered'],
			'no settings'       => ['dnsbl', 'dnsbl_settings_missing', 'dns.degraded.dnsbl_filtered'],
			'settings'          => ['dnsbl_settings', 'dnsbl_settings_unread', 'dns.degraded.dnsbl_settings'],
			'statistics'        => ['statistics', 'statistics_unopened', 'dns.degraded.statistics'],
			'certificate'       => ['tls_certificate', 'tls_certificate_unusable', 'dns.degraded.tls_certificate'],
		];
	}

	/** issue #6462: the panel, the mode, the rows of a transport and the widget say why in the language of the interface, not in Core's words. */
	#[DataProvider('codes')]
	public function testAReasonWithACodeIsToldInTheLanguageOfTheInterface(string $part, string $code, string $key): void
	{
		$this->box(self::ALL_ON);
		$this->gatewayServes([...self::PLAIN, ...self::DOT]);
		$this->degrade([self::coded($part, $code)]);
		foreach (['', 'fr', 'pt_BR'] as $language) {
			config_set_path('system/language', $language);
			$status = pfb_dns_status();
			$why = pfb_core_reason_text(['code' => $code, 'params' => self::DETAILS]);
			$this->assertNotSame('', $why);
			$this->assertSame(match ($key) {
				'dns.degraded.dnsbl'           => pfb_text('dns.degraded.dnsbl', ['reason' => $why]),
				'dns.degraded.dnsbl_filtered'  => pfb_text('dns.degraded.dnsbl_filtered', ['reason' => $why]),
				'dns.degraded.dnsbl_settings'  => pfb_text('dns.degraded.dnsbl_settings', ['reason' => $why]),
				'dns.degraded.statistics'      => pfb_text('dns.degraded.statistics', ['reason' => $why]),
				'dns.degraded.tls_certificate' => pfb_text('dns.degraded.tls_certificate', ['reason' => $why]),
			}, $this->panel($status)->evaluate("string(//tr[@id='pfb-dns-status-degraded-{$part}']/td)"));
			$shown = pfb_dns_status_panel($status) . $status['mode'] . json_encode(pfb_dns_widget_status($status), JSON_UNESCAPED_UNICODE);
			$this->assertStringNotContainsString('as Core says it', $shown);
		}
	}

	public function testNoUsableCertificateMakesEveryListeningEncryptedRowNotServedAndPlainDnsStaysListening(): void
	{
		// Given every transport serving, and plain DNS and every encrypted listener listed as listening
		$this->box(self::ALL_ON);
		$this->gatewayServes([...self::PLAIN, ...self::DOT, ...self::DOH, ...self::DOQ]);
		$this->assertSame(
			['plain' => self::served('53'), 'dot' => self::served('853'), 'doh' => self::served('443'), 'doq' => self::served('8853')],
			pfb_dns_status()['transports'],
			'before: every transport listens'
		);

		// When the gateway reports that it has no usable certificate
		$this->degrade([['part' => 'tls_certificate', 'reason' => 'the PEM holds no private key']]);
		$status = pfb_dns_status();
		$panel = $this->panel($status);

		// Then plain DNS still listens, and every DoT, DoH and DoQ row is not served, for that reason
		$reason = 'no usable certificate: the PEM holds no private key';
		$this->assertSame([
			'plain' => self::served('53'),
			'dot'   => self::served('853', 'not_served', $reason),
			'doh'   => self::served('443', 'not_served', $reason),
			'doq'   => self::served('8853', 'not_served', $reason),
		], $status['transports']);
		foreach (['dot', 'doh', 'doq'] as $transport) {
			$cell = "//div[@id='pfb-dns-status-{$transport}']//tbody/tr[1]/td[3]";
			$this->assertSame('Not served:', $panel->evaluate("string({$cell}/strong)"), "{$transport}: the state's label before its reason");
			$this->assertSame('Not served', $panel->evaluate("string({$cell}/i/@title)"), "{$transport}: the icon's hover title");
			$this->assertStringContainsString($reason, $panel->evaluate("string({$cell})"), "{$transport}: the reason is shown");
		}
		$this->assertSame('Listening', $panel->evaluate("string(//div[@id='pfb-dns-status-plain']//tbody/tr[1]/td[3]/span[@class='sr-only'])"));
	}

	public function testNoUsableCertificateLeavesARefusedRowAndAnOffTransportAsTheyAre(): void
	{
		// Given DoT refused on lan and listening on loopback, and DoH off
		$this->box(['pfb_dns_dot' => 'on', 'pfb_dns_dot_interface' => 'lan', 'pfb_dns_dot_port' => '853']);
		$this->gatewayServes([...self::PLAIN, 'dot 127.0.0.1:853', 'dot [::1]:853'], ['dot 192.0.2.1:853' => 'address already in use']);

		// When the gateway has no usable certificate
		$this->degrade([['part' => 'tls_certificate', 'reason' => 'expired']]);
		$transports = pfb_dns_status()['transports'];

		// Then the refusal keeps its own reason, the loopback rows are not served, and DoH stays off
		$this->assertSame([
			['interface' => 'Localhost', 'addresses' => ['127.0.0.1:853', '[::1]:853'], 'state' => 'not_served', 'reason' => 'no usable certificate: expired'],
			['interface' => 'LAN', 'addresses' => ['192.0.2.1:853'], 'state' => 'not_listening', 'reason' => 'address already in use'],
		], $transports['dot']['rows']);
		$this->assertSame(['state' => 'off'], $transports['doh']);
	}

	public function testANonCertificatePartLeavesEveryTransportRowListening(): void
	{
		$this->box(self::ALL_ON);
		$this->gatewayServes([...self::PLAIN, ...self::DOT, ...self::DOH, ...self::DOQ]);
		$this->degrade([['part' => 'dnsbl', 'reason' => 'x'], ['part' => 'statistics', 'reason' => 'y']]);

		$this->assertSame(
			['plain' => self::served('53'), 'dot' => self::served('853'), 'doh' => self::served('443'), 'doq' => self::served('8853')],
			pfb_dns_status()['transports']
		);
	}

	public function testAStatusThatClaimsNoGatewayCarriesNoDegradedPart(): void
	{
		// Given a box serving in Unbound mode whose gateway reports DNSBL degraded
		$this->box();
		$this->degrade([['part' => 'dnsbl', 'reason' => 'boot timeout']]);
		$GLOBALS['pfb']['unbound_state'] = PfbToggle::On;
		$this->assertSame([['part' => 'dnsbl', 'reason' => 'boot timeout']], pfb_dns_status()['degraded'], 'before: the row is listed');
		$this->assertSame(1, $this->panel()->query("//tr[starts-with(@id, 'pfb-dns-status-degraded-')]")->length, 'before: the panel has the row');

		// When the Resolver is disabled: pfB-DNS is on but does not serve, so no gateway is claimed
		$GLOBALS['pfb']['unbound_state'] = PfbToggle::Off;
		$status = pfb_dns_status();

		// Then the gateway's degraded rows are not carried over: no degraded part and no row
		$this->assertNull($status['transports']);
		$this->assertSame([], $status['degraded'] ?? [], 'a status that claims no gateway lists no degraded part');
		$this->assertSame(0, $this->panel($status)->query("//tr[starts-with(@id, 'pfb-dns-status-degraded-')]")->length);
	}
}
