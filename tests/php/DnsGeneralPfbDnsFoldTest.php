<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/ProcessRunner.php';

/**
 * issue #3771 -- the pfB-DNS enable and all its settings (DoT, DoH, DoQ, DDR) moved from DNS > pfB-DNS onto DNS > General. The pfB-DNS
 * subtab is gone and pfblockerng_dns.php only redirects to DNS > General. Stored keys and save semantics did not change.
 * issue #3856 -- DNS > General is ONE form with ONE "Save DNS settings" button; the settings of the two forms it replaced are saved together.
 *
 * Verification rows (the live UI half of each is tests/smoke/ui):
 *   V1 DNS > General shows the pfB-DNS enable, the DoT/DoH/DoQ/DDR sections, DNS Reply Logging and the Resolver addresses in one form with one
 *      submit button; one save writes the same keys the two old saves wrote, in one write_config(), or writes nothing when any field is invalid.
 *   V2 no page prints a pfB-DNS subtab; the old page's URL survives only in the privilege and the GeoIP navigation migration.
 *   V3 requesting pfblockerng_dns.php ends on DNS > General.
 *   V4 the DDR check endpoint and its refresh script now live on DNS > General.
 *
 * The pages render and exit, so their source is pinned; the saves are executed: support/DnsSaveWorker.php runs the page's real POST
 * region (the one handler, validation included) over the doubles in a child process, as a browser posts the form.
 */
final class DnsGeneralPfbDnsFoldTest extends TestCase
{
	private const WWW = __DIR__ . '/../../src/usr/local/www/pfblockerng/';
	private const SRC = __DIR__ . '/../../src/';
	private const DNS_GENERAL = 'pfblockerng_dns_general.php';
	private const DNS_STATUS = 'pfblockerng_dns_status.php';
	private const SAVE = '[pfBlockerNG] save DNS settings';
	private const VIP_ONLY_REFUSAL = 'VIP-only mode requires pfB-DNS and Resolver addresses enabled';
	/** The DNS General fields a browser posts with VIP-only mode on: Resolver addresses on, a VIP created automatically. */
	private const VIP_ONLY_FORM = ['pfb_dns_listen_vip' => 'on', 'pfb_dns_listen_vip4' => 'auto', 'pfb_dns_listen_vip_only' => 'on'];

	/** The only sources that may still name the old page's URL: the privilege and the legacy GeoIP rows (both MATCH old pages), and the redirect stub itself. */
	private const OLD_URL_ALLOWED = [
		'etc/inc/priv/pfblockerng.priv.inc',
		'usr/local/pkg/pfblockerng/pfblockerng_geoip.inc',
		'usr/local/www/pfblockerng/pfblockerng_dns.php',
	];

	private static function page(string $name = self::DNS_GENERAL): string
	{
		$source = file_get_contents(self::WWW . $name);
		self::assertIsString($source, "cannot read {$name}");
		return $source;
	}

	/**
	 * The offsets of these patterns, each found after the one before it.
	 *
	 * @param list<string> $patterns
	 * @return list<int>
	 */
	private static function inOrder(string $page, array $patterns, string $what): array
	{
		$from = 0;
		$offsets = [];
		foreach ($patterns as $pattern) {
			$found = preg_match($pattern, $page, $match, PREG_OFFSET_CAPTURE, $from);
			self::assertSame(1, $found, "{$what}: {$pattern} follows the previous marker");
			$offsets[] = $from = (int) $match[0][1] + 1;
		}
		return array_map(static fn (int $offset): int => $offset - 1, $offsets);
	}

	/** A page is large: a failure names the missing text, it does not print the whole source. */
	private function assertHas(string $needle, string $source, string $why): void
	{
		$this->assertTrue(str_contains($source, $needle), "{$why}: expected to find `{$needle}`");
	}

	private function assertLacks(string $needle, string $source, string $why): void
	{
		$this->assertFalse(str_contains($source, $needle), "{$why}: found `{$needle}`");
	}

	/** @param array<mixed> $tree @return array<string,mixed> every leaf of a config tree by its path */
	private static function leaves(array $tree, string $path = ''): array
	{
		$leaves = [];
		foreach ($tree as $key => $value) {
			$here = $path === '' ? (string) $key : "{$path}/{$key}";
			$leaves += is_array($value) ? self::leaves($value, $here) : [$here => $value];
		}
		return $leaves;
	}

	/** @return list<string> the leaf paths that are new, gone or different in $after */
	private static function changedLeaves(array $before, array $after): array
	{
		$was = self::leaves($before);
		$now = self::leaves($after);
		$changed = [];
		foreach ($was + $now as $path => $_) {
			if (!array_key_exists($path, $was) || !array_key_exists($path, $now) || $was[$path] !== $now[$path]) {
				$changed[] = $path;
			}
		}
		sort($changed);
		return $changed;
	}

	private static function at(array $config, string $path): mixed
	{
		return self::leaves($config)[$path] ?? NULL;
	}

	/** The config.xml path of a registry key such as `gen/pfb_dns_listen_vip`. */
	private static function path(string $registryKey): string
	{
		[$alias, $bare] = explode('/', $registryKey, 2);
		return PFB_SECTIONS[$alias] . "/{$bare}";
	}

	/**
	 * The page's whole POST region run in a child process: the complete form a browser posts, shaped by $case (see support/DnsSaveWorker.php).
	 *
	 * @param array<string,mixed> $case `stored`: registry key => value config.xml holds; `post`: field => value posted (NULL: not posted)
	 * @return array<string,mixed> the worker's result: before, disk, posted, pconfig, writes, inputErrors, pendingMarked, returned
	 */
	private function runSave(array $case = []): array
	{
		$dir = sys_get_temp_dir() . '/pfb_dns_fold_' . bin2hex(random_bytes(6));
		mkdir($dir, 0700, TRUE);
		$result = "{$dir}/result.json";
		try {
			$process = pfb_test_run_process([PHP_BINARY, __DIR__ . '/support/DnsSaveWorker.php', 'plain', $result, json_encode($case, JSON_THROW_ON_ERROR | JSON_FORCE_OBJECT)], 60.0);
			$this->assertFileExists($result, "the worker reported nothing (exit {$process['exit']}): {$process['stderr']}");
			$this->assertStringNotContainsString('worker:', $process['stdout'] . $process['stderr'], 'the worker found the save region on DNS General');
			return json_decode((string) file_get_contents($result), TRUE, 512, JSON_THROW_ON_ERROR);
		} finally {
			@unlink($result);
			@rmdir($dir);
		}
	}

	/** A save that was refused: no write, config.xml as it was, the page rendered again with its error instead of a redirect. */
	private function assertNothingSaved(array $result): void
	{
		$this->assertSame([], $result['writes'], 'no write_config() for a refused save');
		$this->assertSame($result['before'], $result['disk'], 'config.xml is exactly as it was');
		$this->assertFalse($result['pendingMarked'], 'a refused save marks no pending change');
		$this->assertTrue($result['returned'], 'the page renders its errors instead of redirecting');
	}

	// -----------------------------------------------------------------------
	// V1: the page, as source
	// -----------------------------------------------------------------------

	/** issue #5728: what a limit costs is read without opening the info block. */
	public function testTheMemoryWarningOfTheLimitsIsVisible(): void
	{
		$this->assertSame(1, preg_match("/new Form_StaticText\\(\\s*gettext\\('Limits'\\),(.*?)<div class=\"infoblock\">/s", self::page(), $m));
		$this->assertStringContainsString('<strong>Warning:</strong>', $m[1]);
		$this->assertStringContainsString('memory', $m[1]);
	}

	public function testDnsGeneralHoldsOneFormWithOneSaveDnsSettingsButtonAndItsTenSectionsInOrder(): void
	{
		$page = self::page();

		$this->assertSame(1, preg_match_all('/new Form\(/', $page), 'one form');
		self::inOrder($page, [
			"/\\\$form = new Form\\('Save DNS settings'\\);/",
			"/new Form_Section\\('pfB-DNS Settings'\\)/",
			"/new Form_Section\\('Forwarding'\\)/",
			"/new Form_Section\\('DNS over TLS \\(DoT\\)'\\)/",
			"/new Form_Section\\('DNS over HTTPS \\(DoH\\)'\\)/",
			"/new Form_Section\\('DNS over QUIC \\(DoQ\\)'\\)/",
			"/new Form_Section\\('Discovery of Designated Resolvers \\(DDR\\)'\\)/",
			"/new Form_Section\\('DNS Reply Logging'\\)/",
			"/new Form_Section\\('Resolver addresses'\\)/",
			"/new Form_Section\\('Zero Trust \\(pfB-ZTA\\)'\\)/",
			"/new Form_Section\\('Advanced Settings', 'dns_advanced', COLLAPSIBLE\\|SEC_CLOSED\\)/",
			'/print \(\$form\);/',
			"/include\\('foot\\.inc'\\);/",	// issue #4410: the status panel is on DNS > Status
		], 'the page');
		$this->assertSame(1, substr_count($page, 'print ($form);'), 'the one form is printed once');
		$this->assertLacks('save_pfb_dns', $page, 'the pfB-DNS form and its own button are gone');
		$this->assertSame(0, preg_match('/Form_Button\(\s*["\'](?!addrow|deleterow)/', $page),
		    'the save button is the default one of the form; the only others add and delete custom server rows (issue #4410)');
		$this->assertLacks('Save DNS General settings', $page, 'there is no second form');
		$this->assertSame(1, substr_count($page, "'pfb_dns',"), 'the pfB-DNS enable checkbox is on this page once');
	}

	public function testTheSslTlsCertificateSelectOffersNoneFirstSoASaveThatLeavesItAloneStoresNoCertificateNobodyChose(): void
	{
		// Given no stored certificate, a select without an empty option shows its first certificate and the whole-form save stores it
		$page = self::page();

		$this->assertSame(1, preg_match("/new Form_Select\\(\\s*'pfb_dns_sslcertref',[^;]*?\\[\\s*''\\s*=>\\s*gettext\\('None'\\)\\s*\\]\\s*\\+\\s*\\\$options_dns_cert\\s*\\)/s", $page), "the select lists '' (None) before the certificates");
	}

	public function testTheCertificateListStaysTheRealCertificatesSoNoneIsNeitherAValidCertificateNorHidesTheNoCertificatesNotice(): void
	{
		$page = self::page();

		$this->assertStringContainsString("\$options_dns_cert = cert_build_list('cert', 'IPsec');", $page, 'None is added at the select only');
		$this->assertStringContainsString("array_map('strval', array_keys(\$options_dns_cert))", $page, 'the validator is given the real certificates');
	}

	public function testOneHandlerGatedOnTheSaveButtonSavesBothPartsInOneWriteThenAppliesTheListenerVips(): void
	{
		$page = self::page();

		$this->assertSame(1, substr_count($page, '$input_errors = array();'), 'one error list');
		$this->assertSame(1, substr_count($page, "isset(\$_POST['save'])"), 'one handler');
		[, , , $gate, $title] = self::inOrder($page, [
			"/\\\$_GET\\['ajax'\\] \\?\\? ''\\) === 'dnsrow'/",	// the live row check answers before anything else loads
			'/if \(pfb_dns_proxy_seed\(\)\) \{/',
			'/\$pconfig = array\(\);/',
			"/\\\$input_errors = array\\(\\);\\s*if \\(\\\$_POST && isset\\(\\\$_POST\\['save'\\]\\)\\) \\{/",
			'/\$pgtitle = /',
		], 'the page top');

		$handler = substr($page, $gate, $title - $gate);
		self::inOrder($handler, [
			'/pfb_validate_dns_proxy_listeners_post\(/',
			'/pfb_dns_proxy_listeners_stored\(\$_POST\)/',
			'/pfb_validate_dns_listen_vip_only_post\(\$pconfig\)/',
			"/write_config\\('/",
			'/pfb_dns_listen_vips_apply\(\)/',	// only after the page's own write: a refused apply write re-reads config.xml
			"/header\\('Location: \\/pfblockerng\\/pfblockerng_dns_general\\.php' \\. /",
		], 'the handler');
		$this->assertSame(1, substr_count($handler, "write_config('"), 'one write for both parts');
		$this->assertSame(1, substr_count($handler, 'pfb_dns_listen_vips_apply()'), 'the listener apply runs once per save');
		$this->assertHas("write_config('" . self::SAVE . "')", $handler, 'the one write has the one description');
		$this->assertSame(1, substr_count($handler, "header('Location: /pfblockerng/pfblockerng_dns_general.php' . "),
		    'a saved form comes back to DNS > General, which links DNS > Status\'s server check (issue #4410)');
		$this->assertLacks('[pfBlockerNG] save pfB-DNS settings', $page, 'the old pfB-DNS write is gone');
		$this->assertLacks('[pfBlockerNG] save DNS General settings', $page, 'the old DNS General write is gone');
	}

	public function testThePageStaysTitledDnsGeneralAndPrintsTheDdrWarningsThenTheForeignWarningsRightAfterThePendingChangesBox(): void
	{
		$page = self::page();

		$this->assertHas("\$pgtitle = array(gettext('Firewall'), gettext('pfBlockerNG'), gettext('DNS'), gettext('General'));", $page, 'the page is DNS > General');
		$this->assertSame(1, preg_match(
			'/pfb_print_pending_changes_box\(\);\s*foreach \(pfb_dns_proxy_ddr_warnings\(\) as (\$\w+)\) \{\s*print_info_box\(\1, \'warning\', FALSE\);\s*\}'
			. '\s*foreach \(pfb_dns_listen_foreign_warnings\(\) as (\$\w+)\) \{\s*print_info_box\(\2, \'warning\', FALSE\);\s*\}\s*\$form = new Form\(\'Save DNS settings\'\);/',
			$page
		), 'pending changes box, the DDR certificate warnings, the foreign DNS server warnings, then the form');
	}

	// -----------------------------------------------------------------------
	// V1: the saves, executed
	// -----------------------------------------------------------------------

	public function testOnePostChangingBothPartsSavesBothInOneWriteAndWritesExactlyTheKeysOfBoth(): void
	{
		$result = $this->runSave();

		// Given pfB-DNS Off and DNS Reply Logging On, and one POST that turns pfB-DNS On (with its listeners) and DNS Reply Logging Off
		$this->assertArrayHasKey('save', $result['posted']);
		$this->assertSame('', self::at($result['before'], self::path('dns/pfb_dns')), 'before: pfB-DNS is Off');
		$this->assertSame('on', self::at($result['before'], self::path('dnsbl/pfb_py_reply')), 'before: DNS Reply Logging is On');

		// Then the save went through with no error, in one write; the pfB-DNS switch starts the apply Update (issue #4798), which
		// Core (down here) leaves pending, so the page renders why
		$this->assertSame([], $result['inputErrors']);
		$this->assertSame([self::SAVE], $result['writes'], 'one write_config() for both parts');
		$this->assertTrue($result['pendingMarked'], 'the switch leaves the apply Update pending');
		$this->assertStringContainsString('the Update that applies it did not start', (string) $result['savemsg']);

		// And the keys written are the enable and the canonical listener settings, then the preference and the Resolver address settings, each as the registry places them
		$expected = [self::path('dns/pfb_dns') => 'on'];
		foreach (pfb_dns_proxy_listeners_stored($result['posted']) as $key => $value) {
			$expected[self::path(pfb_dns_config_key($key))] = $value;
		}
		$expected += [
			self::path('dnsbl/pfb_py_reply') => '',
			self::path('gen/pfb_dns_listen_vip') => '', self::path('gen/pfb_dns_listen_vip_only') => '',
			self::path('gen/pfb_dns_listen_vip4') => '', self::path('gen/pfb_dns_listen_vip6') => '', self::path('gen/pfb_dns_listen_interface') => 'lo0',
		];
		$moved = array_keys(array_filter($expected, static fn (mixed $value, string $path): bool => self::at($result['before'], $path) !== $value, ARRAY_FILTER_USE_BOTH));
		sort($moved);
		$this->assertSame($moved, self::changedLeaves($result['before'], $result['disk']), 'the leaves the save changed: the union of both parts');
		foreach ($expected as $path => $value) {
			$this->assertSame($value, self::at($result['disk'], $path), $path);
		}
	}

	public function testSavingThePageWithOnlyDnsReplyLoggingChangedLeavesEveryPfbDnsLeafAsStored(): void
	{
		// Given the pfB-DNS and Resolver address settings stored exactly as the page posts them back, and DNS Reply Logging On
		$stored = ['dns/pfb_dns' => 'on', 'gen/pfb_dns_listen_vip' => '', 'gen/pfb_dns_listen_vip_only' => '',
			'gen/pfb_dns_listen_vip4' => '', 'gen/pfb_dns_listen_vip6' => '', 'gen/pfb_dns_listen_interface' => 'lo0'];
		foreach (pfb_dns_proxy_listeners_stored($this->runSave()['posted']) as $key => $value) {
			$stored[pfb_dns_config_key($key)] = $value;
		}
		$result = $this->runSave(['stored' => $stored]);
		$this->assertSame('on', self::at($result['before'], self::path('dns/pfb_dns')), 'before: pfB-DNS is On');
		$this->assertSame('on', self::at($result['before'], self::path('dnsbl/pfb_py_reply')), 'before: DNS Reply Logging is On');

		// When the page is saved with only DNS Reply Logging unticked
		// Then that one leaf changes: rewriting the pfB-DNS part from the post leaves every stored pfB-DNS leaf as it was
		$this->assertSame([], $result['inputErrors']);
		$this->assertSame([self::SAVE], $result['writes']);
		$this->assertSame([self::path('dnsbl/pfb_py_reply')], self::changedLeaves($result['before'], $result['disk']), 'the leaves the save changed');
	}

	/** @return array<string,array{array<string,mixed>,string,array<string,mixed>}> a pfB-DNS field the validator refuses: the post, the one error, the posted value the form shows again */
	public static function invalidPfbDnsFields(): array
	{
		return [
			'a bad DoT port'               => [['pfb_dns_dot_port' => 'abc'], 'DoT Port must be a whole number from 1 to 65535.', ['pfb_dns_dot_port' => 'abc']],
			'an empty DNS interface list'  => [['pfb_dns_interface' => NULL], 'DNS: select at least one interface.', ['pfb_dns_interface' => []]],
		];
	}

	/**
	 * @param array<string,mixed> $post
	 * @param array<string,mixed> $shown
	 */
	#[DataProvider('invalidPfbDnsFields')]
	public function testAnInvalidPfbDnsFieldBesideAValidDnsGeneralChangeSavesNothingAndTheFormKeepsBothPartsAsPosted(array $post, string $error, array $shown): void
	{
		$result = $this->runSave(['post' => $post]);

		// Given pfB-DNS Off and DNS Reply Logging On, and a POST with an invalid pfB-DNS field, pfB-DNS On and DNS Reply Logging Off
		$this->assertSame('', self::at($result['before'], self::path('dns/pfb_dns')), 'before: pfB-DNS is Off');
		$this->assertSame('on', self::at($result['before'], self::path('dnsbl/pfb_py_reply')), 'before: DNS Reply Logging is On');

		// Then the save is refused whole: the error is shown, nothing is written, not even the valid DNS General change
		$this->assertSame([$error], $result['inputErrors']);
		$this->assertNothingSaved($result);

		// And the form comes back with what was posted in both parts
		foreach (['pfb_dns' => 'on', 'pfb_py_reply' => ''] + $shown as $field => $value) {
			$this->assertSame($value, $result['pconfig'][$field] ?? NULL, "the form shows the posted {$field}");
		}
	}

	public function testAnInvalidDnsGeneralFieldBesideAValidPfbDnsChangeSavesNothingAndTheFormKeepsBothPartsAsPosted(): void
	{
		// Given pfB-DNS Off and DNS Reply Logging On, and a POST with an IPv4 VIP that is not an option, a new DoT port and DNS Reply Logging Off
		$result = $this->runSave(['post' => ['pfb_dns_listen_vip4' => 'bogus', 'pfb_dns_dot_port' => '8530']]);
		$this->assertSame('', self::at($result['before'], self::path('dns/pfb_dns')), 'before: pfB-DNS is Off');
		$this->assertNotSame('8530', self::at($result['before'], self::path(pfb_dns_config_key('pfb_dns_dot_port'))), 'before: not the posted DoT port');

		// Then the save is refused whole: the error is shown, nothing is written, not even the valid pfB-DNS change
		$this->assertSame(['DNS General: select an available VIP and interface.'], $result['inputErrors']);
		$this->assertNothingSaved($result);

		// And the form comes back with what was posted in both parts
		foreach (['pfb_dns' => 'on', 'pfb_dns_dot_port' => '8530', 'pfb_py_reply' => '', 'pfb_dns_listen_vip4' => 'bogus'] as $field => $value) {
			$this->assertSame($value, $result['pconfig'][$field] ?? NULL, "the form shows the posted {$field}");
		}
	}

	public function testChangedForwardingSettingsAreStoredAndTheCustomServersAsRows(): void
	{
		// Given nothing stored for forwarding, and a POST for Standalone mode with two custom server rows, DoT for the System servers,
		// and a smaller cache
		$post = ['pfb_dns_mode' => 'standalone', 'pfb_dns_servers' => 'custom', 'pfb_dns_server_transport-0' => 'dot',
			'pfb_dns_server_host-0' => 'dns.quad9.net', 'pfb_dns_server_address-0' => '9.9.9.9', 'pfb_dns_server_descr-0' => 'Quad9',
			'pfb_dns_server_transport-1' => 'normal', 'pfb_dns_server_host-1' => '', 'pfb_dns_server_address-1' => '1.1.1.1',
			'pfb_dns_transport' => 'dot', 'pfb_dns_cache_max' => '600', 'pfb_dns_cache_size' => '500'];
		$result = $this->runSave(['post' => $post]);
		$this->assertNull(self::at($result['before'], self::path('dns/pfb_dns_mode')), 'before: no Mode is stored');

		// Then the save is accepted and stores each, the servers as their rows
		$this->assertSame([], $result['inputErrors']);
		$this->assertContains(self::SAVE, $result['writes']);
		$rows = pfb_dns_custom_rows_stored([['transport' => 'dot', 'host' => 'dns.quad9.net', 'address' => '9.9.9.9', 'descr' => 'Quad9'],
			['transport' => 'normal', 'host' => '', 'address' => '1.1.1.1', 'descr' => '']]);
		$this->assertSame(['standalone', 'custom', $rows, 'dot', '600', '500'], array_map(
			static fn (string $key): mixed => self::at($result['disk'], self::path($key)),
			['dns/pfb_dns_mode', 'dns/pfb_dns_servers', 'dns/pfb_dns_custom_servers', 'dns/pfb_dns_transport', 'dns/pfb_dns_cache_max', 'dns/pfb_dns_cache_size']
		));
	}

	/** Issue #5728: each concurrency limit with its least and most value. */
	private const LIMITS = ['pfb_dns_max_udp_queries' => [16, 4096], 'pfb_dns_max_tcp_queries' => [16, 4096], 'pfb_dns_max_doh_doq_queries' => [16, 4096],
		'pfb_dns_max_tcp_conns' => [8, 1024], 'pfb_dns_max_doh_conns' => [8, 1024], 'pfb_dns_max_doq_conns' => [8, 1024],
		'pfb_dns_max_conn_queries' => [1, 100], 'pfb_dns_idle_timeout' => [15, 300]];

	public function testTheConcurrencyLimitsAreStoredUpToBothEndsOfTheirRanges(): void
	{
		foreach (['the least' => 0, 'the most' => 1] as $case => $end) {
			$limits = array_map(static fn (array $range): string => (string) $range[$end], self::LIMITS);
			$result = $this->runSave(['post' => $limits]);

			$this->assertSame([], $result['inputErrors'], $case);
			foreach ($limits as $key => $value) {
				$this->assertNull(self::at($result['before'], self::path("dns/{$key}")), "before: no {$key} is stored");
				$this->assertSame($value, self::at($result['disk'], self::path("dns/{$key}")), "{$case}: {$key}");
			}
		}
	}

	public function testASaveThatChangesNoConcurrencyLimitStoresNone(): void
	{
		$result = $this->runSave();

		$this->assertSame([], $result['inputErrors']);
		foreach (array_keys(self::LIMITS) as $key) {
			$this->assertNull(self::at($result['disk'], self::path("dns/{$key}")), $key);
		}
	}

	public function testAConcurrencyLimitOutsideItsRangeOrNoWholeNumberIsRefusedByItsNameAndNothingIsSaved(): void
	{
		$under = array_map(static fn (array $range): string => (string) ($range[0] - 1), self::LIMITS);
		$over = array_map(static fn (array $range): string => (string) ($range[1] + 1), self::LIMITS);
		$cases = ['under' => $under, 'over' => $over];
		foreach (['empty' => '', 'negative' => '-20', 'a fraction' => '20.5', 'text' => 'many', 'over any integer' => str_repeat('9', 30), 'an array' => ['20']] as $case => $value) {
			$cases[$case] = array_fill_keys(array_keys(self::LIMITS), $value);
		}
		foreach ($cases as $case => $post) {
			$result = $this->runSave(['post' => $post]);

			$this->assertCount(count(self::LIMITS), $result['inputErrors'], $case);
			$this->assertStringContainsString('UDP queries at once must be a whole number from 16 to 4096', $result['inputErrors'][0], $case);
			$this->assertStringContainsString('Idle connection timeout must be a whole number from 15 to 300', $result['inputErrors'][7], $case);
			$this->assertNothingSaved($result);
			foreach ($post as $key => $value) {
				$this->assertSame(is_string($value) ? $value : '', $result['pconfig'][$key] ?? NULL, "{$case}: the form shows the posted {$key}");
			}
		}
	}

	/** Issue #5744: pfB-ZTA's Mode and interfaces are stored, and a Mode that is off keeps the interfaces for the next time. */
	public function testTheZtaSettingsAreStored(): void
	{
		foreach ([['enforce', ['lan'], 'lan'], ['monitor', ['lan', 'opt1'], 'lan,opt1'], ['tag', ['opt1'], 'opt1'], ['off', ['lan'], 'lan'], ['off', NULL, '']] as [$mode, $interfaces, $stored]) {
			$result = $this->runSave(['stored' => ['dns/pfb_zta_mode' => 'tag', 'dns/pfb_zta_interfaces' => 'lan,opt9'],
				'post' => ['pfb_zta_mode' => $mode, 'pfb_zta_interfaces' => $interfaces]]);

			$this->assertSame([], $result['inputErrors'], $mode);
			$this->assertSame([$mode, $stored], [self::at($result['disk'], self::path('dns/pfb_zta_mode')), self::at($result['disk'], self::path('dns/pfb_zta_interfaces'))]);
		}
	}

	/** Issue #5744: the alias of exempt destinations is one of the firewall's Host and Network aliases, the stored one, or none. */
	public function testTheZtaAliasOfExemptDestinationsIsStoredWhenItIsOnOffer(): void
	{
		$aliases = [['name' => 'Cameras', 'type' => 'host'], ['name' => 'Site2', 'type' => 'network'], ['name' => 'Web', 'type' => 'port'], ['name' => 'pfB_Top', 'type' => 'network']];
		$key = 'dns/pfb_zta_exempt';
		foreach (['a host alias' => ['', 'Cameras'], 'a network alias' => ['Cameras', 'Site2'], 'none' => ['Cameras', ''], 'the stored one, gone now' => ['Gone', 'Gone']] as $case => [$stored, $posted]) {
			$result = $this->runSave(['stored' => [$key => $stored], 'config' => ['aliases/alias' => $aliases], 'post' => ['pfb_zta_exempt' => $posted]]);
			$this->assertSame([], $result['inputErrors'], $case);
			$this->assertSame($posted, self::at($result['disk'], self::path($key)) ?? '', $case);
		}
		foreach (['an unknown alias' => 'Gone', 'a port alias' => 'Web', 'an alias of pfBlockerNG' => 'pfB_Top'] as $case => $posted) {
			$result = $this->runSave(['config' => ['aliases/alias' => $aliases], 'post' => ['pfb_zta_exempt' => $posted]]);
			$this->assertCount(1, $result['inputErrors'], $case);
			$this->assertStringContainsString('Zero Trust: select an alias from the list', $result['inputErrors'][0], $case);
			$this->assertNothingSaved($result);
		}
	}

	public function testAZtaModeWithoutInterfacesAndValuesThePageDoesNotOfferAreRefused(): void
	{
		foreach ([
			'no interface' => [['pfb_zta_mode' => 'monitor'], 'select at least one interface'],
			'no such mode' => [['pfb_zta_mode' => 'block', 'pfb_zta_interfaces' => ['lan']], 'select a Mode'],
			'a mode that is no text' => [['pfb_zta_mode' => ['tag'], 'pfb_zta_interfaces' => ['lan']], 'select a Mode'],
			'an unknown interface' => [['pfb_zta_mode' => 'tag', 'pfb_zta_interfaces' => ['lan', 'opt9']], 'select interfaces from the list'],
			'an interface that is no text' => [['pfb_zta_mode' => 'tag', 'pfb_zta_interfaces' => [['lan']]], 'select interfaces from the list'],
			'interfaces that are no list' => [['pfb_zta_mode' => 'tag', 'pfb_zta_interfaces' => 'lan'], 'select interfaces from the list'],
		] as $case => [$post, $error]) {
			$result = $this->runSave(['post' => $post]);

			$this->assertCount(1, $result['inputErrors'], $case);
			$this->assertStringContainsString($error, $result['inputErrors'][0], $case);
			$this->assertNothingSaved($result);
			$shown = [is_string($post['pfb_zta_mode']) ? $post['pfb_zta_mode'] : '', array_filter((array) ($post['pfb_zta_interfaces'] ?? []), 'is_string')];
			$this->assertSame($shown, [$result['pconfig']['pfb_zta_mode'], $result['pconfig']['pfb_zta_interfaces']], "{$case}: the form shows what was posted");
		}
	}

	public function testASaveWithAnEncryptedServerReturnsToThePageWithALinkToTheServerCheckAndOneWithoutDoesNot(): void
	{
		// Given saves with no encrypted server, an encrypted System transport, and an encrypted custom row beside Normal System servers
		$row = ['pfb_dns_mode' => 'standalone', 'pfb_dns_servers' => 'custom', 'pfb_dns_server_transport-0' => 'dot',
			'pfb_dns_server_host-0' => 'dns.quad9.net', 'pfb_dns_server_address-0' => '', 'pfb_dns_server_descr-0' => ''];
		foreach (['no encrypted server' => [[], ''], 'an encrypted System transport' => [['pfb_dns_transport' => 'doh'], '?checkservers=1'],
		    'an encrypted custom row' => [$row, '?checkservers=1']] as $case => [$post, $query]) {
			// pfB-DNS stored On, so that only Core's serve changes and the save ends through its redirect (issue #4798)
			$result = $this->runSave(['stored' => ['dns/pfb_dns' => 'on', 'dns/pfb_dns_interface' => 'lo0', 'dns/pfb_dns_mode' => $post['pfb_dns_mode'] ?? 'unbound'],
			    'post' => $post]);

			// Then each is saved, and the page it returns to points to DNS > Status's server check only with an encrypted server (issue #4410)
			$this->assertSame([], $result['inputErrors'], $case);
			$this->assertSame(["Location: /pfblockerng/pfblockerng_dns_general.php{$query}"], $result['headers'], $case);
		}
	}

	/** @return array<string, array{string, string}> */
	public static function serverChecks(): array
	{
		return ['the live check of a row on DNS > General' => [self::DNS_GENERAL, 'dnsrow'],
			'the check of every server on DNS > Status' => [self::DNS_STATUS, 'check']];
	}

	#[DataProvider('serverChecks')]
	public function testTheServerChecksAnswerOnlyAPost(string $name, string $ajax): void
	{
		// Given a page's server check endpoint (issue #4410), run on its own
		$page = self::page($name);
		$from = strpos($page, "if ((\$_GET['ajax'] ?? '') === '{$ajax}') {");
		$this->assertNotFalse($from, "{$name} has the check endpoint");
		$endpoint = substr($page, $from, strpos($page, "\n}\n", $from) + 3 - $from);
		$code = 'function pfb_test_header(string $h): void { $GLOBALS["headers"][] = $h; }'
			. 'register_shutdown_function(static function (): void { echo json_encode([http_response_code(), $GLOBALS["headers"] ?? []]); });'
			. '$_GET = ["ajax" => "' . $ajax . '"]; $_SERVER["REQUEST_METHOD"] = "GET";'
			. preg_replace('/(?<![\w>$:])header\(/', 'pfb_test_header(', $endpoint);

		// When it is asked with a GET
		$run = pfb_test_run_process([PHP_BINARY, '-r', $code]);

		// Then it answers 405, allowing POST only, and checks nothing
		$this->assertSame([405, ['Cache-Control: no-store', 'Allow: POST']], json_decode($run['stdout'], TRUE), $run['stderr']);
	}

	public function testStandaloneWithCustomServersAndNoServerIsRefusedAndNothingIsWritten(): void
	{
		$result = $this->runSave(['post' => ['pfb_dns_mode' => 'standalone', 'pfb_dns_servers' => 'custom', 'pfb_dns_server_transport-0' => 'dot', 'pfb_dns_server_host-0' => ' ', 'pfb_dns_server_address-0' => ' ']]);

		$this->assertCount(1, $result['inputErrors']);
		$this->assertNothingSaved($result);
	}

	public function testTheFormShowsTheStoredCustomServerRows(): void
	{
		// Given two stored custom server rows
		$rows = [['transport' => 'dot', 'host' => 'dns.quad9.net', 'address' => '9.9.9.9', 'descr' => 'Quad9'],
			['transport' => 'doh', 'host' => 'dns.example:8443', 'address' => '', 'descr' => '']];
		$config = $GLOBALS['config'] ?? NULL;
		try {
			$GLOBALS['config'] = [];
			PfbConfig::write('dns/pfb_dns_custom_servers', pfb_dns_custom_rows_stored($rows));

			// When the page reads its forwarding fields (its own code, from the shipped page)
			$page = self::page();
			$from = strpos($page, "// issue #4298: pfB-DNS's forwarding");
			$to = strpos($page, '$pgtitle', (int) $from);
			$this->assertNotFalse($from, 'the forwarding fields are read on DNS General');
			$this->assertNotFalse($to, 'and end before the page prints');
			$pconfig = [];
			eval(substr($page, $from, $to - $from));

			// Then the form holds the rows as stored: the next save posts them back whole
			$this->assertSame($rows, $pconfig['pfb_dns_custom_rows']);
		} finally {
			$GLOBALS['config'] = $config;
		}
	}

	public function testClearCacheIsOnDnsStatusUnderThePfbDnsStatusAndDnsGeneralKeepsNoStatus(): void
	{
		// issue #4410: DNS General is configuration; the status and the runtime actions are on DNS > Status
		$status = self::page(self::DNS_STATUS);

		self::inOrder($status, ['/print pfb_dns_status_panel\(/', '/<form method="post" id="pfb-dns-clear-cache"/', '/name="pfb_dns_clear_cache"/', '/<\/form>/',
			'/print pfb_dns_upstream_state_panel\(/', '/id="pfb-dns-servercheck"/'], 'DNS > Status');
		$this->assertHas("pfb_core_call('ClearDNSCache'", $status, 'Clear cache asks Core');
		foreach (['pfb_dns_status_panel(', 'pfb_dns_upstream_panel(', 'pfb_dns_clear_cache', "'CheckUpstreamServers', []", "'ddr'"] as $gone) {
			$this->assertLacks($gone, self::page(), 'DNS General keeps no status');
		}
	}

	public function testVipOnlyModeTurnedOnTogetherWithPfbDnsIsAcceptedAndBothAreStoredOn(): void
	{
		// Given pfB-DNS and VIP-only mode both Off, and one POST that turns pfB-DNS, Resolver addresses and VIP-only mode On
		$result = $this->runSave(['post' => self::VIP_ONLY_FORM]);
		$this->assertSame('', self::at($result['before'], self::path('dns/pfb_dns')), 'before: pfB-DNS is Off');
		$this->assertNotSame('on', self::at($result['before'], self::path('gen/pfb_dns_listen_vip_only')), 'before: VIP-only mode is not On');
		$this->assertSame('on', $result['posted']['pfb_dns'] ?? NULL);

		// Then the save is accepted: the pfB-DNS enable it writes first is what the VIP-only check judges
		$this->assertSame([], $result['inputErrors']);
		$this->assertContains(self::SAVE, $result['writes']);
		$this->assertStringContainsString('the Update that applies it did not start', (string) $result['savemsg'], 'the switch starts the apply Update (issue #4798); Core is down');
		$this->assertSame('on', self::at($result['disk'], self::path('dns/pfb_dns')), 'pfB-DNS is stored On');
		$this->assertSame('on', self::at($result['disk'], self::path('gen/pfb_dns_listen_vip_only')), 'VIP-only mode is stored On');
	}

	public function testPfbDnsTurnedOffWhileVipOnlyModeStaysOnIsAcceptedAndVipOnlyModeStaysStored(): void
	{
		// Given pfB-DNS and VIP-only mode On with Resolver addresses on a created VIP, and a POST that turns pfB-DNS Off and leaves VIP-only mode On
		$stored = ['dns/pfb_dns' => 'on', 'gen/pfb_dns_listen_vip' => 'on', 'gen/pfb_dns_listen_vip4' => 'auto', 'gen/pfb_dns_listen_vip_only' => 'on'];
		$result = $this->runSave(['stored' => $stored, 'post' => ['pfb_dns' => NULL] + self::VIP_ONLY_FORM]);
		$this->assertSame('on', self::at($result['before'], self::path('dns/pfb_dns')), 'before: pfB-DNS is On');
		$this->assertSame('on', self::at($result['before'], self::path('gen/pfb_dns_listen_vip_only')), 'before: VIP-only mode is On');
		$this->assertArrayNotHasKey('pfb_dns', $result['posted'], 'the form posts no pfB-DNS enable');

		// Then the save is accepted: VIP-only mode stays stored (inactive) while pfB-DNS is Off
		$this->assertSame([], $result['inputErrors']);
		$this->assertContains(self::SAVE, $result['writes']);
		$this->assertStringContainsString('the Update that applies it did not start', (string) $result['savemsg'], 'the switch starts the apply Update (issue #4798); Core is down');
		$this->assertSame('', self::at($result['disk'], self::path('dns/pfb_dns')), 'pfB-DNS is stored Off');
		$this->assertSame('on', self::at($result['disk'], self::path('gen/pfb_dns_listen_vip_only')), 'VIP-only mode stays stored On');
	}

	public function testPfbDnsTurnedOffWithVipOnlyModeStoredOnAndNoVipFamilyIsAcceptedAndStoresTheVipSettingsAsPosted(): void
	{
		// Given pfB-DNS and VIP-only mode On, and a POST that turns pfB-DNS Off, keeps VIP-only mode On and selects no VIP family
		$stored = ['dns/pfb_dns' => 'on', 'gen/pfb_dns_listen_vip' => 'on', 'gen/pfb_dns_listen_vip4' => 'auto', 'gen/pfb_dns_listen_vip_only' => 'on'];
		$post = ['pfb_dns' => NULL, 'pfb_dns_listen_vip' => NULL, 'pfb_dns_listen_vip4' => 'none', 'pfb_dns_listen_vip6' => 'none'] + self::VIP_ONLY_FORM;
		$result = $this->runSave(['stored' => $stored, 'post' => $post]);
		$this->assertSame('on', self::at($result['before'], self::path('dns/pfb_dns')), 'before: pfB-DNS is On');
		$this->assertSame('on', self::at($result['before'], self::path('gen/pfb_dns_listen_vip_only')), 'before: VIP-only mode is On');

		// Then turning pfB-DNS Off is never refused: the VIP checks guard only an active VIP-only mode, and the posted VIP settings are stored as they are
		$this->assertSame([], $result['inputErrors']);
		$this->assertContains(self::SAVE, $result['writes']);
		$this->assertSame('', self::at($result['disk'], self::path('dns/pfb_dns')), 'pfB-DNS is stored Off');
		$this->assertSame('on', self::at($result['disk'], self::path('gen/pfb_dns_listen_vip_only')), 'VIP-only mode stays stored On');
		$this->assertSame('', self::at($result['disk'], self::path('gen/pfb_dns_listen_vip')), 'Resolver addresses stored Off as posted');
		$this->assertSame('', self::at($result['disk'], self::path('gen/pfb_dns_listen_vip4')), 'no IPv4 VIP stored, as posted');
	}

	public function testVipOnlyModeNewlyTurnedOnWhilePfbDnsStaysOffIsRefusedAndNothingIsWritten(): void
	{
		// Given pfB-DNS and VIP-only mode both Off, and a POST that turns VIP-only mode On and leaves pfB-DNS Off
		$result = $this->runSave(['post' => ['pfb_dns' => NULL] + self::VIP_ONLY_FORM]);
		$this->assertSame('', self::at($result['before'], self::path('dns/pfb_dns')), 'before: pfB-DNS is Off');
		$this->assertNotSame('on', self::at($result['before'], self::path('gen/pfb_dns_listen_vip_only')), 'before: VIP-only mode is not On');

		// Then the save is refused whole with the VIP-only error, and the form shows VIP-only mode On again
		$this->assertCount(1, $result['inputErrors']);
		$this->assertStringContainsString(self::VIP_ONLY_REFUSAL, $result['inputErrors'][0]);
		$this->assertNothingSaved($result);
		$this->assertSame('on', $result['pconfig']['pfb_dns_listen_vip_only'] ?? NULL, 'the form shows the posted VIP-only mode');
	}

	// -----------------------------------------------------------------------
	// V2: no pfB-DNS subtab; the old URL only where it must stay
	// -----------------------------------------------------------------------

	private const PFB_DNS_TAB_ROW = "/\\\$tab_array\\[\\]\\s*=\\s*array\\(gettext\\('pfB-DNS'\\)/";

	public function testNoPageOfTheWebGuiPrintsAPfbDnsSubtabRow(): void
	{
		$this->assertSame(1, preg_match(self::PFB_DNS_TAB_ROW, "\$tab_array[]\t= array(gettext('pfB-DNS'),\tFALSE,\t'/pfblockerng/pfblockerng_dns.php');"), 'the check sees a tab row as the pages used to print it');
		$this->assertSame(0, preg_match(self::PFB_DNS_TAB_ROW, "new Form_Checkbox('pfb_dns', gettext('pfB-DNS'), 'Enable', TRUE, 'on')"), 'and not the enable checkbox\'s label');

		$offenders = [];
		$root = (string) realpath(self::SRC);
		$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator("{$root}/usr/local/www", FilesystemIterator::SKIP_DOTS));
		foreach ($files as $file) {
			if ($file->isFile() && $file->getExtension() === 'php' && preg_match(self::PFB_DNS_TAB_ROW, (string) file_get_contents($file->getPathname())) === 1) {
				$offenders[] = substr($file->getPathname(), strlen($root) + 1);
			}
		}
		sort($offenders);
		$this->assertSame([], $offenders, 'pages that still print a pfB-DNS subtab row');
	}

	public function testOnlyThePrivilegeTheGeoipNavigationMigrationAndTheStubStillNameTheOldPageUrl(): void
	{
		$named = [];
		$root = (string) realpath(self::SRC);
		$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS));
		foreach ($files as $file) {
			if ($file->isFile() && str_contains((string) file_get_contents($file->getPathname()), 'pfblockerng_dns.php')) {
				$named[] = substr($file->getPathname(), strlen($root) + 1);
			}
		}
		sort($named);
		$this->assertSame(self::OLD_URL_ALLOWED, $named, 'the sources that name pfblockerng_dns.php: nothing else may link or redirect to it');
	}

	public function testTheDnsblEnableHelpSendsTheOperatorToDnsGeneralToTurnPfbDnsOn(): void
	{
		$page = self::page('pfblockerng_dnsbl.php');

		$this->assertHas('(turned on in <strong>DNS &gt; General</strong>)', $page, 'the DNSBL enable help');
		$this->assertLacks('DNS &gt; pfB-DNS', $page, 'there is no such tab any more');
	}

	// -----------------------------------------------------------------------
	// V3: the old URL
	// -----------------------------------------------------------------------

	public function testTheOldPfbDnsUrlIsARedirectStubThatAuthenticatesThenSendsTheBrowserToDnsGeneralAndStops(): void
	{
		$code = trim((string) preg_replace('/\s+/', ' ', php_strip_whitespace(self::WWW . 'pfblockerng_dns.php')));

		foreach (['Form', '$_POST', 'PfbConfig', '$tab_array'] as $gone) {
			$this->assertLacks($gone, $code, 'the stub renders and saves nothing');
		}
		$expected = "<?php require_once('guiconfig.inc'); header('Location: /pfblockerng/pfblockerng_dns_general.php'); exit;";
		$this->assertSame($expected, $code, 'guiconfig.inc (authentication), the redirect, exit: nothing else');
	}

	// -----------------------------------------------------------------------
	// V4: the DDR check endpoint
	// -----------------------------------------------------------------------

	public function testDnsStatusKeepsTheGetOnlyJsonDdrEndpointAndItsRefreshScriptCallsItOnThisPage(): void
	{
		$page = self::page(self::DNS_STATUS);
		$from = strpos($page, "if ((\$_GET['ajax'] ?? '') === 'ddr') {");
		$this->assertNotFalse($from, 'DNS > Status has the DDR endpoint block');
		$endpoint = substr($page, $from, strpos($page, "\n}\n", $from) + 3 - $from);

		foreach ([
			"header('Cache-Control: no-store');",
			"\$_SERVER['REQUEST_METHOD'] !== 'GET'",
			"header('Allow: GET');",
			'http_response_code(405);',
			"array_key_exists('listener', \$_GET)",
			'http_response_code(400);',
			"header('Content-Type: application/json');",
			"echo json_encode(['html' => pfb_dns_status_panel(pfb_dns_status()), 'upstreams' => pfb_dns_upstream_state_panel()]);",
		] as $needle) {
			$this->assertHas($needle, $endpoint, 'the endpoint is GET-only JSON');
		}
		$this->assertLacks('write_config', $endpoint, 'the endpoint writes nothing');
		$this->assertLacks('PfbConfig::write', $endpoint, 'the endpoint writes nothing');
		$this->assertLessThan($from, strpos($page, "require_once('guiconfig.inc');"), 'the endpoint answers only after authentication');
		$this->assertSame(1, substr_count($page, "fetch('pfblockerng_dns_status.php?ajax=ddr'"), 'the refresh script fetches the whole status once');
		$this->assertLacks('ajax=ddr&listener', $page, 'and not one request per address');
		$this->assertLacks('encodeURIComponent(address)', $page, 'and not one request per address');
		$this->assertLacks('pfblockerng_dns.php?ajax', $page, 'and not the redirect stub, which would answer with a page, not JSON');
	}
}
