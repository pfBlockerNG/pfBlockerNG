<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issues #4303, #4672: pfSense's services_unbound_configure() require_once's /var/unbound/<python_script>_include.inc before it writes
 * unbound.conf, from rc.bootup on and at every regeneration (a Resolver save, an Access Lists change, an interface event). config.xml
 * never records pfB-DNS's takeover, so this hook, the package's, moves the Resolver for each regeneration while the package says so
 * (`pfblockerng.inc resolver_takeover`, in a process of its own: a fault there must not end rc.bootup), whether or not the Outpost
 * runs. The grants are pfSense's own: the hook has unbound_acls_config() write them for the interfaces pfB-DNS serves into
 * /var/unbound/pfb/access_lists.conf, which the moved Resolver includes, at that regeneration.
 */
#[CoversFunction('pfb_core_unbound')]
#[CoversFunction('pfb_core_settings_backend')]
final class PfbCoreIncludeHookTest extends TestCase
{
	private const HOOK = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfb_core_include.inc';
	private const CLAUSE = "server:\n# pfBlockerNG DNS proxy\n" .
	    "# takeover {\"interfaces\":[\"lan\",\"opt2\"],\"port\":\"5353\",\"loopback\":\"127.0.0.1\"}\nport: 5354\ninterface: 127.0.0.1@5353\ninterface: ::1@5353\nproxy-protocol-port: 5353\n" .
	    "include: /var/unbound/pfb/access_lists.conf\n# end pfBlockerNG DNS proxy";
	private const RECORD = ['interfaces' => ['lan', 'opt2'], 'port' => '5353', 'loopback' => '127.0.0.1'];

	private array $saved = [];
	private string $dir;

	protected function setUp(): void
	{
		$this->saved = [$GLOBALS['config'] ?? NULL, $GLOBALS['pfb'] ?? NULL, $GLOBALS['pfb_test_service_running'] ?? NULL,
			$GLOBALS['pfb_test_interface_ip'] ?? NULL, $GLOBALS['g']['unbound_chroot_path'] ?? NULL, $GLOBALS['pfb_test_interface_mtu'] ?? NULL];
		$this->dir = sys_get_temp_dir() . '/pfb_core_hook_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'] ?? [], ['dnsbldir' => $this->dir, 'logdir' => $this->dir, 'log' => "{$this->dir}/pfb.log",
			'errlog' => "{$this->dir}/pfb.err"]);
		$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
		$GLOBALS['pfb_test_interface_ip'] = ['lo0' => '127.0.0.1'];
		// OPT2, which pfB-DNS serves and the Resolver does not, has the smallest MTU: the automatic EDNS size is of pfB-DNS's interfaces
		$GLOBALS['pfb_test_interface_mtu'] = ['opt2' => '1400'];
		$GLOBALS['pfb_test_service_running'] = ['unbound' => TRUE];
		$GLOBALS['config'] = ['unbound' => self::resolver()];
		PfbConfig::write('dns/pfb_dns_interface', 'lan');
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_resolver'] = [];
		$GLOBALS['pfb_test_unbound_acls_calls'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
		$GLOBALS['pfb_test_mwexec_bg'] = [];
	}

	protected function tearDown(): void
	{
		[$GLOBALS['config'], $GLOBALS['pfb'], $GLOBALS['pfb_test_service_running'], $GLOBALS['pfb_test_interface_ip'],
			$GLOBALS['g']['unbound_chroot_path'], $GLOBALS['pfb_test_interface_mtu']] = $this->saved;
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_unbound_configure_calls'], $GLOBALS['pfb_test_unbound_configure_resolver'],
			$GLOBALS['pfb_test_unbound_acls_calls'], $GLOBALS['pfb_test_file_notices'], $GLOBALS['pfb_test_booting'], $GLOBALS['pfb_test_mwexec_bg']);
		rmdir_recursive($this->dir);
	}

	/** The admin's Resolver: two LAN interfaces, DoT on, automatic EDNS size, own options. */
	private static function resolver(): array
	{
		return ['enable' => '', 'port' => '53', 'active_interface' => 'lan,opt1', 'enablessl' => '', 'sslcertref' => 'cert123',
			'custom_options' => base64_encode("do-ip6: no\nprefetch: yes")];
	}

	/**
	 * The Resolver as pfSense generates it while pfB-DNS has it moved: loopback only, no DoT of its own, the clause after the admin's
	 * own lines, which keep the context stock pfSense gives them.
	 */
	private static function moved(string $clause = self::CLAUSE, string $edns = '1332'): array
	{
		$moved = array_merge(self::resolver(), ['active_interface' => 'lo0', 'edns_buffer_size' => $edns,
			'custom_options' => base64_encode("do-ip6: no\nprefetch: yes\n{$clause}")]);
		unset($moved['enablessl']);
		ksort($moved);
		return $moved;
	}

	/** The package's answer to the hook: $record is the takeover, NULL moves nothing; $wanted whether pfB-DNS is on. */
	private function answer(?array $record, bool $wanted = TRUE): void
	{
		$this->package('echo ' . var_export((string) json_encode(['wanted' => $wanted, 'takeover' => $record]), TRUE) . ';');
	}

	/** The installed package, whose `resolver_takeover` runs $code. */
	private function package(string $code): void
	{
		$this->assertNotFalse(file_put_contents("{$this->dir}/pfblockerng.inc",
			"<?php\nif ((\$argv[1] ?? '') !== 'resolver_takeover') { exit(9); }\n{$code}\n"));
	}

	/**
	 * pfSense's regeneration: services_unbound_configure() require_once's the staged hook in its own scope, from the one path pfSense
	 * names, then generates from config.xml's in-memory Resolver. Returns the Resolver it generated from, keys sorted. This test's
	 * process is one PHP process: like pfSense's, it runs the hook at its first regeneration only.
	 */
	private function regenerate(): array
	{
		$hook = "{$this->dir}/pfb_core_include.inc";
		$source = (string) file_get_contents(self::HOOK);
		foreach (['/usr/local/pkg/pfblockerng/pfblockerng.inc' => "{$this->dir}/pfblockerng.inc", '/usr/local/bin/php' => PHP_BINARY] as $live => $double) {
			$this->assertStringContainsString($live, $source);
			$source = str_replace($live, $double, $source);
		}
		$this->assertNotFalse(file_put_contents($hook, $source));
		$generated = (static function (string $file): array {
			require_once $file;
			$GLOBALS['pfb_test_mwexec_bg_at_generation'] = $GLOBALS['pfb_test_mwexec_bg'] ?? [];
			return config_get_path('unbound');	// unbound_generate_config()
		})($hook);
		ksort($generated);
		return $generated;
	}

	public function testALiveTakeoverHasPfSenseGrantTheServedInterfacesAndMovesTheResolverForThatRegenerationOnly(): void
	{
		// Given pfB-DNS on, serving LAN and OPT2, with no Outpost running
		$this->answer(self::RECORD);

		// When pfSense regenerates Unbound (an Access Lists change, a Resolver save)
		$generated = $this->regenerate();

		// Then pfSense wrote the grants for the interfaces pfB-DNS serves, as the Resolver has them otherwise, into our subdirectory
		$granted = array_merge(self::resolver(), ['active_interface' => 'lan,opt2']);
		$this->assertSame([['subdir' => '/pfb', 'unbound' => $granted]], $GLOBALS['pfb_test_unbound_acls_calls']);
		// And it generates from the moved Resolver, which includes them, with the automatic EDNS size of those interfaces
		$this->assertSame(self::moved(), $generated);
		// And once the regeneration returns the process holds the Resolver as config.xml has it: a write_config() after it stores no move
		$this->assertSame(self::resolver(), config_get_path('unbound'));
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'the hook writes nothing');
	}

	public function testTheAdminsOwnAccessControlIsRepeatedAfterTheGrantsAsTheUnboundIntegrationTestRunsIt(): void
	{
		// Given the admin refusing, in Custom Options, a subnet pfSense's automatic rows allow, and a live takeover
		$GLOBALS['config']['unbound']['custom_options'] = base64_encode("server:\naccess-control: 192.0.2.0/24 refuse\n");
		$this->answer(self::RECORD);

		// Then the clause follows the admin's lines and repeats their refusal after its include of the grants, so it still wins
		// (Unbound applies the last row for a netblock): tests/dns_proxy/test_unbound_clause_shape.py asks a real Unbound with this text
		$this->assertStringEqualsFile(__DIR__ . '/../dns_proxy/fixtures/resolver_clause.conf',
			base64_decode($this->regenerate()['custom_options']) . "\n");
	}

	public function testAnAdminsZoneLineWithoutAHeaderKeepsTheZonePfSenseWritesBeforeIt(): void
	{
		// Given the admin's Custom Options holding a forward-zone line with no clause header (pfSense writes them after its
		// forward-zone block), and a live takeover
		$GLOBALS['config']['unbound']['custom_options'] = base64_encode("forward-first: yes\n");
		$this->answer(self::RECORD);

		// Then that line comes before the clause's `server:`, still in the zone: tests/dns_proxy/test_unbound_clause_shape.py has
		// unbound-checkconf accept this text after a forward-zone block
		$this->assertStringEqualsFile(__DIR__ . '/../dns_proxy/fixtures/resolver_clause_forward.conf',
			base64_decode($this->regenerate()['custom_options']) . "\n");
	}

	public function testEveryAccessControlRowOfTheAdminsIsRepeatedInTheClauseVerbatimAndInOrder(): void
	{
		$rows = ["access-control-view: 192.0.2.0/24 kids", "  access-control: 192.0.2.0/24 refuse  # the lab",
			"access-control-tag: 198.51.100.0/24 \"ads\"", "access-control-tag-action: 198.51.100.0/24 ads refuse",
			"access-control-tag-data: 198.51.100.0/24 ads \"A 192.0.2.1\"", "\taccess-control: 203.0.113.0/24 deny"];
		$GLOBALS['config']['unbound']['custom_options'] = base64_encode(implode("\n", ["server:", "# access-control: 10.0.0.0/8 allow",
			$rows[0], "prefetch: yes", $rows[1], $rows[2], $rows[3], "access-control-something-else: no", $rows[4], $rows[5]]));
		$this->answer(self::RECORD);

		$custom = base64_decode($this->regenerate()['custom_options']);

		$clause = substr($custom, strpos($custom, "server:\n# pfBlockerNG DNS proxy"));
		$this->assertStringContainsString("include: /var/unbound/pfb/access_lists.conf\n" . implode("\n", $rows) .
			"\n# end pfBlockerNG DNS proxy", $clause);
		$this->assertStringNotContainsString('10.0.0.0/8', $clause, 'a commented row is no row');
		$this->assertStringNotContainsString('prefetch', $clause);
		$this->assertStringNotContainsString('something-else', $clause);
	}

	public function testAGrantChangedWithNoUpBetweenIsWhatTheNextRegenerationIncludes(): void
	{
		// Given a live takeover recorded at an Up with pfSense's automatic rows on
		$this->answer(self::RECORD);

		// When the admin turns the automatic rows off and pfSense regenerates, with no Up of Core's in between
		$GLOBALS['config']['unbound']['disable_auto_added_access_control'] = '';
		$generated = $this->regenerate();

		// Then this regeneration's grants are written from the Resolver as it is now, and the clause carries no grant of its own
		$this->assertCount(1, $GLOBALS['pfb_test_unbound_acls_calls']);
		$this->assertArrayHasKey('disable_auto_added_access_control', $GLOBALS['pfb_test_unbound_acls_calls'][0]['unbound']);
		$clause = base64_decode($generated['custom_options']);
		$this->assertStringNotContainsString('access-control:', $clause);
		$this->assertStringEndsWith(self::CLAUSE, $clause);
	}

	public function testASecondRegenerationInOneProcessIsGeneratedAsConfigXmlHasIt(): void
	{
		// Given a live takeover and a process that regenerates Unbound twice (rc.linkup, an interface apply, pfB-DNS's VIP apply)
		$this->answer(self::RECORD);
		$this->regenerate();

		// When it regenerates again
		$generated = $this->regenerate();

		// Then pfSense's require_once ran the hook only for the first: the second is generated from the Resolver as config.xml has it,
		// and the Outpost, which checks unbound.conf, has it moved again (go/pfb_outpost listeners.recheck)
		$this->assertSame(self::sorted(self::resolver()), $generated);
		$this->assertCount(1, $GLOBALS['pfb_test_unbound_acls_calls']);
	}

	public function testAnExplicitEdnsSizeIsLeftAsTheAdminSetIt(): void
	{
		$GLOBALS['config']['unbound']['edns_buffer_size'] = '1232';
		$this->answer(self::RECORD);

		$this->assertSame('1232', $this->regenerate()['edns_buffer_size']);
	}

	public function testALoopbackWithoutIpv4HasUnboundListenOnIpv6Only(): void
	{
		$this->answer(['loopback' => '::1'] + self::RECORD);

		$clause = base64_decode($this->regenerate()['custom_options']);
		$this->assertStringNotContainsString('127.0.0.1@', $clause);
		$this->assertStringContainsString("\ninterface: ::1@5353\n", $clause);
	}

	public function testThePackageMovingNothingHasPfSenseGenerateTheResolverAsConfigXmlHasIt(): void
	{
		// Given a Resolver the move refuses, or pfB-DNS off: the package answers with no takeover
		$this->answer(NULL);

		$this->assertSame(self::sorted(self::resolver()), $this->regenerate());
		$this->assertSame([], $GLOBALS['pfb_test_unbound_acls_calls']);
	}

	public function testARemovedPackageMovesNothing(): void
	{
		// Given the hook left staged and no package installed (a removal, a pfSense upgrade before it reinstalls the packages)
		$this->assertFileDoesNotExist("{$this->dir}/pfblockerng.inc");

		$this->assertSame(self::sorted(self::resolver()), $this->regenerate());
		$this->assertSame([], $GLOBALS['pfb_test_mwexec_bg']);
	}

	/** @return array<string, array{0: string}> what a package that cannot answer does */
	public static function faults(): array
	{
		return ['a fatal error' => ['nosuchfunction();'], 'no output' => ['exit(0);'], 'half an answer' => ["echo '{\"wanted\":tr';"]];
	}

	#[DataProvider('faults')]
	public function testAPackageThatCannotAnswerKeepsUnboundOffPort53AndDoesNotEndTheBoot(string $code): void
	{
		// Given a package whose answer fails, as pfSense regenerates Unbound
		$this->package($code);

		// Then Unbound is moved for the Resolver's own interfaces: no client gets an unfiltered answer, and the caller goes on
		$generated = $this->regenerate();
		$this->assertSame('lo0', $generated['active_interface']);
		$this->assertStringContainsString("\ninterface: 127.0.0.1@5353\n", (string) base64_decode($generated['custom_options']));
		$this->assertSame('lan,opt1', $GLOBALS['pfb_test_unbound_acls_calls'][0]['unbound']['active_interface']);
	}

	/** @return array<string, array{0: bool, 1: ?array, 2: bool, 3: string, 4: bool}> booting, takeover, pfB-DNS on, the script that regenerates => Core is started */
	public static function boots(): array
	{
		return [
			'the boot'                                => [TRUE, self::RECORD, TRUE, '/etc/rc.bootup', TRUE],
			'the boot, a Resolver the move refuses'   => [TRUE, NULL, TRUE, '/etc/rc.bootup', TRUE],
			'the boot, pfB-DNS off'                   => [TRUE, NULL, FALSE, '/etc/rc.bootup', FALSE],
			'a regeneration Core itself asked for'    => [TRUE, self::RECORD, TRUE, '/usr/local/pkg/pfblockerng/pfblockerng.inc', FALSE],
			'after the boot'                          => [FALSE, self::RECORD, TRUE, '/etc/rc.linkup', FALSE],
		];
	}

	#[DataProvider('boots')]
	public function testTheBootsRegenerationStartsCoreOnceUnboundRuns(bool $booting, ?array $record, bool $wanted, string $script, bool $started): void
	{
		$GLOBALS['pfb_test_booting'] = $booting;
		$this->answer($record, $wanted);
		$was = $_SERVER['SCRIPT_NAME'] ?? NULL;
		$_SERVER['SCRIPT_NAME'] = $script;
		try {
			$this->regenerate();
		} finally {
			$_SERVER['SCRIPT_NAME'] = $was;
		}

		// Core starts in the background once the regeneration returned, Unbound started: not at the package stage, and not before
		$this->assertSame([], $GLOBALS['pfb_test_mwexec_bg_at_generation']);
		$this->assertSame($started ? ['/usr/local/etc/rc.d/pfb_core.sh start'] : [], $GLOBALS['pfb_test_mwexec_bg']);
	}

	public function testAResolverAlreadyMovedIsLeftAsItIs(): void
	{
		// Given a live takeover and a Resolver that already carries a clause of ours in memory
		$this->answer(self::RECORD);
		$GLOBALS['config']['unbound']['custom_options'] = base64_encode("prefetch: yes\n" . self::CLAUSE);
		$before = self::sorted($GLOBALS['config']['unbound']);

		$this->assertSame($before, $this->regenerate());
		$this->assertSame([], $GLOBALS['pfb_test_unbound_acls_calls']);
	}

	private static function sorted(array $unbound): array
	{
		ksort($unbound);
		return $unbound;
	}

	public function testARegenerationThatThrowsLeavesTheResolverAsConfigXmlHasIt(): void
	{
		// Given a live takeover, and pfSense's grant writer failing with an exception
		$this->answer(self::RECORD);
		$GLOBALS['pfb_test_unbound_acls_throw'] = new RuntimeException('unbound_acls_config failed');

		// When the regeneration throws
		try {
			$this->regenerate();
			$this->fail('the exception reaches the caller');
		} catch (RuntimeException $e) {
			$this->assertSame('unbound_acls_config failed', $e->getMessage());
		} finally {
			unset($GLOBALS['pfb_test_unbound_acls_throw']);
		}

		// Then the process holds the Resolver as config.xml has it: a write_config() after it stores no move
		$this->assertSame(self::resolver(), config_get_path('unbound'));
	}

	public function testATakeoverOfNoInterfaceGrantsLoopbackOnly(): void
	{
		// Given pfB-DNS serving plain DNS on loopback only: its interface list names none
		$this->answer(['interfaces' => []] + self::RECORD);

		$this->regenerate();

		// Then pfSense writes the grants of loopback, not of every interface (an empty active_interface is all of them to pfSense)
		$this->assertSame('lo0', $GLOBALS['pfb_test_unbound_acls_calls'][0]['unbound']['active_interface']);
	}
}
