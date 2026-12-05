<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303 (owner, 2026-12-05): pfSense's services_unbound_configure() require_once's /var/unbound/<python_script>_include.inc before
 * it writes unbound.conf, at boot and at every regeneration (a Resolver save, an Access Lists change, an interface event). config.xml
 * never records pfB-DNS's takeover, so the hook, the Outpost's (go/pfb_outpost), moves the Resolver for each regeneration while the
 * Outpost holds its takeover record locked. The grants are pfSense's own: the hook has unbound_acls_config() write them for the
 * interfaces pfB-DNS serves into /var/unbound/pfb/access_lists.conf, which the moved Resolver includes, at that regeneration. A clause
 * recorded at the last Up and replayed later carried the grants of that Up: the gateway smoke's IPv6 LAN client got the VIP or REFUSED
 * depending on whether an Up came between an automatic-rows change and pfSense's regeneration.
 */
#[CoversFunction('pfb_core_unbound')]
#[CoversFunction('pfb_core_settings_backend')]
final class PfbCoreIncludeHookTest extends TestCase
{
	private const HOOK = __DIR__ . '/../../go/pfb_outpost/pfb_core_include.inc';
	private const CLAUSE = "server:\n# pfBlockerNG DNS proxy\nport: 5354\ninterface: 127.0.0.1@5353\ninterface: ::1@5353\nproxy-protocol-port: 5353\n" .
	    "include: /var/unbound/pfb/access_lists.conf\n# end pfBlockerNG DNS proxy";
	private const RECORD = ['interfaces' => ['lan', 'opt2'], 'port' => '5353', 'loopback' => '127.0.0.1'];

	private array $saved = [];
	private string $dir;
	/** @var resource|null the Outpost's lock on its takeover record */
	private $lock = NULL;

	protected function setUp(): void
	{
		$this->saved = [$GLOBALS['config'] ?? NULL, $GLOBALS['pfb'] ?? NULL, $GLOBALS['pfb_test_service_running'] ?? NULL,
			$GLOBALS['pfb_test_interface_ip'] ?? NULL, $GLOBALS['g']['unbound_chroot_path'] ?? NULL];
		$this->dir = sys_get_temp_dir() . '/pfb_core_hook_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'] ?? [], ['dnsbldir' => $this->dir, 'logdir' => $this->dir, 'log' => "{$this->dir}/pfb.log",
			'errlog' => "{$this->dir}/pfb.err"]);
		$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
		$GLOBALS['pfb_test_interface_ip'] = ['lo0' => '127.0.0.1'];
		$GLOBALS['pfb_test_service_running'] = ['unbound' => TRUE];
		$GLOBALS['config'] = ['unbound' => self::resolver()];
		PfbConfig::write('dns/pfb_dns_interface', 'lan');
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_resolver'] = [];
		$GLOBALS['pfb_test_unbound_acls_calls'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
	}

	protected function tearDown(): void
	{
		if ($this->lock !== NULL) {
			fclose($this->lock);
		}
		[$GLOBALS['config'], $GLOBALS['pfb'], $GLOBALS['pfb_test_service_running'], $GLOBALS['pfb_test_interface_ip'],
			$GLOBALS['g']['unbound_chroot_path']] = $this->saved;
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_unbound_configure_calls'], $GLOBALS['pfb_test_unbound_configure_resolver'],
			$GLOBALS['pfb_test_unbound_acls_calls'], $GLOBALS['pfb_test_file_notices']);
		rmdir_recursive($this->dir);
	}

	/** The admin's Resolver: two LAN interfaces, DoT on, automatic EDNS size, own options. */
	private static function resolver(): array
	{
		return ['enable' => '', 'port' => '53', 'active_interface' => 'lan,opt1', 'enablessl' => '', 'sslcertref' => 'cert123',
			'custom_options' => base64_encode("do-ip6: no\nprefetch: yes")];
	}

	/** The Resolver as pfSense generates it while pfB-DNS has it moved: loopback only, no DoT of its own, the clause last. */
	private static function moved(string $clause = self::CLAUSE, string $edns = '1432'): array
	{
		$moved = array_merge(self::resolver(), ['active_interface' => 'lo0', 'edns_buffer_size' => $edns,
			'custom_options' => base64_encode("do-ip6: no\nprefetch: yes\n{$clause}")]);
		unset($moved['enablessl']);
		ksort($moved);
		return $moved;
	}

	/** The Outpost's takeover record holding $record, and its lock file under its lock when $live. */
	private function taken(array $record, bool $live = TRUE): void
	{
		$this->assertNotFalse(file_put_contents("{$this->dir}/unbound.taken", json_encode((object) $record)));
		$this->assertNotFalse(touch("{$this->dir}/unbound.taken.lock"));
		if ($live) {
			$this->lock = fopen("{$this->dir}/unbound.taken.lock", 'r');
			$this->assertTrue(flock($this->lock, LOCK_EX), 'the Outpost locks its record');
		}
	}

	/**
	 * pfSense's regeneration: services_unbound_configure() requires the staged hook (the Outpost names its record in it) in its own scope,
	 * then generates from config.xml's in-memory Resolver. Returns the Resolver it generated from, keys sorted.
	 */
	private function regenerate(): array
	{
		$hook = "{$this->dir}/pfb_core_include_" . bin2hex(random_bytes(4)) . '.inc';
		$source = (string) file_get_contents(self::HOOK);
		$this->assertStringContainsString("'@TAKEN@'", $source, 'the Outpost names its record where the hook says @TAKEN@');
		$this->assertNotFalse(file_put_contents($hook, str_replace("'@TAKEN@'", var_export("{$this->dir}/unbound.taken", TRUE), $source)));
		$generated = (static function (string $file): array {
			require_once $file;
			return config_get_path('unbound');	// unbound_generate_config()
		})($hook);
		ksort($generated);
		return $generated;
	}

	public function testALiveTakeoverHasPfSenseGrantTheServedInterfacesAndMovesTheResolverForThatRegenerationOnly(): void
	{
		// Given the Outpost holding its takeover record: pfB-DNS serves LAN and OPT2
		$this->taken(self::RECORD);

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

	public function testTheClauseIsTheOneTheUnboundIntegrationTestBinds(): void
	{
		$this->assertStringEqualsFile(__DIR__ . '/../dns_proxy/fixtures/resolver_clause.conf', self::CLAUSE . "\n",
			'tests/dns_proxy/test_unbound_clause_shape.py runs this clause in a real Unbound');
	}

	public function testAGrantChangedWithNoUpBetweenIsWhatTheNextRegenerationIncludes(): void
	{
		// Given a live takeover and a regeneration with pfSense's automatic rows on
		$this->taken(self::RECORD);
		$this->regenerate();

		// When the admin turns the automatic rows off and pfSense regenerates, with no Up of Core's in between
		$GLOBALS['config']['unbound']['disable_auto_added_access_control'] = '';
		$generated = $this->regenerate();

		// Then this regeneration's grants are written from the Resolver as it is now, and the clause carries no grant of its own
		$this->assertCount(2, $GLOBALS['pfb_test_unbound_acls_calls']);
		$this->assertArrayHasKey('disable_auto_added_access_control', $GLOBALS['pfb_test_unbound_acls_calls'][1]['unbound']);
		$clause = base64_decode($generated['custom_options']);
		$this->assertStringNotContainsString('access-control:', $clause);
		$this->assertStringEndsWith(self::CLAUSE, $clause);
	}

	public function testAnExplicitEdnsSizeIsLeftAsTheAdminSetIt(): void
	{
		$GLOBALS['config']['unbound']['edns_buffer_size'] = '1232';
		$this->taken(self::RECORD);

		$this->assertSame('1232', $this->regenerate()['edns_buffer_size']);
	}

	public function testALoopbackWithoutIpv4HasUnboundListenOnIpv6Only(): void
	{
		$this->taken(['loopback' => '::1'] + self::RECORD);

		$clause = base64_decode($this->regenerate()['custom_options']);
		$this->assertStringNotContainsString('127.0.0.1@', $clause);
		$this->assertStringContainsString("\ninterface: ::1@5353\n", $clause);
	}

	public function testARecordNoOutpostHoldsIsNoTakeover(): void
	{
		// Given the record a crash (or the reboot after it) left: no process holds its lock
		$this->taken(self::RECORD, FALSE);

		// Then pfSense generates from the Resolver as config.xml has it: Unbound serves port 53 until Core takes it over
		$this->assertSame(self::sorted(self::resolver()), $this->regenerate());
		$this->assertSame([], $GLOBALS['pfb_test_unbound_acls_calls']);
	}

	public function testAnEmptyRecordMovesNothing(): void
	{
		// Given the Outpost giving Unbound back (or Standalone, which stops Unbound): its record names nothing
		$this->taken([]);

		$this->assertSame(self::sorted(self::resolver()), $this->regenerate());
		$this->assertSame([], $GLOBALS['pfb_test_unbound_acls_calls']);
	}

	public function testNoRecordMovesNothing(): void
	{
		$this->assertSame(self::sorted(self::resolver()), $this->regenerate());
	}

	public function testAResolverAlreadyMovedIsLeftAsItIs(): void
	{
		// Given a live takeover and a Resolver that already carries a clause of ours in memory
		$this->taken(self::RECORD);
		$GLOBALS['config']['unbound']['custom_options'] = base64_encode("prefetch: yes\n" . self::CLAUSE);
		$before = self::sorted($GLOBALS['config']['unbound']);

		$this->assertSame($before, $this->regenerate());
		$this->assertSame([], $GLOBALS['pfb_test_unbound_acls_calls']);
	}

	public function testTheMoveRegeneratesUnboundFromTheResolverAsConfigXmlHasIt(): void
	{
		// When the Outpost, its takeover recorded, asks the settings job to move Unbound
		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'unbound', 'action' => 'move'], "{$this->dir}/node_exporter", static fn(): array => []);

		// Then pfSense regenerates Unbound once, from the Resolver as config.xml has it: the Outpost's hook moves it
		$this->assertSame(['version' => 1], $reply);
		$this->assertSame([self::resolver()], $GLOBALS['pfb_test_unbound_configure_resolver']);
	}

	public function testAMoveInPlaceIsRegeneratedOnlyWhenTheOutpostRecordedANewTakeover(): void
	{
		// Given Unbound running moved
		file_put_contents("{$this->dir}/unbound.conf", "server:\n# pfBlockerNG DNS proxy\n");

		// When an Up asks again with the takeover it recorded before, then with a new one (pfB-DNS serves other interfaces)
		$same = pfb_core_settings_backend(['version' => 1, 'op' => 'unbound', 'action' => 'move'], "{$this->dir}/node_exporter", static fn(): array => []);
		$new = pfb_core_settings_backend(['version' => 1, 'op' => 'unbound', 'action' => 'move', 'regenerate' => TRUE], "{$this->dir}/node_exporter",
			static fn(): array => []);

		// Then only the new one regenerates
		$this->assertSame([['version' => 1], ['version' => 1]], [$same, $new]);
		$this->assertCount(1, $GLOBALS['pfb_test_unbound_configure_calls']);
	}

	private static function sorted(array $unbound): array
	{
		ksort($unbound);
		return $unbound;
	}
}
