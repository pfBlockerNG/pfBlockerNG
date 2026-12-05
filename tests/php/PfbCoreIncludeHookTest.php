<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303 (owner, 2026-12-05): pfSense's services_unbound_configure() require_once's /var/unbound/<python_script>_include.inc before
 * it writes unbound.conf, at boot and at every regeneration (a Resolver save, an interface event, an ACL change). config.xml never records
 * pfB-DNS's takeover, so without a hook such a regeneration gives Unbound back the port pfB-DNS holds and drops the clause's access-control
 * rows until Core's next tick (the gateway smoke's IPv6 LAN client got REFUSED). The hook is the Outpost's (go/pfb_outpost): while the
 * Outpost holds its takeover record locked with a clause in it, pfSense generates from the moved Resolver, for that regeneration only, so
 * a later write_config() in the same request stores the Resolver as config.xml has it.
 */
#[CoversFunction('pfb_core_unbound')]
#[CoversFunction('pfb_core_settings_backend')]
final class PfbCoreIncludeHookTest extends TestCase
{
	private const HOOK = __DIR__ . '/../../go/pfb_outpost/pfb_core_include.inc';
	private const BLOCK = "server:\n# pfBlockerNG DNS proxy\nport: 5354\ninterface: ::1@5353\nproxy-protocol-port: 5353\n" .
	    "access-control: 2001:db8:51:1::/64 allow\n# end pfBlockerNG DNS proxy";

	private array $saved = [];
	private string $dir;
	/** @var resource|null the Outpost's lock on its takeover record */
	private $lock = NULL;

	protected function setUp(): void
	{
		$this->saved = [$GLOBALS['config'] ?? NULL, $GLOBALS['pfb'] ?? NULL, $GLOBALS['pfb_test_service_running'] ?? NULL,
			$GLOBALS['pfb_test_interface_ip'] ?? NULL];
		$this->dir = sys_get_temp_dir() . '/pfb_core_hook_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'] ?? [], ['dnsbldir' => $this->dir, 'dns_unbound_moved' => "{$this->dir}/moved",
			'logdir' => $this->dir, 'log' => "{$this->dir}/pfb.log", 'errlog' => "{$this->dir}/pfb.err"]);
		$GLOBALS['pfb_test_interface_ip'] = ['lo0' => '127.0.0.1'];
		$GLOBALS['pfb_test_service_running'] = ['unbound' => TRUE];
		$GLOBALS['config'] = ['unbound' => self::resolver()];
		PfbConfig::write('dns/pfb_dns_interface', 'lan');
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_resolver'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
	}

	protected function tearDown(): void
	{
		if ($this->lock !== NULL) {
			fclose($this->lock);
		}
		[$GLOBALS['config'], $GLOBALS['pfb'], $GLOBALS['pfb_test_service_running'], $GLOBALS['pfb_test_interface_ip']] = $this->saved;
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_unbound_configure_calls'], $GLOBALS['pfb_test_unbound_configure_resolver'],
			$GLOBALS['pfb_test_file_notices']);
		rmdir_recursive($this->dir);
	}

	/** The admin's Resolver: two LAN interfaces, DoT on, own options. */
	private static function resolver(): array
	{
		return ['enable' => '', 'port' => '53', 'active_interface' => 'lan,opt1', 'enablessl' => '', 'sslcertref' => 'cert123',
			'custom_options' => base64_encode("do-ip6: no\nprefetch: yes")];
	}

	/** The Outpost's takeover record holding $block, and its lock file under its lock when $live. */
	private function taken(string $block, bool $live = TRUE): void
	{
		$this->assertNotFalse(file_put_contents("{$this->dir}/unbound.taken", json_encode(['block' => $block])));
		$this->assertNotFalse(touch("{$this->dir}/unbound.taken.lock"));
		if ($live) {
			$this->lock = fopen("{$this->dir}/unbound.taken.lock", 'r');
			$this->assertTrue(flock($this->lock, LOCK_EX), 'the Outpost locks its record');
		}
	}

	/**
	 * pfSense's regeneration: services_unbound_configure() requires the staged hook (the Outpost names its record in it) in its own scope,
	 * then generates from config.xml's in-memory Resolver. Returns the Resolver it generated from.
	 */
	private function regenerate(): array
	{
		$hook = "{$this->dir}/pfb_core_include_" . bin2hex(random_bytes(4)) . '.inc';
		$source = (string) file_get_contents(self::HOOK);
		$this->assertStringContainsString("'@TAKEN@'", $source, 'the Outpost names its record where the hook says @TAKEN@');
		$this->assertNotFalse(file_put_contents($hook, str_replace("'@TAKEN@'", var_export("{$this->dir}/unbound.taken", TRUE), $source)));
		return (static function (string $file): array {
			require_once $file;
			return config_get_path('unbound');	// unbound_generate_config()
		})($hook);
	}

	private static function sorted(array $unbound): array
	{
		ksort($unbound);
		return $unbound;
	}

	public function testALiveTakeoverHandsPfSenseTheMovedResolverForThatRegenerationOnly(): void
	{
		// Given the Outpost holding its takeover record with the clause it moved Unbound with
		$this->taken(self::BLOCK);

		// When pfSense regenerates Unbound (an ACL change, a Resolver save)
		$generated = $this->regenerate();

		// Then it generates from the moved Resolver: loopback only, no DoT of its own, the clause last
		$moved = array_merge(self::resolver(), ['active_interface' => 'lo0', 'custom_options' => base64_encode("do-ip6: no\nprefetch: yes\n" . self::BLOCK)]);
		unset($moved['enablessl']);
		$this->assertSame(self::sorted($moved), self::sorted($generated));
		// And once the regeneration returns the process holds the Resolver as config.xml has it: a write_config() after it stores no move
		$this->assertSame(self::resolver(), config_get_path('unbound'));
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'the hook writes nothing');
	}

	public function testARecordNoOutpostHoldsIsNoTakeover(): void
	{
		// Given the record a crash (or the reboot after it) left: no process holds its lock
		$this->taken(self::BLOCK, FALSE);

		// Then pfSense generates from the Resolver as config.xml has it: Unbound serves port 53 until Core takes it over
		$this->assertSame(self::resolver(), $this->regenerate());
	}

	public function testARecordWithoutAClauseMovesNothing(): void
	{
		// Given the Outpost giving Unbound back (or Standalone, which stops Unbound): its record holds no clause
		$this->taken('');

		$this->assertSame(self::resolver(), $this->regenerate());
	}

	public function testNoRecordMovesNothing(): void
	{
		$this->assertSame(self::resolver(), $this->regenerate());
	}

	public function testAResolverAlreadyMovedIsLeftAsItIs(): void
	{
		// Given a live takeover and the move itself regenerating through pfSense: the moved Resolver is already in memory
		$this->taken(self::BLOCK);
		$moved = array_merge(self::resolver(), ['active_interface' => 'lo0', 'custom_options' => base64_encode("prefetch: yes\n" . self::BLOCK)]);
		unset($moved['enablessl']);
		$GLOBALS['config']['unbound'] = $moved;

		$this->assertSame($moved, $this->regenerate());
		$this->assertSame($moved, config_get_path('unbound'));
	}

	public function testTheMoveAnswersTheOutpostWithTheClauseItAppended(): void
	{
		// When the Outpost asks the settings job to move Unbound
		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'unbound', 'action' => 'move'], "{$this->dir}/node_exporter", static fn(): array => []);

		// Then the reply carries the clause the regenerated Unbound got, for the Outpost's takeover record
		$this->assertIsString($reply['block'] ?? NULL, json_encode($reply));
		$this->assertStringStartsWith("server:\n# pfBlockerNG DNS proxy\n", $reply['block']);
		$this->assertStringEndsWith("\n" . $reply['block'], (string) base64_decode($GLOBALS['pfb_test_unbound_configure_resolver'][0]['custom_options']));
	}

	public function testAMoveAlreadyInPlaceStillAnswersWithItsClause(): void
	{
		// Given a move made: Unbound runs it and it is the one recorded
		$first = pfb_core_settings_backend(['version' => 1, 'op' => 'unbound', 'action' => 'move'], "{$this->dir}/node_exporter", static fn(): array => []);
		file_put_contents("{$this->dir}/unbound.conf", "server:\n# pfBlockerNG DNS proxy\n");

		// When the next Up asks again
		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'unbound', 'action' => 'move'], "{$this->dir}/node_exporter", static fn(): array => []);

		// Then nothing is regenerated, and the reply carries the same clause
		$this->assertCount(1, $GLOBALS['pfb_test_unbound_configure_calls']);
		$this->assertSame($first['block'] ?? NULL, $reply['block'] ?? NULL);
		$this->assertIsString($reply['block'] ?? NULL);
	}
}
