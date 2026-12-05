<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303: in Unbound mode pfB-DNS takes port 53 over at runtime, and config.xml never records it. The Outpost asks the settings
 * adapter's `unbound` op to `move` the Resolver: Unbound is regenerated from config.xml's Resolver with the move applied in this
 * process only (active_interface lo0, no SSL/TLS service, the marked clause that puts Unbound's own sockets on its loopback backend
 * pair), and config.xml is never written. `start` gives Unbound back as config.xml has it. A move that cannot be made safely is
 * refused with its reason and a notice, and Unbound keeps its port.
 */
#[CoversFunction('pfb_core_unbound')]
#[CoversFunction('pfb_dns_proxy_moved_resolver')]
#[CoversFunction('pfb_core_settings_backend')]
#[CoversFunction('pfb_core_settings_request_refusal')]
#[CoversFunction('pfb_core_dns_platform')]
final class DnsProxyRuntimeMoveTest extends TestCase
{
	private const MARKER = '# pfBlockerNG DNS proxy';
	/** The clause the move appends when no IPv6 subnet is granted (shared with tests/dns_proxy, which checks Unbound against it). */
	private const BLOCK_FIXTURE = __DIR__ . '/../dns_proxy/fixtures/resolver_clause.conf';

	private array $saved = [];
	private string $dir;

	protected function setUp(): void
	{
		$this->saved = [$GLOBALS['config'] ?? NULL, $GLOBALS['pfb'] ?? NULL, $GLOBALS['pfb_test_interface_ip'] ?? NULL,
			$GLOBALS['pfb_test_service_running'] ?? NULL];
		$this->dir = sys_get_temp_dir() . '/pfb_runtime_move_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'] ?? [], ['dnsbldir' => $this->dir, 'dns_unbound_moved' => "{$this->dir}/moved",
			'logdir' => $this->dir, 'log' => "{$this->dir}/pfb.log", 'errlog' => "{$this->dir}/pfb.err"]);
		$GLOBALS['pfb_test_interface_ip'] = ['lo0' => '127.0.0.1'];
		$GLOBALS['pfb_test_service_running'] = ['unbound' => TRUE];
		$GLOBALS['config'] = ['unbound' => ['enable' => '', 'port' => '53', 'active_interface' => 'lan,opt1', 'enablessl' => '',
			'sslcertref' => 'cert123', 'custom_options' => base64_encode("do-ip6: no\nprefetch: yes")]];
		PfbConfig::write('dns/pfb_dns_interface', 'lan');
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_resolver'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
	}

	protected function tearDown(): void
	{
		[$GLOBALS['config'], $GLOBALS['pfb'], $GLOBALS['pfb_test_interface_ip'], $GLOBALS['pfb_test_service_running']] = $this->saved;
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_unbound_configure_calls'], $GLOBALS['pfb_test_unbound_configure_resolver'],
			$GLOBALS['pfb_test_file_notices'], $GLOBALS['pfb_test_unbound_configure_hook']);
		rmdir_recursive($this->dir);
	}

	/** @return array<string, mixed> the adapter's reply to the unbound op with $action */
	private function unbound(string $action): array
	{
		return pfb_core_settings_backend(['version' => 1, 'op' => 'unbound', 'action' => $action], "{$this->dir}/node_exporter", static fn(): array => []);
	}

	/** The clause appended when no IPv6 subnet is granted: the fixture without its final newline. */
	private static function block(): string
	{
		return substr((string) file_get_contents(self::BLOCK_FIXTURE), 0, -1);
	}

	/** Unbound as the configure double left it: the moved Resolver it was regenerated from becomes unbound.conf's marker line. */
	private function regenerateWritesTheConf(): void
	{
		$GLOBALS['pfb_test_unbound_configure_hook'] = function (): void {
			$custom = (string) base64_decode((string) config_get_path('unbound/custom_options', ''));
			file_put_contents("{$this->dir}/unbound.conf", "server:\n# Unbound custom options\n{$custom}\n");
		};
	}

	public function testTheRequestTakesMoveAsAnAction(): void
	{
		$this->assertSame(['version', 'block'], array_keys($this->unbound('move')), 'move is an action of the unbound op, answered with its clause');
		$refused = $this->unbound('bogus');
		$this->assertSame('invalid_argument', $refused['error']['code'] ?? NULL, json_encode($refused));
		$this->assertStringContainsString('"move"', $refused['error']['message']);
	}

	public function testMoveRegeneratesUnboundFromTheMovedResolverAndNeverWritesConfigXml(): void
	{
		$before = config_get_path('unbound');

		$this->assertSame(['version', 'block'], array_keys($this->unbound('move')));

		$this->assertSame([FALSE], $GLOBALS['pfb_test_unbound_configure_calls'], 'Unbound is regenerated once, without the DHCP restart');
		$moved = $GLOBALS['pfb_test_unbound_configure_resolver'][0];
		$this->assertSame('lo0', $moved['active_interface'], 'Unbound leaves the client-facing interfaces');
		$this->assertArrayNotHasKey('enablessl', $moved, "pfB-DNS terminates DoT: Unbound's own SSL/TLS service is off");
		$this->assertSame("do-ip6: no\nprefetch: yes\n" . self::block(), base64_decode($moved['custom_options']),
			"the admin's Custom Options stay, our clause goes last");
		foreach (['enable', 'port', 'sslcertref'] as $kept) {
			$this->assertSame($before[$kept], $moved[$kept], "{$kept} is not the move's to change");
		}
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'config.xml is never written');
		$this->assertSame($before, config_get_path('unbound'), "this process's copy of config.xml is as it was read");
	}

	public function testAMoveInPlaceIsNotRepeatedAndOneThatPfsenseUndidIsMadeAgain(): void
	{
		$this->regenerateWritesTheConf();
		$this->unbound('move');
		$this->assertCount(1, $GLOBALS['pfb_test_unbound_configure_calls'], 'before: the first move regenerated Unbound');

		$this->unbound('move');
		$this->assertCount(1, $GLOBALS['pfb_test_unbound_configure_calls'], 'Unbound runs moved as asked: no restart at every Up');

		// pfSense regenerated Unbound from config.xml (an interface event, a Resolver page save): our clause is gone from the conf
		file_put_contents("{$this->dir}/unbound.conf", "server:\ninterface: 0.0.0.0\n");
		$this->unbound('move');
		$this->assertCount(2, $GLOBALS['pfb_test_unbound_configure_calls'], 'the move undone by pfSense is made again');

		// the Resolver the move is made from changed (its Custom Options)
		config_set_path('unbound/custom_options', base64_encode('prefetch: yes'));
		$this->unbound('move');
		$this->assertCount(3, $GLOBALS['pfb_test_unbound_configure_calls'], 'a different moved Resolver is applied');

		$GLOBALS['pfb_test_service_running']['unbound'] = FALSE;
		$this->unbound('move');
		$this->assertCount(4, $GLOBALS['pfb_test_unbound_configure_calls'], 'an Unbound that is not running is started moved');
	}

	public function testStartGivesUnboundBackAsConfigXmlHasItOnlyWhenItRunsMovedOrNotAtAll(): void
	{
		$this->regenerateWritesTheConf();
		$this->unbound('move');
		$this->assertStringContainsString(self::MARKER, (string) file_get_contents("{$this->dir}/unbound.conf"), 'before: Unbound runs moved');

		$this->assertSame(['version' => 1], $this->unbound('start'));
		$this->assertCount(2, $GLOBALS['pfb_test_unbound_configure_calls'], 'a moved Unbound is regenerated');
		$this->assertSame(config_get_path('unbound'), $GLOBALS['pfb_test_unbound_configure_resolver'][1], 'from config.xml as it is');
		$this->assertStringNotContainsString(self::MARKER, (string) file_get_contents("{$this->dir}/unbound.conf"));

		$this->unbound('start');
		$this->assertCount(2, $GLOBALS['pfb_test_unbound_configure_calls'], 'an Unbound running as config.xml has it is left alone');

		$GLOBALS['pfb_test_service_running']['unbound'] = FALSE;
		$this->unbound('start');
		$this->assertCount(3, $GLOBALS['pfb_test_unbound_configure_calls'], 'a stopped Unbound is started');

		config_del_path('unbound/enable');
		$this->unbound('start');
		$this->assertCount(3, $GLOBALS['pfb_test_unbound_configure_calls'], 'a disabled Resolver is not started');
	}

	/** @return iterable<string, array{0: array<string, ?string>, 1: string}> a Resolver the move refuses, and what the refusal names */
	public static function unsafeResolvers(): iterable
	{
		yield 'the Resolver disabled'                      => [['enable' => NULL], 'the DNS Resolver is disabled'];
		yield "a Listen Port on Unbound's PROXYv2 port"    => [['port' => '5353'], "Listen Port is 5353"];
		yield "a Listen Port on Unbound's plain port"      => [['port' => '5354'], "Listen Port is 5354"];
		yield 'an interface line of the admin'             => [['custom_options' => base64_encode("interface: 192.0.2.1")], '"interface:"'];
		yield 'a port line of the admin'                   => [['custom_options' => base64_encode("prefetch: yes port: 5300")], '"port:"'];
		yield 'an include of the admin'                    => [['custom_options' => base64_encode("include: /var/unbound/x.conf")], '"include:"'];
		yield 'a quote left open'                          => [['custom_options' => base64_encode("local-data: \"a A 192.0.2.1")], 'not closed on its line'];
	}

	/** @param array<string, ?string> $override */
	#[DataProvider('unsafeResolvers')]
	public function testAMoveThatCannotBeMadeSafelyIsRefusedAndUnboundKeepsItsPort(array $override, string $named): void
	{
		foreach ($override as $key => $value) {
			$value === NULL ? config_del_path("unbound/{$key}") : config_set_path("unbound/{$key}", $value);
		}

		$reply = $this->unbound('move');

		$this->assertSame('unavailable', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertStringContainsString($named, $reply['error']['message']);
		$this->assertSame([], $GLOBALS['pfb_test_unbound_configure_calls'], 'Unbound is not regenerated: it keeps its port');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
		if (config_path_enabled('unbound')) {
			$this->assertStringContainsString($named, (string) end($GLOBALS['pfb_test_file_notices'])['notice'], 'the operator is told why');
		}
	}

	/** @return iterable<string, array{0: string}> Custom Options lines that only look like a listener */
	public static function harmlessLines(): iterable
	{
		yield 'a comment'                 => ["# interface: 192.0.2.1\nprefetch: yes"];
		yield 'a proxy-protocol line'     => ['proxy-protocol-port: 5300'];
		yield 'a quoted value'            => ['local-data: "port.example A 192.0.2.1"'];
	}

	#[DataProvider('harmlessLines')]
	public function testLinesThatAreNoListenerDoNotStopTheMove(string $custom): void
	{
		config_set_path('unbound/custom_options', base64_encode($custom));

		$this->assertSame(['version', 'block'], array_keys($this->unbound('move')));
		$this->assertStringStartsWith($custom . "\n", base64_decode($GLOBALS['pfb_test_unbound_configure_resolver'][0]['custom_options']));
	}

	public function testAnIpv6OnlyHostDoesNotAskUnboundToBindTheMissingIpv4Loopback(): void
	{
		$GLOBALS['pfb_test_interface_ip']['lo0'] = NULL;

		$this->unbound('move');

		$lines = explode("\n", base64_decode($GLOBALS['pfb_test_unbound_configure_resolver'][0]['custom_options']));
		$this->assertContains('interface: ::1@5353', $lines, 'the backend is reachable on IPv6 loopback');
		$this->assertNotContains('interface: 127.0.0.1@5353', $lines, 'Unbound must not bind an address absent from lo0');
	}

	public function testThePlatformDataSaysWhetherTheResolverIsEnabledAndNothingAboutAMove(): void
	{
		$resolver = pfb_core_dns_platform()['resolver'];
		$this->assertTrue($resolver['enabled'] ?? NULL, 'enabled');
		$this->assertArrayNotHasKey('moved', $resolver, 'config.xml never records a move');
		$this->assertArrayNotHasKey('restoring', $resolver);

		config_del_path('unbound/enable');
		$this->assertFalse(pfb_core_dns_platform()['resolver']['enabled']);
	}
}
