<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issues #4303, #4672: pfB-DNS takes port 53 over at runtime, and config.xml never records it. The Outpost asks the settings adapter's
 * `unbound` op to `move` the Resolver: Unbound is regenerated, and the package's Resolver hook (PfbCoreIncludeHookTest) moves it for that
 * regeneration; config.xml is never written. `start` asks for Unbound's return: with pfB-DNS off Unbound gets its port back as config.xml
 * has it, and while pfB-DNS is on it stays aside (`held`), so that port 53 is silent rather than unfiltered. A move that cannot be made
 * safely is refused with its reason and a notice, and Unbound keeps its port.
 */
#[CoversFunction('pfb_core_unbound')]
#[CoversFunction('pfb_dns_proxy_move_refusal')]
#[CoversFunction('pfb_core_settings_backend')]
#[CoversFunction('pfb_core_settings_request_refusal')]
#[CoversFunction('pfb_core_dns_platform')]
final class DnsProxyRuntimeMoveTest extends TestCase
{
	private const MARKER = '# pfBlockerNG DNS proxy';

	private array $saved = [];
	private string $dir;

	protected function setUp(): void
	{
		$this->saved = [$GLOBALS['config'] ?? NULL, $GLOBALS['pfb'] ?? NULL, $GLOBALS['pfb_test_interface_ip'] ?? NULL,
			$GLOBALS['pfb_test_service_running'] ?? NULL];
		$this->dir = sys_get_temp_dir() . '/pfb_runtime_move_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'] ?? [], ['dnsbldir' => $this->dir,
			'logdir' => $this->dir, 'log' => "{$this->dir}/pfb.log", 'errlog' => "{$this->dir}/pfb.err"]);
		unset($GLOBALS['pfb']['enable'], $GLOBALS['pfb']['pfb_dns'], $GLOBALS['pfb']['unbound_state']);	// the settings job never runs pfb_global()
		$GLOBALS['pfb_test_interface_ip'] = ['lo0' => '127.0.0.1'];
		$GLOBALS['pfb_test_service_running'] = ['unbound' => TRUE];
		$GLOBALS['config'] = ['unbound' => ['enable' => '', 'port' => '53', 'active_interface' => 'lan,opt1', 'enablessl' => '',
			'sslcertref' => 'cert123', 'custom_options' => base64_encode("do-ip6: no\nprefetch: yes")]];
		PfbConfig::write('dns/pfb_dns_interface', 'lan');
		PfbConfig::writeSystem('gen/enable_cb', PfbToggle::On);
		PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::On);
		config_set_path('unbound/python_script', 'pfb_core');
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_resolver'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
		$this->regenerateWritesTheConf();
	}

	protected function tearDown(): void
	{
		[$GLOBALS['config'], $GLOBALS['pfb'], $GLOBALS['pfb_test_interface_ip'], $GLOBALS['pfb_test_service_running']] = $this->saved;
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_unbound_configure_calls'], $GLOBALS['pfb_test_unbound_configure_resolver'],
			$GLOBALS['pfb_test_file_notices'], $GLOBALS['pfb_test_unbound_configure_hook'], $GLOBALS['pfb_test_config_read_result']);
		rmdir_recursive($this->dir);
	}

	/** @return array<string, mixed> the adapter's reply to the unbound op with $action */
	private function unbound(string $action): array
	{
		return pfb_core_settings_backend(['version' => 1, 'op' => 'unbound', 'action' => $action], "{$this->dir}/node_exporter", static fn(): array => []);
	}

	/** Unbound as the configure double leaves it: moved as the hook would now (pfb_dns_resolver_takeover()) when $moved, else as config.xml has it. */
	private function regenerateWritesTheConf(bool $moved = TRUE): void
	{
		$GLOBALS['pfb_test_unbound_configure_hook'] = function () use ($moved): void {
			$takeover = $moved ? pfb_dns_resolver_takeover() : NULL;
			file_put_contents("{$this->dir}/unbound.conf", "server:\n" . ($takeover === NULL ? ''
				: self::MARKER . "\n# takeover " . json_encode($takeover) . "\n"));
			$GLOBALS['pfb_test_service_running']['unbound'] = TRUE;
		};
	}

	private function confMoved(): bool
	{
		return str_contains((string) @file_get_contents("{$this->dir}/unbound.conf"), self::MARKER);
	}

	public function testTheRequestTakesItsThreeActionsAndRefusesAnythingElse(): void
	{
		$this->assertSame(['version' => 1], $this->unbound('move'));
		$refused = $this->unbound('bogus');
		$this->assertSame('invalid_argument', $refused['error']['code'] ?? NULL, json_encode($refused));
		$this->assertStringContainsString('"move"', $refused['error']['message']);
		$extra = pfb_core_settings_backend(['version' => 1, 'op' => 'unbound', 'action' => 'move', 'regenerate' => TRUE],
			"{$this->dir}/node_exporter", static fn(): array => []);
		$this->assertSame('invalid_argument', $extra['error']['code'] ?? NULL, json_encode($extra));
	}

	/** issue #5575: the Outpost drops its DNS listeners when a move is refused, so a read of config.xml that fails refuses none */
	public function testMoveIsServedWhileTheConfigurationCannotBeRead(): void
	{
		$GLOBALS['pfb_test_config_read_result'] = FALSE;

		$this->assertSame(['version' => 1], $this->unbound('move'));
		$this->assertTrue($this->confMoved());
	}

	/** @return array<string, array{0: string}> */
	public static function actionsThatNameTheHook(): array
	{
		return ['move' => ['move'], 'start' => ['start']];
	}

	/** issue #5575: the hook is named with a write of the whole configuration, which must not be the older copy a failed read leaves */
	#[DataProvider('actionsThatNameTheHook')]
	public function testAnUnnamedHookIsNotWrittenFromACopyThatCouldNotBeReadAgain(string $action): void
	{
		config_set_path('unbound/python_script', '');
		$GLOBALS['pfb_test_config_read_result'] = FALSE;

		$refused = $this->unbound($action);

		$this->assertSame('unavailable', $refused['error']['code'] ?? NULL, json_encode($refused));
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'config.xml is left alone');
		$this->assertSame([], $GLOBALS['pfb_test_unbound_configure_calls'], 'Unbound is not regenerated without its hook');

		$GLOBALS['pfb_test_config_read_result'] = TRUE;
		$this->assertArrayNotHasKey('error', $this->unbound($action));

		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'], 'the next request names the hook');
	}

	public function testMoveRegeneratesUnboundAndNeverWritesConfigXml(): void
	{
		$before = config_get_path('unbound');

		$this->assertSame(['version' => 1], $this->unbound('move'));

		$this->assertSame([FALSE], $GLOBALS['pfb_test_unbound_configure_calls'], 'Unbound is regenerated once, without the DHCP restart');
		$this->assertSame([$before], $GLOBALS['pfb_test_unbound_configure_resolver'], 'from config.xml as it is: the hook makes the move');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'config.xml is never written');
		$this->assertSame($before, config_get_path('unbound'), "this process's copy of config.xml is as it was read");
	}

	public function testAMoveInPlaceIsRepeatedOnlyForANewTakeoverOrWhenPfsenseUndidIt(): void
	{
		$this->unbound('move');
		$this->assertCount(1, $GLOBALS['pfb_test_unbound_configure_calls'], 'before: the first move regenerated Unbound');

		$this->unbound('move');
		$this->assertCount(1, $GLOBALS['pfb_test_unbound_configure_calls'], 'Unbound runs moved as asked: no restart at every Up');

		PfbConfig::write('dns/pfb_dns_interface', 'lan,opt2');
		$this->unbound('move');
		$this->assertCount(2, $GLOBALS['pfb_test_unbound_configure_calls'], 'a changed takeover is applied');

		// pfSense regenerated Unbound a second time in one process, without the hook: our clause is gone from the conf
		file_put_contents("{$this->dir}/unbound.conf", "server:\ninterface: 0.0.0.0\n");
		$this->unbound('move');
		$this->assertCount(3, $GLOBALS['pfb_test_unbound_configure_calls'], 'the move undone is made again');

		$GLOBALS['pfb_test_service_running']['unbound'] = FALSE;
		$this->unbound('move');
		$this->assertCount(4, $GLOBALS['pfb_test_unbound_configure_calls'], 'an Unbound that is not running is started moved');
	}

	public function testStartGivesUnboundBackAsConfigXmlHasItOnlyWhenItRunsMovedOrNotAtAll(): void
	{
		$this->unbound('move');
		$this->assertTrue($this->confMoved(), 'before: Unbound runs moved');

		PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::Off);
		$this->assertSame(['version' => 1], $this->unbound('start'));
		$this->assertCount(2, $GLOBALS['pfb_test_unbound_configure_calls'], 'a moved Unbound is regenerated');
		$this->assertSame(config_get_path('unbound'), $GLOBALS['pfb_test_unbound_configure_resolver'][1], 'from config.xml as it is');
		$this->assertFalse($this->confMoved());

		$this->unbound('start');
		$this->assertCount(2, $GLOBALS['pfb_test_unbound_configure_calls'], 'an Unbound running as config.xml has it is left alone');

		$GLOBALS['pfb_test_service_running']['unbound'] = FALSE;
		$this->unbound('start');
		$this->assertCount(3, $GLOBALS['pfb_test_unbound_configure_calls'], 'a stopped Unbound is started');

		config_del_path('unbound/enable');
		$this->unbound('start');
		$this->assertCount(3, $GLOBALS['pfb_test_unbound_configure_calls'], 'a disabled Resolver is not started');
	}

	/** @return array<string, array{0: string}> */
	public static function modes(): array
	{
		return ['Unbound mode' => ['unbound'], 'Standalone' => ['standalone']];
	}

	#[DataProvider('modes')]
	public function testStartKeepsUnboundOffItsPortWhilePfbDnsIsOn(string $mode): void
	{
		// Given pfB-DNS on and the Outpost stopping with Unbound moved
		PfbConfig::write('dns/pfb_dns_mode', $mode);
		config_set_path('system/dnsserver', ['192.0.2.53']);
		$this->unbound('move');

		// Then Unbound is held as it is: no client of port 53 is answered by it
		$this->assertSame(['version' => 1, 'held' => TRUE], $this->unbound('start'));
		$this->assertCount(1, $GLOBALS['pfb_test_unbound_configure_calls']);
		$this->assertTrue($this->confMoved());

		// And an Unbound pfSense put back on port 53 (a regeneration without the hook) is moved aside again
		file_put_contents("{$this->dir}/unbound.conf", "server:\ninterface: 0.0.0.0\n");
		$this->assertSame(['version' => 1, 'held' => TRUE], $this->unbound('start'));
		$this->assertCount(2, $GLOBALS['pfb_test_unbound_configure_calls']);
		$this->assertTrue($this->confMoved());
	}

	public function testStartGivesBackAResolverTheMoveRefuses(): void
	{
		// Given Unbound moved, and then a port: line of the admin's that refuses the move
		$this->unbound('move');
		config_set_path('unbound/custom_options', base64_encode('port: 5300'));

		// Then Unbound gets its port back, and the admin is told why
		$this->assertSame(['version' => 1], $this->unbound('start'));
		$this->assertFalse($this->confMoved());
		$this->assertSame([PFB_DNS_MOVE_NOTICE], array_column($GLOBALS['pfb_test_file_notices'], 'id'));
	}

	public function testAnotherScriptInTheHooksSlotRefusesTheMoveWithoutRestartingUnbound(): void
	{
		// Given the admin's own script named in the slot pfSense loads the hook from, with python off
		config_set_path('unbound/python_script', 'my_script');

		$reply = $this->unbound('move');

		$this->assertStringContainsString('my_script', $reply['error']['message'] ?? '');
		$this->assertSame([], $GLOBALS['pfb_test_unbound_configure_calls'], 'every Up asks again: Unbound must not restart each time');
		$this->assertSame([PFB_DNS_MOVE_NOTICE], array_column($GLOBALS['pfb_test_file_notices'], 'id'));
	}

	public function testAMoveThePfsenseRegenerationDidNotMakeIsRefusedWithItsNotice(): void
	{
		// Given pfSense regenerating Unbound without the hook (the admin's own Python Module script holds the slot)
		config_set_path('unbound/python', '');
		config_set_path('unbound/python_script', 'my_script');
		$this->regenerateWritesTheConf(FALSE);

		// When the Outpost asks for the move
		$reply = $this->unbound('move');

		// Then the move is refused, so the Outpost gives Unbound its port back, and the operator is told why
		$this->assertSame('unavailable', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertStringContainsString('Python Module', $reply['error']['message']);
		$this->assertSame([PFB_DNS_MOVE_NOTICE], array_column($GLOBALS['pfb_test_file_notices'], 'id'));
	}

	public function testAMoveARegenerationLeftUnmadeIsRefusedWithItsNotice(): void
	{
		// Given a regeneration that did not move Unbound (pfSense's lint skipped the hook)
		$this->regenerateWritesTheConf(FALSE);

		// When the Outpost asks for the move
		$reply = $this->unbound('move');

		// Then the move is refused, so the Outpost gives Unbound its port back, and the operator is told why
		$this->assertSame([FALSE], $GLOBALS['pfb_test_unbound_configure_calls'], 'premise: Unbound was regenerated');
		$this->assertSame('unavailable', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertStringContainsString('hook', $reply['error']['message']);
		$this->assertSame([PFB_DNS_MOVE_NOTICE], array_column($GLOBALS['pfb_test_file_notices'], 'id'));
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

		$this->assertSame(['version' => 1], $this->unbound('move'));
		$this->assertCount(1, $GLOBALS['pfb_test_unbound_configure_calls']);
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
