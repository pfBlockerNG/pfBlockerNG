<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyMovedResolverFixtureTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #3848 -- pfB-DNS never fails to start, and nothing but the admin turns it off (owner decisions, 2026-11-11).
 *
 * With pfB-DNS serving in Unbound mode (`dns/pfb_dns` On, `gen/enable_cb` On, the Resolver enabled; issue #4303), none of what used to
 * roll pfB-DNS back may turn it off any more: a proxy that does not become ready and a gateway whose Unbound backend does not serve. Each
 * is driven through the entry point that used to roll back, and the box must keep pfB-DNS on, the Resolver as config.xml has it, the
 * proxy running, config.xml unwritten and Unbound unregenerated, with a notice instead.
 */
#[CoversFunction('pfb_dns_proxy_confirm_ready')]
#[CoversFunction('pfb_dns_proxy_confirm_started')]
#[CoversFunction('pfb_dns_proxy_ensure_running')]
#[CoversFunction('pfb_dns_proxy_restart')]
final class DnsProxyNeverRollsBackTest extends TestCase
{
	use DnsProxyMovedResolverFixtureTrait;

	/** @return array{resolver:array<string,mixed>} the Resolver as config.xml has it */
	private function movedBox(): array
	{
		return ['resolver' => self::sorted(config_get_path('unbound'))];
	}

	/**
	 * What every case below holds, whatever else it changes: pfB-DNS was not turned off. It stays on and active, the Resolver keys stay as
	 * config.xml had them, the proxy was never stopped and no notice or status says the Resolver was restored or the activation failed.
	 *
	 * @param array{resolver:array<string,mixed>} $before
	 */
	private function assertResolverNotGivenBack(array $before, string $why): void
	{
		$this->assertSame('on', $this->toggleStored(), "{$why}: pfB-DNS stays on");
		$this->assertTrue(pfb_dns_proxy_unbound_serves(), "{$why}: pfB-DNS still serves in Unbound mode");
		foreach (['active_interface', 'enablessl'] as $key) {
			$this->assertSame($before['resolver'][$key] ?? NULL, config_get_path("unbound/{$key}"), "{$why}: {$key} stays as config.xml had it");
		}
		$this->assertSame([], array_values(array_intersect($this->proxyCalls, ['stop_service', 'rc stop'])), "{$why}: the proxy was not stopped");
		$this->assertTrue(pfb_test_core_serves_by_settings(), "{$why}: Core's script still starts the gateway (#4303)");
		$texts = implode("\n", array_column($this->notices(), 'notice'));
		$this->assertStringNotContainsStringIgnoringCase('restored', $texts, "{$why}: no notice says the Resolver was given back");
		$this->assertStringNotContainsStringIgnoringCase('activation failed', $texts, "{$why}: no notice says the activation failed");
		pfb_global();
		$status = pfb_dns_status();
		$this->assertStringNotContainsString('Activation failed', $status['mode'], "{$why}: the status knows no failed activation");
		$this->assertTrue($status['active'], "{$why}: the status keeps pfB-DNS active");
	}

	/** @param array{resolver:array<string,mixed>} $before */
	private function assertNothingWasRestored(array $before, string $why): void
	{
		$this->assertResolverNotGivenBack($before, $why);
		$this->assertSame($before['resolver'], self::sorted(config_get_path('unbound')), "{$why}: every Resolver key stays as config.xml had it");
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], "{$why}: nothing was written to config.xml");
		$this->assertSame([], $GLOBALS['pfb_test_unbound_configure_calls'], "{$why}: Unbound was not regenerated");
	}

	/** @return list<array<string,mixed>> the notices filed under $id */
	private function noticesOf(string $id): array
	{
		return array_values(array_filter($this->notices(), static fn (array $notice): bool => $notice['id'] === $id));
	}

	// -----------------------------------------------------------------------
	// (a) a proxy that does not become ready after a start
	// -----------------------------------------------------------------------

	/** @return array<string,array{string,bool}> the call that starts or confirms a start (it used to roll back), and whether DNSBL is on */
	public static function startsOfAProxyThatNeverServes(): array
	{
		return [
			'the apply starts a dead proxy' => ['apply start', TRUE],
			'the apply starts a dead proxy with DNSBL off' => ['apply start', FALSE],
			'the apply restarts a live proxy' => ['apply restart', TRUE],
			'the installer or reload restarts the proxy' => ['restart', TRUE],
			'the DNSBL reload restarts the proxy' => ['reload', TRUE],
		];
	}

	#[DataProvider('startsOfAProxyThatNeverServes')]
	public function testAProxyThatNeverBecomesReadyKeepsPfbDnsOnAndSaysSo(string $entry, bool $dnsbl): void
	{
		// Given pfB-DNS on in Unbound mode, and a proxy that lives and never publishes its ready marker
		$this->activate($dnsbl);
		if (!$dnsbl) {
			$this->useMountState(FALSE);
		}
		$before = $this->movedBox();
		$expectedCalls = ['rc restart'];
		switch ($entry) {
			case 'apply restart':
				$this->proxyLivesButNeverServes();
				$expectedCalls = ['rc restart'];
				break;
			case 'restart':
			case 'reload':
				$expectedCalls = ['rc restart'];
				break;
		}

		// When the entry point runs
		match ($entry) {
			'apply start', 'apply restart' => $this->assertFalse(pfb_dns_proxy_ensure_running(), 'the proxy never serves'),
			'restart' => $this->assertFalse(pfb_dns_proxy_restart(), 'the proxy never serves'),
			'reload' => pfb_reload_unbound('enabled', TRUE),
		};

		// Then nothing turned pfB-DNS off: it stays on with the Resolver as config.xml has it, and the startup notice says why it is not serving
		$this->assertSame($expectedCalls, $this->proxyCalls, 'the proxy was only started or restarted, never stopped');
		$this->assertNothingWasRestored($before, $entry);
		$startup = $this->noticesOf('pfBlockerNG DNS Proxy startup');
		$this->assertNotEmpty($startup, "{$entry}: the operator is told");
		$this->assertStringContainsString('the DNS proxy did not become ready', $startup[array_key_last($startup)]['notice']);
		$this->assertSame('/pfblockerng/pfblockerng_dns_general.php', $startup[array_key_last($startup)]['url']);
		$this->assertSame(['pfBlockerNG DNS Proxy startup'], array_values(array_unique(array_column($this->notices(), 'id'))), 'and only that notice is filed');
	}

	// -----------------------------------------------------------------------
	// (b) a ready gateway whose Unbound backend does not serve
	// -----------------------------------------------------------------------

	/** @return array<string,array{string}> */
	public static function entriesThatConfirmAReadyGateway(): array
	{
		return [
			'the apply starts the proxy' => ['apply start'],
			'the installer or reload restarts the proxy' => ['restart'],
		];
	}

	#[DataProvider('entriesThatConfirmAReadyGateway')]
	public function testAReadyGatewayWhoseBackendDoesNotServeKeepsPfbDnsServing(string $entry): void
	{
		// Given pfB-DNS in Unbound mode, a gateway that becomes ready, and an Unbound backend that is dead: its pidfile names no live process
		$this->activate(TRUE);
		$this->seedUnbound(alive: FALSE);
		$this->behaviour = 'serves';
		$before = $this->movedBox();

		// When the entry point confirms the start
		match ($entry) {
			'apply start' => $this->assertFalse(pfb_dns_proxy_ensure_running(), 'a dead backend does not serve'),
			'restart' => $this->assertFalse(pfb_dns_proxy_restart(), 'a dead backend does not serve'),
		};

		// Then the gateway stays up, the Service line says the backend does not answer, and nothing was restored
		$this->assertTrue(pfb_dns_proxy_ready(), 'the gateway is ready');
		$this->assertFalse(pfb_dns_proxy_serving_ready(), 'the backend is not');
		$this->assertNothingWasRestored($before, $entry);
		$this->assertSame('Resolver backend not answering: Unbound is not running, so pfB-DNS forwards to the fallback DNS servers', pfb_dns_status()['service']);
	}

	// -----------------------------------------------------------------------
	// Structure: nothing is named for a rollback
	// -----------------------------------------------------------------------

	/** @return list<string> the name of every function or method defined under src/ */
	private function definedFunctions(): array
	{
		$functions = [];
		$root = dirname(__DIR__, 2) . '/src';
		$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS));
		foreach ($files as $file) {
			if (!in_array($file->getExtension(), ['php', 'inc'], TRUE)) {
				continue;
			}
			$tokens = token_get_all((string) file_get_contents($file->getPathname()));
			foreach ($tokens as $index => $token) {
				if (!is_array($token) || $token[0] !== T_FUNCTION) {
					continue;
				}
				for ($next = $index + 1; isset($tokens[$next]); $next++) {
					if (is_array($tokens[$next]) && $tokens[$next][0] === T_STRING) {
						$functions[] = $tokens[$next][1];
						break;
					}
					if ($tokens[$next] === '(') {
						break;		// a closure: it has no name of its own
					}
				}
			}
		}
		return $functions;
	}

	public function testNoFunctionNamedRollBackRollbackOrStandDownExists(): void
	{
		// When every function defined under src/ is collected from the tokens
		$names = $this->definedFunctions();

		// Then none says it rolls pfB-DNS back or stands it down
		$this->assertContains('pfb_dns_proxy_ensure_running', $names, 'test bootstrap: the scan saw the apply\'s own proxy check');
		$offenders = array_values(array_filter($names, static fn (string $name): bool => preg_match('/roll_?back|stand_?down/i', $name) === 1));
		$this->assertSame([], $offenders);
	}
}
