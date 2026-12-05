<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #3848 -- the loopback port pair Unbound's backend lives on (PROXYv2 on P, plain on P+1) is 5353/5354 (issue #4303: pfB-DNS moves the
 * Resolver at runtime with its own clause, so nothing stored can name another pair), and the Resolver's Listen Port may take neither.
 */
#[CoversFunction('pfb_dns_proxy_listen_port_conflict')]
final class DnsProxyBackendPortTest extends TestCase
{
	private array $savedConfig = [];
	private bool $hadConfig = FALSE;

	protected function setUp(): void
	{
		$this->hadConfig = array_key_exists('config', $GLOBALS);
		$this->savedConfig = $GLOBALS['config'] ?? [];
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->savedConfig;
		} else {
			unset($GLOBALS['config']);
		}
	}

	/** @return array<string,array{string,?string}> a Listen Port, and the port of the pair 5353/5354 it takes (NULL = neither) */
	public static function listenPorts(): array
	{
		return ['the PROXYv2 port' => ['5353', '5353'], 'the plain port' => ['5354', '5354'], 'the port after the pair' => ['5355', NULL], 'port 53' => ['53', NULL]];
	}

	#[DataProvider('listenPorts')]
	public function testTheListenPortConflictIsWithTheBackendPair(string $listen, ?string $conflict): void
	{
		config_set_path('unbound/port', $listen);

		$this->assertSame($conflict, pfb_dns_proxy_listen_port_conflict());
	}
}
