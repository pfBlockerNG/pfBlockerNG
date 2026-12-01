<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #3848 -- the loopback port pair Unbound's backend lives on (PROXYv2 on P, plain on P+1) is stored once, as the `proxy-protocol-port:` line of the
 * marked clause in the Resolver's Custom Options (default 5353), and read by one function.
 */
#[CoversFunction('pfb_dns_proxy_backend_port')]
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

	// -----------------------------------------------------------------------
	// The reader
	// -----------------------------------------------------------------------

	/** The Resolver's Custom Options as the takeover leaves them: the admin's line, then our marked clause naming the pair (`proxy-protocol-port:` is the only stored P). */
	private function clauseFor(string $port, ?string $plain = NULL): string
	{
		$plain ??= (string) ((int) $port + 1);
		return "do-ip6: no\nserver:\n# pfBlockerNG DNS proxy\nport: {$plain}\ninterface: 127.0.0.1@{$port}\ninterface: ::1@{$port}\n"
			. "proxy-protocol-port: {$port}\n# end pfBlockerNG DNS proxy";
	}

	/** Unbound's backend pair is $port/$port+1 as the clause in Custom Options says. */
	private function backendPortIs(string $port): void
	{
		config_set_path('unbound/custom_options', base64_encode($this->clauseFor($port)));
	}

	public function testThePortIsNoRegisteredKeyBecauseTheClauseInTheResolverIsItsOnlyStoredSource(): void
	{
		// pfSense's Resolver sync copies Custom Options to a secondary, so a per-node key would disagree with the clause the secondary received
		$this->assertArrayNotHasKey('dns/pfb_dns_unbound_port', pfb_cfg_registry());
		$this->backendPortIs('5400');
		$this->assertSame('5400', pfb_dns_proxy_backend_port(), 'the clause alone names it');
	}

	/** @return array<string,array{?string,string}> the `proxy-protocol-port:` value the clause carries (NULL = no clause) and what the reader gives */
	public static function storedPorts(): array
	{
		return [
			'absent' => [NULL, '5353'],
			'a valid port' => ['5400', '5400'],
			'the lowest valid port' => ['1025', '1025'],
			'the highest valid port' => ['65534', '65534'],
			'below the range' => ['1024', '5353'],
			'above the range: P+1 would not be a port' => ['65535', '5353'],
			'far above' => ['70000', '5353'],
			'zero' => ['0', '5353'],
			'empty' => ['', '5353'],
			'not a number' => ['abc', '5353'],
			'a fraction' => ['5353.5', '5353'],
			'a sign' => ['+5400', '5353'],
			'a leading zero' => ['05400', '5353'],
			'extra spaces after the colon' => [' 5400', '5400'],
		];
	}

	#[DataProvider('storedPorts')]
	public function testTheReaderGivesTheClausesPortInRangeAndTheDefaultOtherwise(?string $stored, string $expected): void
	{
		if ($stored !== NULL) {
			config_set_path('unbound/custom_options', base64_encode($this->clauseFor($stored, '5354')));
		}

		$this->assertSame($expected, pfb_dns_proxy_backend_port());
	}

	/** @return array<string,array{string}> Custom Options that carry no clause of ours naming a port */
	public static function textsWithNoClause(): array
	{
		return [
			'an admin line outside our block' => ["server:\nproxy-protocol-port: 5400"],
			'a start marker with no end marker' => ["server:\n# pfBlockerNG DNS proxy\nproxy-protocol-port: 5400"],
			'a clause with no proxy-protocol-port line' => ["server:\n# pfBlockerNG DNS proxy\nport: 5354\n# end pfBlockerNG DNS proxy"],
			'a commented line inside the block' => ["server:\n# pfBlockerNG DNS proxy\n# proxy-protocol-port: 5400\n# end pfBlockerNG DNS proxy"],
			'a longer key inside the block' => ["server:\n# pfBlockerNG DNS proxy\nx-proxy-protocol-port: 5400\n# end pfBlockerNG DNS proxy"],
		];
	}

	#[DataProvider('textsWithNoClause')]
	public function testTheReaderIgnoresWhatIsNotOurClauseNamingAPort(string $custom): void
	{
		config_set_path('unbound/custom_options', base64_encode($custom));

		$this->assertSame('5353', pfb_dns_proxy_backend_port());
	}

	public function testTheReaderReadsOnlyOurBlockEvenWhenTheAdminHasTheSameLineBeforeIt(): void
	{
		config_set_path('unbound/custom_options', base64_encode("server:\nproxy-protocol-port: 5999\n" . $this->clauseFor('5400')));

		$this->assertSame('5400', pfb_dns_proxy_backend_port());
	}

	/** @return array<string,array{string,?string}> a Listen Port, and the port of the clause's pair 5355/5356 it takes (NULL = neither) */
	public static function listenPortsAgainstAStoredPair(): array
	{
		return ['the PROXYv2 port' => ['5355', '5355'], 'the plain port' => ['5356', '5356'], 'the default pair, not this one' => ['5353', NULL], 'port 53' => ['53', NULL]];
	}

	/** A box whose clause already names 5355 (an earlier version moved the pair) keeps it: the Listen Port refusal follows that pair, not the default one. */
	#[DataProvider('listenPortsAgainstAStoredPair')]
	public function testTheListenPortConflictIsWithThePairTheClauseNames(string $listen, ?string $conflict): void
	{
		$this->backendPortIs('5355');
		config_set_path('unbound/port', $listen);

		$this->assertSame($conflict, pfb_dns_proxy_listen_port_conflict());
	}
}
