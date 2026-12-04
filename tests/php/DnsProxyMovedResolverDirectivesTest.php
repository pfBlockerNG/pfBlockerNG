<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303: the admin's own Custom Options lines the runtime move refuses, as Unbound's lexer reads them (pfb_dns_proxy_directive_text(),
 * pfb_dns_proxy_listener_directive()): an `interface`, `port` or `include` directive could take a listener the move needs, and a quote or
 * backslash left open makes Unbound reject the line. Lines that only look like one (comments, quoted text, other options) do not stop it.
 */
#[CoversFunction('pfb_dns_proxy_moved_resolver')]
#[CoversFunction('pfb_dns_proxy_directive_text')]
#[CoversFunction('pfb_dns_proxy_listener_directive')]
final class DnsProxyMovedResolverDirectivesTest extends TestCase
{
	private const MARKER = '# pfBlockerNG DNS proxy';

	private mixed $savedConfig = NULL;

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = ['unbound' => ['enable' => '', 'port' => '53', 'active_interface' => 'lan']];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->savedConfig;
	}

	/** The move of a Resolver whose Custom Options are $custom: the moved section, or NULL and $why. */
	private function moved(string $custom, ?string &$why = NULL): ?array
	{
		config_set_path('unbound/custom_options', base64_encode($custom));
		return pfb_dns_proxy_moved_resolver($why);
	}

	/** @return array<string,array{0:string}> the admin's own `interface:` directives, wherever they sit and on whatever address or port: each is refused */
	public static function userInterfaceLines(): array
	{
		return [
			'IPv4 loopback on the proxy port'             => ["server:\ninterface: 127.0.0.1@5353"],
			'IPv6 loopback on the proxy port'             => ["server:\ninterface: ::1@5353\n"],
			'indented, with a comment'                    => ["server:\n  interface:   127.0.0.1@5353   # my own\nprefetch: yes"],
			'quoted'                                      => ["server:\ninterface: \"::1@5353\""],
			'CRLF line endings'                           => ["server:\r\ninterface: 127.0.0.1@5353\r\n"],
			'IPv4 loopback on the plain port'             => ["server:\ninterface: 127.0.0.1@5354"],
			'IPv6 loopback on the plain port'             => ["server:\ninterface: ::1@5354\n"],
			'quoted, plain port, with a comment'          => ["server:\ninterface: \"127.0.0.1@5354\"   # mine"],
			'expanded loopback on the proxy port'         => ["server:\ninterface: 127.0.0.2@5353"],
			'IPv4 wildcard on the proxy port'             => ["server:\ninterface: 0.0.0.0@5353"],
			'IPv6 wildcard on the proxy port'             => ["server:\ninterface: ::@5353"],
			'LAN address on the proxy port'               => ["server:\ninterface: 192.0.2.1@5353"],
			'scoped IPv6 address on the proxy port'       => ["server:\ninterface: fe80::1%em0@5353"],
			'IPv4 wildcard on the Listen Port'            => ["server:\ninterface: 0.0.0.0@53"],
			'LAN address on the Listen Port'              => ["server:\ninterface: 192.0.2.1@53"],
			'LAN address on a non-reserved port'          => ["server:\ninterface: 192.0.2.1@8053"],
			'loopback on a non-reserved port'             => ["server:\ninterface: 127.0.0.1@5300"],
			'wildcard without a port'                     => ["server:\ninterface: 0.0.0.0"],
			'interface-automatic'                         => ["server:\ninterface-automatic: yes"],
			'interface-automatic-ports on the proxy port' => ["server:\ninterface-automatic-ports: 5353"],
			'after another directive on the same line'    => ["prefetch: yes interface: 0.0.0.0@53"],
			'after a lone CR'                             => ["server:\rinterface: 0.0.0.0@53"],
			'an interface after a quoted hash'                  => ["server:\nlog-identity: \"#\" interface: 0.0.0.0@5300"],
			'an interface after a hash inside a word'           => ["server:\nlog-identity: a#b interface: 0.0.0.0@5300"],
			'an interface after a single-quoted hash'           => ["server:\nlog-identity: '#' interface: 0.0.0.0@5300"],
			'an interface after an escaped quote inside quotes' => ["server:\nlog-identity: \"a\\\" # \" interface: 0.0.0.0@5300"],
			'an interface after a quoted phrase with a spaced hash' => ["server:\nlog-identity: \"a #\" interface: 10.0.0.1@53"],
			'an interface after a directive on its line'        => ["server:\nprefetch: yes interface: 0.0.0.0@5300"],
			'an outgoing-interface line (refused too: every interface key is)' => ["server:\noutgoing-interface: 192.0.2.1"],
			'the admin\'s control-interface'                    => ["remote-control:\n    control-enable: no\n    control-interface: 127.0.0.1"],
		];
	}

	/** @return array<string,array{0:string}> the admin's own `port:` lines: our clause's `port:` would override or be overridden by them */
	public static function userPortLines(): array
	{
		return [
			'plain'                    => ["server:\nport: 5300"],
			'indented, with a comment' => ["server:\n  port:   53   # mine\nprefetch: yes"],
			'no space after the colon' => ["server:\nport:5300\n"],
			'CRLF line endings'        => ["server:\r\nport: 5300\r\n"],
			'a tab after the colon'    => ["server:\nport:\t5300"],
			'the admin\'s tls-port'    => ["server:\ntls-port: 8530"],
			'the admin\'s https-port'  => ["server:\nhttps-port: 8443"],
			'a port after a directive on its line'        => ["server:\nprefetch: yes port: 5300"],
			'a port after the clause name'                => ["server: port: 5300"],
			'a port after a quoted hash'                  => ["server:\nlog-identity: \"#\" port: 5300"],
			'a port after a hash inside a word'           => ["server:\nlog-identity: a#b port: 5300"],
			'a port after an escaped space and a hash'    => ["server:\nlog-identity: a\\ #x port: 5300"],
			'a port after a single-quoted hash'           => ["server:\nlog-identity: '#' port: 5300"],
			'a port after an escaped quote inside quotes' => ["server:\nlog-identity: \"a\\\" # \" port: 5300"],
			'a port after an escaped single quote'        => ["server:\nlog-identity: 'a\\' # x' port: 5300"],
			'a port key after another option (Unbound rejects the line)' => ["server:\nlog-identity: port: 53"],
		];
	}

	/** @return array<string,array{0:string}> the admin's own `include:` lines, wherever they sit: the file they name can hold any listener, which the proxy cannot read */
	public static function userIncludeLines(): array
	{
		return [
			'include'                               => ["server:\ninclude: /tmp/extra.conf"],
			'include-toplevel'                      => ["server:\ninclude-toplevel: /tmp/extra.conf"],
			'include after a value on its line'     => ["server:\nlog-identity: \"x\" include: /tmp/extra.conf"],
			'include after a quoted hash'           => ["server:\nlog-identity: \"#\" include: /tmp/extra.conf"],
			'include with a space before its colon' => ["server:\ninclude : /tmp/extra.conf"],
			'an include-like word in quotes'        => ["server:\nlog-identity: \"include: x\""],
		];
	}

	/** @return array<string,array{0:string}> lines Unbound rejects: a quote or a backslash that does not end on its line */
	public static function unclosedLines(): array
	{
		return [
			'a double quote not closed on its line' => ["server:\nlog-identity: \"abc\nprefetch: yes"],
			'a single quote not closed on its line' => ["server:\nlog-identity: 'abc\nprefetch: yes"],
			'a backslash ending a line'             => ["server:\nlog-identity: abc\\\nprefetch: yes"],
		];
	}

	/** @return array<string,array{0:string}> lines that are not the admin's own `port:`: other option names, comments, and a quoted phrase with the word */
	public static function otherPortLines(): array
	{
		return [
			'proxy-protocol-port'           => ["server:\nproxy-protocol-port: 5300"],
			'outgoing-port-avoid'           => ["server:\noutgoing-port-avoid: 5353"],
			'commented out'                 => ["server:\n# port: 5300"],
			'a quoted phrase with the word' => ["server:\nlog-identity: \"my port 53\""],
		];
	}

	/** @return array<string,array{0:string}> lines that name an interface, port or include but bind nothing: a comment, quoted text, or a word with no colon */
	public static function nonInterfaceLines(): array
	{
		return [
			'a comment naming an interface'            => ["server:\n# interface: 0.0.0.0@53"],
			'a comment after a quoted value'           => ["server:\nlog-identity: \"x\" # interface: 0.0.0.0@53"],
			'a comment after a value on the same line' => ["server:\nprefetch: yes # interface: 0.0.0.0@5353"],
			'a comment naming an include'              => ["server:\n# include: /tmp/extra.conf"],
			'a quoted hash with no directive'          => ["server:\nlog-identity: \"# not a comment\""],
			'a quoted phrase with the word interface'  => ["server:\nlog-identity: \"my interface 0.0.0.0@5353\""],
		];
	}

	#[DataProvider('userInterfaceLines')]
	public function testEveryInterfaceDirectiveOfTheAdminsOwnIsRefused(string $custom): void
	{
		$this->assertNull($this->moved($custom, $why));
		$this->assertStringContainsString('Custom Options', (string) $why);
		$this->assertStringContainsString('interface:', (string) $why);
		$this->assertStringContainsString('Network Interfaces', (string) $why);
	}

	#[DataProvider('userPortLines')]
	public function testEveryPortDirectiveOfTheAdminsOwnIsRefused(string $custom): void
	{
		$this->assertNull($this->moved($custom, $why));
		$this->assertStringContainsString('port:', (string) $why);
		$this->assertStringContainsString('5354', (string) $why, 'it names the plain port the clause sets');
	}

	#[DataProvider('userIncludeLines')]
	public function testEveryIncludeOfTheAdminsOwnIsRefused(string $custom): void
	{
		$this->assertNull($this->moved($custom, $why));
		$this->assertStringContainsString('include:', (string) $why);
	}

	#[DataProvider('unclosedLines')]
	public function testALineUnboundRejectsIsRefused(string $custom): void
	{
		$this->assertNull($this->moved($custom, $why));
		$this->assertStringContainsString('quote', (string) $why);
	}

	#[DataProvider('otherPortLines')]
	#[DataProvider('nonInterfaceLines')]
	public function testALineThatIsNoListenerDirectiveDoesNotStopTheMove(string $custom): void
	{
		$moved = $this->moved($custom, $why);

		$this->assertNull($why);
		$this->assertStringStartsWith($custom . "\n", (string) base64_decode((string) $moved['custom_options']));
	}

	public function testAUsersOwnProxyProtocolLineIsNotOursSoOurClauseIsStillAdded(): void
	{
		$own = "server:\nproxy-protocol-port: 5353";

		$custom = (string) base64_decode((string) $this->moved($own)['custom_options']);

		$this->assertStringStartsWith($own . "\nserver:\n" . self::MARKER . "\n", $custom);
		$this->assertSame(1, substr_count($custom, self::MARKER . "\n"));
	}
}
