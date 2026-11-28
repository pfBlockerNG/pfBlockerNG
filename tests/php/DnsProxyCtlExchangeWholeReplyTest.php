<?php

declare(strict_types=1);

require_once __DIR__ . '/support/ControlSocketStandIn.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #3625 -- pfb_dns_proxy_ctl_exchange() in whole-reply mode ($whole = TRUE), the read the applied status
 * (pfb_dns_proxy_applied_status()) takes: the reply is all the gateway sends, written in one go before it closes. The stand-in
 * gateway is support/ControlSocketServer.php, a real Unix socket in a real process, on a virtual clock, so the bytes asserted are the
 * bytes a socket carried and no test waits. Intent pinned here:
 *   - a reply that arrives in pieces, or that has `ok` inside a line, is read as the gateway wrote it, up to the 64 KiB cap;
 *   - whatever is not a whole reply is a failure, never a partial reply: no socket, no answer in time, a hang-up or the cap before the
 *     final `ok`, a byte after the final line, or no hang-up by the timeout;
 *   - pfb_dns_proxy_host_port() spells a host and a port as the gateway prints them (compressed and bracketed IPv6, an IPv4-mapped
 *     address as the IPv4 one).
 */
#[CoversFunction('pfb_dns_proxy_ctl_exchange')]
#[CoversFunction('pfb_dns_proxy_host_port')]
final class DnsProxyCtlExchangeWholeReplyTest extends TestCase
{
	use ControlSocketStandIn;

	private const TIMEOUT = 0.3;
	private const CAP = 65536;
	private const LINES = 1800;

	private array $savedGlobals = [];

	protected function setUp(): void
	{
		$this->savedGlobals['pfb'] = [array_key_exists('pfb', $GLOBALS), $GLOBALS['pfb'] ?? NULL];
		$this->dir = sys_get_temp_dir() . '/pfb_dns_list_' . bin2hex(random_bytes(5));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
		$this->socket = "{$this->dir}/ctl.sock";
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'] ?? [], ['dns_proxy_ctl' => $this->socket]);
	}

	protected function tearDown(): void
	{
		$this->finish();
		$this->clocks = [];
		foreach ($this->savedGlobals as $name => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		$this->savedGlobals = [];
		rmdir_recursive($this->dir);
	}

	/**
	 * The whole-reply exchange as it comes out when the gateway writes $script (see onVirtualClock()), on the virtual clock.
	 *
	 * @param list<array{float,?string}> $script
	 * @return array{0: ?string, 1: float} the reply or NULL, and the virtual seconds it took
	 */
	private function askedWhen(array $script, float $timeout = self::TIMEOUT): array
	{
		$this->listen();
		[$namespace, $clock] = $this->onVirtualClock(['pfb_dns_proxy_ctl_exchange'], $script);
		[$reply] = ($namespace . '\\pfb_dns_proxy_ctl_exchange')("\xFF\xFF\xFF\xFA", $this->socket, $timeout, 'the applied status', [], TRUE);

		return [$reply, $clock->now()];
	}

	/** The reply when the gateway writes $reply in one go and hangs up, as the real one does. */
	private function replied(string $reply): ?string
	{
		return $this->askedWhen([[0.0, $reply], [0.0, NULL]])[0];
	}

	/** $count listening lines for distinct ports (1000 up), each 33 bytes while the ports have four digits: a listener is named once. */
	private static function listeningLines(int $count): string
	{
		$lines = '';
		for ($port = 1000; $port < 1000 + $count; $port++) {
			$lines .= "listening udp+tcp 127.0.0.1:{$port}\n";
		}

		return $lines;
	}

	/** The length of the one refused line's reason that makes replyOfLength($length) exactly $length bytes. */
	private static function reasonLengthFor(int $length): int
	{
		return $length - strlen(self::listeningLines(self::LINES)) - strlen("ok\n") - strlen("refused dot 192.0.2.1:853 \n");
	}

	/** A valid reply of exactly $length bytes: listening lines, then one refused line whose reason takes up the slack, then `ok`. */
	private static function replyOfLength(int $length): string
	{
		return self::listeningLines(self::LINES) . 'refused dot 192.0.2.1:853 ' . str_repeat('r', self::reasonLengthFor($length)) . "\nok\n";
	}

	public function testOkInsideAReasonIsTheReasonNotTheEndOfTheReply(): void
	{
		// Given a line that says ok twice
		$reply = $this->replied("refused dot 192.0.2.1:853 bind: ok ok\nok\n");

		// Then the line is kept whole, and the reply ends at the last line
		$this->assertSame("refused dot 192.0.2.1:853 bind: ok ok\nok", $reply);
	}

	public function testAReplyThatArrivesOneByteAtATimeWithinTheTimeoutIsReadWhole(): void
	{
		// Given a reply released byte by byte, a virtual millisecond apart, all within the timeout
		$reply = "listening udp+tcp 127.0.0.1:53\nrefused dot [2001:db8::1]:853 bind: ok\nok\n";
		$script = [...array_map(static fn (string $byte): array => [0.001, $byte], str_split($reply)), [0.0, NULL]];

		// When the reply is asked for
		[$got] = $this->askedWhen($script, 3.0);

		// Then it is read as if it came whole: no piece, not even a lone "o" or "ok", ended it early
		$this->assertSame(substr($reply, 0, -1), $got);
	}

	public function testAReplyOfExactlyTheCapIsReadWhole(): void
	{
		// Given a valid reply of exactly 64 KiB
		$reply = self::replyOfLength(self::CAP);
		$this->assertSame(self::CAP, strlen($reply), 'before: the reply is exactly the cap');

		// When the reply is asked for
		// Then it is read whole, the long line included
		$this->assertSame(substr($reply, 0, -1), $this->replied($reply), 'a reply that ends at the cap is read whole');
	}

	public function testTheLastByteOfAReplyOfExactlyTheCapArrivingOnItsOwnIsReadWhole(): void
	{
		// Given a valid reply of exactly 64 KiB whose final newline arrives after all the rest
		$reply = self::replyOfLength(self::CAP);

		// When the reply is asked for
		[$got] = $this->askedWhen([[0.0, substr($reply, 0, -1)], [0.001, "\n"], [0.0, NULL]]);

		// Then the byte that ends it at the cap is read: the cap is the count of bytes that may be read, not one fewer
		$this->assertSame(substr($reply, 0, -1), $got, 'the last byte of a reply of exactly the cap is read');
	}

	public function testNoControlSocketFails(): void
	{
		// Given nobody listens on the socket
		// When the reply is asked for
		[$reply, $why] = pfb_dns_proxy_ctl_exchange("\xFF\xFF\xFF\xFA", "{$this->dir}/nobody.sock", self::TIMEOUT, 'the applied status', [], TRUE);

		// Then the exchange fails and says why
		$this->assertNull($reply);
		$this->assertNotNull($why);
	}

	public function testAGatewayThatNeverAnswersFailsAtExactlyTheTimeout(): void
	{
		// Given a gateway that never writes
		[$reply, $took] = $this->askedWhen([]);

		// Then the exchange fails, given up on after exactly the timeout (virtual seconds)
		$this->assertNull($reply, 'no answer is a failed exchange');
		$this->assertEqualsWithDelta(self::TIMEOUT, $took, 1e-9, 'given up on after exactly the timeout');
	}

	public function testAReplyThatGoesOnAfterItsFinalLineFails(): void
	{
		// Given a gateway that writes `ok`, and a few virtual milliseconds later a whole reply, then hangs up
		// When the reply is asked for
		[$reply] = $this->askedWhen([[0.0, "ok\n"], [0.005, "listening dot 192.0.2.1:853\nok\n"], [0.0, NULL]]);

		// Then the exchange fails: the first `ok` is not the whole of what the gateway sent
		$this->assertNull($reply, 'expected a failed exchange (NULL), got ' . var_export($reply, TRUE));
	}

	public function testAValidReplyThatTheGatewayDoesNotHangUpAfterFailsAtExactlyTheTimeout(): void
	{
		// Given a gateway that writes a whole reply and keeps the connection open
		[$reply, $took] = $this->askedWhen([[0.0, "listening dot 192.0.2.1:853\nok\n"]]);

		// Then the exchange fails, given up on after exactly the timeout (virtual seconds): no hang-up, no end of the reply
		$this->assertNull($reply, 'expected a failed exchange (NULL), got ' . var_export($reply, TRUE));
		$this->assertEqualsWithDelta(self::TIMEOUT, $took, 1e-9, 'given up on after exactly the timeout');
	}

	/** @return array<string,array{list<array{float,?string}>}> what the gateway writes, and in what pieces, instead of a whole reply */
	public static function answersThatAreNotAWholeReply(): array
	{
		return [
			'lines with no final ok, then a hang-up' => [[[0.0, "listening udp+tcp 127.0.0.1:53\n"], [0.0, NULL]]],
			'lines with no final ok, then silence' => [[[0.0, "listening udp+tcp 127.0.0.1:53\n"]]],
			'more than 64 KiB of listening lines with no ok by the cap' => [[[0.0, self::listeningLines(2200)]]],
			'a valid reply one byte over the cap' => [[[0.0, self::replyOfLength(self::CAP + 1)]]],
			'the final ok has no newline, then silence' => [[[0.0, "listening udp+tcp 127.0.0.1:53\nok"]]],
			'the final ok has no newline, then a hang-up' => [[[0.0, "listening udp+tcp 127.0.0.1:53\nok"], [0.0, NULL]]],
		];
	}

	/** @param list<array{float,?string}> $script */
	#[DataProvider('answersThatAreNotAWholeReply')]
	public function testAnAnswerThatIsNotAWholeReplyFails(array $script): void
	{
		// Given a gateway that answers as the row says
		// When the reply is asked for
		[$reply] = $this->askedWhen($script);

		// Then the exchange fails, never a partial reply
		$this->assertNull($reply, 'expected a failed exchange (NULL), got ' . var_export($reply, TRUE));
	}

	/** @return array<string,array{string,string,string}> a host as an rc script or the gateway spells it, a port, and the host:port as the gateway prints it */
	public static function hostPorts(): array
	{
		return [
			'an IPv4 address' => ['127.0.0.1', '53', '127.0.0.1:53'],
			'an IPv6 address, compressed and bracketed' => ['2001:DB8:0:0:0:0:0:1', '53', '[2001:db8::1]:53'],
			'an IPv4-mapped address in dotted form' => ['::ffff:127.0.0.1', '53', '127.0.0.1:53'],
			'an IPv4-mapped address in hex form' => ['::FFFF:7f00:1', '53', '127.0.0.1:53'],
			'an IPv4-mapped wildcard' => ['::ffff:0.0.0.0', '853', '0.0.0.0:853'],
			// issue #3849: Go prints these bytes as [::c000:201]:53; go/pfb_dns_gateway/live_listen_spelling_linux_test.go pins that side
			'an IPv4-compatible address, which Go prints in hex' => ['::c000:201', '53', '[::192.0.2.1]:53'],
			'an address that is not mapped but has the same tail' => ['64:ff9b::7f00:1', '53', '[64:ff9b::7f00:1]:53'],
			'a text that is no address' => ['127.1', '53', '127.1:53'],
		];
	}

	#[DataProvider('hostPorts')]
	public function testHostPortSpellsAnAddressAsTheGatewayPrintsIt(string $host, string $port, string $printed): void
	{
		$this->assertSame($printed, pfb_dns_proxy_host_port($host, $port));
	}
}
