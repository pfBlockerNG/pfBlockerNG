<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Whitelisting a domain from the Alerts tab also whitelists its associated CNAMEs: the targets of the CNAME chain the
 * external resolver returns for that domain. The CNAMEs taken are exactly that chain, read from drill's ANSWER
 * section: it starts at the looked-up name and each record's owner is the previous target. A CNAME record in another
 * section, or one whose owner is not on the chain, is not an associated CNAME and is not whitelisted.
 *
 * The lookup block is cut out of the addwhitelistdom handler (same anchors as AlertsCnameLookupArgvTest) and run with
 * a drill fixture that prints a fixed drill reply.
 */
final class AlertsCnameAnswerChainTest extends TestCase
{
	private const ALERTS_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php';

	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_alerts_cname_chain_' . bin2hex(random_bytes(6));
		mkdir($this->tmp, 0777, TRUE);
		foreach (['pfb', 'g'] as $name) {
			$this->savedGlobals[$name] = $GLOBALS[$name] ?? NULL;
		}
	}

	protected function tearDown(): void
	{
		foreach ($this->savedGlobals as $name => $value) {
			$GLOBALS[$name] = $value;
		}
		rmdir_recursive($this->tmp);
	}

	/**
	 * A drill reply for $qname with $answer, $authority and $additional as the record lines of each section.
	 *
	 * @param list<string> $answer
	 * @param list<string> $authority
	 * @param list<string> $additional
	 */
	private static function reply(string $qname, array $answer, array $authority = [], array $additional = []): string
	{
		return ";; ->>HEADER<<- opcode: QUERY, rcode: NOERROR, id: 4242\n"
			. ";; flags: qr rd ra ; QUERY: 1, ANSWER: " . count($answer) . ', AUTHORITY: ' . count($authority)
			. ', ADDITIONAL: ' . count($additional) . "\n"
			. ";; QUESTION SECTION:\n;; {$qname}.\tIN\tA\n\n"
			. ";; ANSWER SECTION:\n" . implode('', array_map(static fn (string $l): string => "{$l}\n", $answer)) . "\n"
			. ";; AUTHORITY SECTION:\n" . implode('', array_map(static fn (string $l): string => "{$l}\n", $authority)) . "\n"
			. ";; ADDITIONAL SECTION:\n" . implode('', array_map(static fn (string $l): string => "{$l}\n", $additional)) . "\n"
			. ";; Query time: 12 msec\n;; SERVER: 127.0.0.1\n;; WHEN: Fri Dec 11 12:00:00 2026\n;; MSG SIZE  rcvd: 120\n";
	}

	/** @return list<string> the CNAMEs the handler's lookup returns for $domain when drill prints $reply */
	private function cnamesFor(string $domain, string $reply): array
	{
		$reply_file = "{$this->tmp}/reply.txt";
		file_put_contents($reply_file, $reply);
		$drill = $this->fixture('drill', 'cat ' . escapeshellarg($reply_file) . "\n");
		$timeout = $this->fixture('timeout', "shift 5\n\"\$@\"\n");

		$source = (string) file_get_contents(self::ALERTS_PHP);
		$start = strpos($source, "\t\t\$cname_list = array();");
		$end = strpos($source, "\n\t\t// Remove 'www.' prefix", $start === FALSE ? 0 : $start);
		$this->assertNotFalse($start, 'CNAME lookup block start anchor');
		$this->assertNotFalse($end, 'CNAME lookup block end anchor');
		$function = 'pfb_alerts_test_cname_chain_' . bin2hex(random_bytes(4));
		eval("function {$function}(string \$domain): array { global \$pfb, \$g; "
			. substr($source, $start, $end - $start) . ' return $cname_list; }');

		$GLOBALS['pfb'] = [
			'extdns'  => '127.0.0.1',
			'drill'   => $drill,
			'timeout' => $timeout,
			'log'     => "{$this->tmp}/pfblockerng.log",
			'errlog'  => "{$this->tmp}/pfblockerng.errlog",
		];
		$GLOBALS['g'] = ['tmp_path' => $this->tmp];

		return array_values($function($domain));
	}

	private function fixture(string $name, string $body): string
	{
		$path = "{$this->tmp}/{$name}";
		file_put_contents($path, "#!/bin/sh\n{$body}");
		chmod($path, 0755);
		return $path;
	}

	/**
	 * Given  a reply whose answer is the chain x.example.com -> edge.example.net -> cdn.example.org -> an address
	 * When   x.example.com is whitelisted
	 * Then   both chain targets are its associated CNAMEs, in chain order
	 */
	public function testTheChainFromTheNameGivesItsCnames(): void
	{
		$reply = self::reply('x.example.com', [
			"x.example.com.\t300\tIN\tCNAME\tedge.example.net.",
			"edge.example.net.\t300\tIN\tCNAME\tcdn.example.org.",
			"cdn.example.org.\t300\tIN\tA\t192.0.2.10",
		]);

		$this->assertSame(['edge.example.net', 'cdn.example.org'], $this->cnamesFor('x.example.com', $reply));
	}

	/**
	 * Given  a reply whose answer is the chain x.example.com -> edge.example.net, plus CNAME records for other owners
	 *        in the answer, authority and additional sections, and a TXT record that mentions CNAME
	 * When   x.example.com is whitelisted
	 * Then   only edge.example.net is an associated CNAME
	 */
	public function testCnameRecordsOffTheChainAreNotItsCnames(): void
	{
		$reply = self::reply(
			'x.example.com',
			[
				"x.example.com.\t300\tIN\tCNAME\tedge.example.net.",
				"other.example.com.\t300\tIN\tCNAME\telsewhere.example.",
				"edge.example.net.\t300\tIN\tA\t192.0.2.10",
				"edge.example.net.\t300\tIN\tTXT\t\"CNAME tracker.example\"",
			],
			["example.net.\t300\tIN\tCNAME\tauthority.example."],
			["ns.example.net.\t300\tIN\tCNAME\tadditional.example."],
		);

		$this->assertSame(['edge.example.net'], $this->cnamesFor('x.example.com', $reply));
	}

	/**
	 * Given  a reply whose answer ends the chain at edge.example.net, and an additional-section record that would
	 *        carry the chain on from edge.example.net
	 * When   x.example.com is whitelisted
	 * Then   the chain ends with the answer: a record outside the ANSWER section never extends it
	 */
	public function testARecordOutsideTheAnswerNeverExtendsTheChain(): void
	{
		$reply = self::reply(
			'x.example.com',
			["x.example.com.\t300\tIN\tCNAME\tedge.example.net.", "edge.example.net.\t300\tIN\tA\t192.0.2.10"],
			["edge.example.net.\t300\tIN\tCNAME\tauthority.example."],
			["edge.example.net.\t300\tIN\tCNAME\tadditional.example."],
		);

		$this->assertSame(['edge.example.net'], $this->cnamesFor('x.example.com', $reply));
	}

	/**
	 * Given  a reply whose owner names differ in letter case from the looked-up name
	 * When   x.example.com is whitelisted
	 * Then   the chain is still followed: DNS names compare without case
	 */
	public function testTheChainIsFollowedWithoutLetterCase(): void
	{
		$reply = self::reply('x.example.com', [
			"X.Example.COM.\t300\tIN\tCNAME\tEdge.Example.net.",
			"edge.example.NET.\t300\tIN\tCNAME\tcdn.example.org.",
		]);

		$this->assertSame(['Edge.Example.net', 'cdn.example.org'], $this->cnamesFor('x.example.com', $reply));
	}

	/**
	 * Given  a reply whose CNAME records loop back to an earlier name
	 * When   x.example.com is whitelisted
	 * Then   each name is taken once and the lookup ends
	 */
	public function testALoopingChainEnds(): void
	{
		$reply = self::reply('x.example.com', [
			"x.example.com.\t300\tIN\tCNAME\ta.example.net.",
			"a.example.net.\t300\tIN\tCNAME\tb.example.net.",
			"b.example.net.\t300\tIN\tCNAME\ta.example.net.",
		]);

		$this->assertSame(['a.example.net', 'b.example.net'], $this->cnamesFor('x.example.com', $reply));
	}

	/**
	 * Given  a reply with an address and no CNAME
	 * When   x.example.com is whitelisted
	 * Then   it has no associated CNAME
	 */
	public function testAnAnswerWithoutCnameGivesNone(): void
	{
		$reply = self::reply('x.example.com', ["x.example.com.\t300\tIN\tA\t192.0.2.10"]);

		$this->assertSame([], $this->cnamesFor('x.example.com', $reply));
	}
}
