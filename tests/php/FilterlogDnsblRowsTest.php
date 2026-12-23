<?php

declare(strict_types=1);

require_once __DIR__ . '/FilterlogDaemonTrait.php';

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #5711: the filter-log daemon copies every DNSBL row to unified.log and goes on after a firewall line that stops early.
 *
 * The daemon reads filter.log, dnsbl.log and dns_reply.log on one input. The DNSBL webserver's rows have 10 fields and
 * hold the client's request line and browser name.
 */
final class FilterlogDnsblRowsTest extends TestCase
{
	use FilterlogDaemonTrait;

	private const TRACKER = '5544001';

	/** @return array<string, array{0: string}> a dnsbl.log row as pfb_log_event() writes it in webserver mode */
	public static function webserverRows(): array
	{
		return [
			'DNSBL-Full, a browser name with two blanks' => ['DNSBL-Full,2026-10-10 05:02:12,ads.example.com,10.0.0.9,-|GET / HTTP/1.1|a b c,Unknown,Unknown,Unknown,Unknown,+'],
			'DNSBL-1x1' => ['DNSBL-1x1,2026-10-10 05:02:12,ads.example.com,10.0.0.7,-|GET /px.gif HTTP/1.1|Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0,DNSBL,ADs,ads.example.com,EasyList,+'],
			'DNSBL-JS' => ['DNSBL-JS,2026-10-10 05:02:12,ads.example.com,10.0.0.7,-|GET /a.js HTTP/1.1|curl/8.0,DNSBL,ADs,ads.example.com,EasyList,+'],
			'DNSBL-HTTPS' => ['DNSBL-HTTPS,2026-10-10 05:02:12,ads.example.com,10.0.0.7,Unknown,DNSBL,ADs,ads.example.com,EasyList,-'],
			'DNSBL-Unknown, an & in the browser name' => ['DNSBL-Unknown,2026-10-10 05:02:12,ads.example.com,10.0.0.7,a & "b",DNSBL,ADs,ads.example.com,EasyList,+'],
		];
	}

	/**
	 * Scenario: the DNSBL webserver logged a request, and a packet is blocked after it.
	 * Then unified.log has the row byte for byte, before the packet's own row,
	 * and the IP Block log has the packet only.
	 */
	#[DataProvider('webserverRows')]
	public function testAWebserverRowIsCopiedToTheUnifiedLogAndTheNextPacketIsLogged(string $row): void
	{
		$logs = $this->logsFor($row);

		$this->assertStringStartsWith($row . "\n" . 'Block,', $logs['unified'], "unified.log has the DNSBL row as written, then the packet\nunified.log:\n{$logs['unified']}");
		$this->assertOnlyThePacketIsInTheBlockLog($logs['block']);
	}

	/** @return array<string, array{0: string}> the event part of a filter.log line that stops early */
	public static function shortEvents(): array
	{
		return [
			'after the Tracker ID' => ['0,,,' . self::TRACKER],
			'after the Tracker ID, one no rule has' => ['1,1,1,1'],
			'after the action' => ['0,,,' . self::TRACKER . ',em0,match,block'],
			'after the direction' => ['0,,,' . self::TRACKER . ',em0,match,block,in'],
		];
	}

	/**
	 * Scenario: a filter.log line stops before the IP version, and a packet is blocked after it.
	 * Then the short line is skipped, no field it lacks is read, and the packet is logged.
	 */
	#[DataProvider('shortEvents')]
	public function testAFirewallLineThatStopsEarlyIsSkippedAndTheNextPacketIsLogged(string $event): void
	{
		$logs = $this->logsFor($this->bsdPrefix(time() - 60) . ' testfw filterlog[1]: ' . $event);

		$this->assertOnlyThePacketIsInTheBlockLog($logs['block']);
		$this->assertSame(1, substr_count($logs['unified'], "\n"), "unified.log has the packet only\nunified.log:\n{$logs['unified']}");
		// Reading a new Tracker ID warns once with that ID as the key; a missing field warns with its number, 0 to 23.
		$missing = preg_grep('/Undefined array key \d{1,2} /', explode("\n", $this->filterlogRawStderr));
		$this->assertSame([], array_values($missing ?: []), 'the daemon read no field the short line lacks');
	}

	/** @return array<string, string> the logs after the daemon read $line and then a blocked packet */
	private function logsFor(string $line): array
	{
		$packet = $this->filterlogLine([
			'tracker' => self::TRACKER,
			'src' => '203.0.113.10',
			'dport' => '8000',
			'stamp' => $this->bsdPrefix(time() - 60),
		], 'block');
		return $this->runFilterlogLines(
			[['tracker' => self::TRACKER, 'action' => 'block', 'alias' => 'pfB_Threats_v4']],
			[$line, $packet],
			['deny/Abuse_v4.txt' => "203.0.113.10\n"],
		)['logs'];
	}

	private function assertOnlyThePacketIsInTheBlockLog(string $log): void
	{
		$rows = $this->parseIpLog($log);
		$this->assertSame(
			[['alias' => 'pfB_Threats_v4', 'entry' => '203.0.113.10']],
			$this->projectRows($rows, ['alias', 'entry']),
			"ip_block.log has the blocked packet's row only\nrows:\n" . $this->formatRows($rows)
		);
	}
}
