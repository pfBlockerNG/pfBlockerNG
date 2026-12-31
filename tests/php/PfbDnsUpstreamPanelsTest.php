<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #4410: DNS > Status shows each upstream server's state as Core reports it, and whether each encrypted server in use works
 * (owner, 2026-12-04): a table of a row per address it was asked at, its transport, a green check or a red cross, and why not; a host
 * the bootstrap did not resolve is one row, not checked.
 */
#[CoversFunction('pfb_dns_upstream_panel')]
#[CoversFunction('pfb_dns_server_check_table')]
#[CoversFunction('pfb_dns_server_check')]
final class PfbDnsUpstreamPanelsTest extends TestCase
{
	private const GREEN = 'fa-check-circle text-success';
	private const RED = 'fa-times-circle text-danger';

	/**
	 * The table's rows, each a list of its cells: the Works cell as works, fails or its text, the others as their text.
	 *
	 * @return list<list<string>>
	 */
	public static function rows(string $html): array
	{
		preg_match_all('~<tr>(.*?)</tr>~s', preg_replace('~<thead>.*?</thead>~s', '', $html), $rows);
		$out = [];
		foreach ($rows[1] as $row) {
			if (preg_match_all('~<td>(.*?)</td>~s', $row, $cells) > 0) {
				$out[] = array_map(static fn (string $cell): string => str_contains($cell, self::GREEN) ? 'works'
				    : (str_contains($cell, self::RED) ? 'fails' : html_entity_decode(strip_tags($cell))), $cells[1]);
			}
		}
		return $out;
	}

	public function testEachAddressOfAServerIsARowThatSaysWhetherItWorksOverWhichTransportOrWhyNot(): void
	{
		$html = pfb_dns_server_check_table([['server' => 'auto://dns.test', 'host' => 'dns.test', 'addresses' => [
			['address' => '192.0.2.1', 'works' => TRUE, 'transport' => 'doh3'],
			['address' => '192.0.2.2', 'works' => TRUE, 'transport' => 'dot', 'rcode' => 'NXDOMAIN'],
			['address' => '192.0.2.3', 'works' => FALSE, 'transport' => 'auto', 'reason' => "doq: timeout\ndot: x509: certificate signed by unknown authority"],
			['address' => '192.0.2.4', 'works' => FALSE, 'transport' => 'dot', 'rcode' => 'REFUSED', 'reason' => 'REFUSED'],
		]], ['server' => 'dot://9.9.9.9:853', 'host' => '', 'addresses' => [['address' => '9.9.9.9', 'works' => TRUE, 'transport' => 'dot']]]]);

		$this->assertSame(1, preg_match('~<thead><tr><th scope="col">Server</th><th scope="col">Address</th><th scope="col">Transport</th>'
			. '<th scope="col" class="text-center">Works</th><th scope="col">Reason</th></tr></thead>~', $html), 'the columns: Server, Address, Transport, Works, Reason');
		$this->assertSame([
			['dns.test', '192.0.2.1', 'DoH3 (HTTP/3)', 'works', ''],
			['dns.test', '192.0.2.2', 'DoT', 'works', 'NXDOMAIN'],
			['dns.test', '192.0.2.3', 'Encrypted (Auto)', 'fails', 'doq: timeoutdot: x509: certificate signed by unknown authority'],
			['dns.test', '192.0.2.4', 'DoT', 'fails', 'REFUSED'],
			['9.9.9.9', '9.9.9.9', 'DoT', 'works', ''],
		], self::rows($html), 'one row per address; an IP-only server is named by its IP');
		$this->assertStringContainsString('doq: timeout<br>dot: x509', $html, 'each transport\'s reason on a line of its own');
		$this->assertStringContainsString('class="table table-striped table-hover table-condensed"', $html, 'the page\'s table classes');
		$this->assertStringContainsString('<caption class="sr-only">Server Check</caption>', $html);
		$this->assertSame(5, substr_count($html, '<span class="sr-only">Works</span>') + substr_count($html, '<span class="sr-only">Does not work</span>'));
	}

	public function testAHostTheBootstrapDidNotResolveIsOneRowThatDoesNotWork(): void
	{
		$html = pfb_dns_server_check_table([['server' => 'dot://dns.test', 'host' => 'dns.test', 'addresses' => [],
			'reason' => 'the bootstrap servers did not resolve dns.test']]);

		$this->assertSame([['dns.test', '—', 'DoT', 'fails', 'the bootstrap servers did not resolve dns.test']], self::rows($html));
	}

	public function testNoServerMakesNoEmptyTableBody(): void
	{
		$this->assertStringNotContainsString('<tbody', pfb_dns_server_check_table([]), 'pfSenseHelpers fills an empty tbody with a blank row');
	}

	/** @return array<string, array{array{status: int, body: mixed, error: ?string}, string}> */
	public static function coreReplies(): array
	{
		$server = ['server' => 'dot://dns.test', 'host' => 'dns.test', 'addresses' => [['address' => '192.0.2.1', 'works' => TRUE, 'transport' => 'dot']]];
		return [
			'the servers checked' => [['status' => 200, 'body' => ['servers' => [$server]], 'error' => NULL], pfb_dns_server_check_table([$server])],
			'no server in use' => [['status' => 200, 'body' => ['servers' => []], 'error' => NULL],
				'<p id="pfb-dns-servercheck-none">Nothing to check: pfB-DNS sends no queries to upstream servers itself at the moment.</p>'],
			'Core not answering' => [['status' => 0, 'body' => NULL, 'error' => 'timeout'],
				'<div class="alert alert-warning" id="pfb-dns-servercheck-unavailable">The servers were not checked: the pfBlockerNG service did not answer.</div>'],
			// Issue #6424: Core runs and says why it checked nothing
			'Core answering with an error' => [['status' => 503, 'body' => ['error' => ['code' => 'unavailable', 'message' => 'interfaces, <resolver> cannot be read']], 'error' => NULL],
				'<div class="alert alert-warning" id="pfb-dns-servercheck-unavailable">The servers were not checked: unavailable: interfaces, &lt;resolver&gt; cannot be read.</div>'],
			'Core answering with an error that has no reason' => [['status' => 503, 'body' => [], 'error' => NULL],
				'<div class="alert alert-warning" id="pfb-dns-servercheck-unavailable">The servers were not checked: the pfBlockerNG service answered 503.</div>'],
			'Core answering 200 with an error and no servers' => [['status' => 200, 'body' => ['error' => ['code' => 'bad']], 'error' => NULL],
				'<div class="alert alert-warning" id="pfb-dns-servercheck-unavailable">The servers were not checked: the pfBlockerNG service did not answer.</div>'],
			'Core answering 200 without the servers' => [['status' => 200, 'body' => ['other' => 1], 'error' => NULL],
				'<div class="alert alert-warning" id="pfb-dns-servercheck-unavailable">The servers were not checked: the pfBlockerNG service did not answer.</div>'],
		];
	}

	/** @param array{status: int, body: mixed, error: ?string} $reply */
	#[DataProvider('coreReplies')]
	public function testTheServerCheckShowsCoresTableOrWhyThereIsNone(array $reply, string $html): void
	{
		$this->assertSame($html, pfb_dns_server_check($reply));
	}

	public function testTheUpstreamPanelShowsEachServersTransportHealthAndLastErrorEscaped(): void
	{
		$this->assertStringContainsString('<div class="alert alert-warning" id="pfb-dns-upstreams-unavailable">', pfb_dns_upstream_panel(NULL), 'Core did not answer');
		$this->assertStringContainsString('id="pfb-dns-upstreams-none"', pfb_dns_upstream_panel(['serving' => FALSE, 'routes' => NULL]));
		$html = pfb_dns_upstream_panel(['serving' => TRUE, 'unbound' => TRUE, 'fallbackActive' => TRUE, 'routes' => [
			['route' => 'fallback', 'servers' => [['server' => 'encrypted://192.0.2.1#dns.test', 'transport' => 'doh2', 'up' => TRUE,
				'lastError' => 'doq: <timeout>', 'lastErrorAt' => '2026-12-04T13:00:01Z'], ['server' => 'udp://192.0.2.2:53', 'up' => TRUE]]],
			['route' => 'domain:corp.example', 'servers' => [['server' => 'udp://10.0.0.53:53', 'transport' => 'udp', 'up' => FALSE,
				'downUntil' => '2026-12-04T13:00:30Z', 'lastError' => 'udp: timeout'], ['server' => 'udp://10.0.0.54:53', 'transport' => 'udp', 'up' => FALSE,
				'downUntil' => '2026-12-04T13:00:00Z']]]]], strtotime('2026-12-04T13:00:06Z'));
		$this->assertStringContainsString('Fallback (in use)', $html);
		$this->assertStringContainsString('corp.example', $html);
		$this->assertStringContainsString('DoH2 (HTTP/2)', $html);
		$this->assertMatchesRegularExpression('~<span class="text-muted">doq: &lt;timeout&gt; <small>\(<time datetime="2026-12-04T13:00:01Z" title="[^"]*">\d\d:\d\d:\d\d</time>\)</small></span>~', $html,
			'the last error of a server that is up again, escaped and muted, with its time');
		$this->assertMatchesRegularExpression('~<time datetime="2026-12-04T13:00:30Z" title="[^"]*2026[^"]*">Down \(24s left, until \d\d:\d\d:\d\d\)</time>~', $html);
		$this->assertStringContainsString('>Down (retrying soon)</time>', $html, 'a rest already over');
		$this->assertStringContainsString('<span aria-hidden="true" title="Not yet used">—</span><span class="sr-only">Not yet used</span>', $html, 'a server not asked yet');
		$this->assertStringContainsString('<td>udp: timeout</td>', $html, 'the last error of a server that is down, not muted');
		$this->assertStringContainsString('<th scope="col">Server</th>', $html);
	}
}
