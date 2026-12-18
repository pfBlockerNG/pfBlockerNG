<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * PR #4414 review round 4: DNS General's row check and DNS > Status's panels. A Normal row's hidden Hostname is no row and is not
 * checked; Core refusing a row marks it in error; a row's fallbacks speak of one server and carry no page ids; invalid UTF-8 is
 * substituted, never blanked; the check table carries no style of its own; the upstream panel says Down once, names an unused
 * server and a last error's time for screen readers; DNS > Status's check answers whether it checked, and nothing while pfB-DNS is off;
 * its 30 s refresh carries the upstream panel; Clear cache sits in the pfB-DNS Status overview.
 */
#[CoversFunction('pfb_dns_custom_rows_post')]
#[CoversFunction('pfb_dns_custom_row_check')]
#[CoversFunction('pfb_dns_server_check')]
#[CoversFunction('pfb_dns_server_check_table')]
#[CoversFunction('pfb_dns_upstream_panel')]
#[CoversFunction('pfb_dns_status_panel')]
final class PfbDnsRound4UiTest extends TestCase
{
	private const WWW = __DIR__ . '/../../src/usr/local/www/pfblockerng/';

	/** @var list<string> */
	private array $calls = [];

	protected function setUp(): void
	{
		$this->calls = [];
		$GLOBALS['pfb_test_core_call'] = function (string $method): array {
			$this->calls[] = $method;
			return ['status' => 0, 'body' => NULL, 'error' => 'down'];
		};
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_core_call']);
	}

	public function testANormalRowsHiddenHostnameIsNoRowAndIsNotChecked(): void
	{
		$this->assertSame([], pfb_dns_custom_rows_post(['pfb_dns_server_transport-0' => 'normal', 'pfb_dns_server_host-0' => 'dns.example',
			'pfb_dns_server_address-0' => '', 'pfb_dns_server_descr-0' => '']), 'a Normal row holding only its hidden Hostname is no row');
		$this->assertSame(['ok' => TRUE, 'errors' => [], 'html' => ''], pfb_dns_custom_row_check(['transport' => 'normal', 'host' => 'dns.example', 'address' => '']));
		$this->assertSame([], $this->calls, 'Core was asked about a row that is none');
	}

	public function testCoreRefusingARowMarksItInError(): void
	{
		$GLOBALS['pfb_test_core_call'] = static fn (): array => ['status' => 400, 'body' => ['error' => ['code' => 'invalid_argument',
			'message' => 'the row cannot be checked', 'fieldErrors' => [['field' => 'row.host', 'message' => 'must be a DNS hostname']]]],
			'error' => 'invalid_argument'];

		$check = pfb_dns_custom_row_check(['transport' => 'dot', 'host' => 'dns.example', 'address' => '']);

		$this->assertSame(['pfBlockerNG Core refused the row: the row cannot be checked: must be a DNS hostname'], $check['errors']);
	}

	public function testARowsFallbackSpeaksOfOneServerAndCarriesNoPageId(): void
	{
		$html = pfb_dns_custom_row_check(['transport' => 'dot', 'host' => 'dns.example', 'address' => ''])['html'];

		$this->assertStringContainsString('pfBlockerNG Core did not answer, so the server was not checked.', $html);
		$this->assertStringNotContainsString('id="', $html, 'a row repeats no page id');
	}

	public function testInvalidUtf8IsSubstitutedNotBlanked(): void
	{
		$table = pfb_dns_server_check_table([['server' => 'dot://192.0.2.1:853', 'host' => "dns.\xff.example",
			'addresses' => [['address' => '192.0.2.1', 'works' => TRUE, 'transport' => 'dot']]]]);
		$panel = pfb_dns_upstream_panel(['serving' => TRUE, 'routes' => [['route' => 'default', 'servers' => [['server' => "dot://dns.\xff.example",
			'transport' => 'dot', 'up' => TRUE]]]]]);

		foreach (['the check table' => $table, 'the upstream panel' => $panel] as $what => $html) {
			$this->assertStringContainsString("dns.\u{FFFD}.example", $html, "{$what} keeps the name, the bad byte substituted");
		}
	}

	public function testTheCheckTableCarriesNoStyleAndEachPagePrintsItOnce(): void
	{
		$this->assertStringNotContainsString('<style', pfb_dns_server_check_table([]));
		$this->assertStringContainsString('.pfb-dns-check', pfb_dns_server_check_style());
		$this->assertStringContainsString('.pfb-dns-upstreams-table', pfb_dns_server_check_style());
		foreach (['pfblockerng_dns_general.php', 'pfblockerng_dns_status.php'] as $page) {
			$this->assertSame(1, substr_count((string) file_get_contents(self::WWW . $page), 'pfb_dns_server_check_style()'), $page);
		}
	}

	public function testTheUpstreamPanelSaysDownOnceAndNamesWhatItsSignsMean(): void
	{
		$html = pfb_dns_upstream_panel(['serving' => TRUE, 'routes' => [['route' => 'default', 'servers' => [
			['server' => 'udp://192.0.2.1:53', 'transport' => 'udp', 'up' => FALSE, 'downUntil' => '2026-12-04T13:00:30Z',
				'lastError' => 'udp: timeout', 'lastErrorAt' => '2026-12-04T13:00:01Z'],
			['server' => 'udp://192.0.2.2:53', 'up' => TRUE]]]]], strtotime('2026-12-04T13:00:06Z'));

		$this->assertStringNotContainsString('<span class="sr-only">Down</span>', $html, 'the time already says Down');
		$this->assertStringContainsString('<span aria-hidden="true" title="Not yet used">—</span><span class="sr-only">Not yet used</span>', $html);
		$this->assertMatchesRegularExpression('~udp: timeout <small>\(<time datetime="2026-12-04T13:00:01Z" title="[^"]*2026[^"]*">\d\d:\d\d:\d\d</time>\)</small>~',
			$html, 'the last error says when, with the date and zone');
		$this->assertStringContainsString('<div class="table-responsive pfb-dns-upstreams-table"><table class="table table-striped table-hover table-condensed">', $html);
	}

	public function testTheStatusCheckAnswersWhetherItCheckedAndNothingWhilePfbDnsIsOff(): void
	{
		$off = pfb_dns_server_check_answer(FALSE);
		$this->assertTrue($off['ok']);
		$this->assertStringContainsString('id="pfb-dns-servercheck-off"', $off['html']);
		$this->assertSame([], $this->calls, 'Core was asked while pfB-DNS is off');

		$down = pfb_dns_server_check_answer(TRUE);
		$this->assertFalse($down['ok'], 'Core did not answer: nothing was checked');
		$this->assertStringContainsString('pfBlockerNG Core did not answer, so the servers were not checked.', $down['html']);

		$GLOBALS['pfb_test_core_call'] = static fn (): array => ['status' => 200, 'body' => ['servers' => []], 'error' => NULL];
		$up = pfb_dns_server_check_answer(TRUE);
		$this->assertTrue($up['ok']);
		$this->assertMatchesRegularExpression('/\A\d\d:\d\d:\d\d\z/', $up['checkedAt'], 'the box says when it checked');

		$page = (string) file_get_contents(self::WWW . 'pfblockerng_dns_status.php');
		$this->assertStringContainsString("pfb_dns_server_check_answer(PfbConfig::read('dns/pfb_dns') === PfbToggle::On)", $page);
	}

	public function testTheStatusRefreshCarriesTheUpstreamPanel(): void
	{
		$GLOBALS['pfb_test_core_call'] = static fn (): array => ['status' => 200, 'body' => ['serving' => TRUE, 'routes' => [['route' => 'default',
			'servers' => [['server' => 'dot://192.0.2.9:853', 'transport' => 'dot', 'up' => TRUE]]]]], 'error' => NULL];
		$this->assertStringContainsString('dot://192.0.2.9:853', pfb_dns_upstream_state_panel());

		$page = (string) file_get_contents(self::WWW . 'pfblockerng_dns_status.php');
		$this->assertStringContainsString("'upstreams' => pfb_dns_upstream_state_panel()", $page, 'the refresh endpoint carries the panel');
		$this->assertStringContainsString("querySelectorAll('#pfb-dns-upstreams')", $page, 'the refresh script replaces it');
	}

	public function testClearCacheSitsInThePfbDnsStatusOverview(): void
	{
		$html = pfb_dns_status_panel(['service' => 'Running', 'mode' => 'standalone', 'transports' => NULL, 'active' => TRUE, 'dnsbl' => FALSE, 'name' => ''],
			'<form id="pfb-dns-clear-cache"></form>');

		$this->assertMatchesRegularExpression('~<tr id="pfb-dns-status-cache"><th>Cache</th><td>Unavailable <form id="pfb-dns-clear-cache"></form></td></tr></table></div>~s', $html);
	}
}
