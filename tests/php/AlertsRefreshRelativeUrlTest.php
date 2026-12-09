<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #4510: the Alerts page's 60-second auto-refresh points at the page by a path relative to the host the browser
 * already uses, so the page never builds a URL from the request's Host header and never resolves that host to vet it.
 * Any Host (one no resolver knows, one that is hostile) gets the same refresh, and none of it reaches the markup.
 *
 * The page carries top-level execution, so the refresh block is eval-extracted from the real source.
 */
final class AlertsRefreshRelativeUrlTest extends TestCase
{
	private array $savedServer = [];
	private mixed $savedPfb = NULL;

	public static function setUpBeforeClass(): void
	{
		if (function_exists('pfb_alerts_oracle_refresh')) {
			return;
		}
		$src = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php');
		if (preg_match('/(if \(\$alertrefresh === PfbToggle::On\) \{.*?)\?>/s', $src, $m) !== 1) {
			throw new RuntimeException('test bootstrap: the Alerts refresh block was not found');
		}
		eval('function pfb_alerts_oracle_refresh($alertrefresh, $alert_view, $alert_summary, $stats_range, $filterfieldsarray): string {'
		    . ' global $pfb; ob_start(); try { ' . $m[1] . ' } finally { $out = (string) ob_get_clean(); } return $out; }');
	}

	protected function setUp(): void
	{
		$this->savedServer = $_SERVER;
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
		$GLOBALS['pfb']['filterlogentries'] = FALSE;
		$GLOBALS['pfb_test_resolve_map'] = [];
	}

	protected function tearDown(): void
	{
		$_SERVER = $this->savedServer;
		$GLOBALS['pfb'] = $this->savedPfb;
	}

	private static function refreshFor(string $scheme, string $host, string $view = 'alert'): string
	{
		$_SERVER['REQUEST_SCHEME'] = $scheme;
		$_SERVER['HTTP_HOST'] = $host;
		return pfb_alerts_oracle_refresh(PfbToggle::On, $view, TRUE, '24', []);
	}

	public function testTheRefreshIsRelativeWhateverHostTheRequestNamed(): void
	{
		$want = "<meta id=\"AlertRefresh\" http-equiv=\"refresh\" content=\"60;url=/pfblockerng/pfblockerng_alerts.php\" />\n";
		foreach ([['https', 'firewall.home.arpa'], ['http', 'firewall.home.arpa:8080'], ['https', '192.0.2.1'],
		    ['https', 'evil.example"><script>alert(1)</script>'], ['', '']] as [$scheme, $host]) {
			$this->assertSame($want, self::refreshFor($scheme, $host), "Host {$host}");
		}
	}

	public function testTheRefreshKeepsTheViewAndTheFilter(): void
	{
		$this->assertSame("<meta id=\"AlertRefresh\" http-equiv=\"refresh\" content=\"60;url=/pfblockerng/pfblockerng_alerts.php?view=dnsbl_stat&range=24\" />\n",
		    self::refreshFor('https', 'firewall.home.arpa', 'dnsbl_stat'));
		$GLOBALS['pfb']['filterlogentries'] = TRUE;
		$out = pfb_alerts_oracle_refresh(PfbToggle::On, 'alert', FALSE, '24', ['srcip' => '192.0.2.9']);
		$this->assertSame('<meta id="AlertRefresh" http-equiv="refresh" content="60;url=/pfblockerng/pfblockerng_alerts.php?refresh='
		    . urlencode(json_encode(['srcip' => '192.0.2.9'])) . "\" />\n", $out);
	}

	public function testNoRefreshWhenAutoRefreshIsOff(): void
	{
		$this->assertSame('', pfb_alerts_oracle_refresh(PfbToggle::Off, 'alert', FALSE, '24', []));
	}
}
