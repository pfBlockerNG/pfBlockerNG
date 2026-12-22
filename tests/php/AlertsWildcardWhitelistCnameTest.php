<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The Alerts whitelist also writes each CNAME target the lookup returns, as the single name it is, in both the wildcard
 * and the exact form: the wildcard option covers the domain the administrator named, never what lies under a target
 * the domain's zone owner chose. A target that is a public suffix (the PRIVATE section of the list counts only while
 * pfb_psl_include_private is on) is written in neither form (an exact entry for it does nothing useful); it is logged,
 * and the page names it as refused. (That only the named domain is reconciled
 * against the DNSBL Group Custom_Lists is pinned by
 * AlertsCnameTargetExactEntryTest.)
 *
 * The whitelist block is cut out of the addwhitelistdom handler (from the CNAME lookup to the save) and run with a drill
 * fixture that answers with fixed CNAME records, as in AlertsCnameLookupArgvTest.
 */
final class AlertsWildcardWhitelistCnameTest extends TestCase
{
	private const ALERTS_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const PSL = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/dnsbl_psl';

	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_alerts_wl_cname_' . bin2hex(random_bytes(6));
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
	 * Run the handler's whitelist block for $domain with a drill that answers $targets as its CNAME chain. The cut ends inside
	 * the whitelist branch, which the eval closes.
	 *
	 * @param list<string> $targets
	 * @return array{whitelist: string, log: string}
	 */
	private function whitelistFor(string $domain, bool $wildcard, array $targets): array
	{
		// drill's ANSWER section: the CNAME chain $domain -> $targets[0] -> $targets[1] ...
		$answer = ";; ANSWER SECTION:\n";
		$owner = "{$domain}.";
		foreach ($targets as $target) {
			$answer .= "{$owner}\t300\tIN\tCNAME\t{$target}\n";
			$owner = $target;
		}
		$answer .= "\n";
		$drill = $this->fixture('drill', 'printf %s ' . escapeshellarg($answer) . "\n");
		$timeout = $this->fixture('timeout', "shift 5\n\"\$@\"\n");

		$source = (string) file_get_contents(self::ALERTS_PHP);
		$start = strpos($source, "\t\t\$cname_list = \$wl_cnames;");
		$end = strpos($source, "\t\t\t// Save changes. Exact apex", $start === FALSE ? 0 : $start);
		$this->assertNotFalse($start, 'CNAME lookup block start anchor');
		$this->assertNotFalse($end, 'whitelist save anchor');
		$function = 'pfb_alerts_test_wl_cname_' . bin2hex(random_bytes(4));
		eval("function {$function}(string \$domain, bool \$wildcard): string { global \$pfb, \$g; \$wl_cnames = pfb_alerts_cname_lookup(\$domain, \$pfb['extdns']); "
			. '$dnsbl_exclude = FALSE; $descr = \'\'; $clists = [\'dnsblwhitelist\' => [\'data\' => []]]; '
			. substr($source, $start, $end - $start) . ' } return $whitelist; }');

		$GLOBALS['pfb'] = [
			'extdns'    => '127.0.0.1',
			'drill'     => $drill,
			'timeout'   => $timeout,
			'dnsbl_psl' => self::PSL,
			'log'       => "{$this->tmp}/pfblockerng.log",
			'errlog'    => "{$this->tmp}/pfblockerng.errlog",
		];
		$GLOBALS['g'] = ['tmp_path' => $this->tmp];

		$whitelist = $function($domain, $wildcard);
		$log = is_file("{$this->tmp}/pfblockerng.log") ? (string) file_get_contents("{$this->tmp}/pfblockerng.log") : '';
		return ['whitelist' => $whitelist, 'log' => $log];
	}

	private function fixture(string $name, string $body): string
	{
		$path = "{$this->tmp}/{$name}";
		file_put_contents($path, "#!/bin/sh\n{$body}");
		chmod($path, 0755);
		return $path;
	}

	public function testWildcardRefusesAPublicSuffixTargetAndWritesTheRestExact(): void
	{
		$run = $this->whitelistFor('x.example.com', TRUE, ['co.uk.', 'cdn.example.net.', 's3.amazonaws.com.']);

		$this->assertSame(".x.example.com\r\ncdn.example.net # CNAME for (x.example.com)", $run['whitelist']);
		$this->assertStringContainsString('CNAME [ co.uk ] for [ x.example.com ] not whitelisted: it is a whole public suffix', $run['log']);
		$this->assertStringContainsString('CNAME [ s3.amazonaws.com ] for [ x.example.com ] not whitelisted: it is a whole public suffix', $run['log']);
	}

	public function testAPrivateSectionTargetIsWrittenWhileThatSectionIsOff(): void
	{
		$hadConfig = array_key_exists('config', $GLOBALS);
		$savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
		try {
			PfbConfig::write('dnsbl/pfb_psl_include_private', PfbToggle::Off);
			$run = $this->whitelistFor('x.example.com', TRUE, ['co.uk.', 's3.amazonaws.com.']);
		} finally {
			if ($hadConfig) {
				$GLOBALS['config'] = $savedConfig;
			} else {
				unset($GLOBALS['config']);
			}
		}

		$this->assertSame(".x.example.com\r\ns3.amazonaws.com # CNAME for (x.example.com)", $run['whitelist']);
		$this->assertStringContainsString('CNAME [ co.uk ] for [ x.example.com ] not whitelisted: it is a whole public suffix', $run['log']);
	}

	public function testWildcardWritesAnOrdinaryTargetExact(): void
	{
		$run = $this->whitelistFor('x.example.com', TRUE, ['cdn.example.net.']);

		$this->assertSame(".x.example.com\r\ncdn.example.net # CNAME for (x.example.com)", $run['whitelist']);
	}

	public function testExactFormRefusesAPublicSuffixTarget(): void
	{
		$run = $this->whitelistFor('x.example.com', FALSE, ['co.uk.', 'cdn.example.net.']);

		$this->assertSame("x.example.com\r\nwww.x.example.com\r\ncdn.example.net # CNAME for (x.example.com)", $run['whitelist']);
		$this->assertStringContainsString('CNAME [ co.uk ] for [ x.example.com ] not whitelisted: it is a whole public suffix', $run['log']);
	}
}
