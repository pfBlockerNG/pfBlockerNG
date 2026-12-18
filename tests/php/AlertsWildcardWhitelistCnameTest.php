<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The Alerts whitelist also writes each CNAME target the lookup returns. In the wildcard form every target is written as
 * '.' + target, which covers the target and everything under it, so a target that is a public suffix (under the shipped
 * Public Suffix List; its PRIVATE section only while pfb_psl_include_private is on) is skipped and logged, like the posted name itself; the other targets and the main
 * entry are still written. The exact form writes every target as the single name it is.
 *
 * The whitelist block is cut out of the addwhitelistdom handler (from the CNAME lookup to the save) and run with a drill
 * fixture that answers with fixed CNAME records, as in AlertsCnameLookupArgvTest.
 */
final class AlertsWildcardWhitelistCnameTest extends TestCase
{
	private const ALERTS_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const PSL = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/core/share/dnsbl_psl';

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
	 * Run the handler's whitelist block for $domain with a drill that answers $targets as its CNAMEs. The cut ends inside
	 * the whitelist branch, which the eval closes.
	 *
	 * @param list<string> $targets
	 * @return array{whitelist: string, domains: list<string>, log: string}
	 */
	private function whitelistFor(string $domain, bool $wildcard, array $targets): array
	{
		$answer = '';
		foreach ($targets as $target) {
			$answer .= "{$domain}.\t300\tIN\tCNAME\t{$target}\n";
		}
		$drill = $this->fixture('drill', 'printf %s ' . escapeshellarg($answer) . "\n");
		$timeout = $this->fixture('timeout', "shift 5\n\"\$@\"\n");

		$source = (string) file_get_contents(self::ALERTS_PHP);
		$start = strpos($source, "\t\t\$cname_list = array();");
		$end = strpos($source, "\t\t\t// Save changes. Exact apex", $start === FALSE ? 0 : $start);
		$this->assertNotFalse($start, 'CNAME lookup block start anchor');
		$this->assertNotFalse($end, 'whitelist save anchor');
		$function = 'pfb_alerts_test_wl_cname_' . bin2hex(random_bytes(4));
		eval("function {$function}(string \$domain, bool \$wildcard): array { global \$pfb, \$g; "
			. '$dnsbl_exclude = FALSE; $descr = \'\'; '
			. substr($source, $start, $end - $start) . ' } return [$whitelist, $wl_domains]; }');

		$GLOBALS['pfb'] = [
			'extdns'    => '127.0.0.1',
			'drill'     => $drill,
			'timeout'   => $timeout,
			'dnsbl_psl' => self::PSL,
			'log'       => "{$this->tmp}/pfblockerng.log",
			'errlog'    => "{$this->tmp}/pfblockerng.errlog",
		];
		$GLOBALS['g'] = ['tmp_path' => $this->tmp];

		[$whitelist, $domains] = $function($domain, $wildcard);
		$log = is_file("{$this->tmp}/pfblockerng.log") ? (string) file_get_contents("{$this->tmp}/pfblockerng.log") : '';
		return ['whitelist' => $whitelist, 'domains' => $domains, 'log' => $log];
	}

	private function fixture(string $name, string $body): string
	{
		$path = "{$this->tmp}/{$name}";
		file_put_contents($path, "#!/bin/sh\n{$body}");
		chmod($path, 0755);
		return $path;
	}

	public function testWildcardSkipsAPublicSuffixTargetAndKeepsTheOthers(): void
	{
		$run = $this->whitelistFor('x.example.com', TRUE, ['co.uk.', 'cdn.example.net.', 's3.amazonaws.com.']);

		$this->assertSame(".x.example.com\r\n.cdn.example.net # CNAME for (x.example.com)", $run['whitelist']);
		$this->assertSame(['x.example.com', 'cdn.example.net'], $run['domains'], 'only the written names are reconciled');
		$this->assertStringContainsString('co.uk', $run['log'], 'the skipped target is logged');
		$this->assertStringContainsString('s3.amazonaws.com', $run['log'], 'the skipped target is logged');
	}

	public function testWildcardKeepsAPrivateSectionTargetWhileThatSectionIsOff(): void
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

		$this->assertSame(".x.example.com\r\n.s3.amazonaws.com # CNAME for (x.example.com)", $run['whitelist']);
		$this->assertStringContainsString('co.uk', $run['log'], 'the ICANN suffix is still skipped');
	}

	public function testWildcardWithOnlyASuffixTargetWritesTheMainEntryAlone(): void
	{
		$run = $this->whitelistFor('x.example.com', TRUE, ['co.uk.']);

		$this->assertSame('.x.example.com', $run['whitelist']);
	}

	public function testWildcardKeepsAnOrdinaryTarget(): void
	{
		$run = $this->whitelistFor('x.example.com', TRUE, ['cdn.example.net.']);

		$this->assertSame(".x.example.com\r\n.cdn.example.net # CNAME for (x.example.com)", $run['whitelist']);
		$this->assertSame('', $run['log']);
	}

	public function testExactFormWritesEveryTarget(): void
	{
		$run = $this->whitelistFor('x.example.com', FALSE, ['co.uk.', 'cdn.example.net.']);

		$this->assertSame("x.example.com\r\nwww.x.example.com\r\nco.uk # CNAME for (x.example.com)\r\n"
			. 'cdn.example.net # CNAME for (x.example.com)', $run['whitelist']);
	}
}
