<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The Alerts whitelist CNAME lookup hands drill the domain only after `--`, so a logged name that starts with '-' is
 * always looked up as a name and never read as a drill option.
 *
 * The lookup block is cut out of the addwhitelistdom handler (same anchors as AlertsCnameLookupTimeoutTest) and run with
 * a drill fixture that records the argv it was given.
 */
final class AlertsCnameLookupArgvTest extends TestCase
{
	private const ALERTS_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php';

	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_alerts_cname_argv_' . bin2hex(random_bytes(6));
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

	/** @return list<string> the argv drill was started with */
	private function drillArgvFor(string $domain): array
	{
		$argv_file = "{$this->tmp}/drill.argv";
		$drill = $this->fixture('drill', "printf '%s\\n' \"\$@\" > " . escapeshellarg($argv_file) . "\n");
		$timeout = $this->fixture('timeout', "shift 5\n\"\$@\"\n");

		$source = (string) file_get_contents(self::ALERTS_PHP);
		$start = strpos($source, "\t\t\$cname_list = array();");
		$end = strpos($source, "\n\t\t// Remove 'www.' prefix", $start === FALSE ? 0 : $start);
		$this->assertNotFalse($start, 'CNAME lookup block start anchor');
		$this->assertNotFalse($end, 'CNAME lookup block end anchor');
		$function = 'pfb_alerts_test_cname_argv_' . bin2hex(random_bytes(4));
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

		$this->assertSame([], $function($domain), 'the fixture drill reports no CNAME');
		$this->assertFileExists($argv_file, 'drill was never started');
		return file($argv_file, FILE_IGNORE_NEW_LINES) ?: [];
	}

	private function fixture(string $name, string $body): string
	{
		$path = "{$this->tmp}/{$name}";
		file_put_contents($path, "#!/bin/sh\n{$body}");
		chmod($path, 0755);
		return $path;
	}

	public function testLeadingHyphenDomainIsLookedUpAsAName(): void
	{
		$this->assertSame(['--', '-x.example', '@127.0.0.1'], $this->drillArgvFor('-x.example'),
			'drill must see the end of its options before the domain');
	}

	public function testPlainDomainKeepsItsLookup(): void
	{
		$this->assertSame(['--', 'example.com', '@127.0.0.1'], $this->drillArgvFor('example.com'),
			'a plain domain is looked up against the external resolver as before');
	}
}
