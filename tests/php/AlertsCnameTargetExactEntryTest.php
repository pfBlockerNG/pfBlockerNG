<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Whitelisting a domain from the Alerts tab also whitelists its associated CNAMEs, and each CNAME target is whitelisted
 * as the single name it is: the wildcard option covers the domain the administrator named, never the subdomains of a
 * target the domain's zone owner chose. The same holds for the user's DNSBL Group Custom_Lists: whitelisting removes the
 * named domain (and its www. and wildcard forms) from them, and leaves any Custom_List row for a CNAME target in place.
 *
 * The whitelist block is cut out of the addwhitelistdom handler in two pieces (the CNAME lookup up to the whitelist save,
 * then the Custom_List reconcile) and run with a drill fixture that answers with a fixed CNAME chain.
 */
final class AlertsCnameTargetExactEntryTest extends TestCase
{
	private const ALERTS_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const PSL = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/dnsbl_psl';

	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_alerts_cname_exact_' . bin2hex(random_bytes(6));
		mkdir($this->tmp, 0777, TRUE);
		foreach (['pfb', 'g', 'config', 'pfb_test_write_config_calls'] as $name) {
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
	 * Whitelist $domain with a drill that answers $targets as its CNAME chain, against one DNSBL Group Custom_List that
	 * holds $custom_rows.
	 *
	 * @param list<string> $targets
	 * @param list<string> $custom_rows
	 * @return array{whitelist: string, custom: list<string>}
	 */
	private function whitelist(string $domain, bool $wildcard, array $targets, array $custom_rows = []): array
	{
		$answer = ";; ANSWER SECTION:\n";
		$owner = "{$domain}.";
		foreach ($targets as $target) {
			$answer .= "{$owner}\t300\tIN\tCNAME\t{$target}.\n";
			$owner = "{$target}.";
		}
		$answer .= "\n";
		$drill = $this->fixture('drill', 'printf %s ' . escapeshellarg($answer) . "\n");
		$timeout = $this->fixture('timeout', "shift 5\n\"\$@\"\n");

		$source = (string) file_get_contents(self::ALERTS_PHP);
		$lookup = $this->cut($source, "\t\t\$cname_list = \$wl_cnames;", "\t\t\t// Save changes. Exact apex");
		$reconcile = $this->cut($source, "\t\t\t\$cl_changed = array();", "\t\t\t// ADR-06: the user whitelist is applied at QUERY TIME");
		$function = 'pfb_alerts_test_cname_exact_' . bin2hex(random_bytes(4));
		eval("function {$function}(string \$domain, bool \$wildcard, array \$clists): array { global \$pfb, \$g; \$wl_cnames = pfb_alerts_cname_lookup(\$domain, \$pfb['extdns']); "
			. '$dnsbl_exclude = FALSE; $descr = \'\'; '
			. $lookup . $reconcile . ' } return [$whitelist, $clists]; }');

		$GLOBALS['pfb'] = [
			'extdns'    => '127.0.0.1',
			'drill'     => $drill,
			'timeout'   => $timeout,
			'dnsbl_psl' => self::PSL,
			'log'       => "{$this->tmp}/pfblockerng.log",
			'errlog'    => "{$this->tmp}/pfblockerng.errlog",
		];
		$GLOBALS['g'] = ['tmp_path' => $this->tmp];
		$GLOBALS['config'] = [];

		$data = [];
		foreach ($custom_rows as $row) {
			$data[$row] = "{$row}\r\n";
		}
		$clists = ['dnsblwhitelist' => ['data' => []], 'dnsbl' => [
			'DNSBL_Mine' => ['data' => $data, 'base64' => '', 'base64_idx' => 0],
			'options'    => ['DNSBL_Mine'],
		]];

		[$whitelist, $clists] = $function($domain, $wildcard, $clists);
		return ['whitelist' => $whitelist, 'custom' => array_keys($clists['dnsbl']['DNSBL_Mine']['data'])];
	}

	private function cut(string $source, string $from, string $to): string
	{
		$start = strpos($source, $from);
		$this->assertNotFalse($start, "anchor: {$from}");
		$end = strpos($source, $to, $start);
		$this->assertNotFalse($end, "anchor: {$to}");
		return substr($source, $start, $end - $start);
	}

	private function fixture(string $name, string $body): string
	{
		$path = "{$this->tmp}/{$name}";
		file_put_contents($path, "#!/bin/sh\n{$body}");
		chmod($path, 0755);
		return $path;
	}

	/**
	 * Given  x.example.com answers with the chain edge.example.net -> cdn.example.org
	 * When   x.example.com is whitelisted with the wildcard option
	 * Then   the domain is a wildcard entry and each CNAME target is an exact entry, so the targets' subdomains stay blocked
	 */
	public function testAWildcardWhitelistWritesEachCnameTargetAsAnExactEntry(): void
	{
		$run = $this->whitelist('x.example.com', TRUE, ['edge.example.net', 'cdn.example.org']);

		$this->assertSame(".x.example.com\r\nedge.example.net # CNAME for (x.example.com)\r\n"
			. 'cdn.example.org # CNAME for (x.example.com)', $run['whitelist']);
	}

	/**
	 * Given  a DNSBL Group Custom_List that blocks x.example.com, its www. form, and the CNAME target edge.example.net
	 * When   x.example.com is whitelisted (exact form)
	 * Then   the named domain's rows leave the Custom_List and the CNAME target's row stays
	 */
	public function testTheCustomListKeepsACnameTargetTheAdministratorDidNotName(): void
	{
		$run = $this->whitelist('x.example.com', FALSE, ['edge.example.net'],
			['x.example.com', 'www.x.example.com', 'edge.example.net', 'other.example']);

		$this->assertSame(['edge.example.net', 'other.example'], $run['custom']);
	}

	/**
	 * Given  a DNSBL Group Custom_List that blocks the wildcard and exact forms of x.example.com and of its CNAME target
	 * When   x.example.com is whitelisted with the wildcard option
	 * Then   only x.example.com's forms leave the Custom_List; both forms of the CNAME target stay
	 */
	public function testAWildcardWhitelistStripsOnlyTheNamedDomainFromTheCustomList(): void
	{
		$run = $this->whitelist('x.example.com', TRUE, ['edge.example.net'],
			['.x.example.com', 'x.example.com', '.edge.example.net', 'edge.example.net']);

		$this->assertSame(['.edge.example.net', 'edge.example.net'], $run['custom']);
	}
}
