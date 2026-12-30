<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The Alerts whitelist dialog's Exclude choice adds the named domain and its CNAME targets to the TLD Exclusion
 * customlist. An exclusion entry for a public suffix turns TLD-wildcard blocking off for every name under it; for any
 * other name it acts on that name only. So each entry takes the exact-entry check (pfb_alerts_exact_is_suffix()):
 * - a named domain that is itself a whole public suffix is refused and nothing is written; so is every named domain
 *   while the Public Suffix List cannot be read (it cannot be checked);
 * - a CNAME target that is itself a whole public suffix is not written; it is logged and the page names it.
 *   The named domain and the other targets are still written, one entry per line.
 * The PRIVATE section of the list counts only while pfb_psl_include_private is on.
 *
 * The block from the CNAME lookup to the end of the TLD Exclusion branch is cut out of the addwhitelistdom handler and run
 * with $dnsbl_exclude TRUE and a drill fixture that answers with a fixed CNAME chain; its redirect exit returns instead.
 */
#[CoversFunction('pfb_alerts_exclude_refusal')]
#[CoversFunction('pfb_alerts_exact_is_suffix')]
final class AlertsTldExclusionSuffixTest extends TestCase
{
	private const ALERTS_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const PSL = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/core/share/dnsbl_psl';

	private const COVERS = 'Cannot add [ %s ] to the TLD Exclusion customlist: it is a whole public suffix.';

	private const UNREADABLE = 'Cannot add [ %s ] to the TLD Exclusion customlist: the Public Suffix List cannot be read, '
		. 'so it cannot be checked.';

	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_alerts_tld_excl_' . bin2hex(random_bytes(6));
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
	 * Post $domain with the Exclude choice, with a drill that answers $targets as its CNAME chain.
	 *
	 * @param list<string> $targets
	 * @return array{message: string, raw: string, stored: list<string>, writes: int, changed: bool, log: string}
	 */
	private function exclude(string $domain, bool $wildcard, array $targets, string $psl = self::PSL,
		PfbToggle $includePrivate = PfbToggle::On): array
	{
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
		$start = strpos($source, "\t\t\$cname_list = array();");
		$this->assertNotFalse($start, 'anchor: the CNAME lookup');
		$end = strpos($source, "\t\t// Issue #4706: the whitelist and the TLD Exclusion are settings", $start);
		$this->assertNotFalse($end, 'anchor: the save path after both branches');
		$block = substr($source, $start, $end - $start);
		$block = str_replace(['header(', 'exit;'], ['strlen(', 'return [$savemsg, $dnsbl_changed];'], $block);
		$function = 'pfb_alerts_test_tld_excl_' . bin2hex(random_bytes(4));
		eval("function {$function}(string \$domain, bool \$wildcard, array \$clists): array { global \$pfb, \$g; "
			. '$dnsbl_exclude = TRUE; $descr = \'\'; $row_policy = $policy = \'\'; $savemsg = \'\'; $dnsbl_changed = FALSE; '
			. $block . ' return [$savemsg, $dnsbl_changed]; }');

		$GLOBALS['pfb'] = [
			'extdns'    => '127.0.0.1',
			'drill'     => $drill,
			'timeout'   => $timeout,
			'dnsbl_psl' => $psl,
			'log'       => "{$this->tmp}/pfblockerng.log",
			'errlog'    => "{$this->tmp}/pfblockerng.errlog",
		];
		$GLOBALS['g'] = ['tmp_path' => $this->tmp];
		$GLOBALS['config'] = [];
		PfbConfig::write('dnsbl/pfb_psl_include_private', $includePrivate);
		$GLOBALS['pfb_test_write_config_calls'] = [];

		$clists = ['dnsblwhitelist' => ['data' => []], 'tld_wildcard_exclusion' => ['data' => []]];
		[$message, $changed] = $function($domain, $wildcard, $clists);
		$raw = $GLOBALS['pfb_test_write_config_calls'] === []
			? '' : base64_decode((string) PfbConfig::read('dnsbl/tld_wildcard_exclusion'));
		$log = is_file("{$this->tmp}/pfblockerng.log") ? (string) file_get_contents("{$this->tmp}/pfblockerng.log") : '';
		return [
			'message' => (string) $message,
			'raw'     => $raw,
			'stored'  => array_values(array_filter(preg_split('/\r?\n/', $raw), static fn (string $line): bool => $line !== '')),
			'writes'  => count($GLOBALS['pfb_test_write_config_calls']),
			'changed' => (bool) $changed,
			'log'     => $log,
		];
	}

	private function fixture(string $name, string $body): string
	{
		$path = "{$this->tmp}/{$name}";
		file_put_contents($path, "#!/bin/sh\n{$body}");
		chmod($path, 0755);
		return $path;
	}

	public function testAnOrdinaryDomainIsExcludedWithItsTargets(): void
	{
		foreach ([FALSE, TRUE] as $wildcard) {
			$run = $this->exclude('x.example.com', $wildcard, ['cdn.example.net.']);

			$this->assertSame(1, $run['writes']);
			$this->assertTrue($run['changed']);
			$this->assertSame(['x.example.com', 'cdn.example.net # CNAME for (x.example.com)'], $run['stored']);
			// Issue #6441: the names are between brackets, with no empty entry after the last one
			$this->assertStringStartsWith('Added Domain|CNAME(s) [ x.example.com | cdn.example.net ] to the TLD Exclusion customlist.', $run['message']);
		}
	}

	public function testAPublicSuffixCnameTargetIsNotExcluded(): void
	{
		$run = $this->exclude('x.example.com', FALSE, ['cdn.example.net.', 'co.uk.']);

		$this->assertSame(['x.example.com', 'cdn.example.net # CNAME for (x.example.com)'], $run['stored']);
		$this->assertStringNotContainsString("\r\n\r\n", $run['raw'], 'no empty line where the refused target was');
		$this->assertStringContainsString('Not excluded, a whole public suffix: [ co.uk ].', $run['message']);
		$this->assertStringNotContainsString('| co.uk |', $run['message'], 'the refused target is not named as added');
		$this->assertStringContainsString('CNAME [ co.uk ] for [ x.example.com ] not excluded: it is a whole public suffix', $run['log']);
	}

	public function testATargetOnTheParentOfAWildcardRuleIsExcluded(): void
	{
		$run = $this->exclude('x.example.com', FALSE, ['kawasaki.jp.', 'cdn.example.net.']);

		$this->assertSame(['x.example.com', 'kawasaki.jp # CNAME for (x.example.com)', 'cdn.example.net # CNAME for (x.example.com)'],
			$run['stored']);
		$this->assertStringNotContainsString('Not excluded', $run['message']);
	}

	public function testAPrivateSectionTargetCountsWhileThatSectionIsOn(): void
	{
		$on = $this->exclude('x.example.com', FALSE, ['s3.amazonaws.com.', 'compute.amazonaws.com.']);
		$this->assertSame(['x.example.com', 'compute.amazonaws.com # CNAME for (x.example.com)'], $on['stored']);
		$this->assertStringContainsString('Not excluded, a whole public suffix: [ s3.amazonaws.com ].', $on['message']);

		$off = $this->exclude('x.example.com', FALSE, ['s3.amazonaws.com.', 'compute.amazonaws.com.'], self::PSL, PfbToggle::Off);
		$this->assertSame(['x.example.com', 's3.amazonaws.com # CNAME for (x.example.com)',
			'compute.amazonaws.com # CNAME for (x.example.com)'], $off['stored']);
		$this->assertStringNotContainsString('Not excluded', $off['message']);
	}

	/** @return array<string, array{string, bool}> posted domain, wildcard */
	public static function suffixDomains(): array
	{
		return [
			'ICANN suffix'             => ['co.uk', FALSE],
			'www. of a suffix'         => ['www.co.uk', FALSE],
			'TLD'                      => ['www.com', FALSE],
			'child of a * rule'        => ['x.kawasaki.jp', FALSE],
			'PRIVATE suffix'           => ['github.io', FALSE],
			'suffix, wildcard checked' => ['co.uk', TRUE],
		];
	}

	#[DataProvider('suffixDomains')]
	public function testAPublicSuffixNamedDomainIsRefused(string $posted, bool $wildcard): void
	{
		$run = $this->exclude($posted, $wildcard, ['cdn.example.net.']);

		$this->assertSame(0, $run['writes'], 'nothing is written');
		$this->assertFalse($run['changed']);
		$this->assertSame(sprintf(self::COVERS, $posted), $run['message']);
	}

	public function testNothingIsExcludedWhileTheListCannotBeRead(): void
	{
		$missing = "{$this->tmp}/psl_missing";
		$run = $this->exclude('x.example.com', FALSE, ['cdn.example.net.'], $missing);

		$this->assertSame(0, $run['writes'], 'nothing is written');
		$this->assertFalse($run['changed']);
		$this->assertSame(sprintf(self::UNREADABLE, 'x.example.com'), $run['message']);
	}

	public function testTheRefusalHelper(): void
	{
		$this->assertSame('', pfb_alerts_exclude_refusal('www.example.com', 'example.com', self::PSL, TRUE));
		$this->assertSame(sprintf(self::COVERS, 'www.co.uk'), pfb_alerts_exclude_refusal('www.co.uk', 'co.uk', self::PSL, FALSE));
		$this->assertSame(sprintf(self::COVERS, 'github.io'), pfb_alerts_exclude_refusal('github.io', 'github.io', self::PSL, TRUE));
		$this->assertSame('', pfb_alerts_exclude_refusal('github.io', 'github.io', self::PSL, FALSE));
		$this->assertSame(sprintf(self::UNREADABLE, 'example.com'),
			pfb_alerts_exclude_refusal('example.com', 'example.com', "{$this->tmp}/psl_missing", TRUE));
	}

	public function testTheHandlerChecksAnExcludedNameBeforeAnyWrite(): void
	{
		$source = php_strip_whitespace(self::ALERTS_PHP);
		$start = strpos($source, "elseif (isset(\$_POST['addwhitelistdom'])");
		$this->assertNotFalse($start);
		$region = substr($source, $start, (int) strpos($source, "elseif (isset(\$_POST['entry_delete'])", $start) - $start);

		$check = strpos($region, '$refusal = $dnsbl_exclude ? pfb_alerts_exclude_refusal($posted_domain, $domain) '
			. ': ($wildcard ? pfb_alerts_wildcard_refusal($posted_domain, $domain) : \'\');');
		$this->assertNotFalse($check, 'the Exclude choice is checked, the wildcard whitelist as before');
		$this->assertLessThan(strpos($region, 'if (!$dnsbl_exclude) {'), $check, 'the check precedes both branches');
	}
}
