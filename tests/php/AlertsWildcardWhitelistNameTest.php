<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The Alerts whitelist stores the posted domain without a leading 'www.'. A wildcard entry ('.' + name) covers that name
 * and everything under it, so the wildcard form refuses a stored name with no dot or one the shipped Public Suffix List
 * authority (dnsbl_psl, both sections) names a public suffix: a posted 'www.com' or 'www.co.uk' never becomes '.com' or
 * '.co.uk'. A Unicode name is looked up by its punycode form, as the authority lists it. The exact form keeps storing the
 * single name it was given.
 *
 * The page dispatch is top-level with no callable seam, so the handler wiring is pinned on php_strip_whitespace() output.
 */
#[CoversFunction('pfb_alerts_whitelist_name')]
#[CoversFunction('pfb_psl_is_public_suffix')]
final class AlertsWildcardWhitelistNameTest extends TestCase
{
	private const PSL = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/dnsbl_psl';

	/** @return array<string, array{string, bool, string}> posted domain, wildcard, name stored ('' = refused) */
	public static function names(): array
	{
		return [
			'wildcard www.com'                => ['www.com', TRUE, ''],
			'wildcard www.co.uk'              => ['www.co.uk', TRUE, ''],
			'wildcard co.uk'                  => ['co.uk', TRUE, ''],
			'wildcard mixed-case suffix'      => ['Co.UK', TRUE, ''],
			'wildcard trailing-dot suffix'    => ['co.uk.', TRUE, ''],
			'wildcard Unicode suffix'         => ['公司.cn', TRUE, ''],
			'wildcard Unicode sub-domain'     => ['例子.公司.cn', TRUE, '例子.公司.cn'],
			'wildcard private-section suffix' => ['github.io', TRUE, ''],
			'wildcard name under a * rule'    => ['x.ck', TRUE, ''],
			'wildcard no dot'                 => ['www.localhost', TRUE, ''],
			'wildcard www.example.com'        => ['www.example.com', TRUE, 'example.com'],
			'wildcard sub-domain'             => ['sub.example.co.uk', TRUE, 'sub.example.co.uk'],
			'wildcard registrable domain'     => ['example.co.uk', TRUE, 'example.co.uk'],
			'wildcard * rule exception'       => ['a.www.ck', TRUE, 'a.www.ck'],
			'exact www.example.com'           => ['www.example.com', FALSE, 'example.com'],
			'exact sub-domain'                => ['sub.example.com', FALSE, 'sub.example.com'],
			'exact single name'               => ['github.io', FALSE, 'github.io'],
		];
	}

	#[DataProvider('names')]
	public function testNameStored(string $posted, bool $wildcard, string $expected): void
	{
		$this->assertSame($expected, pfb_alerts_whitelist_name($posted, $wildcard, self::PSL), $posted);
	}

	/** @return array<string, array{string, bool}> */
	public static function suffixes(): array
	{
		return [
			'ICANN exact'        => ['co.uk', TRUE],
			'trailing dot'       => ['co.uk.', TRUE],
			'Unicode suffix'     => ['公司.cn', TRUE],
			'its punycode form'  => ['xn--55qx5d.cn', TRUE],
			'Unicode sub-domain' => ['例子.公司.cn', FALSE],
			'TLD'                => ['com', TRUE],
			'PRIVATE exact'      => ['github.io', TRUE],
			'under a * rule'     => ['x.ck', TRUE],
			'* rule exception'   => ['www.ck', FALSE],
			'registrable domain' => ['example.co.uk', FALSE],
		];
	}

	#[DataProvider('suffixes')]
	public function testPublicSuffixLookup(string $name, bool $expected): void
	{
		$this->assertSame($expected, pfb_psl_is_public_suffix($name, self::PSL), $name);
	}

	public function testUnreadableAuthorityStillRefusesANameWithNoDot(): void
	{
		$missing = sys_get_temp_dir() . '/pfb_psl_missing_' . bin2hex(random_bytes(6));
		$this->assertSame('', pfb_alerts_whitelist_name('www.com', TRUE, $missing));
		$this->assertSame('example.com', pfb_alerts_whitelist_name('www.example.com', TRUE, $missing));
	}

	public function testAuthorityPathComesFromThePackagePaths(): void
	{
		$this->assertSame('/usr/local/pkg/pfblockerng/dnsbl_psl', $GLOBALS['pfb']['dnsbl_psl'], 'the shipped authority');

		$saved = $GLOBALS['pfb']['dnsbl_psl'];
		$fixture = sys_get_temp_dir() . '/pfb_psl_fixture_' . bin2hex(random_bytes(6));
		file_put_contents($fixture, "// ===BEGIN ICANN DOMAINS===\nsuffix.example\n// ===END ICANN DOMAINS===\n");
		try {
			$GLOBALS['pfb']['dnsbl_psl'] = $fixture;
			$this->assertTrue(pfb_psl_is_public_suffix('suffix.example'));
			$this->assertSame('', pfb_alerts_whitelist_name('www.suffix.example', TRUE));
			$this->assertSame('co.uk', pfb_alerts_whitelist_name('co.uk', TRUE), 'only the configured authority is read');
		} finally {
			$GLOBALS['pfb']['dnsbl_psl'] = $saved;
			unlink($fixture);
		}
	}

	public function testHandlerStoresOnlyTheCheckedName(): void
	{
		$source = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php');
		$start = strpos($source, "elseif (isset(\$_POST['addwhitelistdom'])");
		$end = strpos($source, "elseif (isset(\$_POST['entry_delete'])", $start === FALSE ? 0 : $start);
		$this->assertNotFalse($start, 'addwhitelistdom handler');
		$this->assertNotFalse($end, 'entry_delete follows addwhitelistdom');
		$region = substr($source, $start, $end - $start);

		$check = strpos($region, '$domain = pfb_alerts_whitelist_name($domain, $wildcard && !$dnsbl_exclude);');
		$refuse = strpos($region, 'if ($domain === \'\') {');
		$store = strpos($region, 'if (!$dnsbl_exclude) {');
		$this->assertNotFalse($check, 'addwhitelistdom checks the name it stores');
		$this->assertNotFalse($refuse, 'addwhitelistdom exits on a refused name');
		$this->assertNotFalse($store, 'addwhitelistdom whitelist branch');
		$this->assertLessThan($refuse, $check, 'the refusal follows the check');
		$this->assertLessThan($store, $refuse, 'nothing is stored before the refusal');
		$this->assertStringNotContainsString("str_starts_with(\$domain, 'www.')", $region, 'the www. strip lives in the checked helper');
	}
}
