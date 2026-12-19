<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The Alerts whitelist stores the posted domain without a leading 'www.'. A wildcard entry ('.' + name) covers that name
 * and everything under it, so the wildcard form is refused for a stored name with no dot, or one at or under which the
 * shipped Public Suffix List (dnsbl_psl) has a public suffix: a posted 'www.com' or 'www.co.uk' never becomes '.com' or
 * '.co.uk', and '.amazonaws.com' is refused while s3.amazonaws.com (PRIVATE section) counts.
 * The ICANN section always counts; the PRIVATE section counts only while the DNSBL setting pfb_psl_include_private is on.
 * When the list cannot be read, every wildcard entry with a dot is refused and the message says why (the exact form is
 * refused then too, AlertsExactWhitelistSuffixTest). A Unicode name is looked up by its punycode form, as the list holds
 * it. The exact form keeps storing the single name it was given.
 *
 * The page dispatch is top-level with no callable seam, so the handler wiring is pinned on php_strip_whitespace() output.
 */
#[CoversFunction('pfb_alerts_whitelist_name')]
#[CoversFunction('pfb_alerts_wildcard_refusal')]
#[CoversFunction('pfb_alerts_wildcard_covers_suffix')]
#[CoversFunction('pfb_psl_is_public_suffix')]
final class AlertsWildcardWhitelistNameTest extends TestCase
{
	private const PSL = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/dnsbl_psl';

	private const COVERS = 'Cannot Wildcard Whitelist [ %s ]: it would cover a whole public suffix.';

	private const UNREADABLE = 'Cannot Wildcard Whitelist [ %s ]: the Public Suffix List cannot be read, so it cannot be checked.';

	/** @return array<string, array{string, string}> posted domain, name stored */
	public static function storedNames(): array
	{
		return [
			'www. removed'        => ['www.example.com', 'example.com'],
			'sub-domain kept'     => ['sub.example.com', 'sub.example.com'],
			'single name kept'    => ['github.io', 'github.io'],
			'only a leading www.' => ['a.www.example.com', 'a.www.example.com'],
		];
	}

	#[DataProvider('storedNames')]
	public function testNameStored(string $posted, string $expected): void
	{
		$this->assertSame($expected, pfb_alerts_whitelist_name($posted));
	}

	/** @return array<string, array{string, bool, bool}> posted domain, PRIVATE section on, refused */
	public static function wildcards(): array
	{
		return [
			'www.com'                     => ['www.com', TRUE, TRUE],
			'www.co.uk'                   => ['www.co.uk', TRUE, TRUE],
			'co.uk'                       => ['co.uk', TRUE, TRUE],
			'mixed-case suffix'           => ['Co.UK', TRUE, TRUE],
			'trailing-dot suffix'         => ['co.uk.', TRUE, TRUE],
			'Unicode suffix'              => ['公司.cn', TRUE, TRUE],
			'Unicode sub-domain'          => ['例子.公司.cn', TRUE, FALSE],
			'PRIVATE suffix, setting on'  => ['github.io', TRUE, TRUE],
			'PRIVATE suffix, setting off' => ['github.io', FALSE, FALSE],
			'PRIVATE www., setting off'   => ['www.duckdns.org', FALSE, FALSE],
			'ICANN suffix, setting off'   => ['www.co.uk', FALSE, TRUE],
			'name under a * rule'         => ['x.ck', TRUE, TRUE],
			'name under a * rule, off'    => ['x.ck', FALSE, TRUE],
			'no dot'                      => ['www.localhost', TRUE, TRUE],
			'no dot, setting off'         => ['www.localhost', FALSE, TRUE],
			'www.example.com'             => ['www.example.com', TRUE, FALSE],
			'sub-domain'                  => ['sub.example.co.uk', TRUE, FALSE],
			'registrable domain'          => ['example.co.uk', TRUE, FALSE],
			'* rule exception'            => ['a.www.ck', TRUE, FALSE],
			'PRIVATE suffix below, on'    => ['amazonaws.com', TRUE, TRUE],
			'PRIVATE suffix below, off'   => ['www.amazonaws.com', FALSE, FALSE],
			'ICANN suffix below, off'     => ['hedmark.no', FALSE, TRUE],
			'* rule below, off'           => ['www.kawasaki.jp', FALSE, TRUE],
			'* rule exception, nothing below' => ['city.kawasaki.jp', FALSE, FALSE],
		];
	}

	#[DataProvider('wildcards')]
	public function testWildcardRefusal(string $posted, bool $includePrivate, bool $refused): void
	{
		$name = pfb_alerts_whitelist_name($posted);
		$this->assertSame($refused ? sprintf(self::COVERS, $posted) : '',
			pfb_alerts_wildcard_refusal($posted, $name, self::PSL, $includePrivate), $posted);
	}

	/** @return array<string, array{string, bool, bool}> */
	public static function suffixes(): array
	{
		return [
			'ICANN exact'                => ['co.uk', FALSE, TRUE],
			'trailing dot'               => ['co.uk.', FALSE, TRUE],
			'Unicode suffix'             => ['公司.cn', FALSE, TRUE],
			'its punycode form'          => ['xn--55qx5d.cn', FALSE, TRUE],
			'Unicode sub-domain'         => ['例子.公司.cn', TRUE, FALSE],
			'TLD'                        => ['com', FALSE, TRUE],
			'PRIVATE exact, setting on'  => ['github.io', TRUE, TRUE],
			'PRIVATE exact, setting off' => ['github.io', FALSE, FALSE],
			'PRIVATE deep, setting on'   => ['s3.amazonaws.com', TRUE, TRUE],
			'PRIVATE deep, setting off'  => ['s3.amazonaws.com', FALSE, FALSE],
			'under a * rule'             => ['x.ck', FALSE, TRUE],
			'* rule exception'           => ['www.ck', FALSE, FALSE],
			'registrable domain'         => ['example.co.uk', TRUE, FALSE],
		];
	}

	#[DataProvider('suffixes')]
	public function testPublicSuffixLookup(string $name, bool $includePrivate, bool $expected): void
	{
		$this->assertSame($expected, pfb_psl_is_public_suffix($name, self::PSL, $includePrivate), $name);
	}

	public function testUnreadableListRefusesEveryWildcardAndSaysWhy(): void
	{
		$missing = sys_get_temp_dir() . '/pfb_psl_missing_' . bin2hex(random_bytes(6));
		$this->assertNull(pfb_psl_is_public_suffix('example.com', $missing, TRUE));
		$this->assertNull(pfb_alerts_wildcard_covers_suffix('example.com', $missing, TRUE));
		$this->assertTrue(pfb_alerts_wildcard_covers_suffix('localhost', $missing, TRUE), 'no dot needs no list');

		$this->assertSame(sprintf(self::UNREADABLE, 'www.example.com'),
			pfb_alerts_wildcard_refusal('www.example.com', 'example.com', $missing, TRUE));
		$this->assertSame(sprintf(self::COVERS, 'www.com'), pfb_alerts_wildcard_refusal('www.com', 'com', $missing, FALSE));
	}

	public function testAListWithoutItsIcannSectionCountsAsUnreadable(): void
	{
		$fixture = sys_get_temp_dir() . '/pfb_psl_fixture_' . bin2hex(random_bytes(6));
		file_put_contents($fixture, "co.uk\ncom\n");
		try {
			$this->assertNull(pfb_psl_is_public_suffix('co.uk', $fixture, TRUE));
			$this->assertSame(sprintf(self::UNREADABLE, 'x.co.uk'), pfb_alerts_wildcard_refusal('x.co.uk', 'x.co.uk', $fixture, TRUE));
		} finally {
			unlink($fixture);
		}
	}

	public function testSectionsAreReadFromTheirMarkers(): void
	{
		$fixture = sys_get_temp_dir() . '/pfb_psl_fixture_' . bin2hex(random_bytes(6));
		file_put_contents($fixture, "# header\n// ===BEGIN ICANN DOMAINS===\nicann.example\n// ===END ICANN DOMAINS===\n"
			. "// ===BEGIN PRIVATE DOMAINS===\nprivate.example\n// ===END PRIVATE DOMAINS===\n");
		try {
			$this->assertTrue(pfb_psl_is_public_suffix('icann.example', $fixture, FALSE));
			$this->assertFalse(pfb_psl_is_public_suffix('private.example', $fixture, FALSE));
			$this->assertTrue(pfb_psl_is_public_suffix('private.example', $fixture, TRUE));
			$this->assertFalse(pfb_psl_is_public_suffix('other.example', $fixture, TRUE));
		} finally {
			unlink($fixture);
		}
	}

	public function testDefaultsAreTheShippedListAndTheIncludePrivateSetting(): void
	{
		$this->assertFileExists(self::PSL);
		$this->assertSame('/usr/local/pkg/pfblockerng/dnsbl_psl', $GLOBALS['pfb']['dnsbl_psl'], 'the package paths name the shipped list');

		$fixture = sys_get_temp_dir() . '/pfb_psl_fixture_' . bin2hex(random_bytes(6));
		file_put_contents($fixture, "// ===BEGIN ICANN DOMAINS===\nsuffix.example\n// ===END ICANN DOMAINS===\n");
		$savedPath = $GLOBALS['pfb']['dnsbl_psl'];
		try {
			$GLOBALS['pfb']['dnsbl_psl'] = $fixture;
			$this->assertTrue(pfb_psl_is_public_suffix('suffix.example', NULL, TRUE));
			$this->assertSame('', pfb_alerts_wildcard_refusal('co.uk', 'co.uk', NULL, TRUE), 'only the configured list is read');
		} finally {
			$GLOBALS['pfb']['dnsbl_psl'] = $savedPath;
			unlink($fixture);
		}

		$hadConfig = array_key_exists('config', $GLOBALS);
		$savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
		try {
			PfbConfig::write('dnsbl/pfb_psl_include_private', PfbToggle::On);
			$this->assertTrue(pfb_psl_is_public_suffix('github.io', self::PSL));
			PfbConfig::write('dnsbl/pfb_psl_include_private', PfbToggle::Off);
			$this->assertFalse(pfb_psl_is_public_suffix('github.io', self::PSL));
			$this->assertTrue(pfb_psl_is_public_suffix('co.uk', self::PSL));
		} finally {
			if ($hadConfig) {
				$GLOBALS['config'] = $savedConfig;
			} else {
				unset($GLOBALS['config']);
			}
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

		$check = strpos($region, '$refusal = $dnsbl_exclude ? pfb_alerts_exclude_refusal($posted_domain, $domain) '
			. ': ($wildcard ? pfb_alerts_wildcard_refusal($posted_domain, $domain) : pfb_alerts_exact_refusal($posted_domain, $domain));');
		$refuse = strpos($region, 'if ($refusal !== \'\') {');
		$store = strpos($region, 'if (!$dnsbl_exclude) {');
		$this->assertNotFalse($check, 'addwhitelistdom checks the name it stores');
		$this->assertNotFalse($refuse, 'addwhitelistdom exits on a refused name');
		$this->assertNotFalse($store, 'addwhitelistdom whitelist branch');
		$this->assertLessThan($refuse, $check, 'the refusal follows the check');
		$this->assertLessThan($store, $refuse, 'nothing is stored before the refusal');
		$this->assertStringNotContainsString("str_starts_with(\$domain, 'www.')", $region, 'the www. strip lives in the helper');
	}
}
