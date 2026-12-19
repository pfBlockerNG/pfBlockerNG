<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * What the Alerts suffix check counts as covering a public suffix, and what it counts as a name it cannot check.
 *
 * A wildcard entry ('.' + name) covers the name and every name under it. When the list holds a '*.' rule on the name
 * ('*.kawasaki.jp', '*.compute.amazonaws.com'), every name one label under it is a public suffix, so the wildcard covers
 * public suffixes even though the name itself is not one: it is refused like a public suffix. The list's own algorithm is
 * unchanged: the name is still not a public suffix by itself.
 *
 * A Unicode name is looked up by its punycode form. A name that has no punycode form cannot be checked, so the check
 * answers NULL (refused, as when the list cannot be read), never "not a public suffix".
 *
 * The log says why the list gave no rules: a file that cannot be read, or a file read whole that has no ICANN section.
 */
#[CoversFunction('pfb_psl_is_public_suffix')]
#[CoversFunction('pfb_psl_suffix_rules')]
#[CoversFunction('pfb_alerts_wildcard_covers_suffix')]
#[CoversFunction('pfb_alerts_wildcard_refusal')]
final class AlertsWildcardSuffixCoverageTest extends TestCase
{
	private const PSL = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/core/share/dnsbl_psl';

	private const COVERS = 'Cannot Wildcard Whitelist [ %s ]: it would cover a whole public suffix.';

	/** @return array<string, array{string, bool, bool}> name, PRIVATE section on, covers a public suffix */
	public static function parents(): array
	{
		return [
			'ICANN * rule parent'               => ['kawasaki.jp', FALSE, TRUE],
			'ICANN * rule parent, mixed case'   => ['Kawasaki.JP', FALSE, TRUE],
			'ICANN * rule parent, trailing dot' => ['kawasaki.jp.', FALSE, TRUE],
			'PRIVATE * rule parent, on'         => ['compute.amazonaws.com', TRUE, TRUE],
			'PRIVATE * rule parent, off'        => ['compute.amazonaws.com', FALSE, FALSE],
			'* rule exception'                  => ['city.kawasaki.jp', FALSE, FALSE],
			'under a * rule exception'          => ['a.city.kawasaki.jp', FALSE, FALSE],
			'name under a * rule exception'     => ['a.www.ck', TRUE, FALSE],
			'registrable domain'                => ['example.co.uk', TRUE, FALSE],
			'ordinary name'                     => ['sub.example.com', TRUE, FALSE],
		];
	}

	#[DataProvider('parents')]
	public function testAWildcardOnTheParentOfAStarRuleCoversAPublicSuffix(string $name, bool $includePrivate, bool $covers): void
	{
		$this->assertSame($covers, pfb_alerts_wildcard_covers_suffix($name, self::PSL, $includePrivate), $name);
		$this->assertSame($covers ? sprintf(self::COVERS, "www.{$name}") : '',
			pfb_alerts_wildcard_refusal("www.{$name}", $name, self::PSL, $includePrivate), $name);
	}

	public function testTheParentOfAStarRuleIsStillNotAPublicSuffixByItself(): void
	{
		$this->assertFalse(pfb_psl_is_public_suffix('kawasaki.jp', self::PSL, FALSE));
		$this->assertTrue(pfb_psl_is_public_suffix('x.kawasaki.jp', self::PSL, FALSE));
	}

	/** @return array<string, array{string}> */
	public static function noPunycodeForm(): array
	{
		return [
			'label longer than 63 octets' => [str_repeat('é', 70) . '.com'],
			'joiner out of context'       => ["a\u{200D}b.com"],
		];
	}

	#[DataProvider('noPunycodeForm')]
	public function testANameWithNoPunycodeFormCannotBeChecked(string $name): void
	{
		$this->assertFalse(idn_to_ascii($name, IDNA_CHECK_CONTEXTJ | IDNA_NONTRANSITIONAL_TO_ASCII), 'fixture: no punycode form');
		$this->assertNull(pfb_psl_is_public_suffix($name, self::PSL, TRUE));
		$this->assertNull(pfb_alerts_wildcard_covers_suffix($name, self::PSL, TRUE));
		$this->assertNotSame('', pfb_alerts_wildcard_refusal($name, $name, self::PSL, TRUE), 'a name that cannot be checked is refused');
	}

	public function testTheLogSaysWhyTheListGaveNoRules(): void
	{
		$tmp = sys_get_temp_dir() . '/pfb_psl_log_' . bin2hex(random_bytes(6));
		mkdir($tmp, 0777, TRUE);
		$hadPfb = array_key_exists('pfb', $GLOBALS);
		$savedPfb = $GLOBALS['pfb'] ?? NULL;
		try {
			$GLOBALS['pfb'] = array_merge(is_array($savedPfb) ? $savedPfb : [],
				['log' => "{$tmp}/pfblockerng.log", 'errlog' => "{$tmp}/pfblockerng.errlog"]);

			$noIcann = "{$tmp}/psl_no_icann";
			file_put_contents($noIcann, "// a list without its section markers\nco.uk\ncom\n");
			$this->assertNull(pfb_psl_suffix_rules($noIcann, TRUE));
			$log = (string) @file_get_contents("{$tmp}/pfblockerng.log");
			$this->assertStringContainsString("has no ICANN section [ {$noIcann} ]", $log);
			$this->assertStringNotContainsString('cannot read', $log, 'the list was read');

			$missing = "{$tmp}/psl_missing";
			$this->assertNull(pfb_psl_suffix_rules($missing, TRUE));
			$log = (string) @file_get_contents("{$tmp}/pfblockerng.log");
			$this->assertStringContainsString("cannot read the Public Suffix List [ {$missing} ]", $log);
		} finally {
			if ($hadPfb) {
				$GLOBALS['pfb'] = $savedPfb;
			} else {
				unset($GLOBALS['pfb']);
			}
			rmdir_recursive($tmp);
		}
	}
}
