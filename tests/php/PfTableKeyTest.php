<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PfbNoPhpWarningTrait.php';

/**
 * pfb_pf_table_key() — the pf table entry a line names: masked network plus prefix length.
 *
 * pf stores one entry per network and prefix, so a bare address and its /32 (/128), or two
 * addresses of one prefix, are one entry. The alias delta compares deletes by this key
 * (AliasDeltaApplyTest, Scenario L). A line that is not an address with a valid prefix comes
 * back unchanged, so it keeps the plain text comparison.
 */
#[CoversFunction('pfb_pf_table_key')]
final class PfTableKeyTest extends TestCase
{
	use PfbNoPhpWarningTrait;

	/**
	 * Spellings that name one pf entry: [expected key, spellings].
	 *
	 * @return array<string, array{string, string[]}>
	 */
	public static function sameEntryProvider(): array
	{
		return [
			'v4 bare and /32'                      => ['203.0.113.5/32', ['203.0.113.5', '203.0.113.5/32']],
			'v4 host bits in the last octet'       => ['192.0.2.0/25', ['192.0.2.0/25', '192.0.2.9/25', '192.0.2.127/25']],
			'v4 host bits below the last octet'    => ['192.0.0.0/19', ['192.0.0.0/19', '192.0.16.1/19', '192.0.31.255/19']],
			'v4 mask not on a byte edge'           => ['192.0.2.2/31', ['192.0.2.2/31', '192.0.2.3/31']],
			'v4 custom /0'                         => ['0.0.0.0/0', ['0.0.0.0/0', '192.0.2.1/0', '198.51.100.1/0']],
			'v4 zero-padded /16'                   => ['192.0.0.0/16', ['192.0.0.0/16', '192.0.0.0/016', '192.0.9.9/016']],
			'v4 zero-padded /24'                   => ['198.51.100.0/24', ['198.51.100.0/24', '198.51.100.0/024', '198.51.100.7/024']],
			'v6 bare and /128'                     => ['2001:db8::1/128', ['2001:db8::1', '2001:db8::1/128']],
			'v6 host bits'                         => ['2001:db8::/32', ['2001:db8::/32', '2001:db8::1/32', '2001:db8:ffff::1/32']],
			'v6 mask not on a byte edge'           => ['2001:db8::/37', ['2001:db8::/37', '2001:db8:7ff::1/37']],
			'v6 upper case and uncompressed'       => ['2001:db8::1/128', ['2001:DB8::1', '2001:0db8:0000:0000:0000:0000:0000:0001', '2001:db8::1/128']],
			'v6 custom /0'                         => ['::/0', ['::/0', '2001:db8::1/0']],
		];
	}

	/**
	 * @param string[] $spellings
	 */
	#[DataProvider('sameEntryProvider')]
	public function testSpellingsOfOnePfEntryShareOneKey(string $expected, array $spellings): void
	{
		foreach ($spellings as $spelling) {
			$this->assertSame($expected, pfb_pf_table_key($spelling),
				"expected: '{$spelling}' keys as '{$expected}'; actual: '" . pfb_pf_table_key($spelling) . "'");
		}
		$this->assertSame($expected, pfb_pf_table_key($expected), 'expected: a key is its own key');
	}

	/**
	 * Entries that are different pf entries: [a, b].
	 *
	 * @return array<string, array{string, string}>
	 */
	public static function distinctEntryProvider(): array
	{
		return [
			'v4 hosts'                      => ['192.0.2.1', '192.0.2.2'],
			'v4 prefix lengths'             => ['192.0.2.0/24', '192.0.2.0/25'],
			'v4 networks'                   => ['192.0.2.0/24', '192.0.3.0/24'],
			'v4 bare and a wider prefix'    => ['192.0.2.1', '192.0.2.1/24'],
			'v6 hosts'                      => ['2001:db8::1', '2001:db8::2'],
			'v6 prefix lengths'             => ['2001:db8::/32', '2001:db8::/33'],
			'v6 bare and a wider prefix'    => ['2001:db8::1', '2001:db8::1/64'],
			'v4 and its mapped v6 form'     => ['192.0.2.1', '::ffff:192.0.2.1'],
			'v4 and v6 default route'       => ['0.0.0.0/0', '::/0'],
		];
	}

	#[DataProvider('distinctEntryProvider')]
	public function testDifferentPfEntriesKeepDifferentKeys(string $a, string $b): void
	{
		$this->assertNotSame(pfb_pf_table_key($a), pfb_pf_table_key($b),
			"expected: '{$a}' and '{$b}' are different pf entries; actual: both key as '" . pfb_pf_table_key($a) . "'");
	}

	/**
	 * Lines that are not an address with a valid prefix.
	 *
	 * @return array<string, array{string}>
	 */
	public static function notAnAddressLineProvider(): array
	{
		return [
			'empty'                              => [''],
			'a slash only'                       => ['/'],
			'empty mask'                         => ['192.0.2.1/'],
			'v4 mask 33'                         => ['192.0.2.1/33'],
			'v6 mask 129'                        => ['2001:db8::1/129'],
			// Zero padded: a key built without the bound would rewrite the text to /33 and /129,
			// so these rows fail if the check on the largest mask goes (the plain rows above would not).
			'v4 mask above 32'                   => ['192.0.2.1/033'],
			'v6 mask above 128'                  => ['2001:db8::1/0129'],
			'mask that is not digits'            => ['192.0.2.1/x'],
			'negative mask'                      => ['192.0.2.1/-1'],
			'space inside the mask'              => ['192.0.2.1/ 24'],
			'second slash'                       => ['192.0.2.1/24/1'],
			'NUL after the address'              => ["192.0.2.1\0"],
			'NUL inside the mask'                => ["192.0.2.1/2\0"],
			'hostname'                           => ['example.com'],
			'punycode hostname'                  => ['xn--bcher-kva.example'],
			'leading space'                      => [' 192.0.2.1'],
			'trailing space'                     => ['192.0.2.1 '],
			'oversized text'                     => [str_repeat('a', 10000)],
			'oversized run of digits'            => [str_repeat('1', 10000)],
			'oversized mask'                     => ['192.0.2.1/' . str_repeat('9', 10000)],
			'mask past the integer range'        => ['192.0.2.1/99999999999999999999'],
			'oversized zero-padded mask'         => ['192.0.2.1/' . str_repeat('0', 10000) . '33'],
		];
	}

	/**
	 * A non-address line is its own key, and parsing it neither throws nor warns.
	 */
	#[DataProvider('notAnAddressLineProvider')]
	public function testLineThatIsNotAnAddressComesBackUnchanged(string $line): void
	{
		$key = $this->assertNoPhpWarning(static fn(): string => pfb_pf_table_key($line));

		$this->assertSame($line, $key, 'expected: the line itself as its key; actual: ' . json_encode(substr($key, 0, 80)));
	}

	/**
	 * Zero padding is read as a decimal mask, however many digits it has, as long as the value
	 * fits the family. (Pinned, not a pf claim: a padded mask only appears where a feed wrote one.)
	 * A mask with more than three significant digits is never a prefix.
	 */
	public function testMaskWithFourDigitsIsReadAsItsDecimalValue(): void
	{
		$this->assertSame('192.0.2.0/24', pfb_pf_table_key('192.0.2.1/0024'));
		$this->assertSame('192.0.2.1/0033', pfb_pf_table_key('192.0.2.1/0033'), 'expected: a padded mask above 32 stays text');
		$this->assertSame('192.0.2.0/24', pfb_pf_table_key('192.0.2.1/' . str_repeat('0', 10000) . '24'));
		$this->assertSame('0.0.0.0/0', pfb_pf_table_key('192.0.2.1/' . str_repeat('0', 10000)), 'expected: an all-zero mask is /0');
	}
}
