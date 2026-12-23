<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * What makes the IP list parser drop a row, or a whole IPv6 list.
 *
 * The footer of a Cloudflare error page names the firewall's own address, so a row with its class in an HTML
 * tag is skipped; the same text in a column of a list is ordinary text. And an IPv6 list is replaced by the
 * placeholder only when Suppression dropped its entries, so 'suppressed' stays FALSE for text that is no entry
 * with Suppression off either ('::', a scoped address): such a page keeps the last good list.
 */
#[CoversFunction('pfb_ip_parse_line')]
final class IpListDropTest extends TestCase
{
	/** @return array<string, mixed> */
	private static function parse(string $line, string $vtype, string $pftype, string $suppression, bool $custom = FALSE): array
	{
		return pfb_ip_parse_line($line, pfb_ip_regex_config() + [
			'vtype'         => $vtype,
			'pftype'        => $pftype,
			'custom'        => $custom,
			'cidr_floor_v4' => 'Disabled',
			'cidr_floor_v6' => 'Disabled',
			'suppression'   => $suppression,
		]);
	}

	/** @return array<string, array{string, string, list<string>}> vtype, line, entries */
	public static function footerRows(): array
	{
		return [
			'mail column'             => ['_v4', 'name,cf-footer-item@mail.example,93.184.216.34', ['93.184.216.34']],
			'URL path'                => ['_v4', 'http://93.184.216.34:6969/cf-footer-item/announce', ['93.184.216.34']],
			'link in an HTML list'    => ['_v4', '<a href="/cf-footer-item">93.184.216.34</a>', ['93.184.216.34']],
			'relative link'           => ['_v4', '<a href="cf-footer-item/x">93.184.216.34</a>', ['93.184.216.34']],
			'title of a link'         => ['_v4', '<a title="cf-footer-item">93.184.216.34</a>', ['93.184.216.34']],
			'link after a class'      => ['_v4', '<a class=ext href=cf-footer-item/x>93.184.216.34</a>', ['93.184.216.34']],
			'IPv6 URL path'           => ['_v6', 'http://[2a00:1450::5]:80/cf_x/cf-footer-item', ['2a00:1450::5']],
			'footer'                  => ['_v4', '<span class="cf-footer-item">93.184.216.34</span>', []],
			'footer, several classes' => ['_v4', '<p><span class="cf-footer-item sm:block sm:mb-1"><span>Your IP</span>: 93.184.216.34</span>', []],
			'footer, id'              => ['_v4', "<SPAN id='cf-footer-item-ip'>93.184.216.34</SPAN>", []],
			'IPv6 footer'             => ['_v6', '<span class="cf-footer-item">2a00:1450::5</span>', []],
			'footer, no quotes'       => ['_v4', '<span class=cf-footer-item>93.184.216.34</span>', []],
			'footer, upper case'      => ['_v4', '<SPAN CLASS="cf-footer-item">93.184.216.34</SPAN>', []],
			'footer, blanks round ='  => ['_v4', '<span class = "cf-footer-item">93.184.216.34</span>', []],
			// A footer over several lines: the address stands alone in a tag with the id 'cf-footer-ip' (issue #5459).
			'footer address alone'    => ['_v4', '  <span class="hidden" id="cf-footer-ip">93.184.216.34</span>', []],
			'footer address, no quotes' => ['_v4', '<span id=cf-footer-ip>93.184.216.34</span>', []],
			'IPv6 footer address'     => ['_v6', '<span class="hidden" id="cf-footer-ip">2a00:1450::5</span>', []],
			'link to the footer id'   => ['_v4', '<a href="#cf-footer-ip">93.184.216.34</a>', ['93.184.216.34']],
		];
	}

	/** @param list<string> $entries */
	#[DataProvider('footerRows')]
	public function testOnlyTheFooterOfAnErrorPageIsSkipped(string $vtype, string $line, array $entries): void
	{
		foreach (['auto', 'regex'] as $pftype) {
			foreach (['off', 'on'] as $suppression) {
				$result = self::parse($line, $vtype, $pftype, $suppression);
				$this->assertSame([$entries, 0, FALSE], [$result['entries'], $result['parse_fail_delta'], $result['suppressed']],
					"{$pftype}, Suppression {$suppression}: {$line}");
			}
		}
	}

	/** @return array<string, array{string, bool, bool}> line, suppressed with Suppression on, and with it off */
	public static function suppressedRows(): array
	{
		return [
			'page title'                   => ['<title>Lists :: Maintenance</title>', FALSE, FALSE],
			'style sheet'                  => ['::-webkit-scrollbar { width: 4px }', FALSE, FALSE],
			'unspecified address'          => ['::', FALSE, FALSE],
			'unspecified network'          => ['::/0', FALSE, FALSE],
			'scoped address'               => ['fe80::1%em0', FALSE, FALSE],
			'range from ::'                => ['::-::', FALSE, FALSE],
			'columns from ::'              => ["::\t::\t128", FALSE, FALSE],
			// An entry that only Suppression drops still marks its row.
			'local address'                => ['fd00::1', TRUE, FALSE],
			'local address in text'        => ['host fd00::1 seen', TRUE, FALSE],
			'documentation network'        => ['2001:db8::/32', TRUE, FALSE],
			'local range'                  => ['fd00::-fd00::3', TRUE, FALSE],
			'local columns'                => ["fd00::\tfd00::3\t126", TRUE, FALSE],
			'local address after a stray ::' => [':: fd00::1', TRUE, FALSE],
		];
	}

	#[DataProvider('suppressedRows')]
	public function testOnlySuppressionMarksAnIpv6RowAsSuppressed(string $line, bool $on, bool $off): void
	{
		foreach (['auto', 'regex'] as $pftype) {
			$this->assertSame([$on, $off], [
				self::parse($line, '_v6', $pftype, 'on')['suppressed'],
				self::parse($line, '_v6', $pftype, 'off')['suppressed'],
			], "{$pftype}: {$line}");
			$this->assertSame($on, self::parse($line, '_v6', $pftype, 'off')['entries'] !== [],
				"{$pftype}: a row Suppression drops is one that loads with Suppression off: {$line}");
			$this->assertSame([], self::parse($line, '_v6', $pftype, 'on')['entries'], "{$pftype}, Suppression on: {$line}");
			$this->assertFalse(self::parse($line, '_v6', $pftype, 'on', TRUE)['suppressed'], "{$pftype}, Custom List: {$line}");
		}
	}
}
