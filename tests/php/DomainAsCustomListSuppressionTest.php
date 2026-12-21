<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5317 -- with Suppression on, the addresses a Deny group's Domain/AS Custom List resolves are filtered like a
 * feed's: no private or reserved address reaches the list. Addresses typed into a Custom List stay as written, the
 * Suppression CIDR Limit still does not apply to a Custom List, and Permit, Match and Native lists are unchanged.
 *
 * whoisconvert() writes the resolved addresses (and an AS's ranges) to the Custom List's '.orig', which the download
 * loop parses like any list row. The loop is a monolith unsafe off-appliance (#993), so its parse-config literal and
 * its "every entry dropped" block are eval-extracted from pfblockerng_apply.inc and every case below runs through
 * them: a change to what the loop hands the parser, or to when it replaces a list whose entries were all dropped,
 * fails these tests.
 */
final class DomainAsCustomListSuppressionTest extends TestCase
{
	private const PLACEHOLDER = '127.1.7.7';

	/** A Domain/AS answer as whoisconvert() writes it: one comment line per domain, then its addresses. */
	private const V4_ANSWER = "### Domain: example.com ###\n45.66.77.88\n192.168.1.1\n10.0.0.1\n172.16.0.1\n"
		. "127.0.0.1\n169.254.1.1\n100.64.0.1\n224.0.0.251\n255.255.255.255\n192.0.2.1\n198.18.0.1\n";

	private const V6_ANSWER = "### Domain: example.com ###\n2606:4700::1111\nfd00::1\nfe80::1\n::1\nff02::fb\n2001:db8::1\n";

	/** @var array<string,array{bool,mixed}> */
	private array $saved = [];

	/** The parse-failure count of the last published() run, which the update logs as parse errors. */
	private int $parse_fail = 0;

	public static function setUpBeforeClass(): void
	{
		if (function_exists('pfb_domain_as_oracle_parse_config')) {
			return;
		}
		$path = dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc';
		$src = php_strip_whitespace($path);
		$raw = (string) file_get_contents($path);
		if ($src === '' || $raw === '') {
			throw new RuntimeException('test bootstrap: failed to read pfblockerng_apply.inc');
		}
		if (!preg_match('/\[\$pfbcidr, \$pfbcidr_v6\] = pfb_list_cidr_floors\(.*?\);/s', $src, $resolver)) {
			throw new RuntimeException('test bootstrap: the download loop resolver call not found');
		}
		if (!preg_match('/pfb_ip_parse_line_replay\(\$line, (\[.*?\]), \$ip_lineno/s', $src, $config)) {
			throw new RuntimeException('test bootstrap: the download loop parse config not found');
		}
		// The block that replaces a list whose parsed entries were all dropped, up to its closing brace.
		if (!preg_match('/\n(\t+)(if \(empty\(\$ip_data\) && \$ip_suppressed.*?\n\1\})/s', $raw, $dropped)) {
			throw new RuntimeException('test bootstrap: the download loop "every entry dropped" block not found');
		}
		eval(
			'function pfb_domain_as_oracle_parse_config(array $list, array $row, string $pftype, $custom, array $pfb, bool $pfbadv): array {'
			. ' ' . $resolver[0]
			. ' return ' . $config[1] . '; }'
			. ' function pfb_domain_as_oracle_all_dropped(string $ip_data, bool $ip_suppressed, array $list, $custom, array $pfb): string {'
			. ' ' . $dropped[2]
			. ' return $ip_data; }'
		);
	}

	protected function setUp(): void
	{
		foreach (['pfb', 'config', 'g'] as $g) {
			$this->saved[$g] = [array_key_exists($g, $GLOBALS), $GLOBALS[$g] ?? NULL];
		}
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		foreach ($this->saved as $g => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$g] = $value;
			} else {
				unset($GLOBALS[$g]);
			}
		}
	}

	/**
	 * Run $orig through the download loop's parse config and its "every entry dropped" block, as the loop does for
	 * one row of $list, and return the list the row would publish. $pfbadv is the loop's deny-table flag
	 * (pfb_determine_list_detail()): a Deny action, unless Advanced Invert stores the list as Alias Native.
	 *
	 * @param array<string,string> $list the group's settings (action, whois_convert)
	 */
	private function published(array $list, bool $custom, string $orig, PfbToggle $suppression = PfbToggle::On,
	    string $global_v4 = 'Disabled', string $global_v6 = 'Disabled', ?bool $pfbadv = NULL): string {
		$pfbadv ??= str_contains($list['action'] ?? '', 'Deny');
		$regex = pfb_ip_regex_config();
		$pfb = [
			'supp' => $suppression, 'supp_cidr' => $global_v4, 'supp_cidr_v6' => $global_v6,
			'range' => $regex['range'], 'ipv4' => $regex['ipv4'], 'ipv6' => $regex['ipv6'],
			'ip_ph' => self::PLACEHOLDER,
		];
		// The family is the address lines' (a '### Domain: ... ###' comment line holds a ':' too).
		$list += ['vtype' => preg_match('/^[^#\n]*:/m', $orig) ? '_v6' : '_v4'];
		// A Custom List row is parsed with the 'regex' parser (pfb_dnsbl_custom_row() sets format 'regex').
		$config = pfb_domain_as_oracle_parse_config($list, ['format' => $custom ? 'regex' : 'auto'], $custom ? 'regex' : 'auto',
		    $custom, $pfb, $pfbadv);

		$ip_data = '';
		$lineno = 0;
		$suppressed = FALSE;
		$failed = 0;
		foreach (explode("\n", $orig) as $line) {
			$state = pfb_ip_parse_line_replay($line, $config, $lineno, $ip_data, $suppressed, $failed);
			$lineno = $state['line_number'];
			$suppressed = $state['ip_suppressed'];
			$failed = $state['parse_fail'];
		}
		$this->parse_fail = $failed;
		return pfb_domain_as_oracle_all_dropped($ip_data, $suppressed, $list, $custom, $pfb);
	}

	/** @return array<string,string> */
	private static function domainAs(string $action = 'Deny_Both'): array
	{
		return ['action' => $action, 'whois_convert' => 'on'];
	}

	/**
	 * Scenario: a Deny group's Domain/AS Custom List keeps only the public addresses a domain resolves to.
	 *   Given Suppression is on and a domain resolves to one public and ten private or reserved IPv4 addresses,
	 *   When the group lists the addresses themselves in a Custom List, Then all eleven are kept (typed, as written),
	 *   When the group lists the domain in a Domain/AS Custom List, Then only the public address is kept,
	 *   as a source of format Whois (a feed) keeps it.
	 */
	public function testDenyDomainAsListKeepsOnlyThePublicIpv4Addresses(): void
	{
		$typed = ['action' => 'Deny_Both', 'whois_convert' => ''];
		$this->assertSame(
			"45.66.77.88\n192.168.1.1\n10.0.0.1\n172.16.0.1\n127.0.0.1\n169.254.1.1\n100.64.0.1\n224.0.0.251\n"
			. "255.255.255.255\n192.0.2.1\n198.18.0.1\n",
			$this->published($typed, TRUE, self::V4_ANSWER),
			'before: addresses typed into a Custom List are kept as written'
		);
		$this->assertSame("45.66.77.88\n", $this->published(['action' => 'Deny_Both'], FALSE, self::V4_ANSWER),
			'control: a feed with the same addresses keeps only the public one');

		$this->assertSame("45.66.77.88\n", $this->published(self::domainAs(), TRUE, self::V4_ANSWER));
	}

	public function testDenyDomainAsListKeepsOnlyThePublicIpv6Addresses(): void
	{
		$typed = ['action' => 'Deny_Both', 'whois_convert' => ''];
		$this->assertSame("2606:4700::1111\nfd00::1\nfe80::1\n::1\nff02::fb\n2001:db8::1\n",
			$this->published($typed, TRUE, self::V6_ANSWER), 'before: typed IPv6 addresses are kept as written');

		$this->assertSame("2606:4700::1111\n", $this->published(self::domainAs(), TRUE, self::V6_ANSWER));
	}

	/**
	 * Scenario: an AS's ranges lose the private and reserved ones and keep their width.
	 *   Given an AS whose ranges include 192.168.0.0/16 and 100.64.0.0/10 beside a public /24 and a public /9,
	 *   When the AS is in a Deny group's Domain/AS Custom List, Then the two reserved ranges are dropped,
	 *   And with a Suppression CIDR Limit of 16 the public /9 is still kept whole, as for any Custom List,
	 *   while a feed's /9 is clamped to a single host.
	 */
	public function testDenyDomainAsListDropsReservedAsRangesAndIgnoresTheCidrLimit(): void
	{
		$as = "192.168.0.0-192.168.255.255\n8.8.8.0-8.8.8.255\n100.64.0.0-100.127.255.255\n12.0.0.0-12.127.255.255\n";

		$this->assertSame("192.168.0.0/16\n8.8.8.0/24\n100.64.0.0/10\n12.0.0.0/9\n",
			$this->published(['action' => 'Deny_Both', 'whois_convert' => ''], TRUE, $as, PfbToggle::On, '16'),
			'before: the ranges as a typed Custom List keeps them');
		$this->assertSame("8.8.8.0/24\n12.0.0.0/9\n", $this->published(self::domainAs(), TRUE, $as, PfbToggle::On, '16'));
		$this->assertSame("12.0.0.0/32\n", $this->published(['action' => 'Deny_Both'], FALSE, "12.0.0.0/9\n", PfbToggle::On, '16'),
			'control: the limit clamps the same range in a feed');
	}

	/** The IPv6 Suppression CIDR Limit does not apply to a Domain/AS Custom List either; it clamps a feed's range. */
	public function testDenyDomainAsListIgnoresTheIpv6CidrLimit(): void
	{
		$as = "2606:4700::-2606:4700:ffff:ffff:ffff:ffff:ffff:ffff\nfd00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\n";

		$this->assertSame("2606:4700::/32\n", $this->published(self::domainAs(), TRUE, $as, PfbToggle::On, 'Disabled', '48'));
		$this->assertSame("2606:4700::\n",
			$this->published(['action' => 'Deny_Both'], FALSE, "2606:4700::/32\n", PfbToggle::On, 'Disabled', '48'),
			'control: the limit clamps the same range in a feed');
	}

	/** Without Suppression nothing is filtered: the private address stays, as in a feed. */
	public function testDomainAsListKeepsEveryAddressWhileSuppressionIsOff(): void
	{
		$this->assertSame("45.66.77.88\n", $this->published(self::domainAs(), TRUE, "45.66.77.88\n192.168.1.1\n"),
			'before: with Suppression on the private address is dropped');
		$this->assertSame("45.66.77.88\n192.168.1.1\n",
			$this->published(self::domainAs(), TRUE, "45.66.77.88\n192.168.1.1\n", PfbToggle::Off));
	}

	/** @return array<string,array{string,bool}> action => whether the list blocks */
	public static function actions(): array
	{
		return [
			'Deny Both'       => ['Deny_Both', TRUE],
			'Deny Inbound'    => ['Deny_Inbound', TRUE],
			'Deny Outbound'   => ['Deny_Outbound', TRUE],
			'Alias Deny'      => ['Alias_Deny', TRUE],
			'Permit Both'     => ['Permit_Both', FALSE],
			'Permit Outbound' => ['Permit_Outbound', FALSE],
			'Alias Permit'    => ['Alias_Permit', FALSE],
			'Match Both'      => ['Match_Both', FALSE],
			'Alias Match'     => ['Alias_Match', FALSE],
			'Alias Native'    => ['Alias_Native', FALSE],
		];
	}

	/**
	 * Suppression keeps addresses from being blocked, so only a Deny list drops them; a Permit, Match or Native
	 * Domain/AS list may name an internal host and keeps it.
	 */
	#[DataProvider('actions')]
	public function testOnlyADenyListDropsTheResolvedPrivateAddress(string $action, bool $deny): void
	{
		$this->assertSame($deny ? "45.66.77.88\n" : "45.66.77.88\n192.168.1.1\n",
			$this->published(self::domainAs($action), TRUE, "### Domain: example.com ###\n45.66.77.88\n192.168.1.1\n"));
	}

	/**
	 * Scenario: a Deny list with Advanced Inbound or Outbound Invert is an exception set, not a block list.
	 *   Given a Deny Outbound Domain/AS list whose rule negates the alias (stored as Alias Native, no deny table),
	 *   When its domain resolves to a private address, Then the address is kept, so the rule still exempts it.
	 */
	public function testAnInvertedDenyListKeepsTheResolvedPrivateAddress(): void
	{
		$orig = "### Domain: example.com ###\n45.66.77.88\n10.1.1.5\n";
		$this->assertSame("45.66.77.88\n", $this->published(self::domainAs('Deny_Outbound'), TRUE, $orig),
			'before: the same list without Invert drops the private address');

		$this->assertSame("45.66.77.88\n10.1.1.5\n",
			$this->published(self::domainAs('Deny_Outbound'), TRUE, $orig, PfbToggle::On, 'Disabled', 'Disabled', FALSE));
	}

	/**
	 * A reserved AS range the list drops is filtered, not a parse error: the update logs no parse errors for it,
	 * while the same range in a feed still counts as before.
	 */
	public function testADroppedAsRangeIsNoParseError(): void
	{
		$as = "192.168.0.0-192.168.255.255\n8.8.8.0-8.8.8.255\n10.1.2.3-10.1.2.20\n";

		$this->assertSame("8.8.8.0/24\n", $this->published(self::domainAs(), TRUE, $as));
		$this->assertSame(0, $this->parse_fail);

		$this->published(['action' => 'Deny_Both'], FALSE, "192.168.0.0-192.168.255.255\n");
		$this->assertSame(1, $this->parse_fail, 'control: a feed parsed by the same branch counts the dropped range');
	}

	/**
	 * Scenario: a Domain/AS list whose every address is dropped replaces its previous list.
	 *   Given every address a Deny group's Domain/AS Custom List resolves is private,
	 *   When the list is parsed, Then it publishes the placeholder, so the addresses an earlier update added go,
	 *   And a list that keeps one public address publishes that address alone.
	 */
	public function testDomainAsListWithEveryAddressDroppedPublishesThePlaceholder(): void
	{
		$this->assertSame(self::PLACEHOLDER . "\n",
			$this->published(self::domainAs(), TRUE, "### Domain: a.example ###\n192.168.1.1\n10.0.0.1\n"));
		$this->assertSame(self::PLACEHOLDER . "\n", $this->published(self::domainAs(), TRUE, "192.168.0.0-192.168.255.255\n"),
			'an AS whose only range is reserved');
		$this->assertSame('::' . self::PLACEHOLDER . "\n", $this->published(self::domainAs(), TRUE, "### Domain: a.example ###\nfd00::1\n"));

		$this->assertSame("45.66.77.88\n", $this->published(self::domainAs(), TRUE, "### Domain: a.example ###\n45.66.77.88\n192.168.1.1\n"),
			'a list that keeps a public address publishes it alone, not the placeholder');
	}

	/** A feed or a typed Custom List keeps today's handling of a list whose IPv4 entries were all dropped. */
	public function testOtherIpv4ListsWithEveryEntryDroppedAreUnchanged(): void
	{
		$this->assertSame('', $this->published(['action' => 'Deny_Both'], FALSE, "192.168.1.1\n10.0.0.1\n"),
			'a feed: nothing published here; the loop keeps its last list');
		$this->assertSame('', $this->published(['action' => 'Deny_Both'], TRUE, "### Domain: a.example ###\n0.1.2.3\n"),
			'a typed Custom List: nothing published here');
		$this->assertSame('', $this->published(self::domainAs('Permit_Outbound'), TRUE, "0.1.2.3\n"),
			'a Permit Domain/AS list: nothing published here');
		$this->assertSame('::' . self::PLACEHOLDER . "\n", $this->published(['action' => 'Deny_Both'], FALSE, "fd00::1\n"),
			'an IPv6 feed whose entries were all dropped publishes the placeholder, as before');
	}
}
