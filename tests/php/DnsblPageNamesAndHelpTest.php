<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * Issues #6446 and #6465: the DNSBL page names each server and TLD of its lists rightly, and its help says what the code does.
 */
final class DnsblPageNamesAndHelpTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php';

	/** A user who picks a server reads the host that is stored: the Japanese DoT server showed the host of the Finnish one. */
	public function testEachDohServerNamesTheHostThatIsStored(): void
	{
		$this->assertSame(1, preg_match('/^\$options_safesearch_doh_list\s*= \[$.*?^\s*\];$/ms', (string) file_get_contents(__DIR__ . '/../../' . self::PAGE), $list));
		eval($list[0]);

		$this->assertGreaterThan(100, count($options_safesearch_doh_list));
		$other = [];
		foreach ($options_safesearch_doh_list as $host => $name) {
			if (preg_match('/\[([^\]]+)\]$/', $name, $shown) && $shown[1] !== $host) {
				$other[$host] = $name;
			}
		}
		$this->assertSame([], $other);
		$this->assertSame('AhaDNS Blitz Los Angeles DoH [doh.la.ahadns.net]', $options_safesearch_doh_list['doh.la.ahadns.net']);
		$this->assertSame('AhaDNS Blitz Los Angeles DoT [dot.la.ahadns.net]', $options_safesearch_doh_list['dot.la.ahadns.net']);
	}

	public function testTheTldListsSpellAbuDhabiAndAscensionIsland(): void
	{
		$lists = pfb_test_page_eval(pfb_test_page_region(self::PAGE, '$tld_list = array();', '// $input_errors and $savemsg are read unconditionally'), [])['tld_list'];

		$this->assertSame('(asia) ABUDHABI', $lists['gTLD']['abudhabi']);
		$this->assertSame('AC (Ascension Island)', $lists['ccTLD']['ac']);
	}

	/** Each help says what the code does; the second text is what it said before, which the code does not do. */
	#[TestWith(['dnsbl.checks.scope', 'While DNSBL blocking is off, for example during a pause by **DNSBL Control**, none of these checks blocks a name, with or without a Group Policy.', 'still run'])]
	#[TestWith(['dnsbl.checks.exact', 'A DS or DNSKEY query for a name that only an exact entry lists goes to the resolver.', NULL])]
	#[TestWith(['dnsbl.regex_cap.help.limits', 'A **Custom List** of domains, and any feed that is used to block, also has limits for all its patterns together: 10,000 rules and 50,000 instructions.', 'A feed that is used to block'])]
	#[TestWith(['dnsbl.ips.help', 'unless **List Action** is **Disabled**. **Deny Both**, **Deny Inbound** and **Deny Outbound** add a firewall rule that blocks them; **Alias Deny** and **Alias Native** add no rule.', 'and a firewall rule will be added'])]
	#[TestWith(['dnsbl.idn.help.confusable', 'unless **Block Clearly-Malicious Homoglyphs** is disabled. With **Block Suspicious or Malformed IDNs** enabled, those are blocked too.', 'block only cross-script'])]
	#[TestWith(['group.order.help.detail', 'With several **Primary** groups, the last one in the list is processed first.', NULL])]
	#[TestWith(['rules.advanced.address.help', 'Enter the name of a pfSense address alias. Do not enter an address directly.', NULL])]
	#[TestWith(['reputation.help.example', 'has six entries in one range. With a limit of five,', 'x.x.x.5'])]
	#[TestWith(['feed.skip_cert.set', 'An HTTPS download with a set needs a valid server certificate.', NULL])]
	#[TestWith(['policy.tld_wildcard.help', 'when a DNSBL group of this policy lists a registrable domain', 'every subdomain'])]
	#[TestWith(['policy.tld_wildcard.help.detail', 'An entry such as `ads.example.com` blocks only that name.', 'every subdomain'])]
	#[TestWith(['crowdsec.appsec_failure_action.help', 'when AppSec returns an error or does not answer', NULL])]
	#[TestWith(['dnsbl.note.false_positives', "To debug issues with 'False Positives', the following tools can be used:", 'tools below'])]
	public function testTheHelpSaysWhatTheCodeDoes(string $key, string $says, ?string $said): void
	{
		$help = pfb_text($key);

		$this->assertStringContainsString($says, $help);
		if ($said !== NULL) {
			$this->assertStringNotContainsString($said, $help);
		}
	}
}
