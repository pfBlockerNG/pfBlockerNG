<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #6405: background jobs store sentences for the two panels of the Sync page in English, which the log and the notice keep. The page
 * shows them in the language of the interface. It knows them by the sentence, so the files keep their format.
 */
#[CoversFunction('pfb_sync_stored_text')]
#[CoversFunction('pfb_sync_receiver_panel')]
#[CoversFunction('pfb_sync_sender_panel')]
final class SyncStoredTextsTest extends TestCase
{
	/** Every stored sentence that is no finding, by the file that stores it. */
	private const STORED = [
		'pfblockerng.inc' => ['syncscope is not policy', 'no response from the XMLRPC client', 'authentication failed', 'the peer returned an XMLRPC fault', 'timeout',
			'TLS error', 'connection error', 'transport error', 'Password parameter missing.', 'Mis-configured Target IP/Host address.', 'Mis-configured Target Port setting.',
			'pfSense HA sync'],
		'pfblockerng_apply.inc' => ['DNSBL accounting or reload not confirmed; pending changes kept', 'firewall reload not confirmed; pending changes kept',
			'the pending mark could not be cleared; pending changes kept'],
		'pfblockerng_extra.inc' => ['the result line could not be written; pending changes kept', 'firewall reload not confirmed; pending changes kept',
			'a resource was not applied; pending changes kept', 'a table outside the request was not applied; pending changes kept'],
		'pfblockerng_feeds.inc' => ['pfb_sync_incoming_block: invalid incoming value for the logging of blocked names',
			'pfb_sync_incoming_now: invalid incoming value in pfblockerngblacklist'],
	];

	private mixed $config;

	protected function setUp(): void
	{
		$this->config = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->config;
	}

	/** @return list<string> a finding of each kind, as Core's Update stores them */
	private static function findings(): array
	{
		return pfb_sync_effective_findings(['maxmind_missing' => ['license key', 'account ID'], 'geoip_token_missing' => 'IPinfo', 'asn_token_missing' => 'IPinfo',
			'top1m_token_missing' => TRUE, 'reserved_headers' => ['Mine (pfblockernglistsv4)'], 'blacklist_missing' => ['regprov'],
			'open_permits' => ['IPv6 group Mine', 'GeoIP North America'],
			'inverted_lists' => [['Invert Source', 'inbound Permit', 'IPv4 group Mine'], ['Invert Destination', 'outbound Deny', 'IPv6 group Mine']], 'rules_unwritten' => ['outbound'], 'drift' => TRUE]);
	}

	/** Each sentence has a text of its own in each language, with its value in it; what stores it still says it so. */
	public function testEachStoredSentenceHasATextInEachLanguage(): void
	{
		$stored = [...self::findings(), 'pfb_sync_policy_merge: invalid incoming value at pfblockerngblacklist/item/0', 'pfb_sync_policy_merge: invalid current value at pfblockerngblacklist/item/0'];
		$this->assertCount(15, $stored);
		foreach (self::STORED as $file => $sentences) {
			$source = (string) file_get_contents(dirname(__DIR__, 2) . "/src/usr/local/pkg/pfblockerng/{$file}");
			$source = (string) preg_replace('/^function pfb_sync_stored_text\(.*?^}/ms', '', $source);	// it has each sentence itself
			foreach ($sentences as $sentence) {
				$this->assertStringContainsString(str_replace('in pfblockerngblacklist', 'in ', $sentence), $source, $file);
				$stored[] = $sentence;
			}
		}
		try {
			pfb_sync_former_checked('pfblockerngblacklist', 'damaged');
			$this->fail('a damaged value is refused');
		} catch (InvalidArgumentException $refusal) {
			$this->assertSame('pfb_sync_incoming_now: invalid incoming value in pfblockerngblacklist', $refusal->getMessage());
		}
		$english = array_combine($stored, array_map('pfb_sync_stored_text', $stored));
		foreach (['fr', 'pt_BR'] as $language) {
			config_set_path('system/language', $language);
			$texts = [];
			foreach (array_unique($stored) as $sentence) {
				$texts[$sentence] = $text = pfb_sync_stored_text($sentence);
				$this->assertNotSame($sentence, $text, $language);
				$this->assertNotSame($english[$sentence], $text, "a text that {$language} does not have is shown in English");
				preg_match('/IPinfo|Mine \(pfblockernglistsv4\)|regprov|Mine|IPv6|pfblockerngblacklist\S*/', $sentence, $value);
				$this->assertStringContainsString($value[0] ?? '', $text, $language);
			}
			// the two refusals of a damaged received value may read the same
			unset($texts['pfb_sync_incoming_now: invalid incoming value in pfblockerngblacklist']);
			$this->assertSame([], array_diff_key($texts, array_unique($texts)), 'a text of its own for each sentence');
		}
	}

	/** An open permit names its continent as the GeoIP pages do. */
	public function testAnOpenPermitNamesItsContinentInTheLanguage(): void
	{
		$names = ['Top Spammers' => 'top_spammers', 'Africa' => 'africa', 'Antarctica' => 'antarctica', 'Asia' => 'asia', 'Europe' => 'europe', 'North America' => 'north_america',
			'Oceania' => 'oceania', 'South America' => 'south_america', 'Proxy and Satellite' => 'proxy_and_satellite'];
		$this->assertSame(array_keys($GLOBALS['pfb']['continents']), array_keys($names));
		$french = json_decode((string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/i18n/fr.json'), TRUE);
		config_set_path('system/language', 'fr');
		foreach ($names as $name => $key) {
			$this->assertStringContainsString("GeoIP {$french["tab.geoip.{$key}"]} ", pfb_sync_stored_text(PFB_SYNC_OPEN_PERMIT . "GeoIP {$name}"));
		}
	}

	/** Issue #6646: an inverted list names its box and its rule as the group editor does, in the language. */
	public function testAnInvertedListNamesItsBoxAndItsRuleInTheLanguage(): void
	{
		$french = json_decode((string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/i18n/fr.json'), TRUE);
		config_set_path('system/language', 'fr');
		$line = static fn(string $box, string $rule): string => pfb_sync_stored_text(pfb_sync_effective_findings(['inverted_lists' => [[$box, $rule, 'IPv4 group Mine']]])[0]);
		foreach ([['Invert Source', 'inbound Match', 'in', 'match_inbound'], ['Invert Destination', 'outbound Permit', 'out', 'permit_outbound'], ['Invert Source', 'inbound Deny', 'in', 'deny_inbound']] as [$box, $rule, $dir, $action]) {
			$text = $line($box, $rule);
			$this->assertStringContainsString($french["rules.advanced.{$dir}.invert.label"], $text);
			$this->assertStringContainsString($french["rules.action.{$action}"], $text);
			$this->assertStringContainsString('IPv4', $text);
		}
		$this->assertSame($stored = PFB_SYNC_INVERTED_LIST . 'of a newer version', pfb_sync_stored_text($stored));
		foreach (['fr', 'pt_BR'] as $language) {	// a key that a language lacks is shown in English, so it has to be there
			$this->assertArrayHasKey('sync.finding.inverted_list', json_decode((string) file_get_contents(dirname(__DIR__, 2) . "/src/usr/local/pkg/pfblockerng/i18n/{$language}.json"), TRUE), $language);
		}
	}

	/** Issue #6657: the line about rules that were not written names the section of the IP tab as that tab does, in the language. */
	public function testRulesThatWereNotWrittenNameTheSectionInTheLanguage(): void
	{
		$french = json_decode((string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/i18n/fr.json'), TRUE);
		config_set_path('system/language', 'fr');
		$line = static fn(string ...$sides): string => pfb_sync_stored_text(pfb_sync_effective_findings(['rules_unwritten' => $sides])[0]);
		[$in, $out] = [$french['ip.inbound_rules.label'], $french['ip.outbound_rules.label']];
		$this->assertStringContainsString($in, $line('inbound'));
		$this->assertStringNotContainsString($out, $line('inbound'));
		$this->assertStringContainsString($out, $line('outbound'));
		$this->assertStringNotContainsString($in, $line('outbound'));
		$both = $line('inbound', 'outbound');
		$this->assertStringContainsString($in, $both);
		$this->assertStringContainsString($out, $both);
		$this->assertNotSame($stored = PFB_SYNC_RULES_UNWRITTEN . 'no interface is selected under Inbound Firewall Rules; fix it on the IP tab of this node)', $line('inbound'));
		$this->assertSame($stored = PFB_SYNC_RULES_UNWRITTEN . 'of a newer version', pfb_sync_stored_text($stored));
		foreach (['fr', 'pt_BR'] as $language) {	// a key that a language lacks is shown in English, so it has to be there
			$texts = json_decode((string) file_get_contents(dirname(__DIR__, 2) . "/src/usr/local/pkg/pfblockerng/i18n/{$language}.json"), TRUE);
			$this->assertArrayHasKey('sync.finding.rules_unwritten', $texts, $language);
			$this->assertArrayHasKey('sync.finding.rules_unwritten.both', $texts, $language);
		}
	}

	/** Issue #6657: while no rule was written, a line about a rule says in each language that the rule may be active, not that it is. */
	public function testALineAboutARuleDoesNotSayThatItIsActiveWhileNoRuleWasWritten(): void
	{
		$lines = array_values(array_filter(self::findings(), static fn(string $line): bool => pfb_sync_finding_warns($line) && !str_starts_with($line, PFB_SYNC_RULES_UNWRITTEN)));
		$this->assertCount(4, $lines);
		foreach (['en', 'fr', 'pt_BR'] as $language) {
			config_set_path('system/language', $language);
			$texts = json_decode((string) file_get_contents(dirname(__DIR__, 2) . "/src/usr/local/pkg/pfblockerng/i18n/{$language}.json"), TRUE);
			[$is, $may] = [$texts['sync.finding.rule_active'], $texts['sync.finding.rule_may_be_active']];
			$this->assertNotSame($is, $may);
			foreach ($lines as $line) {
				$this->assertStringContainsString($is, pfb_sync_stored_text($line), $language);
				$this->assertStringNotContainsString($may, pfb_sync_stored_text($line), $language);
				$this->assertStringContainsString($may, pfb_sync_stored_text($line, TRUE), $language);
				$this->assertStringNotContainsString($is, pfb_sync_stored_text($line, TRUE), $language);
			}
		}
	}

	/** A sentence of a newer version, and the words of a peer or of pfSense, are shown as they are stored. */
	public function testAnotherSentenceIsShownAsItIsStored(): void
	{
		config_set_path('system/language', 'fr');
		foreach (['', 'of a newer version', PFB_SYNC_OPEN_PERMIT . 'of a newer version', '192.0.2.1:443', 'timeout after 5 seconds'] as $sentence) {
			$this->assertSame($sentence, pfb_sync_stored_text($sentence));
		}
	}

	/** The checks of a target are stored as one text, one after the other. */
	public function testTheChecksOfATargetAreToldOneByOne(): void
	{
		config_set_path('system/language', 'fr');
		$this->assertSame(pfb_sync_stored_text('Password parameter missing.') . ' | ' . pfb_sync_stored_text('Mis-configured Target Port setting.'),
			pfb_sync_stored_text('Password parameter missing. | Mis-configured Target Port setting.'));
	}

	public function testThePanelsShowTheTextsInTheLanguage(): void
	{
		config_set_path('system/language', 'pt_BR');
		// the findings have the line of rules that were not written, so the lines about a rule say that it may be active
		$shown = static fn(string $sentence): string => htmlspecialchars(pfb_sync_stored_text($sentence, TRUE), ENT_QUOTES);
		$reload = 'firewall reload not confirmed; pending changes kept';
		$receiver = pfb_sync_receiver_panel(['accepted_digest' => 'd', 'last' => ['time' => 1, 'outcome' => 'refused', 'reason' => 'syncscope is not policy'],
			'apply' => ['time' => 1, 'outcome' => 'failed', 'reason' => $reload]], FALSE, ['time' => 1, 'findings' => self::findings()], []);
		$sender = pfb_sync_sender_panel(['time' => 1, 'attempts' => [['target' => 'pfSense HA sync', 'time' => 1, 'outcome' => 'failed', 'error' => 'TLS error']]]);
		foreach ([...self::findings(), 'syncscope is not policy', $reload] as $sentence) {
			$this->assertStringContainsString($shown($sentence), $receiver);
			$this->assertStringNotContainsString(htmlspecialchars($sentence, ENT_QUOTES), $receiver);
		}
		foreach (['pfSense HA sync', 'TLS error'] as $sentence) {
			$this->assertStringContainsString($shown($sentence), $sender);
			$this->assertStringNotContainsString($sentence, $sender);
		}
	}
}
