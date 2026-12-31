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
			'top1m_token_missing' => TRUE, 'reserved_headers' => ['Mine (pfblockernglistsv4)'], 'blacklist_missing' => ['regprov'], 'drift' => TRUE]);
	}

	/** Each sentence has a text of its own, with its value in it, also in a language that has it (issue #6689); what stores it still says it so. */
	public function testEachStoredSentenceHasAText(): void
	{
		$stored = [...self::findings(), 'pfb_sync_policy_merge: invalid incoming value at pfblockerngblacklist/item/0', 'pfb_sync_policy_merge: invalid current value at pfblockerngblacklist/item/0'];
		$this->assertCount(10, $stored);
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
		$folder = dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/i18n';
		$all = json_decode((string) file_get_contents("{$folder}/en.json"), TRUE);
		foreach (['fr', 'pt_BR'] as $language) {
			config_set_path('system/language', $language);
			$own = json_decode((string) file_get_contents("{$folder}/{$language}.json"), TRUE);
			$texts = [];
			foreach (array_unique($stored) as $sentence) {
				$text = pfb_sync_stored_text($sentence);
				if ($text === $english[$sentence]) {
					$keys = array_flip(array_keys($all, $text, TRUE));
					$this->assertTrue($sentence !== $text || $keys !== [], "no text for: {$sentence}");
					$this->assertSame([], array_intersect_key($own, $keys), "{$language} has a text for: {$sentence}");
					continue;	// not translated yet: the page shows it in English
				}
				$texts[$sentence] = $text;
				preg_match('/IPinfo|Mine \(pfblockernglistsv4\)|regprov|Mine|IPv6|pfblockerngblacklist\S*/', $sentence, $value);
				$this->assertStringContainsString($value[0] ?? '', $text, $language);
			}
			// the two refusals of a damaged received value may read the same
			unset($texts['pfb_sync_incoming_now: invalid incoming value in pfblockerngblacklist']);
			$this->assertSame([], array_diff_key($texts, array_unique($texts)), 'a text of its own for each sentence');
		}
	}

	/** A sentence of a newer version, and the words of a peer or of pfSense, are shown as they are stored. */
	public function testAnotherSentenceIsShownAsItIsStored(): void
	{
		config_set_path('system/language', 'fr');
		foreach (['', 'of a newer version', '192.0.2.1:443', 'timeout after 5 seconds'] as $sentence) {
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
		$shown = static fn(string $sentence): string => htmlspecialchars(pfb_sync_stored_text($sentence), ENT_QUOTES);
		$reload = 'firewall reload not confirmed; pending changes kept';
		$receiver = pfb_sync_receiver_panel(['accepted_digest' => 'd', 'last' => ['time' => 1, 'outcome' => 'refused', 'reason' => 'syncscope is not policy'],
			'apply' => ['time' => 1, 'outcome' => 'failed', 'reason' => $reload]], FALSE, ['time' => 1, 'findings' => self::findings()], []);
		$sender = pfb_sync_sender_panel(['time' => 1, 'attempts' => [['target' => 'pfSense HA sync', 'time' => 1, 'outcome' => 'failed', 'error' => 'TLS error']]]);
		foreach ([...self::findings(), 'syncscope is not policy', $reload] as $sentence) {
			$this->assertStringContainsString($shown($sentence), $receiver);
			if ($shown($sentence) !== htmlspecialchars($sentence, ENT_QUOTES)) {	// else not translated yet, and the English is the stored sentence
				$this->assertStringNotContainsString(htmlspecialchars($sentence, ENT_QUOTES), $receiver);
			}
		}
		foreach (['pfSense HA sync', 'TLS error'] as $sentence) {
			$this->assertStringContainsString($shown($sentence), $sender);
			if ($shown($sentence) !== $sentence) {
				$this->assertStringNotContainsString($sentence, $sender);
			}
		}
	}
}
