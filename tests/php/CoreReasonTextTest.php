<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

require_once dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_policies.inc';

/** Issue #6462 -- the pages say in the language of the interface why Core refuses a setting: Core sends a code and its values for it. */
#[CoversFunction('pfb_core_reason_text')]
#[CoversFunction('pfb_core_failure_text')]
#[CoversFunction('pfb_core_settings_validate')]
#[CoversFunction('pfb_dns_server_check_table')]
#[CoversFunction('pfb_feed_url_core_refusal')]
#[CoversFunction('pfb_get_gateways')]
#[CoversFunction('pfb_policy_error_text')]
#[CoversFunction('pfb_update_core_failure')]
#[CoversFunction('pfb_update_start')]
final class CoreReasonTextTest extends TestCase
{
	/**
	 * The codes that no save of a page can cause: the page refuses the value itself or does not send it, Core does not check it in a dry run
	 * of these settings, or a program is at fault.
	 */
	private const ENGLISH = [
		'above_maximum', 'api_key_placeholder', 'authorization_and_basic', 'baseline_id', 'basic_field_name', 'below_minimum', 'continents_incomplete',
		'credential_field_in_host', 'credential_fields_missing', 'credential_set_and_own', 'credential_set_format', 'credential_set_missing', 'credentials_in_url',
		'credentials_need_http', 'credentials_need_scheme', 'entry_reference', 'feed_ftp_login', 'hook_credential_sets', 'hook_script_name', 'invalid_address', 'invalid_address_or_cidr',
		'invalid_bind_address', 'invalid_bind_address_family', 'invalid_header_name', 'invalid_header_value', 'invalid_http_url', 'invalid_proxy_url', 'left_out_empty', 'left_out_taken',
		'local_path', 'lookup_frequency', 'missing_alias', 'missing_schedule', 'name_required', 'not_a_boolean', 'not_a_box_address', 'not_a_list', 'not_a_quarter_hour',
		'not_a_string', 'not_allowed', 'not_an_integer', 'not_an_object', 'not_of_a_download', 'not_of_a_feed_entry', 'not_of_a_typed_feed', 'platform_refused',
		'platform_without_aliases', 'platform_without_schedules', 'read_only_projection', 'repeated_header', 'required', 'reserved_alias', 'reserved_group_name',
		'reserved_header', 'reserved_value', 'server_address', 'server_host', 'server_transport', 'unknown_credential_set', 'unknown_feed', 'unknown_field', 'unknown_list_script', 'unknown_projection', 'unsupported_type',
		'url_required', 'variant_of_itself'
	];
	/** The codes about a line of a typed text, for which the page of the feeds has texts of its own. */
	private const TYPED = ['no_aaaa_line', 'typed_as_number', 'typed_exempt_size', 'typed_line', 'typed_other_family', 'typed_regex', 'typed_regex_too_long'];

	private mixed $priorConfig;
	private mixed $priorMarker;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? NULL;
		$this->priorMarker = $GLOBALS['pfb']['pending_marker'] ?? NULL;
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		if (($GLOBALS['pfb']['pending_marker'] ?? NULL) !== $this->priorMarker) {
			@unlink($GLOBALS['pfb']['pending_marker']);
			@unlink($GLOBALS['pfb']['pending_marker'] . '.pages');
			$GLOBALS['pfb']['pending_marker'] = $this->priorMarker;
		}
	}

	/** @return array<string, list<string>> the codes Core can send and the values of each, as its documentation lists them, which a Go test holds to the code */
	private static function codes(): array
	{
		$table = explode('### Codes of the settings checks', (string) file_get_contents(__DIR__ . '/../../docs/misc/core-api-protocol.md'))[1];
		preg_match_all('/^\| `([a-z0-9_]+)` \|([^|]*)\|/m', explode("\n### ", $table)[0], $rows, PREG_SET_ORDER);
		$codes = [];
		foreach ($rows as [, $code, $params]) {
			preg_match_all('/`(\w+)`/', $params, $names);
			$codes[$code] = $names[1];
		}
		return $codes;
	}

	/** A new code of Core needs a text, or a place in one of the two lists above. A language that does not have the text shows the English one (issue #6689). */
	public function testEveryCodeHasAText(): void
	{
		$codes = self::codes();
		$this->assertGreaterThan(80, count($codes));
		$this->assertSame([], array_diff([...self::ENGLISH, ...self::TYPED], array_keys($codes)), 'a code that Core does not send');
		$texts = [];
		foreach (array_diff_key($codes, array_flip([...self::ENGLISH, ...self::TYPED])) as $code => $params) {
			$fault = ['code' => $code, 'message' => 'as Core says it', 'params' => array_combine($params, array_map(static fn(string $name): string => "<{$name}>", $params))];
			foreach (['', 'fr', 'pt_BR'] as $language) {
				config_set_path('system/language', $language);
				$text = pfb_core_reason_text($fault);
				if ($text === ($texts["{$code} "] ?? NULL)) {
					continue;	// not translated yet
				}
				$texts["{$code} {$language}"] = $text;
				$this->assertStringNotContainsString('as Core says it', $text, $code);
				foreach (array_diff($params, $code === 'dnsbl_snapshot_missing' ? ['detail'] : ['pattern']) as $name) {	// left out: the system's words for a missing file, and a regular expression, which says nothing to the user
					$this->assertStringContainsString("<{$name}>", $text, $code);
				}
			}
		}
		$this->assertSame([], array_diff_key($texts, array_unique($texts)), 'a text of its own for each code and language');
	}

	public function testACodeThatNoSaveCausesIsToldInCoresWords(): void
	{
		config_set_path('system/language', 'fr');
		foreach (self::ENGLISH as $code) {
			$this->assertSame('as Core says it', pfb_core_reason_text(['code' => $code, 'message' => 'as Core says it']), $code);
		}
	}

	/** A code of a newer Core, and a reply that is not what Core sends. */
	#[TestWith([['code' => 'of_a_newer_core', 'message' => 'as Core says it'], 'as Core says it'])]
	#[TestWith([['message' => 'must be a list'], 'must be a list'])]
	#[TestWith([[], ''])]
	#[TestWith([['code' => 'unknown_asn', 'message' => 'm', 'params' => ['asn' => 'AS64500']], "AS64500 est absent des données ASN."])]
	#[TestWith([['code' => 'dnsbl_group_in_use', 'message' => 'm', 'params' => ['policy' => 'Soir', 'group' => 'Ads']], "La politique de groupe «\u{a0}Soir\u{a0}» nécessite que le groupe DNSBL «\u{a0}Ads\u{a0}» existe et soit activé."])]
	public function testARefusalInFrench(array $fault, string $text): void
	{
		config_set_path('system/language', 'fr');
		$this->assertSame($text, pfb_core_reason_text($fault));
	}

	public function testThePagesShowTheTextOfTheCode(): void
	{
		config_set_path('system/language', 'pt_BR');
		$clients = ['users' => [['name' => 'Ana', 'identifiers' => [['identifier' => '192.0.2.1']]]]];
		$fault = ['field' => 'policy/clients.users[0].identifiers[0].identifier', 'message' => 'm', 'code' => 'identifier_taken', 'params' => ['user' => 'Bia']];
		$this->assertStringEndsWith(' "192.0.2.1": já pertence ao usuário "Bia"', pfb_policy_error_text($fault, $clients));
		$this->assertSame('users: já está em uso', pfb_policy_error_text(['field' => 'users', 'code' => 'name_taken', 'message' => 'm'], $clients), 'a field without a name of its own');

		$refused = static fn(): array => ['status' => 400, 'body' => ['error' => ['code' => 'invalid_argument', 'message' => 'x',
			'fieldErrors' => [['field' => 'changes.dns.decisionCacheMax', 'message' => 'm', 'code' => 'pattern_mismatch', 'params' => ['pattern' => '^x$']]]]], 'error' => NULL];
		$this->assertStringEndsWith('decisionCacheMax: não está no formato exigido', pfb_core_settings_validate($refused)[0]);
	}

	/** Core's answer to a call that it refuses, with the code of its reason. */
	private static function refused(string $message, string $reason): Closure
	{
		return static fn(): array => ['status' => 409, 'body' => ['error' => ['code' => 'conflict', 'message' => $message, 'reasonCode' => $reason]], 'error' => NULL];
	}

	/** Core refuses a source of a feed, and the page says why in the language of the interface; a reason without a code stays as Core says it. */
	public function testARefusedSourceOfAFeedIsToldInTheLanguage(): void
	{
		$GLOBALS['pfb_test_core_call'] = static function () use (&$body): array {
			return ['status' => 200, 'body' => ['allowed' => FALSE] + $body, 'error' => NULL];
		};
		try {
			foreach (['', 'fr', 'pt_BR'] as $language) {
				config_set_path('system/language', $language);
				$body = ['reason' => 'as Core says it', 'reasonCode' => 'feed_host_unresolved'];
				$this->assertSame(pfb_core_reason_text(['code' => 'feed_host_unresolved']), pfb_feed_url_core_refusal('https://a.example/l', 'auto'));
				$body = ['reason' => 'as Core says it', 'reasonCode' => 'local_feed_unreadable'];
				$this->assertStringNotContainsString('as Core says it', (string) pfb_feed_url_core_refusal('/tmp/l', 'auto'));
				$body = ['reason' => 'as Core says it'];
				$this->assertSame(pfb_text('feed.error.address.not_allowed', ['reason' => 'as Core says it']), pfb_feed_url_core_refusal('https://a.example/l', 'auto'));
			}
		} finally {
			unset($GLOBALS['pfb_test_core_call']);
		}
	}

	/** Whether an Update runs is read from the code: Core's words, which can change, no longer decide what a page says. */
	public function testAnUpdateThatRunsIsKnownByItsCode(): void
	{
		$GLOBALS['pfb']['pending_marker'] = (string) tempnam(sys_get_temp_dir(), 'pfb_pending_');
		$runs = self::refused('in other words', 'update_running');
		$this->assertSame('An Update is running.', pfb_update_start('both', FALSE, 'none', $runs));
		$this->assertStringContainsString('An Update is already running', (string) pfb_apply_update_start($runs));
		$busy = self::refused('as Core says it', 'core_busy');
		foreach (['', 'fr', 'pt_BR'] as $language) {
			config_set_path('system/language', $language);
			$why = pfb_core_reason_text(['code' => 'core_busy']);
			$this->assertNotSame('', $why);
			$this->assertSame(pfb_text('update.not_started', ['reason' => $why]), pfb_update_start('both', FALSE, 'none', $busy));
			$this->assertSame(pfb_text('update.apply.not_started', ['reason' => $why]), pfb_apply_update_start($busy));
		}
	}

	/** A log line, and the command line, which decides on its class, keep Core's own words. */
	public function testALogKeepsCoresWords(): void
	{
		config_set_path('system/language', 'fr');
		$this->assertSame('conflict: as Core says it', pfb_update_core_failure(self::refused('as Core says it', 'update_running')()));
		$this->assertSame(pfb_core_reason_text(['code' => 'no_dnsbl_build']), pfb_core_failure_text(self::refused('as Core says it', 'no_dnsbl_build')()));
		$this->assertSame('conflict: as Core says it', pfb_core_failure_text(self::refused('as Core says it', 'of_a_newer_core')()));
		$this->assertIsString(pfb_update_core_failure(['status' => 500, 'body' => ['error' => 'no object'], 'error' => NULL]), 'an answer that is not one of Core');
	}

	/** The server check: why no address of a server was asked. The reason of an address is that of the network, in Core's words. */
	public function testTheServerCheckSaysInTheLanguageWhyAServerWasNotAsked(): void
	{
		config_set_path('system/language', 'pt_BR');
		$html = pfb_dns_server_check_table([
			['server' => 'dot://dns.test', 'host' => 'dns.test', 'addresses' => [], 'reason' => 'as Core says it', 'reasonCode' => 'bootstrap_timeout', 'reasonParams' => ['host' => 'dns.<b>']],
			['server' => 'dot://dns.test', 'host' => 'dns.test', 'addresses' => [], 'reason' => 'an old <reason>'],
		]);
		$this->assertStringNotContainsString('as Core says it', $html);
		$this->assertStringContainsString(htmlspecialchars(pfb_core_reason_text(['code' => 'bootstrap_timeout', 'params' => ['host' => 'dns.<b>']])), $html);
		$this->assertStringContainsString('an old &lt;reason&gt;', $html);
	}

	/** The rules keep the value `default` in every language. */
	public function testTheDefaultGatewayHasALabelInTheLanguage(): void
	{
		foreach (['' => 'Default', 'fr' => 'Par défaut', 'pt_BR' => 'Padrão'] as $language => $label) {
			config_set_path('system/language', $language);
			$this->assertSame(['default' => $label], pfb_get_gateways());
		}
	}
}
