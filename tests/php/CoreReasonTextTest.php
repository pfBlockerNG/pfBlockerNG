<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

require_once dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_policies.inc';

/** Issue #6462 -- the pages say in the language of the interface why Core refuses a setting: Core sends a code and its values for it. */
#[CoversFunction('pfb_core_reason_text')]
#[CoversFunction('pfb_core_settings_validate')]
#[CoversFunction('pfb_get_gateways')]
#[CoversFunction('pfb_policy_error_text')]
final class CoreReasonTextTest extends TestCase
{
	/** The codes that no save of a page can cause: a program is at fault, or the value is one that pfBlockerNG reads and does not let you type. */
	private const ENGLISH = ['baseline_id', 'continents_incomplete', 'credentials_in_url', 'credentials_need_scheme', 'entry_reference', 'hook_credential_sets', 'hook_script_name',
		'invalid_address', 'invalid_address_or_cidr', 'invalid_bind_address', 'invalid_bind_address_family', 'invalid_proxy_url', 'left_out_empty', 'left_out_taken', 'local_path',
		'lookup_frequency', 'missing_alias', 'missing_schedule', 'not_a_boolean', 'not_a_box_address', 'not_a_list', 'not_a_quarter_hour', 'not_a_string', 'not_an_integer',
		'not_an_object', 'not_of_a_download', 'not_of_a_feed_entry', 'not_of_a_typed_feed', 'platform_refused', 'platform_without_aliases', 'platform_without_schedules',
		'read_only_projection', 'unknown_field', 'unknown_projection', 'unsupported_type', 'variant_of_itself'];
	/** The codes about a line of a typed text, for which the page of the feeds has texts of its own. */
	private const TYPED = ['no_aaaa_line', 'typed_as_number', 'typed_exempt_size', 'typed_line', 'typed_other_family', 'typed_regex', 'typed_regex_too_long'];

	private mixed $priorConfig;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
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

	/** A new code of Core needs a text, or a place in one of the two lists above. */
	public function testEveryCodeHasATextInEachLanguage(): void
	{
		$codes = self::codes();
		$this->assertGreaterThan(80, count($codes));
		$this->assertSame([], array_diff([...self::ENGLISH, ...self::TYPED], array_keys($codes)), 'a code that Core does not send');
		foreach (array_diff_key($codes, array_flip([...self::ENGLISH, ...self::TYPED])) as $code => $params) {
			$fault = ['code' => $code, 'message' => 'as Core says it', 'params' => array_combine($params, array_map(static fn(string $name): string => "<{$name}>", $params))];
			$texts = [];
			foreach (['', 'fr', 'pt_BR'] as $language) {
				config_set_path('system/language', $language);
				$texts[] = $text = pfb_core_reason_text($fault);
				$this->assertStringNotContainsString('as Core says it', $text, $code);
				$this->assertDoesNotMatchRegularExpression('/\{\w+\}|^[a-z_]+(?:\.[a-z_]+)+$/', $text, $code);
			}
			$this->assertCount(3, array_unique($texts), "{$code}: a text for each language");
		}
	}

	/** A code of a newer Core, one that a program alone can cause, and a reply that is not what Core sends. */
	#[TestWith([['code' => 'of_a_newer_core', 'message' => 'as Core says it'], 'as Core says it'])]
	#[TestWith([['code' => 'not_a_list', 'message' => 'must be a list'], 'must be a list'])]
	#[TestWith([['message' => 'must be a list'], 'must be a list'])]
	#[TestWith([['code' => ['x'], 'message' => ['x']], ''])]
	#[TestWith([[], ''])]
	#[TestWith([['code' => 'below_minimum', 'message' => 'm', 'params' => 'x'], 'la valeur minimale est '])]
	#[TestWith([['code' => 'below_minimum', 'message' => 'm', 'params' => ['min' => 5]], 'la valeur minimale est 5'])]
	#[TestWith([['code' => 'not_allowed', 'message' => 'm', 'params' => ['allowed' => ['off', ['x'], 'on']]], 'les valeurs possibles sont off, on'])]
	#[TestWith([['code' => 'credential_fields_missing', 'message' => 'm', 'params' => ['set' => 'Mine', 'fields' => ['user', 'key']]],
		"Le jeu d'identifiants Mine ne contient aucune valeur pour user, key. Renseignez les champs dans Listes > Identifiants ou désactivez cette liste."])]
	#[TestWith([['code' => 'repeated_header', 'message' => 'm', 'params' => ['header' => 'X-Key']], "Identifiants\u{a0}: un en-tête est indiqué deux fois."])]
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
		$this->assertStringEndsWith(' "192.0.2.1": já pertence ao usuário Bia', pfb_policy_error_text($fault, $clients));
		$this->assertSame('users: preenchimento obrigatório', pfb_policy_error_text(['field' => 'users', 'code' => 'required', 'message' => 'm'], $clients), 'a field without a name of its own');

		$refused = static fn(): array => ['status' => 400, 'body' => ['error' => ['code' => 'invalid_argument', 'message' => 'x',
			'fieldErrors' => [['field' => 'changes.dns.decisionCacheMax', 'message' => 'm', 'code' => 'above_maximum', 'params' => ['max' => 5]]]]], 'error' => NULL];
		$this->assertStringEndsWith('decisionCacheMax: o valor máximo é 5', pfb_core_settings_validate($refused)[0]);
	}

	/** The rules keep the value `default` in every language. */
	public function testTheDefaultGatewayHasALabelInTheLanguage(): void
	{
		foreach (['' => 'default', 'fr' => 'par défaut', 'pt_BR' => 'padrão'] as $language => $label) {
			config_set_path('system/language', $language);
			$this->assertSame(['default' => $label], pfb_get_gateways());
		}
	}
}
