<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The Advanced Inbound/Outbound alias fields of the GeoIP continent pages (issue #676, sibling of #636; issue #5381).
 *
 * pfblockerng_geoip.inc is the template of those pages (pfblockerng_<Continent>.php). The four alias fields
 * (aliasports_in / aliasaddr_in / aliasports_out / aliasaddr_out) are free text. On a save the page checks what was typed
 * with pfb_adv_alias_field_errors() and refuses a name that is no usable alias: the save must never go through with the
 * field cleared, because the rule would then be built without that port or address.
 *
 * Existence comes from the configuration, not from is_alias(), whose in-memory cache is empty on this page (#676).
 * The block runs as cut from the shipped template: the generated pages need a GeoIP update to exist on disk.
 */
final class IpSettingsAdvAliasValidationTest extends TestCase
{
	/** The select-option check and the Advanced alias validation, cut from the template. */
	private static string $processBlock;

	public static function setUpBeforeClass(): void
	{
		$src = php_strip_whitespace(
			dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_geoip.inc'
		);
		self::assertNotSame('', $src, 'could not read pfblockerng_geoip.inc');

		// From the select-option checks to the Advanced In/Outbound validation: all the save does with the four fields
		// before it decides to write.
		$ok = preg_match(
			'/(\$select_options\s*=\s*array\(\s*\x27action\x27\s*=>\s*\x27Disabled\x27'
			. '.*?foreach \(pfb_adv_alias_field_errors\(\$_POST\) as \$pfb_alias_error\) \{.*?\})'
			. '.*?(?=if \(!empty\(\$_POST\[\x27autoports_in\x27\]\))/s',
			$src,
			$m
		);
		self::assertSame(1, $ok, 'could not locate the alias validation block in pfblockerng_geoip.inc');
		self::assertStringContainsString('pfb_adv_alias_field_errors', $m[1]);
		self::$processBlock = $m[1];
	}

	protected function setUp(): void
	{
		$GLOBALS['config'] = [];
		// The aliases exist in the CONFIG but NOT in the is_alias() name list, so a
		// regression to is_alias() would reject every seeded alias that survives
		// normalization — the exact #676 failure.
		$GLOBALS['pfb_test_aliases'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_aliases'] = [];
	}

	/**
	 * Seed firewall aliases into config — the source pfb_alias_type() and the
	 * dropdown-option builder both read.
	 *
	 * @param array<string, string> $typesByName  name => type ('port'/'network'/'host'/...)
	 */
	private function seedAliases(array $typesByName): void
	{
		$aliases = [];
		foreach ($typesByName as $name => $type) {
			$aliases[] = ['name' => $name, 'type' => $type];
		}
		$GLOBALS['config']['aliases']['alias'] = $aliases;
	}

	/**
	 * Run the page's own checks of the four alias fields on $post and return the fields and the collected errors.
	 * $input_errors is left unset before, as on the page.
	 *
	 * @param  array<string, mixed> $post
	 * @return array{errors: array<int, string>, post: array<string, mixed>}
	 */
	private function runSavePath(array $post): array
	{
		$_POST = $post;
		$options_action = ['Disabled' => 'Disabled'];
		$options_aliaslog = ['enabled' => 'Enabled'];
		$options_autoproto_in = $options_autoproto_out = ['any' => 'any', 'tcp' => 'TCP'];
		$options_agateway_in = $options_agateway_out = ['default' => 'default'];
		$options_countries4 = $options_countries6 = [];
		// The page has no lists for the alias fields: these are what a select check would clear a name by, so the tests fail
		// if the four fields go back into it.
		$lists = pfb_alias_autocomplete_lists(config_get_path('aliases/alias', []));
		$options_aliasports_in = $options_aliasports_out = $lists['ports'];
		$options_aliasaddr_in = $options_aliasaddr_out = $lists['networks'];
		unset($input_errors);
		eval(self::$processBlock);
		return ['errors' => $input_errors ?? [], 'post' => $_POST];
	}

	// -----------------------------------------------------------------------
	// The #676 regression: a valid, existing, correct-type alias — exactly what
	// the dropdown offers — is ACCEPTED (is_alias() wrongly rejected it).
	// -----------------------------------------------------------------------

	public function testExistingPortAliasInPortFieldIsAccepted(): void
	{
		// Given a port alias that exists in the firewall configuration
		$this->seedAliases(['GoodPort' => 'port', 'GoodNet' => 'network']);

		// When it is submitted to a port field (as picked from the dropdown)
		$result = $this->runSavePath(['aliasports_in' => 'GoodPort']);

		// Then it is accepted — no error, value kept.
		// Under the old is_alias() check this existing alias was rejected (#676).
		$this->assertSame([], $result['errors']);
		$this->assertSame('GoodPort', $result['post']['aliasports_in']);
	}

	public function testExistingNetworkAliasInAddressFieldIsAccepted(): void
	{
		// Given a network alias that exists
		$this->seedAliases(['GoodPort' => 'port', 'GoodNet' => 'network']);

		// When submitted to the outbound address field
		$result = $this->runSavePath(['aliasaddr_out' => 'GoodNet']);

		// Then it is accepted and kept (the outbound address field renders as
		// "Custom Source"; the value is preserved regardless of the label).
		$this->assertSame([], $result['errors']);
		$this->assertSame('GoodNet', $result['post']['aliasaddr_out']);
	}

	// -----------------------------------------------------------------------
	// Issue #5381: a name that is no usable alias refuses the save and stays in the form.
	// -----------------------------------------------------------------------

	/** @return array<string, array{string, string, string}> field, typed name, message */
	public static function unusableNames(): array
	{
		return [
			'network alias in a port field' => ['aliasports_in', 'GoodNet', 'Must use a Port-type alias'],
			'port alias in an address field' => ['aliasaddr_in', 'GoodPort', 'Must use a Host, Network, URL or URL-Table-type alias'],
			'no such port alias'            => ['aliasports_out', 'NoSuchAlias', 'Must use an existing Alias'],
			'other letter case'             => ['aliasaddr_out', 'goodnet', 'Must use an existing Alias'],
			'an address'                    => ['aliasaddr_in', '192.0.2.10', 'Must use an existing Alias'],
			'a reserved table name'         => ['aliasaddr_in', 'bogons', 'Must use an existing Alias'],
			'a managed alias'               => ['aliasaddr_in', 'pfB_Europe_v4', 'Must use an existing Alias'],
			'a zero'                        => ['aliasports_in', '0', 'Must use an existing Alias'],
		];
	}

	#[DataProvider('unusableNames')]
	public function testANameThatIsNoUsableAliasRefusesTheSaveAndIsKept(string $field, string $typed, string $message): void
	{
		$this->seedAliases(['GoodPort' => 'port', 'GoodNet' => 'network', 'pfB_Europe_v4' => 'urltable']);

		$result = $this->runSavePath([$field => $typed]);

		$this->assertCount(1, $result['errors'], "typed [{$typed}] in {$field}");
		$this->assertStringContainsString($message, $result['errors'][0]);
		$this->assertSame($typed, $result['post'][$field], 'the form shows what was typed');
	}

	public function testANameIsCheckedWithoutTheBlanksAroundIt(): void
	{
		$this->seedAliases(['GoodNet' => 'network']);

		$result = $this->runSavePath(['aliasaddr_in' => " GoodNet\t"]);

		$this->assertSame([], $result['errors']);
		$this->assertSame('GoodNet', $result['post']['aliasaddr_in']);
	}

	public function testAFieldPostedAsAListRefusesTheSaveWithoutAFatal(): void
	{
		$result = $this->runSavePath(['aliasaddr_in' => ['GoodNet']]);

		$this->assertCount(1, $result['errors']);
		$this->assertSame('', $result['post']['aliasaddr_in']);
	}

	public function testTheSelectFieldsStillFallBackToTheirDefault(): void
	{
		$this->assertSame('any', $this->runSavePath(['autoproto_in' => 'nonsense'])['post']['autoproto_in']);
	}

	public function testEmptyFieldsProduceNoErrors(): void
	{
		$this->seedAliases(['GoodPort' => 'port', 'GoodNet' => 'network']);

		$result = $this->runSavePath([
			'aliasports_in'  => '',
			'aliasaddr_in'   => '',
			'aliasports_out' => '',
			'aliasaddr_out'  => '',
		]);

		$this->assertSame([], $result['errors']);
	}
}
