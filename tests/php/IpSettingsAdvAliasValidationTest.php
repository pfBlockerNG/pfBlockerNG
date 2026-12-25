<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Tests for the Advanced Inbound/Outbound alias handling on the IP settings page
 * (issue #676, sibling of #636).
 *
 * pfblockerng_geoip.inc is the TEMPLATE: it generates the per-continent settings pages
 * (pfblockerng_<Continent>.php) via file_put_contents. On a POST save those pages
 * process the four Advanced alias fields (aliasports_in / aliasaddr_in /
 * aliasports_out / aliasaddr_out) in TWO steps that this suite exercises together,
 * both extracted from executable boundaries in the shipped template source so
 * the real page code runs — not a copy:
 *
 *   1. Select-option normalization: an array posted for one of them becomes ''.
 *   2. Advanced alias validation: pfb_adv_alias_field_errors() (#636) checks each
 *      value against the configuration via pfb_alias_type().
 *
 * The #676 bug was in step 2: it used is_alias(), which reads the in-memory
 * $aliastable cache — never populated on this page — so every existing alias was
 * rejected with "Must use an existing Alias". pfb_alias_type() resolves existence
 * from the configuration and, unlike pfSense's alias_get_type(), refuses reserved
 * system table names. Until #5979, step 1 cleared a name that the rules cannot use
 * before step 2 saw it; now the save is refused. The generated per-continent pages
 * need a MaxMind GeoIP update to exist on disk, so this PHP-layer execution of the real blocks is
 * the CI-runnable evidence for the page.
 */
final class IpSettingsAdvAliasValidationTest extends TestCase
{
	/** The config-driven alias-options builder, extracted from the template. */
	private static string $optionsBlock;

	/** The select-option normalization + Advanced alias validation, extracted. */
	private static string $processBlock;

	public static function setUpBeforeClass(): void
	{
		$src = php_strip_whitespace(
			dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_geoip.inc'
		);
		self::assertNotSame('', $src, 'could not read pfblockerng_geoip.inc');

		// Slice 1: the alias lists, built from config.
		$ok = preg_match(
			'/(\$pfb_ac_lists\s*=\s*pfb_alias_autocomplete_lists\(config_get_path\(\x27aliases\/alias\x27, \[\]\)\);'
			. '.*?)(?=\$ports_list\s*=)/s',
			$src,
			$m
		);
		self::assertSame(1, $ok, 'could not locate the alias-options block in pfblockerng_geoip.inc');
		self::$optionsBlock = $m[1];

		// Slice 2: the select-option normalization foreach(es) + the Advanced In/Out
		// validation — the full save-time processing of the four alias fields.
		$ok = preg_match(
			'/(\$select_options\s*=\s*array\(\s*\x27action\x27\s*=>\s*\x27Disabled\x27'
			. '.*?foreach \(pfb_adv_alias_field_errors\(\$_POST\) as \$pfb_alias_error\) \{.*?\})'
			. '.*?(?=if \(!empty\(\$_POST\[\x27autoports_in\x27\]\))/s',
			$src,
			$m
		);
		self::assertSame(1, $ok, 'could not locate the alias normalization/validation block in pfblockerng_geoip.inc');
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
	 * Run the REAL page save path for the four alias fields — options build, then
	 * normalization, then validation — against $post, and return both the
	 * normalized POST values and the collected $input_errors. $input_errors is left
	 * UNSET before the blocks run, exactly as on the page (proving the append idiom
	 * does not fatal on the happy path — an array_merge(null, ...) would).
	 *
	 * @param  array<string, string> $post
	 * @return array{errors: array<int, string>, post: array<string, mixed>}
	 */
	private function runSavePath(array $post): array
	{
		$_POST = $post;
		eval(self::$optionsBlock);
		unset($input_errors);
		eval(self::$processBlock);
		return ['errors' => $input_errors ?? [], 'post' => $_POST];
	}

	// -----------------------------------------------------------------------
	// The #676 regression: a valid, existing, correct-type alias — exactly what
	// the dropdown offers — survives normalization and is ACCEPTED (is_alias()
	// wrongly rejected it).
	// -----------------------------------------------------------------------

	public function testExistingPortAliasInPortFieldIsAccepted(): void
	{
		// Given a port alias that exists in the firewall configuration
		$this->seedAliases(['GoodPort' => 'port', 'GoodNet' => 'network']);

		// When it is submitted to a port field (as picked from the dropdown)
		$result = $this->runSavePath(['aliasports_in' => 'GoodPort']);

		// Then it survives normalization and is accepted — no error, value kept.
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

	public function testWrongTypeAliasIsRefused(): void
	{
		$this->seedAliases(['GoodPort' => 'port', 'GoodNet' => 'network']);

		$result = $this->runSavePath(['aliasports_in' => 'GoodNet']);

		$this->assertCount(1, $result['errors']);
		$this->assertStringContainsString('Must use a Port-type alias', $result['errors'][0]);
		$this->assertSame('GoodNet', $result['post']['aliasports_in']);
	}

	public function testNonExistentAliasIsRefused(): void
	{
		$this->seedAliases(['GoodPort' => 'port', 'GoodNet' => 'network']);

		$result = $this->runSavePath(['aliasports_in' => 'NoSuchAlias']);

		$this->assertCount(1, $result['errors']);
		$this->assertStringContainsString('Must use an existing Alias', $result['errors'][0]);
		$this->assertSame('NoSuchAlias', $result['post']['aliasports_in']);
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

	/** With no network alias configured, the check of a posted address field ran into a TypeError once. */
	public function testAddressFieldWithNoNetworkAliasDoesNotFatal(): void
	{
		$this->seedAliases(['GoodPort' => 'port']);

		$result = $this->runSavePath(['aliasaddr_in' => 'AnyValue']);

		$this->assertCount(1, $result['errors']);
		$this->assertStringContainsString('Must use an existing Alias', $result['errors'][0]);
	}
}
