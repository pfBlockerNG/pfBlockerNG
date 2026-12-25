<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/** Issue #5979 -- a save does not clear, unseen, an Advanced In/Outbound alias or a cURL Interface that is gone. */
#[CoversFunction('pfb_adv_alias_field_errors')]
final class GoneAliasAndInterfaceSaveTest extends TestCase
{
	private const GROUP = 'src/usr/local/www/pfblockerng/pfblockerng_category_edit.php';
	/** The pages, and what follows the loop that checks the posted select fields. */
	private const PAGES = [
		self::GROUP                                           => "if (empty(\$_POST['aliasname']))",
		'src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php' => '// Validate Select field (array) options',
		'src/usr/local/pkg/pfblockerng/pfblockerng_geoip.inc' => '// Validate Select field (array) options',
	];
	private const FIELDS = ['aliasports_in', 'aliasports_out', 'aliasaddr_in', 'aliasaddr_out'];

	private array $priorConfig;
	private array $priorPost;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPost   = $_POST;
		$GLOBALS['config'] = ['aliases' => ['alias' => [
			['name' => 'Ports', 'type' => 'port'], ['name' => 'Nets', 'type' => 'network'],
			['name' => 'pfB_Ports', 'type' => 'port'], ['name' => 'my_pfB_Ports', 'type' => 'port'], ['name' => 'pfB_Nets', 'type' => 'urltable'],
		]]];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$_POST             = $this->priorPost;
	}

	/**
	 * Runs what $page does with its posted select fields, and then with its aliases: its own statements, over a stand-in option list for
	 * each of the other fields.
	 *
	 * @param array<string, mixed> $post
	 * @return list<string> the errors
	 */
	private static function save(string $page, array $post, array $options = []): array
	{
		$select = pfb_test_page_statement($page, '/\$select_options\s*=\s*array\(\s*\'(action|global_log)\'/');
		preg_match_all("/'(\w+)'\s*=>/", $select, $fields);
		$_POST = $post + array_fill_keys($fields[1], 'listed');
		$vars  = ['pconfig' => ['global_log' => '', 'global_log_mode' => '', 'pfb_dnsbl_parse_mode' => ''], 'pfb_logging_default' => '', 'input_errors' => []];
		foreach ($fields[1] as $field) {
			$vars["options_{$field}"] = $options[$field] ?? ['listed' => 'listed'];
		}
		foreach (self::FIELDS as $field) {
			$_POST[$field] = $post[$field] ?? '';
			unset($vars["options_{$field}"]);	// the page's own, when it has one
		}
		$aliases = pfb_test_page_region($page, '$pfb_ac_lists', '$options_autoproto_in');
		return pfb_test_page_eval($aliases . $select . pfb_test_page_region($page, 'foreach ($select_options as $s_option => $s_default) {', self::PAGES[$page])
			. pfb_test_page_region($page, 'foreach (pfb_adv_alias_field_errors($_POST', "\n\n"), $vars)['input_errors'];
	}

	/** @return array<string, array{string, string, string, ?string}> the page, the field, what is posted, and what the save says, NULL when it is taken */
	public static function aliases(): array
	{
		$cases = [];
		foreach (array_keys(self::PAGES) as $page) {
			foreach (self::FIELDS as $field) {
				[$right, $wrong, $type] = str_starts_with($field, 'aliasports') ? ['Ports', 'Nets', 'Port-type'] : ['Nets', 'Ports', 'URL-Table-type'];
				$name = basename($page) . ", {$field}: ";
				$cases += [
					"{$name}an alias"               => [$page, $field, $right, NULL],
					"{$name}none"                   => [$page, $field, '', NULL],
					"{$name}one that is gone"       => [$page, $field, 'Gone', 'Must use an existing Alias'],
					"{$name}0, which PHP calls empty" => [$page, $field, '0', 'Must use an existing Alias'],
					"{$name}one of another type"    => [$page, $field, $wrong, $type],
					"{$name}one that pfB_ made"     => [$page, $field, "pfB_{$right}", 'Must not use a pfB_ alias'],
				];
			}
		}
		return $cases;
	}

	#[DataProvider('aliases')]
	public function testASaveRefusesAnAliasThatTheRulesCannotUse(string $page, string $field, string $posted, ?string $error): void
	{
		$errors = self::save($page, [$field => $posted]);

		$this->assertCount($error === NULL ? 0 : 1, $errors, implode("\n", $errors));
		$this->assertStringContainsString((string) $error, $errors[0] ?? '');
		$this->assertSame($posted, $_POST[$field], 'the form shows what was posted');
	}

	/** With List Action 'Disabled' the DNSBL page hides the alias fields, and no rule uses them. */
	public function testTheDnsblPageKeepsAnAliasThatItHides(): void
	{
		$dnsbl = 'src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php';

		$this->assertSame([], self::save($dnsbl, ['action' => 'Disabled', 'aliasports_in' => 'Gone'], ['action' => ['Disabled' => 'Disabled']]));
		$this->assertSame('Gone', $_POST['aliasports_in']);
	}

	public function testOnlyThePrefixMakesAPfbAlias(): void
	{
		$this->assertSame([], self::save(self::GROUP, ['aliasports_in' => 'my_pfB_Ports']));
	}

	/** A crafted array is not a text for the form that shows it again. The other two pages make each alias a text first. */
	public function testAnArrayIsNoAliasOnAGeoipPage(): void
	{
		$this->assertSame([], self::save('src/usr/local/pkg/pfblockerng/pfblockerng_geoip.inc', ['aliasaddr_in' => ['Nets']]));
		$this->assertSame('', $_POST['aliasaddr_in']);
	}

	/** @return array<string, array{string, array<string, string>, array<string, string>}> the stored interface, the options, and what a save makes of each posted one */
	public static function interfaces(): array
	{
		$listed = ['' => 'Default', 'lo0' => 'Localhost', 'igb0' => 'WAN'];
		return [
			'an enabled interface' => ['igb0', $listed, ['igb0' => 'igb0', '' => '', 'igb7' => '']],
			'none'                 => ['', $listed, ['' => '', 'igb7' => '']],
			'one that is gone'     => ['igb1', $listed + ['igb1' => 'igb1 (not available)'], ['igb1' => 'igb1', '' => '', 'igb0' => 'igb0', 'igb7' => '']],
		];
	}

	#[DataProvider('interfaces')]
	public function testAGroupKeepsItsInterfaceThatIsGone(string $stored, array $offered, array $saves): void
	{
		$source = pfb_test_page_region(self::GROUP, '$options_srcint', "// Validate input fields\n");
		$vars   = pfb_test_page_eval($source, ['src_interfaces' => ['igb0' => 'WAN', 'lo0' => 'Localhost'], 'pfb_script_row' => ['srcint' => $stored]]);

		$this->assertEqualsCanonicalizing($offered, $vars['options_srcint']);
		$this->assertSame('', array_key_first($vars['options_srcint']), 'Default comes first');
		foreach ($saves as $posted => $saved) {
			self::save(self::GROUP, ['srcint' => $posted], ['srcint' => $vars['options_srcint']]);
			$this->assertSame($saved, $_POST['srcint']);
		}
	}
}
