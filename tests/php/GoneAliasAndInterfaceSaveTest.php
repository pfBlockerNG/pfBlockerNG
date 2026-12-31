<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/** Issue #5979 -- a save does not clear, unseen, an Advanced In/Outbound alias that is gone. */
#[CoversFunction('pfb_adv_alias_field_errors')]
final class GoneAliasAndInterfaceSaveTest extends TestCase
{
	/** The pages, and what follows the loop that checks the posted select fields. */
	private const PAGES = [
		'src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php' => '// Validate Select field (array) options',
		'src/usr/local/pkg/pfblockerng/pfblockerng_geoip_page.inc' => '// Validate Select field (array) options',
	];
	/** The loop of each page that checks its aliases. */
	private const CHECKS = [
		'src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php' => 'foreach (pfb_adv_alias_field_errors($_POST',
		'src/usr/local/pkg/pfblockerng/pfblockerng_geoip_page.inc' => 'foreach (pfb_geoip_rule_errors($_POST',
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
		$select = pfb_test_page_statement($page, '/\$select_options\s*=\s*array\(\s*\'(action|block_response)\'/');
		preg_match_all("/'(\w+)'\s*=>/", $select, $fields);
		$off = str_ends_with($page, 'geoip_page.inc') ? ['action' => 'Disabled'] : [];	// a continent that is off needs no country
		$_POST = $post + $off + array_fill_keys($fields[1], 'listed');
		$vars  = ['pconfig' => ['block_response' => '', 'global_log_mode' => '', 'pfb_dnsbl_parse_mode' => ''], 'pfb_logging_default' => '', 'input_errors' => []];
		foreach ($fields[1] as $field) {
			$vars["options_{$field}"] = $options[$field] ?? ['listed' => 'listed'];
		}
		foreach (self::FIELDS as $field) {
			$_POST[$field] = $post[$field] ?? '';
			unset($vars["options_{$field}"]);	// the page's own, when it has one
		}
		$aliases = pfb_test_page_region($page, '$pfb_ac_lists', '$options_autoproto_in');
		return pfb_test_page_eval($aliases . $select . pfb_test_page_region($page, 'foreach ($select_options as $s_option => $s_default) {', self::PAGES[$page])
			. pfb_test_page_region($page, self::CHECKS[$page], "\n\n"), $vars)['input_errors'];
	}

	/** @return array<string, array{string, string, string, ?string}> the page, the field, what is posted, and what the save says, NULL when it is taken */
	public static function aliases(): array
	{
		$cases = [];
		foreach (array_keys(self::PAGES) as $page) {
			foreach (self::FIELDS as $field) {
				[$right, $wrong, $type] = str_starts_with($field, 'aliasports') ? ['Ports', 'Nets', 'name of a port alias.'] : ['Nets', 'Ports', 'of the type Host, Network, URL or URL Table.'];
				$name = basename($page) . ", {$field}: ";
				$cases += [
					"{$name}an alias"               => [$page, $field, $right, NULL],
					"{$name}none"                   => [$page, $field, '', NULL],
					"{$name}one that is gone"       => [$page, $field, 'Gone', 'pfSense has no alias with this name.'],
					"{$name}0, which PHP calls empty" => [$page, $field, '0', 'pfSense has no alias with this name.'],
					"{$name}one of another type"    => [$page, $field, $wrong, $type],
					"{$name}one that pfB_ made"     => [$page, $field, "pfB_{$right}", 'the name of the alias must not start with pfB_.'],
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
		$this->assertSame([], self::save('src/usr/local/pkg/pfblockerng/pfblockerng_geoip_page.inc', ['aliasports_in' => 'my_pfB_Ports']));
	}

	/** Issue #6449: a pasted name can end in a space. The space is removed before the check, so the alias is found and stored by its name. */
	public function testASpaceAroundAnAliasIsRemovedBeforeTheCheckOnAGeoipPage(): void
	{
		$this->assertSame([], self::save('src/usr/local/pkg/pfblockerng/pfblockerng_geoip_page.inc', ['aliasports_in' => "Ports \t", 'aliasaddr_out' => ' Nets']));
		$this->assertSame(['Ports', 'Nets'], [$_POST['aliasports_in'], $_POST['aliasaddr_out']]);
	}

	/** A crafted array is not a text for the form that shows it again. The DNSBL page makes each alias a text first. */
	public function testAnArrayIsNoAliasOnAGeoipPage(): void
	{
		$this->assertSame([], self::save('src/usr/local/pkg/pfblockerng/pfblockerng_geoip_page.inc', ['aliasaddr_in' => ['Nets']]));
		$this->assertSame('', $_POST['aliasaddr_in']);
	}
}
