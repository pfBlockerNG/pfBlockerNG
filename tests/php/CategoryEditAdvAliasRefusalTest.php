<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5381: the Advanced In/Outbound alias fields of the group editor are free text. A name that is no usable alias must
 * refuse the save; clearing the field instead would store the group without that port or address, and the next Update would
 * build a rule that matches any.
 *
 * The page's own check of the select fields and its alias check are cut from the shipped page and run one after the other.
 */
final class CategoryEditAdvAliasRefusalTest extends TestCase
{
	protected function setUp(): void
	{
		$GLOBALS['config'] = ['aliases' => ['alias' => [
			['name' => 'RemotePorts', 'type' => 'port'],
			['name' => 'JumpHosts', 'type' => 'host'],
			['name' => 'pfB_Europe_v4', 'type' => 'urltable'],
		]]];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = [];
		$_POST = [];
	}

	/**
	 * @param array<string, string> $post
	 * @return array{errors: list<string>, post: array<string, string>}
	 */
	private function check(array $post): array
	{
		$source = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_category_edit.php');
		$run = 'foreach ($select_options as $s_option => $s_default) {';
		$from = strpos($source, "\$select_options = array( 'action' => 'Disabled'");
		$to = strpos($source, "if (empty(\$_POST['aliasname']))");
		$errors = strpos($source, 'foreach (pfb_adv_alias_field_errors($_POST) as $pfb_alias_error) {');
		$this->assertNotFalse($from, 'anchor: the select options');
		$this->assertNotFalse($to, 'anchor: the first check after them');
		$this->assertNotFalse($errors, 'anchor: the alias check');
		$select = substr($source, $from, $to - $from);
		$this->assertStringContainsString($run, $select);
		$aliases = substr($source, $errors, (int) strpos($source, '}', $errors) + 1 - $errors);

		// Option lists for the posted fields. The page has none for the alias fields: these are what a select check would clear
		// a name by, so the tests fail if the four fields go back into it.
		$lists = pfb_alias_autocomplete_lists($GLOBALS['config']['aliases']['alias']);
		$code = '$options_action = ["Deny_Both" => "", "Disabled" => ""]; $options_autoproto_in = ["any" => "", "tcp" => ""];'
			. '$options_aliasports_in = $options_aliasports_out = $lists["ports"];'
			. '$options_aliasaddr_in = $options_aliasaddr_out = $lists["networks"]; $pfb_logging_default = "enabled";'
			. "{$select} {$aliases} return \$input_errors;";
		$_POST = $post;
		$found = (static function (array $lists, string $code): array {
			$input_errors = [];
			return eval($code);
		})($lists, $code);
		return ['errors' => $found, 'post' => $_POST];
	}

	/** @return array<string, array{string, string, string}> field, typed name, message */
	public static function unusableNames(): array
	{
		return [
			'misspelled'                 => ['aliasaddr_in', 'JumpHost', 'Must use an existing Alias'],
			'other letter case'          => ['aliasports_in', 'remoteports', 'Must use an existing Alias'],
			'an address'                 => ['aliasaddr_out', '192.0.2.10', 'Must use an existing Alias'],
			'a reserved table name'      => ['aliasaddr_in', 'bogons', 'Must use an existing Alias'],
			'a managed alias'            => ['aliasaddr_out', 'pfB_Europe_v4', 'Must use an existing Alias'],
			'a host alias in port field' => ['aliasports_out', 'JumpHosts', 'Must use a Port-type alias'],
			'a port alias in address'    => ['aliasaddr_in', 'RemotePorts', 'Must use a Host, Network, URL or URL-Table-type alias'],
		];
	}

	#[DataProvider('unusableNames')]
	public function testANameThatIsNoUsableAliasRefusesTheSave(string $field, string $typed, string $message): void
	{
		$run = $this->check(['action' => 'Deny_Both', $field => $typed]);

		$this->assertCount(1, $run['errors'], "typed [{$typed}] in {$field}");
		$this->assertStringContainsString($message, $run['errors'][0]);
		$this->assertSame($typed, $run['post'][$field]);
	}

	public function testUsableNamesAndEmptyFieldsPass(): void
	{
		$post = ['action' => 'Deny_Both', 'aliasports_in' => 'RemotePorts', 'aliasaddr_in' => 'JumpHosts', 'aliasports_out' => '',
			'aliasaddr_out' => ''];

		$this->assertSame(['errors' => [], 'post' => $post], $this->check($post));
	}

	public function testTheSelectFieldsStillFallBackToTheirDefault(): void
	{
		$post = $this->check(['action' => 'nonsense', 'autoproto_in' => 'nonsense'])['post'];

		$this->assertSame(['action' => 'Disabled', 'autoproto_in' => 'any'], $post);
	}
}
