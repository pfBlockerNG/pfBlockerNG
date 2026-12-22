<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The Advanced In/Outbound alias fields of the DNSBL page are free text. A name that is no usable alias refuses the save, as in
 * the group editor and on the GeoIP pages (CategoryEditAdvAliasRefusalTest, IpSettingsAdvAliasValidationTest): clearing the
 * field instead would store the settings without that port or address, and the next Update would build the DNSBL IP rule for any.
 *
 * The page's check of its select fields and the check of the alias fields after it are cut from the shipped page and run.
 */
final class DnsblAdvAliasRefusalTest extends TestCase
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

	private static function cut(string $source, string $from, string $to): string
	{
		$start = strpos($source, $from);
		$end = $start === FALSE ? FALSE : strpos($source, $to, $start);
		self::assertNotFalse($start, "anchor: {$from}");
		self::assertNotFalse($end, "anchor: {$to}");
		return substr($source, $start, $end - $start);
	}

	/**
	 * @param array<string, string> $post
	 * @return array{errors: list<string>, post: array<string, string>}
	 */
	private function check(array $post): array
	{
		$source = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php');
		$select = self::cut($source, "\$select_options = array( 'dnsbl_interface'", "\$select_options = array( 'dnsbl_allow_int'");
		$webpage = "\$input_errors[] = 'DNSBL Web Server page is invalid!'; }";
		$aliases = substr(self::cut($source, $webpage, "if (isset(\$_POST['pfb_py_cache_max'])"), strlen($webpage));

		// Every select field gets one option besides the posted ones. The alias fields get the names the autocomplete offers: these
		// are what a select check would clear a name by, so the tests fail if the four fields go back into it.
		preg_match_all("/'(\w+)'\s*=> /", $select, $names);
		$options = '';
		foreach ($names[1] as $name) {
			$options .= "\$options_{$name} = ['known' => ''];";
		}
		$options .= '$options_aliasports_in = $options_aliasports_out = $lists["ports"];'
			. '$options_aliasaddr_in = $options_aliasaddr_out = $lists["networks"];';
		$_POST = $post;
		$errors = (static function (array $lists, string $code): array {
			$pconfig = ['global_log' => 'known', 'global_log_mode' => 'known', 'pfb_dnsbl_parse_mode' => 'known'];
			$input_errors = [];
			return eval($code);
		})(pfb_alias_autocomplete_lists($GLOBALS['config']['aliases']['alias']), "{$options} {$select} {$aliases} return \$input_errors;");
		return ['errors' => $errors, 'post' => array_intersect_key($_POST, $post)];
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
		$run = $this->check([$field => $typed]);

		$this->assertCount(1, $run['errors'], "typed [{$typed}] in {$field}");
		$this->assertStringContainsString($message, $run['errors'][0]);
		$this->assertSame($typed, $run['post'][$field], 'the form shows what was typed');
	}

	public function testUsableNamesAndEmptyFieldsPass(): void
	{
		$post = ['aliasports_in' => 'RemotePorts', 'aliasaddr_in' => 'JumpHosts', 'aliasports_out' => '', 'aliasaddr_out' => ''];

		$this->assertSame(['errors' => [], 'post' => $post], $this->check($post));
	}

	public function testTheSelectFieldsStillFallBackToTheirDefault(): void
	{
		$this->assertSame(['errors' => [], 'post' => ['action' => 'Disabled', 'autoproto_in' => 'any']],
			$this->check(['action' => 'nonsense', 'autoproto_in' => 'nonsense']));
	}
}
