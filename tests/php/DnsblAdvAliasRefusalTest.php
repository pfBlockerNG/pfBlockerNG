<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The Advanced In/Outbound alias fields of the DNSBL page are free text. A name that is no usable alias refuses the save, as in
 * the group editor and on the GeoIP pages (CategoryEditAdvAliasRefusalTest, IpSettingsAdvAliasValidationTest): clearing the
 * field instead would store the settings without that port or address, and the next Update would build the DNSBL IP rule for any.
 *
 * With List Action 'Disabled' the page hides the fields and no rule uses them: an unusable name does not stop the save there,
 * and the stored one stays, so that no field the user cannot see blocks every other setting of the page.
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
	 * Run the checks on $post, with a List Action that uses the fields unless $post has another, over the $stored alias names.
	 *
	 * @param array<string, string> $post
	 * @param array<string, string> $stored
	 * @return array{errors: list<string>, post: array<string, string>}
	 */
	private function check(array $post, array $stored = []): array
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
		$_POST = $post + ['action' => 'known'];
		$errors = (static function (array $lists, array $stored, string $code): array {
			$pconfig = $stored + ['aliasports_in' => '', 'aliasports_out' => '', 'aliasaddr_in' => '', 'aliasaddr_out' => '',
				'global_log' => 'known', 'global_log_mode' => 'known', 'pfb_dnsbl_parse_mode' => 'known'];
			$input_errors = [];
			return eval($code);
		})(pfb_alias_autocomplete_lists($GLOBALS['config']['aliases']['alias']), $stored, "{$options} {$select} {$aliases} return \$input_errors;");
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

	/**
	 * Given  List Action 'Disabled' and a stored alias that was deleted since
	 * When   the page is saved, which posts the hidden field as it is stored
	 * Then   the save is not refused and the stored name stays
	 */
	public function testAHiddenFieldWithADeletedAliasDoesNotStopTheSave(): void
	{
		$fields = ['aliasaddr_in' => 'DeletedHosts', 'aliasports_out' => 'DeletedPorts'];

		$this->assertSame(['errors' => [], 'post' => $fields + ['action' => 'Disabled']],
			$this->check($fields + ['action' => 'Disabled'], $fields));
		$this->assertCount(2, $this->check($fields, $fields)['errors'], 'the same names are refused when the fields are in use');
	}

	/** An unusable name typed before List Action was set to 'Disabled' is not stored either; a usable one is. */
	public function testAnUnusableNameIsNeverStoredWhileTheFieldsAreHidden(): void
	{
		$run = $this->check(['action' => 'Disabled', 'aliasaddr_in' => 'JumpHost', 'aliasports_in' => 'RemotePorts', 'aliasaddr_out' => ''],
			['aliasaddr_in' => 'JumpHosts', 'aliasaddr_out' => 'JumpHosts']);

		$this->assertSame(['errors' => [], 'post' => ['action' => 'Disabled', 'aliasaddr_in' => 'JumpHosts',
			'aliasports_in' => 'RemotePorts', 'aliasaddr_out' => '']], $run);
	}

	public function testTheSelectFieldsStillFallBackToTheirDefault(): void
	{
		$this->assertSame(['errors' => [], 'post' => ['action' => 'Disabled', 'autoproto_in' => 'any']],
			$this->check(['action' => 'nonsense', 'autoproto_in' => 'nonsense']));
	}
}
