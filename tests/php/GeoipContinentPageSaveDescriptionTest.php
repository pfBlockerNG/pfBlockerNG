<?php

declare(strict_types=1);

require_once __DIR__ . '/PageStatementLoader.php';

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A generated continent page writes a description of its save into config.xml. The continent name in the MaxMind Locations file can
 * hold characters XML has no way to store, so the description names the continent by the page's fixed English name.
 */
final class GeoipContinentPageSaveDescriptionTest extends TestCase
{
	private string $tmp;
	private mixed $savedPfb;
	private mixed $savedConfig;

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
		$this->savedConfig = $GLOBALS['config'] ?? [];
		$this->tmp = sys_get_temp_dir() . '/pfb_geoip_save_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir("{$this->tmp}/cc", 0777, TRUE));
		$this->assertTrue(mkdir("{$this->tmp}/www", 0777, TRUE));
		foreach (['ccdir' => 'cc', 'log' => 'pfblockerng.log', 'errlog' => 'error.log', 'extraslog' => 'extras.log'] as $key => $name) {
			$GLOBALS['pfb'][$key] = "{$this->tmp}/{$name}";
		}
		$GLOBALS['pfb']['extras_update'] = FALSE;
		$GLOBALS['pfb']['complete'] = FALSE;
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->tmp);
		$GLOBALS['pfb'] = $this->savedPfb;
		$GLOBALS['config'] = $this->savedConfig;
		$_POST = [];
		unset($GLOBALS['pfb_test_write_config_hook']);
	}

	/** @return array<string, array{0: string, 1: string, 2: string, 3: string}> */
	public static function continents(): array
	{
		return [
			'English name' => ['Africa', 'AF', 'Africa', '[pfBlockerNG] save GeoIP [ Africa ] settings'],
			'name in another language' => ['Africa', 'AF', 'Afrique', '[pfBlockerNG] save GeoIP [ Africa ] settings'],
			'name with U+FFFE' => ['Africa', 'AF', "Africa\u{FFFE}", '[pfBlockerNG] save GeoIP [ Africa ] settings'],
			'name with U+FFFF' => ['North_America', 'NA', "North America\u{FFFF}", '[pfBlockerNG] save GeoIP [ North America ] settings'],
		];
	}

	/**
	 * Given a Locations row with this continent name, and the page generated from it,
	 * When  the page is saved,
	 * Then  the settings are handed to pfSense with a description that XML can hold and that has the English name,
	 * And   the page itself still shows the name of the file.
	 */
	#[DataProvider('continents')]
	public function testTheSaveDescriptionHasTheEnglishPageName(string $page, string $code, string $name, string $description): void
	{
		$row = pfb_geoip_location_row(['49518', 'fr', $code, $name, 'RW', 'Rwanda']);
		$this->assertIsArray($row, 'fixture: the import must take the row');
		foreach (['4' => '192.0.2.1', '6' => '2001:db8::1'] as $type => $address) {
			$lines = ["# Continent IPv{$type}: {$row['continent']}", "# Continent en: {$page}", '# Country: Rwanda', '# ISO Code: RW', '# Total Networks: 1', $address];
			file_put_contents("{$this->tmp}/cc/{$page}_v{$type}.txt", implode("\n", $lines) . "\n");
		}
		pfblockerng_get_countries("{$this->tmp}/www");
		$source = (string) @file_get_contents("{$this->tmp}/www/pfblockerng_{$page}.php");
		$this->assertNotSame('', $source, 'fixture: the page must be generated');

		[$saved, $config, $display] = $this->save($source, $page);

		$parser = xml_parser_create();
		// pfSense writes a description as CDATA, HTML-encoded.
		$this->assertSame(1, xml_parse($parser, '<d><![CDATA[' . htmlentities($saved) . ']]></d>', TRUE), 'config.xml must parse: ' . json_encode($saved));
		$this->assertSame($description, $saved);
		$this->assertSame('RW', $config['countries4'] ?? '', 'the selected country is in the saved settings');
		$this->assertSame($name, $display, 'the page shows the name of the Locations file');
	}

	/**
	 * Runs the generated page from its first setting to its title with a Save in $_POST, up to its write_config() call.
	 *
	 * @return array{0: string, 1: array<string, mixed>, 2: string} description, stored settings, displayed name
	 */
	private function save(string $source, string $page): array
	{
		$head = $this->region($source, "\$continent\t", '// Collect all pfSense');
		$body = $this->region($source, "\$continent_display\t", '$pgtitle = array(');
		$_POST = ['save' => 'Save', 'action' => 'Deny_Inbound', 'countries4' => ['RW']];
		$saved = NULL;
		$GLOBALS['pfb_test_write_config_hook'] = static function (string $desc) use (&$saved): void {
			$saved = $desc;
			throw new LogicException('the page has saved');
		};
		$vars = ['pfb' => $GLOBALS['pfb'], 'options_autoproto_in' => ['any' => ''], 'options_autoproto_out' => ['any' => ''],
			'options_agateway_in' => ['default' => ''], 'options_agateway_out' => ['default' => '']];
		set_error_handler(static fn (int $severity, string $message): bool => str_contains($message, 'Undefined array key'));
		try {
			pfb_test_page_eval($head . $body, $vars);
			$this->fail('the page did not save');
		} catch (LogicException) {
			// write_config() is the end of what is run.
		} finally {
			restore_error_handler();
		}
		$display = pfb_test_page_eval($head . $this->region($source, "\$continent_display\t", '$conf_type'), [])['continent_display'];
		$conf = 'pfblockerng' . strtolower(str_replace('_', '', $page));
		return [(string) $saved, config_get_path("installedpackages/{$conf}/config/0", []), $display];
	}

	private function region(string $source, string $start, string $end): string
	{
		$from = strpos($source, $start);
		$to = $from === FALSE ? FALSE : strpos($source, $end, $from);
		$this->assertNotFalse($to, "anchor: {$start} .. {$end} in the generated page");
		return substr($source, $from, $to - $from);
	}
}
