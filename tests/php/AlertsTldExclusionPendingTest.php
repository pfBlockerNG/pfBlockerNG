<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A TLD Exclusion edit made on the Alerts page is a saved change like a Save of the TLD Exclusion field on the DNSBL
 * page: Wildcard Blocking reads the list only when an Update builds DNSBL, so the page marks the change pending, the
 * banner shows it and the next schedule check applies it. Adding a domain ('2. Exclude') and deleting one (the trash
 * can) both mark it; a post that changes nothing in the list marks nothing, and neither does a post whose config.xml
 * write is refused or fails.
 *
 * Both handlers are top-level page code. The Exclude save (from the CNAME lookup to the unlock step) and the whole
 * entry_delete handler are cut out of the page and run with the pending marker in a temporary folder, where the redirect
 * is recorded instead of sent.
 */
final class AlertsTldExclusionPendingTest extends TestCase
{
	private const ALERTS_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const PSL = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/dnsbl_psl';

	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_alerts_tld_pending_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->tmp, 0777, TRUE), 'could not create the test folder');
		foreach (['pfb', 'g', 'config', 'pfb_test_write_config_calls', 'pfb_test_write_config_result',
			'pfb_test_tld_pending_calls'] as $name) {
			$this->savedGlobals[$name] = $GLOBALS[$name] ?? NULL;
		}
		$GLOBALS['pfb'] = [
			'pending_marker' => "{$this->tmp}/pfb_pending_changes",
			'dnsbl_psl'      => self::PSL,
			'log'            => "{$this->tmp}/pfblockerng.log",
			'errlog'         => "{$this->tmp}/pfblockerng.errlog",
		];
		$GLOBALS['g'] = ['tmp_path' => $this->tmp];
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_tld_pending_calls'] = [];
	}

	protected function tearDown(): void
	{
		$_POST = [];
		foreach ($this->savedGlobals as $name => $value) {
			if ($value === NULL) {
				unset($GLOBALS[$name]);
			} else {
				$GLOBALS[$name] = $value;
			}
		}
		rmdir_recursive($this->tmp);
	}

	/**
	 * Exclude $domain (no CNAME targets) over a stored exclusion list of $stored names.
	 *
	 * @param list<string> $stored
	 * @return list<string> the stored list after the post
	 */
	private function exclude(string $domain, array $stored): array
	{
		$source = (string) file_get_contents(self::ALERTS_PHP);
		$start = strpos($source, "\t\t\$cname_list = \$wl_cnames;");
		$this->assertNotFalse($start, 'anchor: the CNAME lookup of the Exclude save');
		$end = strpos($source, "\t\t// issue #2670: durable whitelist/TLD exclusion replaces the temporary unlock row.", $start);
		$this->assertNotFalse($end, 'anchor: the unlock step after the Exclude save');
		$block = str_replace("\t\t\texit;", "\t\t\treturn;", substr($source, $start, $end - $start));

		$function = 'pfb_alerts_test_tld_pending_add_' . bin2hex(random_bytes(4));
		eval("function {$function}(string \$domain, array \$clists): void { global \$pfb, \$g; \$wl_cnames = []; "
			. '$wildcard = FALSE; $dnsbl_exclude = TRUE; $descr = \'\'; $savemsg = \'\'; ' . $block . ' }');

		$this->store($stored);
		$function($domain, ['tld_wildcard_exclusion' => ['data' => $this->stored()], 'dnsblwhitelist' => ['data' => []]]);
		return array_keys($this->stored());
	}

	/**
	 * Post the trash can of a TLD Exclusion row for $domain over a stored exclusion list of $stored names.
	 *
	 * @param list<string> $stored
	 * @return list<string> the stored list after the post
	 */
	private function delete(string $domain, array $stored): array
	{
		$source = (string) file_get_contents(self::ALERTS_PHP);
		$start = strpos($source, "elseif (isset(\$_POST['entry_delete'])");
		$this->assertNotFalse($start, 'anchor: the entry_delete handler');
		$start = (int) strpos($source, "\n", $start);
		$end = strpos($source, "\n\t}\n", $start);
		$this->assertNotFalse($end, 'anchor: the end of the entry_delete handler');
		$body = str_replace('exit;', 'return;', substr($source, $start, $end - $start));

		$namespace = 'AlertsTldExclusionPending' . bin2hex(random_bytes(4));
		eval("namespace {$namespace}; use PfbConfig;"
			. 'function header(string $line): void { $GLOBALS["pfb_test_tld_pending_calls"][] = $line; }'
			. "function handler(array \$clists): void { global \$pfb, \$g; \$dnsbl_unlock = '';\n{$body}\n}");

		$this->store($stored);
		$_POST = ['entry_delete' => 'delete_exclusion', 'domain' => $domain, 'table' => 'DNSBL'];
		("{$namespace}\\handler")(['tld_wildcard_exclusion' => ['data' => $this->stored()], 'dnsblwhitelist' => ['data' => []]]);

		$this->assertCount(1, $GLOBALS['pfb_test_tld_pending_calls'], 'the handler ends in one redirect');
		$this->assertStringStartsWith('Location: ', $GLOBALS['pfb_test_tld_pending_calls'][0]);
		return array_keys($this->stored());
	}

	/** @param list<string> $names */
	private function store(array $names): void
	{
		PfbConfig::write('dnsbl/tld_wildcard_exclusion', base64_encode(implode('', array_map(
			static fn (string $name): string => "{$name}\r\n", $names))));
	}

	/**
	 * The stored exclusion list as the page collects it: the decoded name => its line.
	 *
	 * @return array<string, string>
	 */
	private function stored(): array
	{
		$data = [];
		foreach (pfb_text_area_decode((string) PfbConfig::read('dnsbl/tld_wildcard_exclusion'), TRUE, TRUE, TRUE) as $line) {
			$data[trim($line[0])] = rtrim(implode(' ', $line)) . "\r\n";
		}
		return $data;
	}

	/**
	 * Given  no saved change is pending, and cdn.example.com is in the TLD Exclusion list
	 * When   its row's trash can is posted
	 * Then   the domain is gone from the list and the change is pending
	 */
	public function testDeletingAListedExclusionMarksTheChangePending(): void
	{
		$this->assertFalse(pfb_pending_changes(), 'before: nothing is pending');

		$stored = $this->delete('cdn.example.com', ['cdn.example.com', 'other.example.org']);

		$this->assertSame(['other.example.org'], $stored, 'the domain is deleted from the list, the other entry stays');
		$this->assertTrue(pfb_pending_changes(), 'the deletion waits for the next Update, so it is marked pending');
	}

	/**
	 * Given  no saved change is pending, and cdn.example.com is not in the TLD Exclusion list
	 * When   a trash can for it is posted
	 * Then   the list is unchanged and nothing is pending
	 */
	public function testDeletingAnUnlistedExclusionMarksNothing(): void
	{
		$stored = $this->delete('cdn.example.com', ['other.example.org']);

		$this->assertSame(['other.example.org'], $stored, 'the list is unchanged');
		$this->assertFalse(pfb_pending_changes(), 'nothing was deleted, so nothing is pending');
	}

	/**
	 * Given  no saved change is pending, and an empty TLD Exclusion list
	 * When   cdn.example.com is excluded from the Alerts page
	 * Then   it is added to the list and the change is pending
	 */
	public function testExcludingADomainMarksTheChangePending(): void
	{
		$this->assertFalse(pfb_pending_changes(), 'before: nothing is pending');

		$stored = $this->exclude('cdn.example.com', []);

		$this->assertSame(['cdn.example.com'], $stored, 'the domain is added to the list');
		$this->assertTrue(pfb_pending_changes(), 'the exclusion waits for the next Update, so it is marked pending');
	}

	/**
	 * Given  no saved change is pending, and cdn.example.com is already in the TLD Exclusion list
	 * When   it is excluded again
	 * Then   the list is unchanged and nothing is pending
	 */
	public function testExcludingAListedDomainMarksNothing(): void
	{
		$stored = $this->exclude('cdn.example.com', ['cdn.example.com']);

		$this->assertSame(['cdn.example.com'], $stored, 'the list is unchanged');
		$this->assertFalse(pfb_pending_changes(), 'nothing was added, so nothing is pending');
	}

	/** @return array<string, array{false|int}> */
	public static function failedWrites(): array
	{
		return [
			'write refused' => [FALSE],
			'write failed'  => [-1],
		];
	}

	/**
	 * Given  no saved change is pending, and cdn.example.com is in the TLD Exclusion list
	 * When   its row's trash can is posted and the config.xml write is refused or fails
	 * Then   nothing is pending: config.xml still holds the old list
	 */
	#[DataProvider('failedWrites')]
	public function testADeleteWhoseWriteDidNotTakeMarksNothing(false|int $result): void
	{
		$GLOBALS['pfb_test_write_config_result'] = $result;

		$this->delete('cdn.example.com', ['cdn.example.com', 'other.example.org']);

		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'], 'the delete tried to write config.xml');
		$this->assertFalse(pfb_pending_changes(), 'config.xml did not take the delete, so nothing is pending');
	}

	/**
	 * Given  no saved change is pending, and an empty TLD Exclusion list
	 * When   cdn.example.com is excluded and the config.xml write is refused or fails
	 * Then   nothing is pending: config.xml still holds the old list
	 */
	#[DataProvider('failedWrites')]
	public function testAnExcludeWhoseWriteDidNotTakeMarksNothing(false|int $result): void
	{
		$GLOBALS['pfb_test_write_config_result'] = $result;

		$this->exclude('cdn.example.com', []);

		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'], 'the Exclude tried to write config.xml');
		$this->assertFalse(pfb_pending_changes(), 'config.xml did not take the Exclude, so nothing is pending');
	}
}
