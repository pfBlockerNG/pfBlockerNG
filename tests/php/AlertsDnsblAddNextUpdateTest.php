<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * A domain added with the "+" icon ("Add Domain to DNSBL") is in the group's Custom List, so the next Update must stage it,
 * also when the group's Custom List is already staged. As after a Save of that Custom List in the group editor, the change
 * waits for the Update: the list is flagged for a new parse and the change is pending. An add that stores nothing flags nothing.
 * Whitelisting a domain takes it out of the Custom Lists, which is such a change too.
 *
 * The dnsbl_add handler is top-level page code: its body is cut out of the page and run in a namespace of its own, where the
 * redirect and the resolver reload are not made. The Updates are real passes (sync_package_pfblockerng()) on a temp tree.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class AlertsDnsblAddNextUpdateTest extends TestCase
{
	use UpdatePassTrait {
		setUp as private updatePassSetUp;
		tearDown as private updatePassTearDown;
	}

	private const ALERTS_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const GROUPS = 'installedpackages/pfblockerngdnsbl/config';

	protected function setUp(): void
	{
		$this->updatePassSetUp();
		foreach ($GLOBALS['pfb'] as $key => $value) {
			if (is_string($value) && str_starts_with($value, '/var/unbound/')) {
				$GLOBALS['pfb'][$key] = "{$this->dir}/" . basename($value);
			}
		}
		$GLOBALS['pfb']['dnsbldir'] = $this->dir;
		$GLOBALS['pfb']['dnsbl_python_unmount'] = FALSE;
		$GLOBALS['g']['varrun_path'] = $this->dir;
		$GLOBALS['g']['unbound_chroot_path'] = $this->dir;
		$grep = "{$this->dir}/bin/mounted-grep.sh";
		file_put_contents($grep, "#!/bin/sh\ncase \"\$1\" in {$this->dir}/usr/local/*|{$this->dir}/lib) echo \"\$1\"; exit 0 ;; esac\nexec {$GLOBALS['pfb']['grep']} \"\$@\"\n");
		chmod($grep, 0755);
		$GLOBALS['pfb']['grep'] = $grep;
		PfbConfig::write('dnsbl/pfb_dnsbl', 'on');
		PfbConfig::write('dnsbl/pfb_dnsvip_auto', 'on');
		config_set_path('unbound/enable', '');
		foreach (['whitelist', 'tld_wildcard', 'tld_wildcard_blacklist', 'tld_wildcard_exclusion'] as $key) {
			config_set_path("installedpackages/pfblockerngdnsblsettings/config/0/{$key}", '');
		}
		if (!is_dir($GLOBALS['pfb']['dnsorigdir'])) {
			mkdir($GLOBALS['pfb']['dnsorigdir'], 0755, TRUE);
		}
		// Stats and a manifest are already on disk, so a pass does not turn reuse on and rebuild everything.
		$db = new SQLite3($GLOBALS['pfb']['dnsbl_info']);
		$db->exec('CREATE TABLE dnsbl (groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER)');
		$db->close();
		file_put_contents($GLOBALS['pfb']['unbound_py_sources'], "{}\n");

		config_set_path('installedpackages/pfblockernglistsv4/config', []);
		config_set_path(self::GROUPS, [self::dnsblGroup('Malware'), self::dnsblGroup('Other')]);
	}

	protected function tearDown(): void
	{
		$_POST = [];
		unset($GLOBALS['pfb_test_write_config_result'], $GLOBALS['pfb_test_dnsbl_add_calls'], $GLOBALS['pfb_test_config_read_hook']);
		$this->updatePassTearDown();
	}

	/** @return array<string, mixed> a DNSBL group whose Custom List holds old.example */
	private static function dnsblGroup(string $name): array
	{
		return ['aliasname' => $name, 'action' => 'unbound', 'cron' => 'Never', 'logging' => 'disabled_log', 'order' => 'default',
			'filter_top1m' => '', 'custom' => base64_encode("old.example\r\n"),
			'row' => [['format' => 'auto', 'state' => 'Disabled', 'url' => '', 'header' => '']]];
	}

	/** Run Now: one full pass; its log. */
	private function pass(): string
	{
		@unlink($GLOBALS['pfb']['log']);
		pfb_mark_pending_changes();
		sync_package_pfblockerng();
		$log = (string) @file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringContainsString('UPDATE PROCESS ENDED', $log, "the Update ran to its end\n{$log}");
		return $log;
	}

	/** Post "+" for $domain into the Custom List of the group "Malware". */
	private function add(string $domain): void
	{
		$source = (string) file_get_contents(self::ALERTS_PHP);
		$start = strpos($source, "elseif (isset(\$_POST['dnsbl_add'])");
		$this->assertNotFalse($start, 'anchor: the dnsbl_add handler');
		$start = (int) strpos($source, "\n", $start);
		$end = strpos($source, "\n\t}\n", $start);
		$this->assertNotFalse($end, 'anchor: the end of the dnsbl_add handler');
		$body = str_replace('exit;', 'return;', substr($source, $start, $end - $start));

		$namespace = 'AlertsDnsblAddNextUpdate' . bin2hex(random_bytes(4));
		eval("namespace {$namespace}; use PfbConfig;"
			. 'function header(string $line): void { $GLOBALS["pfb_test_dnsbl_add_calls"][] = $line; }'
			. 'function pfb_reload_unbound(...$args): bool { return FALSE; }'
			. "function handler(array \$clists): void { global \$pfb; \$alert_view = 'reply';\n{$body}\n}");

		$data = [];
		foreach (pfb_text_area_decode((string) config_get_path(self::GROUPS . '/0/custom'), TRUE, TRUE, TRUE) as $line) {
			$data[trim($line[0])] = trim($line[0]) . "\r\n";
		}
		$GLOBALS['pfb_test_dnsbl_add_calls'] = [];
		$_POST = ['dnsbl_add' => 'true', 'domain' => $domain, 'dnsbl_customlist' => 'DNSBL_Malware', 'dnsbl_wildcard' => 'false',
			'alert_view' => 'reply'];
		("{$namespace}\\handler")(['dnsblwhitelist' => ['data' => []],
			'dnsbl' => ['options' => ['DNSBL_Malware'], 'DNSBL_Malware' => ['base64_idx' => 0, 'data' => $data]]]);
		$this->assertCount(1, $GLOBALS['pfb_test_dnsbl_add_calls'], 'the handler ends in one redirect');
	}

	/** Whitelist $domain from its report row: the page's own code from the CNAME lookup's result to the save. */
	private function whitelist(string $domain): void
	{
		$source = (string) file_get_contents(self::ALERTS_PHP);
		$start = strpos($source, "\t\t\$cname_list = \$wl_cnames;");
		$this->assertNotFalse($start, 'anchor: the CNAME targets of the domain');
		$end = strpos($source, "\t\t\t// ADR-06: the user whitelist is applied at QUERY TIME", $start);
		$this->assertNotFalse($end, 'anchor: the Unbound refresh after the save');
		$body = str_replace('exit;', 'return;', substr($source, $start, $end - $start));

		$namespace = 'AlertsWhitelistNextUpdate' . bin2hex(random_bytes(4));
		eval("namespace {$namespace}; use PfbConfig; function header(string \$line): void {}"
			. "function handler(string \$domain, array \$clists): void { global \$pfb; \$wl_cnames = []; \$wildcard = \$dnsbl_exclude = FALSE; \$descr = '';\n{$body}\n} }");

		$lists = ['options' => ['DNSBL_Malware', 'DNSBL_Other']];
		foreach (['DNSBL_Malware', 'DNSBL_Other'] as $row => $name) {
			$lists[$name] = ['base64_idx' => $row, 'data' => []];
			foreach (pfb_text_area_decode((string) config_get_path(self::GROUPS . "/{$row}/custom"), TRUE, TRUE, TRUE) as $line) {
				$lists[$name]['data'][trim($line[0])] = trim($line[0]) . "\r\n";
			}
		}
		$GLOBALS['pfb']['dnsbl_psl'] = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/dnsbl_psl';
		("{$namespace}\\handler")($domain, ['dnsblwhitelist' => ['data' => []], 'dnsbl' => $lists]);
	}

	private function staged(string $header): string
	{
		return (string) @file_get_contents("{$GLOBALS['pfb']['dnsdir']}/{$header}.txt");
	}

	/** @return list<string> the lists flagged for a new parse */
	private function flags(): array
	{
		return array_map('basename', glob("{$this->dir}/*/*.update") ?: []);
	}

	/**
	 * Given  two groups whose Custom Lists an Update has staged
	 * When   "+" adds a domain to one of them, and the next Update runs
	 * Then   that Update stages the domain, leaves the other group's list as staged, and the Update after it parses neither
	 */
	public function testADomainAddedWithThePlusIconIsStagedByTheNextUpdate(): void
	{
		$this->pass();
		$this->assertStringContainsString('old.example', $this->staged('Malware_custom'), 'before: the Custom List is staged');
		$this->assertFalse(pfb_pending_changes(), 'before: the Update left nothing pending');

		$this->add('c2.evil.example');
		$pending = pfb_pending_changes();

		$log = $this->pass();
		$staged = $this->staged('Malware_custom');
		$this->assertStringContainsString('c2.evil.example', $staged, "the next Update stages the added domain\n{$staged}\n{$log}");
		$this->assertTrue($pending, 'the added domain waited for that Update, so the change was pending');
		$this->assertStringContainsString('old.example', $staged, 'the entry the list already had stays');
		$this->assertMatchesRegularExpression('/\[ Other_custom \]\s+exists\./', $log, 'the other group\'s list is not parsed again');

		$this->assertMatchesRegularExpression('/\[ Malware_custom \]\s+exists\./', $this->pass(), 'the flag is used up by one Update');
	}

	/** @return array<string, array{bool, bool}> is the list flagged before the Update => does the Update clear the staging folder */
	public static function updatesInProgress(): array
	{
		return [
			'the list was not flagged before'                     => [FALSE, FALSE],
			'an earlier change had flagged it'                    => [TRUE, FALSE],
			'the Update clears the staging folder'                => [FALSE, TRUE],
			'flagged earlier, the Update clears the staging folder' => [TRUE, TRUE],
		];
	}

	/**
	 * Given  an Update that has read the configuration
	 * When   "+" adds a domain while that Update runs
	 * Then   the Update leaves the flag, and the next one stages the domain and uses the flag up
	 */
	#[DataProvider('updatesInProgress')]
	public function testADomainAddedWhileAnUpdateRunsIsStagedByTheNextUpdate(bool $flagged, bool $clears): void
	{
		$this->pass();
		if ($flagged) {
			touch("{$GLOBALS['pfb']['dnsdir']}/Malware_custom.update", time() - 60);
		}
		if ($clears) {
			file_put_contents("{$GLOBALS['pfb']['dnsdir']}/Gone.txt", "[\"d\",\"gone.example\"]\n");
		}
		$saved = NULL;
		$GLOBALS['pfb_test_config_read_hook'] = function () use (&$saved): void {
			unset($GLOBALS['pfb_test_config_read_hook']);
			$read = $GLOBALS['config'];
			$this->add('c2.evil.example');
			$saved = $GLOBALS['config'];
			$GLOBALS['config'] = $read;	// the page is another process: the Update keeps what it has read
		};
		$log = $this->pass();
		$this->assertNotNull($saved, 'given: the domain was added during the Update');
		$this->assertStringNotContainsString('c2.evil.example', $this->staged('Malware_custom'), 'given: that Update had read the list before');
		$this->assertSame($clears, str_contains($log, 'DNSBL Changes found, Reloading'), $log);
		$GLOBALS['config'] = $saved;

		$log = $this->pass();

		$this->assertStringContainsString('c2.evil.example', $this->staged('Malware_custom'), $log);
		$this->assertSame([], $this->flags(), 'the flag is used up');
	}

	/** Given a Custom List flagged before the Update, When the Update clears the staging folder, Then it uses the flag up as well. */
	public function testAFlagSetBeforeAnUpdateThatClearsTheStagingFolderIsUsedUp(): void
	{
		$this->pass();
		touch("{$GLOBALS['pfb']['dnsdir']}/Malware_custom.update", time() - 60);
		file_put_contents("{$GLOBALS['pfb']['dnsdir']}/Gone.txt", "[\"d\",\"gone.example\"]\n");

		$this->assertStringContainsString('DNSBL Changes found, Reloading', $this->pass());

		$this->assertSame([], $this->flags());
	}

	/**
	 * Given  a domain that is staged from the Custom List of one group
	 * When   it is whitelisted from its report row, which takes it out of that Custom List, and the next Update runs
	 * Then   that Update stages the list without it, and leaves the other group's list as staged
	 */
	public function testADomainThatWhitelistingTakesOutOfACustomListLeavesTheStagedList(): void
	{
		$this->add('c2.evil.example');
		$this->pass();
		$this->assertStringContainsString('c2.evil.example', $this->staged('Malware_custom'), 'before: the domain is staged');
		$this->assertFalse(pfb_pending_changes(), 'before: the Update left nothing pending');

		$this->whitelist('c2.evil.example');
		$this->assertStringNotContainsString('c2.evil.example', base64_decode((string) config_get_path(self::GROUPS . '/0/custom')), 'given: the list lost it');
		$pending = pfb_pending_changes();

		$log = $this->pass();
		$staged = $this->staged('Malware_custom');
		$this->assertStringNotContainsString('c2.evil.example', $staged, $log);
		$this->assertStringContainsString('old.example', $staged, 'the other entry stays');
		$this->assertTrue($pending, 'the changed list waited for that Update');
		$this->assertMatchesRegularExpression('/\[ Other_custom \]\s+exists\./', $log, 'the other group\'s list is not parsed again');
	}

	/** When a domain of no Custom List is whitelisted, or the change is not saved, Then no list is flagged and nothing is pending. */
	public function testWhitelistingThatChangesNoCustomListFlagsNothing(): void
	{
		$this->whitelist('other.example');
		$this->assertSame('pfBlockerNG: Added [ other.example ] to DNSBL Whitelist', $GLOBALS['pfb_test_write_config_calls'][0] ?? '', 'given: it was whitelisted');
		$this->assertSame([], $this->flags());

		$GLOBALS['pfb_test_write_config_result'] = FALSE;
		$this->whitelist('old.example');

		$this->assertSame([], $this->flags());
		$this->assertFalse(pfb_pending_changes());
	}

	/** Given a domain that is in the Custom List, When "+" adds it again, Then no list is flagged and nothing is pending. */
	public function testADomainAlreadyListedFlagsNothing(): void
	{
		$this->add('old.example');

		$this->assertSame([], $this->flags());
		$this->assertFalse(pfb_pending_changes());
	}

	/** @return array<string, array{false|int}> */
	public static function failedWrites(): array
	{
		return ['write refused' => [FALSE], 'write failed' => [-1]];
	}

	/** When "+" is posted and config.xml does not take the change, Then no list is flagged and nothing is pending. */
	#[DataProvider('failedWrites')]
	public function testAnAddThatIsNotSavedFlagsNothing(false|int $result): void
	{
		$GLOBALS['pfb_test_write_config_result'] = $result;

		$this->add('c2.evil.example');

		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'], 'the add tried to write config.xml');
		$this->assertSame([], $this->flags());
		$this->assertFalse(pfb_pending_changes());
	}
}
