<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5519: a group's Custom List is stored and parsed under the name '<group>_custom', and a source with that Header
 * in a group of the same type would use the same files (#5518). The Groups page refuses such a pair. The Block action of
 * the Alerts page ("Add to the DNSBL Custom List") writes the Custom List itself: when the group has no Custom List yet,
 * its first entry would create the pair, so the page refuses the entry and names the Header in the way. A group whose
 * Custom List is already stored keeps today's behaviour, as on the Groups page.
 *
 * The dnsbl_add handler is top-level page code, so its body is cut out of the page and run in a namespace of its own,
 * where the redirect and the calls that reload the resolver are recorded instead of made. The Permit side
 * (pfb_alerts_ip_action(), action ip_white) is pinned in AlertsPfctlCheckedSitesTest, which has the pfctl shim.
 */
final class AlertsCustomListHeaderTest extends TestCase
{
	private const ALERTS_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const GROUPS = 'installedpackages/pfblockerngdnsbl/config';

	/** @var array<string, mixed> */
	private array $savedGlobals = [];
	private string $tmp = '';

	protected function setUp(): void
	{
		foreach (['pfb', 'config', 'pfb_test_write_config_calls', 'pfb_test_block_calls'] as $name) {
			$this->savedGlobals[$name] = $GLOBALS[$name] ?? NULL;
		}
		$this->tmp = sys_get_temp_dir() . '/pfb_alerts_block_' . bin2hex(random_bytes(6));
		mkdir($this->tmp);
		// a stored add flags its Custom List in dnsdir and marks the change pending
		$GLOBALS['pfb'] = ['filterlogentries' => FALSE, 'dnsdir' => $this->tmp, 'pending_marker' => "{$this->tmp}/pending"];
		$GLOBALS['config'] = [];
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
	 * A stored DNSBL group.
	 *
	 * @param list<string> $headers
	 * @param list<string> $custom
	 * @return array<string, mixed>
	 */
	private static function group(string $name, array $headers = [], array $custom = []): array
	{
		return [
			'aliasname' => $name,
			'action'    => 'unbound',
			'custom'    => $custom === [] ? '' : base64_encode(implode("\r\n", $custom)),
			'row'       => array_map(static fn (string $h): array => ['header' => $h, 'url' => '/x', 'state' => 'Enabled'], $headers),
		];
	}

	/**
	 * Post the Block action for $domain to the Custom List of the stored group at row 0, "DNSBL_<its name>".
	 *
	 * @param list<array<string, mixed>> $groups stored DNSBL groups; row 0 receives the entry
	 * @param list<string> $whitelist
	 * @return array{custom: list<string>, whitelist: list<string>, message: string, calls: list<string>}
	 */
	private function block(array $groups, string $domain, array $whitelist = []): array
	{
		$source = (string) file_get_contents(self::ALERTS_PHP);
		$start = strpos($source, "elseif (isset(\$_POST['dnsbl_add'])");
		$this->assertNotFalse($start, 'anchor: the dnsbl_add handler');
		$start = (int) strpos($source, "\n", $start);
		$end = strpos($source, "\n\t}\n", $start);
		$this->assertNotFalse($end, 'anchor: the end of the dnsbl_add handler');
		$body = str_replace('exit;', 'return;', substr($source, $start, $end - $start));

		$namespace = 'AlertsCustomListHeader' . bin2hex(random_bytes(4));
		eval("namespace {$namespace}; use PfbConfig;"
			. 'function header(string $line): void { $GLOBALS["pfb_test_block_calls"][] = $line; }'
			. 'function pfb_unbound_python_whitelist($mode = ""): void { $GLOBALS["pfb_test_block_calls"][] = "whitelist"; }'
			. 'function pfb_unbound_python_sources_whitelist(): void {}'
			. 'function pfb_reload_unbound(...$args): bool { $GLOBALS["pfb_test_block_calls"][] = "reload"; return TRUE; }'
			. 'function pfb_unbound_py_ccache_flush(array $names): void {'
			. '	$GLOBALS["pfb_test_block_calls"][] = "flush " . implode(",", $names); }'
			. "function handler(array \$clists): void { global \$pfb; \$alert_view = 'reply';\n{$body}\n}");

		$GLOBALS['pfb_test_block_calls'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		config_set_path(self::GROUPS, $groups);
		PfbConfig::write('dnsbl/whitelist', base64_encode(implode("\r\n", $whitelist)));
		$list = "DNSBL_{$groups[0]['aliasname']}";
		$_POST = ['dnsbl_add' => 'true', 'domain' => $domain, 'dnsbl_customlist' => $list, 'dnsbl_wildcard' => 'false',
			'alert_view' => 'reply'];
		("{$namespace}\\handler")([
			'dnsblwhitelist' => ['data' => $this->stored((string) PfbConfig::read('dnsbl/whitelist'))],
			'dnsbl'          => ['options' => [$list],
				$list => ['base64_idx' => 0, 'data' => $this->stored((string) config_get_path(self::GROUPS . '/0/custom'))]],
		]);

		$calls = $GLOBALS['pfb_test_block_calls'];
		$redirect = (string) array_pop($calls);
		$this->assertStringStartsWith('Location: ', $redirect, 'the handler ends in its redirect');
		return [
			'custom'    => array_keys($this->stored((string) config_get_path(self::GROUPS . '/0/custom'))),
			'whitelist' => array_keys($this->stored((string) PfbConfig::read('dnsbl/whitelist'))),
			'message'   => urldecode($redirect),
			'calls'     => $calls,
		];
	}

	/**
	 * A stored list as the page collects it: the decoded name => its line.
	 *
	 * @return array<string, string>
	 */
	private function stored(string $base64): array
	{
		$data = [];
		foreach (pfb_text_area_decode($base64, TRUE, TRUE, TRUE) as $line) {
			$data[trim($line[0])] = rtrim(implode(' ', $line)) . "\r\n";
		}
		return $data;
	}

	/** @return array<string, array{list<array<string, mixed>>, string, string}> */
	public static function headersInTheWay(): array
	{
		return [
			'a source of another group' => [
				[self::group('Mine'), self::group('Other', ['Ads', 'Mine_custom'])], 'Mine_custom', 'Other'],
			'a source of the same group' => [
				[self::group('Mine', ['Mine_custom'])], 'Mine_custom', 'Mine'],
			'a Header that the update strips to the name' => [
				[self::group('Mine'), self::group('Other', ['Mine_custom!'])], 'Mine_custom', 'Other'],
		];
	}

	/**
	 * Given  a DNSBL group with no Custom List, and a source whose Header is that Custom List's name
	 * When   a name is blocked from the Alerts page into that group's Custom List
	 * Then   the entry is refused, the page names the Header and its group, and nothing is written or reloaded
	 *
	 * @param list<array<string, mixed>> $groups
	 */
	#[DataProvider('headersInTheWay')]
	public function testTheFirstEntryIsRefusedWhenASourceHasTheCustomListsName(array $groups, string $header, string $source): void
	{
		$run = $this->block($groups, 'ads.partner.example', ['ads.partner.example', 'keep.example.org']);

		$this->assertSame([], $run['custom'], 'the Custom List must stay empty');
		$this->assertSame(['ads.partner.example', 'keep.example.org'], $run['whitelist'], 'a refused entry changes no whitelist entry');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'a refused entry saves nothing');
		$this->assertSame([], $run['calls'], 'a refused entry reloads nothing');
		$this->assertStringContainsString("[ ads.partner.example ] was not added to the DNSBL Group [ DNSBL_Mine ] Custom List", $run['message']);
		$this->assertStringContainsString("The Header '{$header}' of the group '{$source}' and the Custom List of the group 'Mine'",
			$run['message']);
	}

	/**
	 * Given  a DNSBL group with no Custom List, a source whose Header is that Custom List's name, and a user whose account
	 *        denies config writes
	 * When   that user blocks a name into the group's Custom List
	 * Then   the account's refusal answers first: it names neither the Header nor its group, and nothing is written
	 */
	public function testABlockOfADenyConfigWriteUserGetsTheAccountRefusalFirst(): void
	{
		$hadSession = isset($_SESSION);
		$savedSession = $_SESSION ?? NULL;
		$_SESSION = ['Username' => 'auditor'];
		$GLOBALS['config']['system']['user'] = [['name' => 'auditor', 'priv' => ['page-firewall-pfblockerng', 'user-config-readonly']]];
		try {
			$run = $this->block([self::group('Mine'), self::group('Partners', ['Mine_custom'])], 'ads.partner.example');
		} finally {
			if ($hadSession) {
				$_SESSION = $savedSession;
			} else {
				unset($_SESSION);
			}
		}

		$this->assertStringContainsString('Deny Config Write', $run['message']);
		$this->assertStringNotContainsString('Mine_custom', $run['message'], 'the account refusal names no Header');
		$this->assertStringNotContainsString('Partners', $run['message'], 'the account refusal names no other group');
		$this->assertSame([], $run['custom'], 'the Custom List must stay empty');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'a refused entry saves nothing');
		$this->assertSame([], $run['calls'], 'a refused entry reloads nothing');
	}

	/** @return array<string, array{list<array<string, mixed>>}> */
	public static function noHeaderInTheWay(): array
	{
		return [
			'no other source'                        => [[self::group('Mine', ['Ads'])]],
			'a _custom Header of another group name' => [[self::group('Mine'), self::group('Other', ['Others_custom'])]],
			'the name in another case'               => [[self::group('Mine'), self::group('Other', ['mine_custom'])]],
		];
	}

	/**
	 * Given  a DNSBL group with no Custom List, and no source with that Custom List's name
	 * When   a name is blocked into that group's Custom List
	 * Then   the name is added and the resolver reloaded, as before
	 *
	 * @param list<array<string, mixed>> $groups
	 */
	#[DataProvider('noHeaderInTheWay')]
	public function testTheFirstEntryIsAddedWhenNoSourceHasTheCustomListsName(array $groups): void
	{
		$run = $this->block($groups, 'ads.partner.example');

		$this->assertSame(['ads.partner.example'], $run['custom']);
		$this->assertStringContainsString('Added domain [ ads.partner.example ] to the DNSBL Group [ DNSBL_Mine ] customlist', $run['message']);
		$this->assertSame(['reload', 'flush ads.partner.example'], $run['calls']);
	}

	/**
	 * Given  a pair that is already stored: the group has a Custom List and a source has its name as Header
	 * When   a name is blocked into that Custom List
	 * Then   the name is added: the entry creates no new pair, as a save on the Groups page of such a group is accepted
	 */
	public function testAnEntryToAStoredCustomListIsAddedEvenBesideAStoredPair(): void
	{
		$run = $this->block([self::group('Mine', [], ['first.example.org']), self::group('Other', ['Mine_custom'])],
			'ads.partner.example');

		$this->assertSame(['first.example.org', 'ads.partner.example'], $run['custom']);
		$this->assertStringContainsString('Added domain [ ads.partner.example ]', $run['message']);
	}
}
