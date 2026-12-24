<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A refused Block on Reports > Alerts ("Add to the DNSBL Custom List") returns to the view it was made from, as a
 * successful one does. The view is one of the page's own views; a posted alert_view is not copied into the redirect.
 * The message rides pfb_savemsg_query(), so '&' and '#' in it stay inside the savemsg field.
 *
 * The handler is top-level page code. Its body is cut out and run with the page's $alert_view already chosen, and each
 * redirect is also evaluated on its own (PageStatementLoader.php), the same way SavemsgRedirectTest reads a header().
 */
#[CoversNothing]
final class AlertsRefusedBlockViewTest extends TestCase
{
	private const ALERTS_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const GROUPS = 'installedpackages/pfblockerngdnsbl/config';
	private const POSTED_VIEW = 'not-a-view&extra=1';

	/** @var array<string, string> */
	private const FRAGMENTS = [
		'invalid name'                 => 'Domain name or customlist value missing',
		'read-only user'               => 'Deny Config Write',
		'list name already a Header'   => 'Mine_custom',
		'write that failed'            => 'could not be saved',
	];

	/** @var array<string, mixed> */
	private array $savedGlobals = [];

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/PageStatementLoader.php';
	}

	protected function setUp(): void
	{
		foreach (['pfb', 'config', 'pfb_test_write_config_calls', 'pfb_test_block_calls', 'pfb_test_write_config_result'] as $name) {
			$this->savedGlobals[$name] = $GLOBALS[$name] ?? NULL;
		}
		$GLOBALS['pfb'] = [
			'filterlogentries' => FALSE,
			'errlog'           => $GLOBALS['g']['varlog_path'] . '/pfblockerng_alerts_err.log',
		];
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		$_POST = [];
		unset($_SESSION);
		foreach ($this->savedGlobals as $name => $value) {
			if ($value === NULL && !array_key_exists($name, $GLOBALS)) {
				continue;
			}
			if ($value === NULL) {
				unset($GLOBALS[$name]);
			} else {
				$GLOBALS[$name] = $value;
			}
		}
	}

	/** @return array<string, array{string, string}> */
	public static function refusals(): array
	{
		$cases = [];
		foreach (['reply', 'unified'] as $view) {
			foreach (array_keys(self::FRAGMENTS) as $case) {
				$cases["{$case}, {$view}"] = [$view, $case];
			}
		}
		return $cases;
	}

	/**
	 * Given  the Alerts page is showing a DNS Reply or Unified report
	 * When   Block is refused (the name is not a domain, the account cannot write config, the list name is already a
	 *        source Header, or config.xml does not take the write)
	 * Then   the redirect's view is that report, and the posted alert_view is not a field of the URL
	 */
	#[DataProvider('refusals')]
	public function testARefusedBlockReturnsToTheViewItCameFrom(string $view, string $case): void
	{
		$query = $this->refuse($view, $case);

		$this->assertSame($view, $query['view'] ?? NULL, "{$case}: a refused Block returns to the view it came from");
		$this->assertArrayNotHasKey('extra', $query, "{$case}: a posted view is not a field of the redirect");
		$this->assertSame(
			['savemsg', 'view'],
			array_keys($query),
			"{$case}: the redirect carries the message and the view"
		);
	}

	/**
	 * Given  the page's view is not one of its own, and the post names a different real view
	 * When   Block is refused because the name is not a domain
	 * Then   the redirect returns to Alerts, not to the posted view and not to the raw text
	 */
	public function testAViewThePageDoesNotListReturnsToAlerts(): void
	{
		$query = $this->runHandler(
			'not-a-view&raw=1',
			['domain' => 'exam!ple.com', 'dnsbl_customlist' => 'DNSBL_Mine'],
			[],
			[],
			'unified'
		);

		$this->assertStringContainsString(self::FRAGMENTS['invalid name'], (string) ($query['savemsg'] ?? ''));
		$this->assertSame('alert', $query['view'] ?? NULL, 'a view the page does not list returns to Alerts');
		$this->assertArrayNotHasKey('raw', $query, 'the raw view is not a field of the redirect');
		$this->assertSame(['savemsg', 'view'], array_keys($query));
	}

	/**
	 * @return array<string, array{string}>
	 */
	public static function redirects(): array
	{
		require_once __DIR__ . '/PageStatementLoader.php';
		$source = pfb_test_page_source('src/usr/local/www/pfblockerng/pfblockerng_alerts.php');
		$region = self::handlerRegion($source);
		preg_match_all('/^\s*(header\((?=[^\n]*Location:)[^\n]*savemsg[^\n]*\));$/m', $region, $calls);
		if ($calls[1] === []) {
			throw new RuntimeException('dnsbl_add has no savemsg redirect');
		}
		$cases = [];
		foreach ($calls[1] as $index => $call) {
			$cases["dnsbl_add #{$index}"] = [$call];
		}
		return $cases;
	}

	/**
	 * The redirect that shows the refusal encodes the message with pfb_savemsg_query() and names the page view.
	 * A message that holds '&' and '#' arrives whole, and the URL gains no other field.
	 */
	#[DataProvider('redirects')]
	public function testARefusalRedirectCarriesTheViewAndTheWholeMessage(string $call): void
	{
		$message = 'Cannot add [ R&D #x ]';
		$scope = pfb_test_page_eval(
			'$sent = NULL; $capture = static function (string $header) use (&$sent): void { $sent = $header; }; '
			. '$capture(' . substr($call, strlen('header(')) . ';',
			['savemsg' => $message, 'return_page' => 'reply']
		);

		parse_str((string) parse_url(substr((string) $scope['sent'], strlen('Location: ')), PHP_URL_QUERY), $query);
		$this->assertSame($message, $query['savemsg'] ?? NULL, $call);
		$this->assertSame('reply', $query['view'] ?? NULL, "{$call} keeps the view");
		$this->assertSame([], array_diff_assoc($query, ['savemsg' => $message, 'view' => 'reply']), 'the redirect adds no other field');
	}

	/**
	 * Each refusal of Block is the pfb_savemsg_query() redirect that names the page view. The handler does not read the
	 * posted or query view; that value is not the one that goes back.
	 */
	public function testRefusalRedirectsUseThePageViewNotTheRequest(): void
	{
		$region = self::handlerRegion((string) file_get_contents(self::ALERTS_PHP));
		$this->assertStringNotContainsString('$_POST[\'alert_view\']', $region, 'the handler does not read the posted view');
		$this->assertStringNotContainsString('$_GET[\'view\']', $region, 'the handler does not read the query view');
		$this->assertStringNotContainsString('$_REQUEST[\'alert_view\']', $region, 'the handler does not read the request view');

		$markers = [
			'invalid name'               => "gettext('Cannot Add domain to DNSBL Group customlist - Domain name or customlist value missing')",
			'read-only user'             => 'pfb_alerts_config_readonly_msg("domain [ {$domain} ]")',
			'list name already a Header' => 'pfb_custom_list_entry_errors(',
			'write that failed'          => 'pfb_alerts_not_saved_msg("Domain [ {$domain} ] was not added to the DNSBL Group [ {$list} ] customlist")',
		];
		foreach ($markers as $name => $marker) {
			$at = strpos($region, $marker);
			$this->assertNotFalse($at, $name);
			$headerAt = strpos($region, 'header(', $at);
			$this->assertNotFalse($headerAt, "{$name} redirects");
			$line = strtok(substr($region, $headerAt), "\n");
			$this->assertNotFalse($line);
			$this->assertStringContainsString('pfb_savemsg_query($savemsg)', $line, "{$name} carries the message with pfb_savemsg_query()");
			$this->assertStringContainsString('&view={$return_page}', $line, "{$name} returns to the view it came from");
			$this->assertDoesNotMatchRegularExpression('/\$_(POST|GET|REQUEST)/', $line, "{$name} does not copy the request into the redirect");
		}
	}

	private static function handlerRegion(string $source): string
	{
		$start = strpos($source, "elseif (isset(\$_POST['dnsbl_add'])");
		$end = strpos($source, "elseif (isset(\$_POST['addwhitelistdom'])", $start === FALSE ? 0 : $start);
		if ($start === FALSE || $end === FALSE) {
			throw new RuntimeException('dnsbl_add handler not found');
		}
		return substr($source, $start, $end - $start);
	}

	/**
	 * @param array<string, string> $post
	 * @return array<string, string>
	 */
	private function refuse(string $view, string $case): array
	{
		$post = ['domain' => 'example.com', 'dnsbl_customlist' => 'DNSBL_Mine'];
		$clists = [];
		$groups = [];
		$postedView = self::POSTED_VIEW;
		switch ($case) {
			case 'invalid name':
				$post['domain'] = 'exam!ple.com';
				break;
			case 'read-only user':
				$_SESSION = ['Username' => 'auditor'];
				$GLOBALS['config']['system']['user'] = [[
					'name' => 'auditor',
					'priv' => ['page-firewall-pfblockerng', 'user-config-readonly'],
				]];
				break;
			case 'list name already a Header':
				$groups = [self::group('Mine'), self::group('Other', ['Mine_custom'])];
				$clists = ['dnsbl' => ['DNSBL_Mine' => ['base64_idx' => 0, 'data' => []]]];
				break;
			case 'write that failed':
				$groups = [self::group('Mine', ['Ads'])];
				$clists = ['dnsbl' => ['DNSBL_Mine' => ['base64_idx' => 0, 'data' => []]]];
				$GLOBALS['pfb_test_write_config_result'] = FALSE;
				break;
			default:
				$this->fail($case);
		}

		$query = $this->runHandler($view, $post, $clists, $groups, $postedView);
		$this->assertStringContainsString(self::FRAGMENTS[$case], (string) ($query['savemsg'] ?? ''), "{$case} was not the refusal under test");
		return $query;
	}

	/**
	 * A stored DNSBL group.
	 *
	 * @param list<string> $headers
	 * @return array<string, mixed>
	 */
	private static function group(string $name, array $headers = []): array
	{
		return [
			'aliasname' => $name,
			'action'    => 'unbound',
			'custom'    => '',
			'row'       => array_map(static fn (string $header): array => ['header' => $header, 'url' => '/x', 'state' => 'Enabled'], $headers),
		];
	}

	/**
	 * Post Block. $view is the page's already-chosen view; $postedView is the raw alert_view field, which the redirect
	 * must not copy.
	 *
	 * @param array<string, string> $post
	 * @param array<string, mixed> $clists
	 * @param list<array<string, mixed>> $groups
	 * @return array<string, string>
	 */
	private function runHandler(string $view, array $post, array $clists, array $groups, string $postedView): array
	{
		$source = (string) file_get_contents(self::ALERTS_PHP);
		$start = strpos($source, "elseif (isset(\$_POST['dnsbl_add'])");
		$this->assertNotFalse($start, 'anchor: the dnsbl_add handler');
		$start = (int) strpos($source, "\n", $start);
		$end = strpos($source, "\n\t}\n", $start);
		$this->assertNotFalse($end, 'anchor: the end of the dnsbl_add handler');
		$body = str_replace('exit;', 'return;', substr($source, $start, $end - $start));

		$namespace = 'AlertsRefusedBlockView' . bin2hex(random_bytes(4));
		$viewCode = var_export($view, TRUE);
		eval("namespace {$namespace}; use PfbConfig;"
			. 'function header(string $line): void { $GLOBALS["pfb_test_block_calls"][] = $line; }'
			. 'function pfb_unbound_python_whitelist($mode = ""): void { $GLOBALS["pfb_test_block_calls"][] = "whitelist"; }'
			. 'function pfb_unbound_python_sources_whitelist(): void {}'
			. 'function pfb_reload_unbound(...$args): bool { $GLOBALS["pfb_test_block_calls"][] = "reload"; return TRUE; }'
			. 'function pfb_unbound_py_ccache_flush(array $names): void {}'
			. "function handler(array \$clists): void { global \$pfb; \$alert_view = {$viewCode};\n{$body}\n}");

		$GLOBALS['pfb_test_block_calls'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		if ($groups !== []) {
			config_set_path(self::GROUPS, $groups);
		}
		$_POST = array_merge([
			'dnsbl_add'        => 'true',
			'dnsbl_wildcard'   => 'false',
			'alert_view'       => $postedView,
		], $post);
		("{$namespace}\\handler")($clists);

		$calls = $GLOBALS['pfb_test_block_calls'];
		$redirect = (string) array_pop($calls);
		$this->assertStringStartsWith('Location: ', $redirect, 'the handler ends in its redirect');
		parse_str((string) parse_url(substr($redirect, strlen('Location: ')), PHP_URL_QUERY), $query);
		/** @var array<string, string> $query */
		return $query;
	}
}
