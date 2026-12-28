<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * When the Alerts whitelist or Lock/Unlock POST refuses a posted domain (a leading '.' or '-', or any other shape that is
 * not one host name), the status message names the refused value and why, instead of reporting a missing value. An
 * empty post still reports the value as missing. The message carries the value as posted, cut to its first 255 characters
 * (then '...') so a long post keeps the redirect short: it reaches the page through the savemsg redirect, and the page
 * escapes it once when it shows it.
 *
 * The page dispatch is top-level with no callable seam, so the handler wiring is pinned on php_strip_whitespace() output.
 */
#[CoversFunction('pfb_alerts_domain_error')]
final class AlertsRefusedDomainMessageTest extends TestCase
{
	private const MISSING = 'Cannot Whitelist - Domain name or DNSBL Table value missing';

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/AlertsPageLoader.php';
		pfb_test_load_alerts_page_functions();
	}

	/** @return array<string, array{string, mixed, string}> verb, posted value, message */
	public static function messages(): array
	{
		return [
			'leading hyphen'         => ['Whitelist', '-x.example.com', 'Cannot Whitelist [ -x.example.com ]: not a single host name'],
			'leading dot'            => ['Whitelist', '.example.com', 'Cannot Whitelist [ .example.com ]: not a single host name'],
			'unlock leading hyphen'  => ['Lock/Unlock', '-x.example.com', 'Cannot Lock/Unlock [ -x.example.com ]: not a single host name'],
			'value as posted'        => ['Whitelist', '<b>&.example', 'Cannot Whitelist [ <b>&.example ]: not a single host name'],
			'value not trimmed'      => ['Whitelist', ' -x.example ', 'Cannot Whitelist [  -x.example  ]: not a single host name'],
			'empty post'             => ['Whitelist', '', self::MISSING],
			'blank post'             => ['Whitelist', '  ', self::MISSING],
			'no post'                => ['Whitelist', NULL, self::MISSING],
			'array post'             => ['Whitelist', ['x.example.com'], self::MISSING],
			'255 characters kept'    => ['Whitelist', str_repeat('b', 255), 'Cannot Whitelist [ ' . str_repeat('b', 255) . ' ]: not a single host name'],
			'longer value cut'       => ['Whitelist', str_repeat('a', 100000), 'Cannot Whitelist [ ' . str_repeat('a', 255) . '... ]: not a single host name'],
			'cut by characters'      => ['Lock/Unlock', str_repeat('é', 300), 'Cannot Lock/Unlock [ ' . str_repeat('é', 255) . '... ]: not a single host name'],
		];
	}

	#[DataProvider('messages')]
	public function testMessage(string $verb, mixed $posted, string $expected): void
	{
		$this->assertSame($expected, pfb_alerts_domain_error($verb, $posted, '', self::MISSING));
	}

	/** @return array<string, array{mixed, string}> the posted table, as the row has the feed; what the handler takes */
	public static function tables(): array
	{
		return [
			'a feed'                         => ['EasyList', 'EasyList'],
			'a pattern of a Custom Source'   => ['Mine#ad_servers', 'Mine'],
			'markup'                         => ['<b>#x', ''],
			'an array'                       => [['Mine'], ''],
			'none'                           => [NULL, ''],
		];
	}

	/** GIVEN a row that a regular expression of a Custom Source blocked WHEN its whitelist action is posted THEN the handler has a table to go on with */
	#[DataProvider('tables')]
	public function testTheWhitelistActionTakesTheFeedOfTheRow(mixed $posted, string $expected): void
	{
		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php');
		$this->assertSame(1, preg_match("/^\t\t(\\\$table\t= .*'alerts addwhitelistdom'\);)$/m", $source, $m), 'the statement that reads the table');
		$saved = $_POST;
		$table = NULL;
		try {
			$_POST = $posted === NULL ? [] : ['table' => $posted];
			eval($m[1]);
		} finally {
			$_POST = $saved;
		}
		$this->assertSame($expected, $table);
	}

	public function testShownMessageEscapesTheNameOnce(): void
	{
		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php');
		$start = strpos($source, "if (isset(\$_REQUEST['savemsg'])) {");
		$end = strpos($source, "\n}\n", $start === FALSE ? 0 : $start);
		$this->assertNotFalse($start, 'savemsg display block');
		$this->assertNotFalse($end, 'savemsg display block end');
		$display = substr($source, $start, $end + 2 - $start);

		$message = pfb_alerts_domain_error('Whitelist', '<b>&.example', '', self::MISSING);
		$savedRequest = $_REQUEST;
		$GLOBALS['pfb_test_info_boxes'] = [];
		try {
			// The handler redirects with ?savemsg=urlencode($savemsg); PHP decodes it into $_REQUEST.
			$_REQUEST = ['savemsg' => urldecode(urlencode($message))];
			eval($display);
			$boxes = $GLOBALS['pfb_test_info_boxes'];
		} finally {
			$_REQUEST = $savedRequest;
			unset($GLOBALS['pfb_test_info_boxes']);
		}

		$this->assertCount(1, $boxes);
		$shown = (string) $boxes[0][0];
		$this->assertSame(1, substr_count($shown, '[ &lt;b&gt;&amp;.example ]'), $shown);
		$this->assertStringNotContainsString('&amp;lt;', $shown);
		$this->assertStringNotContainsString('&amp;amp;', $shown);
	}

	public function testAcceptedDomainWithAMissingTableReportsTheMissingValue(): void
	{
		$this->assertSame(self::MISSING, pfb_alerts_domain_error('Whitelist', 'x.example.com', 'x.example.com', self::MISSING));
	}

	/** @return array<string, array{string, string, string}> */
	public static function handlers(): array
	{
		return [
			'whitelist'   => ['addwhitelistdom', 'entry_delete',
				"\$savemsg = pfb_alerts_domain_error('Whitelist', \$_POST['domain'] ?? '', (string) \$domain, gettext('Cannot Whitelist - Domain name or DNSBL Table value missing'));"],
			'lock/unlock' => ['dnsbl_remove', 'ip_remove',
				"\$savemsg = pfb_alerts_domain_error('Lock/Unlock', \$_POST['domain'] ?? '', (string) \$domain, gettext('Cannot Lock/Unlock - Domain name or DNSBL Type value missing'));"],
		];
	}

	#[DataProvider('handlers')]
	public function testHandlerReportsTheRefusedDomain(string $post, string $next, string $call): void
	{
		$source = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php');
		$start = strpos($source, "elseif (isset(\$_POST['{$post}'])");
		$end = strpos($source, "elseif (isset(\$_POST['{$next}'])", $start === FALSE ? 0 : $start);
		$this->assertNotFalse($start, "{$post} handler");
		$this->assertNotFalse($end, "{$next} follows {$post}");

		$this->assertStringContainsString($call, substr($source, $start, $end - $start));
	}
}
