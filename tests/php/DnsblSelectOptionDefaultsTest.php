<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\TestCase;

/**
 * DNSBL settings save: a select the browser does not submit (a `multiple` select with nothing
 * chosen, e.g. top1m_inclusion with no TLD) takes its declared default with no PHP
 * diagnostic. Reading the absent $_POST key logged `Undefined array key` (issue #3936).
 *
 * The page cannot be required off-appliance, so its real select-validation region is extracted
 * from the shipped source and evaluated (PageStatementLoader.php) over stand-in option lists.
 */
#[CoversNothing]
final class DnsblSelectOptionDefaultsTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php';

	private const DEFAULT_TLDS = ['com', 'net'];

	private const SCALAR_DEFAULTS = [
		'global_log'		=> 'pconfig-log',
		'global_log_mode'	=> 'pconfig-mode',
		'pfb_dnsbl_parse_mode'	=> 'pconfig-parse-mode',
		'top1m_source'		=> 'tranco',
		'top1m_count'		=> '1000',
		'action'		=> 'Disabled',
		'aliaslog'		=> 'enabled',
		'aliasports_in'		=> '',
		'aliasports_out'	=> '',
		'aliasaddr_in'		=> '',
		'aliasaddr_out'		=> '',
		'autoproto_in'		=> 'any',
		'autoproto_out'		=> 'any',
		'agateway_in'		=> 'default',
		'agateway_out'		=> 'default',
		'dnsbl_dot_block_action'=> 'reject',
	];

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/PageStatementLoader.php';
	}

	protected function tearDown(): void
	{
		$_POST = [];
	}

	/**
	 * Run the page's select validation over $post; returns what the page would store and every
	 * PHP diagnostic it raised.
	 *
	 * @param array<string, mixed> $post
	 * @return array{post: array<string, mixed>, diagnostics: list<string>, input_errors: list<string>}
	 */
	private static function validateSelects(array $post): array
	{
		$vars = [
			'pconfig'			=> ['global_log' => 'pconfig-log', 'global_log_mode' => 'pconfig-mode', 'pfb_dnsbl_parse_mode' => 'pconfig-parse-mode'],
			'default_tlds'			=> self::DEFAULT_TLDS,
			'options_top1m_inclusion'	=> ['com' => 'COM', 'net' => 'NET', 'org' => 'ORG'],
			'input_errors'			=> [],
		];
		foreach (self::SCALAR_DEFAULTS as $key => $default) {
			$vars["options_{$key}"] = ['other' => 'Other'];	// the default is not an option: an omitted field must be set to it
		}

		$_POST = $post;
		$diagnostics = [];
		set_error_handler(static function (int $errno, string $errstr) use (&$diagnostics): bool {
			$diagnostics[] = $errstr;
			return TRUE;
		});
		try {
			$scope = pfb_test_page_eval(
				pfb_test_page_region(self::PAGE, '// Validate Select field options', 'foreach (array(\'aliasports_in\', \'aliasaddr_in\', \'aliasports_out\', \'aliasaddr_out\') as $value) {'),
				$vars
			);
		} finally {
			restore_error_handler();
		}
		return ['post' => $_POST, 'diagnostics' => $diagnostics, 'input_errors' => $scope['input_errors']];
	}

	public function testOmittedSelectsTakeDefaultsWithoutDiagnostics(): void
	{
		$result = self::validateSelects(['save' => '1']);

		$this->assertSame([], $result['diagnostics'], 'an omitted select must not log a PHP diagnostic');
		$this->assertSame(self::SCALAR_DEFAULTS, array_intersect_key($result['post'], self::SCALAR_DEFAULTS));
		$this->assertSame(self::DEFAULT_TLDS, $result['post']['top1m_inclusion']);
	}

	public function testValidSelectsAreKeptWithoutDiagnostics(): void
	{
		$post = ['save' => '1', 'top1m_inclusion' => ['org', 'net']]
			+ array_fill_keys(array_keys(self::SCALAR_DEFAULTS), 'other');
		$result = self::validateSelects($post);

		$this->assertSame([], $result['diagnostics']);
		$this->assertSame($post, $result['post']);
	}

	public function testInvalidSelectsFallBackToDefaults(): void
	{
		$result = self::validateSelects([
			'save'			=> '1',
			'action'		=> 'bogus',
			'top1m_source'		=> ['tranco'],
			'top1m_inclusion'	=> 'bogus',
		]);

		$this->assertSame([], $result['diagnostics']);
		$this->assertSame('Disabled', $result['post']['action']);
		$this->assertSame('tranco', $result['post']['top1m_source']);
		$this->assertSame(self::DEFAULT_TLDS, $result['post']['top1m_inclusion']);
	}

	/**
	 * A crafted POST nesting an array inside a multi-select (top1m_inclusion[0][]=x), past a valid
	 * or an unknown value or not, is refused with an input error, which blocks the save; array_key_exists() threw
	 * `Illegal offset type` on it (issue #3947).
	 */
	public function testNestedMultiSelectValueIsAnInputError(): void
	{
		foreach (['top1m_inclusion' => ['com', self::DEFAULT_TLDS]] as $field => [$valid, $default]) {
			foreach ([[['x']], [$valid, ['x']], ['bogus', ['x']]] as $value) {
				$result = self::validateSelects(['save' => '1', $field => $value]);

				$this->assertSame([], $result['diagnostics'], $field);
				$this->assertSame(["DNSBL: the {$field} selection is invalid!"], $result['input_errors'], $field);
				$this->assertSame($default, $result['post'][$field], $field);
			}
		}
	}

	/**
	 * The DoH/DoT/DoQ blocking selects on the same save: an array where the single select expects a
	 * string falls back to its default, and a nested value in the list is an input error (issue #3947).
	 *
	 * @param array<string, mixed> $post
	 * @return array{post: array<string, mixed>, diagnostics: list<string>, input_errors: list<string>}
	 */
	private static function validateDohSelects(array $post): array
	{
		$_POST = $post;
		$diagnostics = [];
		set_error_handler(static function (int $errno, string $errstr) use (&$diagnostics): bool {
			$diagnostics[] = $errstr;
			return TRUE;
		});
		try {
			$scope = pfb_test_page_eval(
				pfb_test_page_region(self::PAGE, '// Validate DoH/DoT/DoQ blocking fields', '// Validate DNS Redirect fields.'),
				[
					'options_safesearch_doh'	=> ['Disable' => 'Disable', 'Enable' => 'Enable'],
					'options_safesearch_doh_list'	=> ['dns.google' => 'Google', 'cloudflare-dns.com' => 'Cloudflare'],
					'input_errors'			=> [],
				]
			);
		} finally {
			restore_error_handler();
		}
		return ['post' => $_POST, 'diagnostics' => $diagnostics, 'input_errors' => $scope['input_errors']];
	}

	public function testNestedDohSelectValues(): void
	{
		$result = self::validateDohSelects(['save' => '1', 'safesearch_doh' => ['Enable'], 'safesearch_doh_list' => ['dns.google']]);
		$this->assertSame([], $result['diagnostics']);
		$this->assertSame([], $result['input_errors']);
		$this->assertSame('Disable', $result['post']['safesearch_doh']);

		foreach ([['dns.google', ['x']], ['bogus', ['x']]] as $value) {
			$result = self::validateDohSelects(['save' => '1', 'safesearch_doh' => 'Enable', 'safesearch_doh_list' => $value]);
			$this->assertSame([], $result['diagnostics']);
			$this->assertSame(['DNSBL: the safesearch_doh_list selection is invalid!', self::DOH_NEEDS_A_LIST], $result['input_errors']);
			$this->assertSame('', $result['post']['safesearch_doh_list']);
		}
	}

	private const DOH_NEEDS_A_LIST = 'Warning: With DoH/DoT/DoQ Blocking enabled, you must select at least one List';
	private const DOH_UNKNOWN_ENTRY = 'Warning: With DoH/DoT/DoQ Blocking enabled, the List held an unknown entry; select at least one valid List';

	/**
	 * Scenario: DoH blocking is enabled with a List that holds no known entry.
	 * Given safesearch_doh=Enable and a List of unknown names only, or one unknown name among known ones,
	 * When the page cleans the List (an unknown entry clears it to ''),
	 * Then the save is refused with an error that says the List held an unknown entry, instead of storing
	 * DoH enabled with an empty List (the check used to run before the cleanup).
	 */
	public function testDohEnabledWithNoValidListLeftIsRefused(): void
	{
		foreach ([['bogus'], 'bogus', ['dns.google', 'bogus']] as $value) {
			$result = self::validateDohSelects(['save' => '1', 'safesearch_doh' => 'Enable', 'safesearch_doh_list' => $value]);
			$label = json_encode($value);
			$this->assertSame([], $result['diagnostics'], $label);
			$this->assertSame('', $result['post']['safesearch_doh_list'], $label);
			$this->assertSame([self::DOH_UNKNOWN_ENTRY], $result['input_errors'], $label);
		}
	}

	/** Control: an absent or empty List held no unknown entry, so the plain "select at least one List" error stays. */
	public function testDohEnabledWithNoListKeepsThePlainError(): void
	{
		foreach ([['save' => '1', 'safesearch_doh' => 'Enable'], ['save' => '1', 'safesearch_doh' => 'Enable', 'safesearch_doh_list' => '']] as $post) {
			$result = self::validateDohSelects($post);
			$this->assertSame([self::DOH_NEEDS_A_LIST], $result['input_errors'], json_encode($post));
		}
	}

	/** Controls: a known List with DoH enabled saves; an unknown List with DoH disabled is cleared without an error. */
	public function testDohListCleanupWithoutTheEnableError(): void
	{
		$result = self::validateDohSelects(['save' => '1', 'safesearch_doh' => 'Enable', 'safesearch_doh_list' => ['dns.google', 'cloudflare-dns.com']]);
		$this->assertSame([], $result['input_errors']);
		$this->assertSame(['dns.google', 'cloudflare-dns.com'], $result['post']['safesearch_doh_list']);

		$result = self::validateDohSelects(['save' => '1', 'safesearch_doh' => 'Disable', 'safesearch_doh_list' => ['bogus']]);
		$this->assertSame([], $result['input_errors']);
		$this->assertSame('', $result['post']['safesearch_doh_list']);
	}
}
