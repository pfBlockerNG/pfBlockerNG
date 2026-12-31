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
		'block_response'	=> 'pconfig-response',
		'global_log_mode'	=> 'pconfig-mode',
		'pfb_dnsbl_parse_mode'	=> 'pconfig-parse-mode',
		'top1m_source'		=> 'tranco',
		'top1m_count'		=> '1000',
		'action'		=> 'Disabled',
		'aliaslog'		=> 'enabled',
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
	 * @param string $tail code run after the region (the save's error-path restore)
	 * @param array<string, mixed> $stored $pconfig entries as the page built them from config
	 * @param array<string, mixed> $options option tables that replace the stand-ins below
	 * @return array{post: array<string, mixed>, diagnostics: list<string>, input_errors: list<string>, pconfig: array<string, mixed>, refused_select: list<string>}
	 */
	private static function validateSelects(array $post, string $tail = '', array $stored = [], array $options = []): array
	{
		$vars = [
			'pconfig'			=> $stored + ['block_response' => 'pconfig-response', 'global_log_mode' => 'pconfig-mode', 'pfb_dnsbl_parse_mode' => 'pconfig-parse-mode'],
			'refused_select'		=> [],
			'default_tlds'			=> self::DEFAULT_TLDS,
			'options_top1m_inclusion'	=> ['com' => 'COM', 'net' => 'NET', 'org' => 'ORG'],
			'options_tld_allow_gtld'	=> ['com' => 'COM', 'net' => 'NET'],
			'options_tld_allow_cctld'	=> ['uk' => 'UK', 'de' => 'DE'],
			'options_tld_allow_itld'	=> ['xn--p1ai' => 'XN--P1AI'],
			'options_tld_allow_bgtld'	=> ['ovh' => 'OVH'],
			'input_errors'			=> [],
		];
		foreach (self::SCALAR_DEFAULTS as $key => $default) {
			$vars["options_{$key}"] = ['other' => 'Other'];	// the default is not an option: an omitted field must be set to it
		}
		$vars = array_replace($vars, $options);

		$_POST = $post;
		$diagnostics = [];
		set_error_handler(static function (int $errno, string $errstr) use (&$diagnostics): bool {
			$diagnostics[] = $errstr;
			return TRUE;
		});
		try {
			$scope = pfb_test_page_eval(
				pfb_test_page_region(self::PAGE, '// Validate Select field options', 'foreach (pfb_adv_alias_field_errors($_POST') . "\n" . $tail,
				$vars
			);
		} finally {
			restore_error_handler();
		}
		return ['post' => $_POST, 'diagnostics' => $diagnostics, 'input_errors' => $scope['input_errors'], 'pconfig' => $scope['pconfig'], 'refused_select' => $scope['refused_select']];
	}

	public function testOmittedSelectsTakeDefaultsWithoutDiagnostics(): void
	{
		$result = self::validateSelects(['save' => '1']);

		$this->assertSame([], $result['diagnostics'], 'an omitted select must not log a PHP diagnostic');
		$this->assertSame([], $result['input_errors'], 'an omitted multi-select is not an unknown entry');
		$this->assertSame(self::SCALAR_DEFAULTS, array_intersect_key($result['post'], self::SCALAR_DEFAULTS));
		$this->assertSame(self::DEFAULT_TLDS, $result['post']['top1m_inclusion']);
	}

	public function testValidSelectsAreKeptWithoutDiagnostics(): void
	{
		$post = ['save' => '1', 'top1m_inclusion' => ['org', 'net'], 'tld_allow_gtld' => ['com'],
			'tld_allow_cctld' => ['uk', 'de'], 'tld_allow_itld' => ['xn--p1ai'], 'tld_allow_bgtld' => ['ovh']]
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
		]);

		$this->assertSame([], $result['diagnostics']);
		$this->assertSame([], $result['input_errors']);
		$this->assertSame('Disabled', $result['post']['action']);
		$this->assertSame('tranco', $result['post']['top1m_source']);
	}

	/**
	 * Scenario: a multi-select holds an entry the page does not offer.
	 * Given top1m_inclusion posted with an unknown TLD, alone or among known ones,
	 * When the page validates the selects,
	 * Then the save is refused with an input error (it used to fall back to the default list with
	 * no message, so the stored value changed silently).
	 */
	public function testUnknownMultiSelectEntryIsAnInputError(): void
	{
		foreach (['bogus', ['bogus'], ['com', 'bogus', 'net']] as $value) {
			$result = self::validateSelects(['save' => '1', 'top1m_inclusion' => $value]);
			$label = json_encode($value);

			$this->assertSame([], $result['diagnostics'], $label);
			$this->assertSame(['DNSBL: the TLD Inclusion selection is invalid!'], $result['input_errors'], $label);
			$this->assertSame(['top1m_inclusion'], $result['refused_select'], "{$label}: the refused field re-renders its stored value");
		}
	}

	/** The page's input-error restore of $pconfig, the statement a refused save renders from. */
	private static function restoreStatement(): string
	{
		$src = php_strip_whitespace(dirname(__DIR__, 2) . '/' . self::PAGE);
		if (preg_match_all('/if \(\$input_errors\) \{\s*(\$pconfig = [^;]+;)\s*\}/', $src, $m) !== 1) {
			throw new RuntimeException('test bootstrap: the input-error $pconfig restore was not found exactly once');
		}
		return $m[1][0];
	}

	/**
	 * Scenario: a save is refused for an unknown multi-select entry.
	 * Given stored values for the multi-selects,
	 * When a save posts an unknown or nested entry in one of them and a valid value in another,
	 * Then the form re-renders the refused field's STORED value (never its default, which a second
	 * Save would store silently), and the other field keeps what was posted.
	 */
	public function testARefusedMultiSelectReRendersItsStoredValue(): void
	{
		$stored = ['top1m_inclusion' => ['org'], 'tld_allow_cctld' => ['de'], 'safesearch_doh_list' => ['dns.google']];
		$restore = 'if ($input_errors) { ' . self::restoreStatement() . ' }';
		foreach (['top1m_inclusion' => ['com', 'bogus'], 'tld_allow_cctld' => ['uk', ['x']]] as $field => $posted) {
			$other = $field === 'top1m_inclusion' ? 'tld_allow_cctld' : 'top1m_inclusion';
			$valid = $other === 'top1m_inclusion' ? ['net'] : ['uk'];
			$scope = self::validateSelects(['save' => '1', $field => $posted, $other => $valid], $restore, $stored);

			$this->assertSame(['DNSBL: the ' . self::LABELS[$field] . ' selection is invalid!'], $scope['input_errors'], $field);
			$this->assertSame($stored[$field], $scope['pconfig'][$field], "{$field}: the refused field must re-render its stored value");
			$this->assertSame($valid, $scope['pconfig'][$other], "{$field}: a field that was not refused keeps what was posted");
		}

		$scope = self::validateDohSelects(['save' => '1', 'safesearch_doh' => 'Disable', 'safesearch_doh_list' => ['bogus']], $restore, $stored);
		$this->assertSame([self::DOH_LIST_INVALID], $scope['input_errors']);
		$this->assertSame($stored['safesearch_doh_list'], $scope['pconfig']['safesearch_doh_list'], 'the refused DoH List must re-render its stored value');
	}

	/**
	 * Scenario: a TLD Allow picker holds an entry the page does not offer, or a nested one.
	 * Given one of the four TLD Allow multi-selects posted with such an entry,
	 * When the page validates the selects,
	 * Then the save is refused with the field's input error (the unknown entry used to be stored as
	 * posted, and a nested one as the word "Array"); valid and empty selections pass unchanged.
	 */
	public function testTldAllowPickersRefuseUnknownAndNestedEntries(): void
	{
		$refused = [
			['tld_allow_gtld', ['com', 'bogus']],
			['tld_allow_cctld', ['uk', 'not-a-tld']],
			['tld_allow_cctld', ['uk', ['x']]],
			['tld_allow_itld', 'bogus'],
			['tld_allow_itld', [['x']]],
			['tld_allow_bgtld', ['ovh', 'nope']],
		];
		foreach ($refused as [$field, $value]) {
			$result = self::validateSelects(['save' => '1', $field => $value]);
			$label = $field . ' ' . json_encode($value);
			$this->assertSame([], $result['diagnostics'], $label);
			$this->assertSame(['DNSBL: the ' . self::LABELS[$field] . ' selection is invalid!'], $result['input_errors'], $label);
			$this->assertSame([$field], $result['refused_select'], "{$label}: the refused field re-renders its stored value");
		}

		foreach ([['tld_allow_gtld', ['com', 'net']], ['tld_allow_cctld', ['uk', 'de']], ['tld_allow_bgtld', ['ovh']]] as [$field, $value]) {
			$result = self::validateSelects(['save' => '1', $field => $value]);
			$this->assertSame([], $result['input_errors'], $field);
			$this->assertSame($value, $result['post'][$field], $field);
		}
	}

	/**
	 * Scenario: a TLD Allow picker is posted a TLD from another picker's list.
	 * Given the page's real TLD lists and the option table each picker checks against,
	 * When a save posts, for example, the ccTLD "uk" in the gTLD picker,
	 * Then the save is refused with that picker's input error; each picker's own TLD is accepted.
	 */
	public function testEachTldAllowPickerAcceptsOnlyItsOwnList(): void
	{
		$scope = pfb_test_page_eval(
			pfb_test_page_region(self::PAGE, '$tld_list = array();', '// $input_errors and $savemsg are read unconditionally'),
			[]
		);
		$options = [];
		foreach (['gtld', 'cctld', 'itld', 'bgtld'] as $picker) {
			$options["options_tld_allow_{$picker}"] = $scope["options_tld_allow_{$picker}"];
		}

		$rows = [
			['tld_allow_gtld', 'gTLD', 'com', 'uk'],
			['tld_allow_cctld', 'ccTLD', 'uk', 'com'],
			['tld_allow_itld', 'iTLD', array_key_first($scope['tld_list']['iTLD']), 'com'],
			['tld_allow_bgtld', 'bgTLD', array_key_first($scope['tld_list']['bgTLD']), 'uk'],
		];
		foreach ($rows as [$field, $list, $own, $foreign]) {
			// The row proves something only while the page's lists keep the two entries apart.
			$this->assertArrayHasKey($own, $scope['tld_list'][$list], "{$field}: {$own} is in the {$list} list");
			$this->assertArrayNotHasKey($foreign, $scope['tld_list'][$list], "{$field}: {$foreign} is not in the {$list} list");

			$result = self::validateSelects(['save' => '1', $field => [$own]], '', [], $options);
			$this->assertSame([], $result['input_errors'], "{$field}: its own TLD {$own} is accepted");

			$result = self::validateSelects(['save' => '1', $field => [$own, $foreign]], '', [], $options);
			$this->assertSame(['DNSBL: the ' . self::LABELS[$field] . ' selection is invalid!'], $result['input_errors'], "{$field}: {$foreign}, from another list, is refused");
		}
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
				$this->assertSame(['DNSBL: the ' . self::LABELS[$field] . ' selection is invalid!'], $result['input_errors'], $field);
				$this->assertSame($default, $result['post'][$field], $field);
			}
		}
	}

	/**
	 * The DoH/DoT/DoQ blocking selects on the same save: an array where the single select expects a
	 * string falls back to its default, and a nested value in the list is an input error (issue #3947).
	 *
	 * @param array<string, mixed> $post
	 * @param string $tail code run after the region (the save's error-path restore)
	 * @param array<string, mixed> $stored $pconfig entries as the page built them from config
	 * @return array{post: array<string, mixed>, diagnostics: list<string>, input_errors: list<string>, pconfig: array<string, mixed>}
	 */
	private static function validateDohSelects(array $post, string $tail = '', array $stored = []): array
	{
		$_POST = $post;
		$diagnostics = [];
		set_error_handler(static function (int $errno, string $errstr) use (&$diagnostics): bool {
			$diagnostics[] = $errstr;
			return TRUE;
		});
		try {
			$scope = pfb_test_page_eval(
				pfb_test_page_region(self::PAGE, '// Validate DoH/DoT/DoQ blocking fields', '// Validate DNS Redirect fields.') . "\n" . $tail,
				[
					'options_safesearch_doh'	=> ['Disable' => 'Disable', 'Enable' => 'Enable'],
					'options_safesearch_doh_list'	=> ['dns.google' => 'Google', 'cloudflare-dns.com' => 'Cloudflare'],
					'input_errors'			=> [],
					'refused_select'		=> [],
					'pconfig'			=> $stored,
				]
			);
		} finally {
			restore_error_handler();
		}
		return ['post' => $_POST, 'diagnostics' => $diagnostics, 'input_errors' => $scope['input_errors'], 'pconfig' => $scope['pconfig']];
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
			$this->assertSame([self::DOH_LIST_INVALID, self::DOH_NEEDS_A_LIST], $result['input_errors']);
			$this->assertSame('', $result['post']['safesearch_doh_list']);
		}
	}

	private const DOH_NEEDS_A_LIST = 'Warning: With DoH/DoT/DoQ Blocking enabled, you must select at least one List';
	private const DOH_LIST_INVALID = 'DNSBL: the DoH/DoT/DoQ Blocking List selection is invalid!';

	/** Issue #6446: a refused selection names the control by its label on the page, not by its field. */
	private const LABELS = ['top1m_inclusion' => 'TLD Inclusion', 'tld_allow_gtld' => 'List of Generic Top-Level-Domains (gTLD)',
		'tld_allow_cctld' => 'List of Country code Top-Level-Domains (ccTLD)', 'tld_allow_itld' => 'List of Internationalized (IDN) Top-Level-Domains (iTLD)',
		'tld_allow_bgtld' => 'List of Branded Generic Top-Level-Domains (bgTLD)'];
	private const DOH_UNKNOWN_ENTRY = 'Warning: With DoH/DoT/DoQ Blocking enabled, the List held an unknown entry; select at least one valid List';

	/**
	 * Scenario: DoH blocking is enabled with a List that holds no known entry.
	 * Given safesearch_doh=Enable and a List of unknown names only, or one unknown name among known ones,
	 * When the page cleans the List (an unknown entry clears it to ''),
	 * Then the save is refused with the List's input error and an error that says the List held an
	 * unknown entry, instead of storing DoH enabled with an empty List (the check used to run before the cleanup).
	 */
	public function testDohEnabledWithNoValidListLeftIsRefused(): void
	{
		foreach ([['bogus'], 'bogus', ['dns.google', 'bogus']] as $value) {
			$result = self::validateDohSelects(['save' => '1', 'safesearch_doh' => 'Enable', 'safesearch_doh_list' => $value]);
			$label = json_encode($value);
			$this->assertSame([], $result['diagnostics'], $label);
			$this->assertSame('', $result['post']['safesearch_doh_list'], $label);
			$this->assertSame([self::DOH_LIST_INVALID, self::DOH_UNKNOWN_ENTRY], $result['input_errors'], $label);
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

	/** Control: a known List with DoH enabled saves. */
	public function testDohListCleanupWithoutTheEnableError(): void
	{
		$result = self::validateDohSelects(['save' => '1', 'safesearch_doh' => 'Enable', 'safesearch_doh_list' => ['dns.google', 'cloudflare-dns.com']]);
		$this->assertSame([], $result['input_errors']);
		$this->assertSame(['dns.google', 'cloudflare-dns.com'], $result['post']['safesearch_doh_list']);
	}

	/** An unknown List entry with DoH disabled is refused with the List's input error, never cleared silently. */
	public function testUnknownDohListEntryWithDohDisabledIsAnInputError(): void
	{
		foreach (['bogus', ['bogus'], ['dns.google', 'bogus']] as $value) {
			$result = self::validateDohSelects(['save' => '1', 'safesearch_doh' => 'Disable', 'safesearch_doh_list' => $value]);
			$label = json_encode($value);
			$this->assertSame([], $result['diagnostics'], $label);
			$this->assertSame([self::DOH_LIST_INVALID], $result['input_errors'], $label);
			$this->assertSame('', $result['post']['safesearch_doh_list'], $label);
		}
	}
}
