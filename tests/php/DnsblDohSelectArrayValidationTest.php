<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * pfblockerng_dnsbl.php's DoH/DoT/DoQ validation block and its array-select loop
 * (dnsbl_allow_int, top1m_inclusion).
 *
 * A non-string POST value (an array for safesearch_doh, a nested array as a list
 * member) must never reach array_key_exists() as a key: it is a TypeError. A list
 * holding a nested member or an unknown name is an input error (so nothing is saved)
 * and the field takes its default; and the "DoH needs a list" input error is judged on
 * what survives the cleanup.
 *
 * The page carries top-level execution and cannot be require()d off-appliance, so the
 * two validation regions and the real option arrays are eval-extracted from the source.
 */
final class DnsblDohSelectArrayValidationTest extends TestCase
{
	private static string $selectRegion;
	private static string $dohRegion;
	private static string $options;
	private static string $restore;

	private array $savedPost = [];

	/** @var list<string> the refused multi-selects the last exec() left for the save's error path */
	private array $lastRefused = [];

	public static function setUpBeforeClass(): void
	{
		$path = dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php';
		$src = php_strip_whitespace($path);
		if ($src === '') {
			throw new RuntimeException('test bootstrap: failed to read pfblockerng_dnsbl.php');
		}
		// php_strip_whitespace() drops comments, so anchor on code only.
		if (!preg_match('/(\$select_options = array\(\s*\x27dnsbl_interface\x27.*?)\s*\$dnsbl_webpage\s*=\s*FALSE;/s', $src, $m)) {
			throw new RuntimeException('test bootstrap: array-select region not found');
		}
		self::$selectRegion = $m[1];
		if (!preg_match('/(if \([^{]*\$_POST\[\x27safesearch_doh\x27\].*?)\s*\$redir_ifaces_raw\s*=/s', $src, $m)) {
			throw new RuntimeException('test bootstrap: DoH region not found');
		}
		self::$dohRegion = $m[1];
		if (preg_match_all('/if \(\$input_errors\) \{\s*(\$pconfig = [^;]+;)\s*\}/', $src, $m) !== 1) {
			throw new RuntimeException('test bootstrap: the input-error $pconfig restore was not found exactly once');
		}
		self::$restore = $m[1][0];
		$opts = '';
		foreach (['options_top1m_inclusion', 'options_safesearch_doh', 'options_safesearch_doh_list'] as $name) {
			if (!preg_match('/\$' . $name . '\s*=\s*\[.*?\];/s', $src, $m)) {
				throw new RuntimeException("test bootstrap: \${$name} not found");
			}
			$opts .= $m[0] . "\n";
		}
		self::$options = $opts;
	}

	protected function setUp(): void
	{
		$this->savedPost = $_POST;
		set_error_handler(static function (int $no, string $str, string $file, int $line): bool {
			throw new ErrorException($str, 0, $no, $file, $line);
		});
	}

	protected function tearDown(): void
	{
		restore_error_handler();
		$_POST = $this->savedPost;
	}

	/** Scalar-select fields the page validates against $options_<name>; stubbed empty (default path). */
	private const SCALARS = [
		'dnsbl_interface', 'global_log', 'global_log_mode', 'pfb_dnsbl_parse_mode', 'dnsbl_webpage', 'top1m_source', 'top1m_count',
		'action', 'aliaslog', 'aliasports_in', 'aliasports_out', 'aliasaddr_in', 'aliasaddr_out',
		'autoproto_in', 'autoproto_out', 'agateway_in', 'agateway_out', 'dnsbl_dot_block_action',
	];

	/**
	 * Run the select loops, then the DoH-enabled check, over a POST that carries every
	 * other validated field so only $post (and the $absent keys) are under test.
	 *
	 * @param list<string> $absent keys removed from the POST after merging
	 * @param array<string, array<string, string>> $options option tables that replace the stand-ins below
	 * @return array{0: array, 1: array} [$_POST after, $input_errors]
	 */
	private function exec(array $post, array $absent = [], array $options = []): array
	{
		$base = array_fill_keys(self::SCALARS, '');
		$base += ['dnsbl_allow_int' => 'lan', 'top1m_inclusion' => 'ae'];
		$_POST = array_diff_key($post + $base, array_flip($absent));
		$input_errors = array();
		$default_tlds = array('arpa', 'com');
		$pconfig = ['global_log' => 'enable', 'global_log_mode' => 'alert', 'pfb_dnsbl_parse_mode' => 'strict'];
		foreach (self::SCALARS as $name) {
			${"options_$name"} = [];
		}
		$options_dnsbl_allow_int = ['lan' => 'LAN', 'opt1' => 'OPT1'];
		$options_tld_allow_gtld = ['com' => 'COM', 'net' => 'NET'];
		$options_tld_allow_cctld = ['uk' => 'UK', 'de' => 'DE'];
		$options_tld_allow_itld = ['xn--p1ai' => 'XN--P1AI'];
		$options_tld_allow_bgtld = ['ovh' => 'OVH'];
		foreach ($options as $name => $table) {
			${$name} = $table;
		}
		eval(self::$options);
		eval(self::$selectRegion);
		eval(self::$dohRegion);
		$this->lastRefused = $refused_select ?? [];

		return [$_POST, $input_errors];
	}

	// ---- DoH select ------------------------------------------------------

	public function testDohSelectArrayBecomesDisable(): void
	{
		[$post] = $this->exec(['safesearch_doh' => ['Enable']]);
		$this->assertSame('Disable', $post['safesearch_doh']);
	}

	public function testDohSelectEnableStays(): void
	{
		[$post, $errors] = $this->exec(['safesearch_doh' => 'Enable', 'safesearch_doh_list' => ['dns.google']]);
		$this->assertSame('Enable', $post['safesearch_doh']);
		$this->assertSame([], $errors);
	}

	public function testDohSelectUnknownBecomesDisable(): void
	{
		[$post] = $this->exec(['safesearch_doh' => 'Bogus']);
		$this->assertSame('Disable', $post['safesearch_doh']);
	}

	public function testDohSelectAbsentBecomesDisable(): void
	{
		[$post] = $this->exec([]);
		$this->assertSame('Disable', $post['safesearch_doh']);
	}

	// ---- DoH list --------------------------------------------------------

	/** @return array<string, array{mixed, mixed, bool}> [posted, cleaned value, is the list refused] */
	public static function dohListRows(): array
	{
		return [
			'only a nested array' => [[['x']], '', true],
			'valid then nested array' => [['dns.google', ['x']], '', true],
			'nested array then valid' => [[['x'], 'dns.google'], '', true],
			'unknown then nested array' => [['unknown.invalid', ['x']], '', true],
			'valid plus unknown string' => [['dns.google', 'unknown.invalid'], '', true],
			'all unknown' => [['unknown.invalid', 'other.invalid'], '', true],
			'valid list unchanged' => [['dns.google', 'cloudflare-dns.com'], ['dns.google', 'cloudflare-dns.com'], false],
			'single unknown string' => ['unknown.invalid', '', true],
			'single valid string' => ['dns.google', 'dns.google', false],
		];
	}

	#[DataProvider('dohListRows')]
	public function testDohList(mixed $posted, mixed $expected, bool $refused): void
	{
		[$post, $errors] = $this->exec(['safesearch_doh' => 'Disable', 'safesearch_doh_list' => $posted]);
		$this->assertSame($expected, $post['safesearch_doh_list']);
		$this->assertSame($refused ? ['DNSBL: the safesearch_doh_list selection is invalid!'] : [], $errors);
	}

	public function testDohEnabledWithOnlyInvalidEntriesIsRefused(): void
	{
		$needsList = 'Warning: With DoH/DoT/DoQ Blocking enabled, you must select at least one List';
		$nested = 'DNSBL: the safesearch_doh_list selection is invalid!';
		$unknown = 'Warning: With DoH/DoT/DoQ Blocking enabled, the List held an unknown entry; select at least one valid List';
		foreach ([[[['x']], [$nested, $needsList]], [['unknown.invalid'], [$nested, $unknown]], [[['x'], 'unknown.invalid'], [$nested, $needsList]], ['', [$needsList]]] as [$list, $expected]) {
			[, $errors] = $this->exec(['safesearch_doh' => 'Enable', 'safesearch_doh_list' => $list]);
			$this->assertSame($expected, $errors, json_encode($list));
		}
	}

	/**
	 * The "needs a List" check is judged on the cleaned List: DoH enabled with only unknown
	 * names (no nested value, so no TypeError on the old code) is refused, not saved with an empty List.
	 */
	public function testDohEnabledWithOnlyUnknownNamesIsRefused(): void
	{
		foreach ([['unknown.invalid'], 'unknown.invalid', ['unknown.invalid', 'other.invalid']] as $list) {
			[$post, $errors] = $this->exec(['safesearch_doh' => 'Enable', 'safesearch_doh_list' => $list]);
			$this->assertSame('', $post['safesearch_doh_list'], json_encode($list));
			$this->assertSame(
				[
					'DNSBL: the safesearch_doh_list selection is invalid!',
					'Warning: With DoH/DoT/DoQ Blocking enabled, the List held an unknown entry; select at least one valid List',
				],
				$errors,
				json_encode($list)
			);
		}
	}

	public function testDohEnabledWithAValidEntryAmongInvalidIsRefused(): void
	{
		foreach ([[['x'], 'dns.google'], ['unknown.invalid', 'dns.google']] as $list) {
			[$post, $errors] = $this->exec(['safesearch_doh' => 'Enable', 'safesearch_doh_list' => $list]);
			$this->assertSame('', $post['safesearch_doh_list'], json_encode($list));
			$this->assertNotSame([], $errors, json_encode($list));
		}
	}

	// ---- array selects ---------------------------------------------------

	/**
	 * An unknown member is refused like a nested one, in every multi-select the page saves
	 * (the TLD Allow pickers included): an interface removed between page load and Save
	 * must not silently empty Allowed interfaces.
	 *
	 * @return array<string, array{string, mixed, mixed, bool}> [field, posted, cleaned value, is the field refused]
	 */
	public static function arraySelectRows(): array
	{
		return [
			'allow_int nested member refused' => ['dnsbl_allow_int', ['lan', ['x']], '', true],
			'allow_int nested first refused' => ['dnsbl_allow_int', [['x'], 'lan'], '', true],
			'allow_int unknown member refused' => ['dnsbl_allow_int', ['lan', 'nope', 'opt1'], '', true],
			'allow_int single unknown string refused' => ['dnsbl_allow_int', 'nope', '', true],
			'allow_int valid unchanged' => ['dnsbl_allow_int', ['lan', 'opt1'], ['lan', 'opt1'], false],
			'top1m nested member refused' => ['top1m_inclusion', ['ae', ['x']], ['arpa', 'com'], true],
			'top1m only nested refused' => ['top1m_inclusion', [['x']], ['arpa', 'com'], true],
			'top1m unknown member refused' => ['top1m_inclusion', ['ae', 'nope', 'ag'], ['arpa', 'com'], true],
			'top1m valid unchanged' => ['top1m_inclusion', ['ae', 'ag'], ['ae', 'ag'], false],
			'top1m single unknown string refused' => ['top1m_inclusion', 'nope', ['arpa', 'com'], true],
			'top1m nothing selected -> default' => ['top1m_inclusion', '', ['arpa', 'com'], false],
			'gtld unknown member refused' => ['tld_allow_gtld', ['com', 'bogus'], '', true],
			'gtld valid unchanged' => ['tld_allow_gtld', ['com', 'net'], ['com', 'net'], false],
			'gtld nothing selected -> default' => ['tld_allow_gtld', '', '', false],
			'cctld unknown member refused' => ['tld_allow_cctld', ['uk', 'not-a-tld'], '', true],
			'cctld nested member refused' => ['tld_allow_cctld', ['uk', ['x']], '', true],
			'cctld valid unchanged' => ['tld_allow_cctld', ['uk', 'de'], ['uk', 'de'], false],
			'itld single unknown string refused' => ['tld_allow_itld', 'bogus', '', true],
			'itld nested member refused' => ['tld_allow_itld', [['x']], '', true],
			'bgtld unknown member refused' => ['tld_allow_bgtld', ['ovh', 'nope'], '', true],
			'bgtld valid unchanged' => ['tld_allow_bgtld', ['ovh'], ['ovh'], false],
			'top1m single valid string' => ['top1m_inclusion', 'ae', 'ae', false],
		];
	}

	#[DataProvider('arraySelectRows')]
	public function testArraySelect(string $field, mixed $posted, mixed $expected, bool $refused): void
	{
		[$post, $errors] = $this->exec([$field => $posted]);
		$this->assertSame($expected, $post[$field]);
		$this->assertSame($refused ? ["DNSBL: the {$field} selection is invalid!"] : [], $errors);
	}

	/**
	 * Scenario: a save is refused for an unknown multi-select entry.
	 * Given stored values for the multi-selects,
	 * When a save posts an unknown entry in one of them and valid values in another,
	 * Then the form re-renders the refused field's STORED value (never its default, which a second
	 * Save would store silently), and the other field keeps what was posted.
	 */
	public function testARefusedMultiSelectReRendersItsStoredValue(): void
	{
		$stored = ['dnsbl_allow_int' => ['opt1'], 'top1m_inclusion' => ['ae'], 'tld_allow_cctld' => ['de'], 'safesearch_doh_list' => ['dns.google']];
		foreach (['dnsbl_allow_int' => ['lan', 'nope'], 'top1m_inclusion' => ['ae', 'nope'], 'tld_allow_cctld' => ['uk', ['x']], 'safesearch_doh_list' => ['bogus']] as $field => $posted) {
			$other = $field === 'top1m_inclusion' ? 'tld_allow_cctld' : 'top1m_inclusion';
			$valid = $other === 'top1m_inclusion' ? ['ag'] : ['uk'];
			[$post, $errors] = $this->exec(['safesearch_doh' => 'Disable', $field => $posted, $other => $valid]);
			$this->assertSame(["DNSBL: the {$field} selection is invalid!"], $errors, $field);

			$input_errors = $errors;
			$pconfig = $stored;
			$_POST = $post;
			$refused_select = $this->lastRefused;
			eval(self::$restore);

			$this->assertSame($stored[$field], $pconfig[$field], "{$field}: the refused field must re-render its stored value");
			$this->assertSame($valid, $pconfig[$other], "{$field}: a field that was not refused keeps what was posted");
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
		require_once __DIR__ . '/PageStatementLoader.php';
		$scope = pfb_test_page_eval(
			pfb_test_page_region('src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php', '$tld_list = array();', '// $input_errors and $savemsg are read unconditionally'),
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

			[, $errors] = $this->exec([$field => [$own]], [], $options);
			$this->assertSame([], $errors, "{$field}: its own TLD {$own} is accepted");

			[, $errors] = $this->exec([$field => [$own, $foreign]], [], $options);
			$this->assertSame(["DNSBL: the {$field} selection is invalid!"], $errors, "{$field}: {$foreign}, from another list, is refused");
		}
	}

	public function testAbsentArraySelectGivesDefaultWithoutWarning(): void
	{
		[$post] = $this->exec([], ['dnsbl_allow_int']);
		$this->assertSame('', $post['dnsbl_allow_int']);
	}

	public function testAbsentDohListGivesDefaultWithoutWarning(): void
	{
		[$post, $errors] = $this->exec(['safesearch_doh' => 'Disable'], ['safesearch_doh_list']);
		$this->assertSame('', $post['safesearch_doh_list']);
		$this->assertSame([], $errors);
	}
}
