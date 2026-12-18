<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';
require_once __DIR__ . '/support/ProcessRunner.php';

/**
 * PfbConfig::writeSection() refuses a new non-scalar value for an adapter-less registered field
 * (InvalidArgumentException, nothing written). Most pages validate or flatten their fields first; SafeSearch's select check keeps a
 * posted list of known choices, so a request with a list reaches the refusal there. These tests drive each page's REAL save code, with
 * the SafeSearch fields posted as lists and the other sections carrying a value that page did not flatten, and check the page reports
 * an input error and writes nothing instead of failing with HTTP 500.
 *
 *   - every PfbConfig::writeSection() call in src/ is listed here, so a new caller fails until it is classified;
 *   - SafeSearch (page region), DNSBL and General (their save workers) are driven behaviourally;
 *   - IP, Sync, Reputation and Alerts are checked at source level (try/catch shape and the gate before write_config()).
 */
#[CoversNothing]
final class SectionSaveRefusalPagesTest extends TestCase
{
	private const REFUSED = 'Invalid value submitted; settings were not saved.';
	private const WWW = 'src/usr/local/www/pfblockerng/';
	private const PKG = 'src/usr/local/pkg/pfblockerng/';
	private const SS = 'installedpackages/pfblockerngsafesearch';

	private string $dir = '';
	private array $priorPfb = [];
	private array $priorConfig = [];

	protected function setUp(): void
	{
		$this->priorPfb = $GLOBALS['pfb'] ?? [];
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->dir = sys_get_temp_dir() . '/pfb_section_refusal_' . bin2hex(random_bytes(6));
		mkdir($this->dir, 0700, TRUE);
	}

	protected function tearDown(): void
	{
		@unlink("{$this->dir}/result.json");
		@rmdir($this->dir);
		$_POST = [];
		$GLOBALS['pfb'] = $this->priorPfb;	// the SafeSearch save points Core and the pending marker into the sandbox
		$GLOBALS['config'] = $this->priorConfig;
		unset($GLOBALS['pfb_test_write_config_calls']);
	}

	/** @return array<string, array{string, string}> caller => file, how the refusal is handled */
	public static function callers(): array
	{
		return [
			'general'    => [self::WWW . 'pfblockerng_general.php', 'behaviour'],
			'dnsbl'      => [self::WWW . 'pfblockerng_dnsbl.php', 'behaviour'],
			'safesearch' => [self::WWW . 'pfblockerng_safesearch.php', 'behaviour'],
			'ip'         => [self::WWW . 'pfblockerng_ip.php', 'source'],
			'sync'       => [self::WWW . 'pfblockerng_sync.php', 'source'],
			'reputation' => [self::PKG . 'pfblockerng_geoip.inc', 'source'],
			'alerts'     => [self::WWW . 'pfblockerng_alerts.php', 'source'],
		];
	}

	/** Every PfbConfig::writeSection( call in src/ (code tokens only, not comments), counted per file. */
	public function testEveryWriteSectionCallerIsClassified(): void
	{
		$root = dirname(__DIR__, 2);
		$found = [];
		$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator("{$root}/src", FilesystemIterator::SKIP_DOTS));
		foreach ($files as $file) {
			if (!preg_match('/\.(php|inc)$/', $file->getFilename())) {
				continue;
			}
			$code = array_values(array_filter(token_get_all((string) file_get_contents($file->getPathname())),
				static fn (mixed $t): bool => !is_array($t) || !in_array($t[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], TRUE)));
			$rel = substr($file->getPathname(), strlen($root) + 1);
			foreach ($code as $i => $t) {
				if (is_array($t) && $t[1] === 'PfbConfig' && is_array($code[$i + 1] ?? NULL) && $code[$i + 1][0] === T_DOUBLE_COLON
				    && is_array($code[$i + 2] ?? NULL) && $code[$i + 2][1] === 'writeSection' && ($code[$i + 3] ?? NULL) === '(') {
					$found[$rel] = ($found[$rel] ?? 0) + 1;
				} elseif (is_array($t) && $t[0] === T_ENCAPSED_AND_WHITESPACE
				    && ($n = substr_count($t[1], 'PfbConfig::writeSection(')) > 0) {
					$found[$rel] = ($found[$rel] ?? 0) + $n;	// a page generated from a heredoc (the Reputation page)
				}
			}
		}
		ksort($found);
		$expected = array_fill_keys(array_column(self::callers(), 0), 1);
		ksort($expected);
		$this->assertSame($expected, $found, 'a new PfbConfig::writeSection() caller must be added to callers() and handle the refusal');
	}

	// ----- behaviour: the real save code, the section carrying a value the page did not flatten -----

	public function testSafeSearchRefusedSectionIsAnInputErrorAndWritesNothing(): void
	{
		$stored = ['safesearch_enable' => 'Disable', 'safesearch_youtube' => 'Disable', 'safesearch_doh' => 'Disable'];
		$scope = $this->safeSearchSave($stored, ['safesearch_doh' => ['Enable']]);

		$this->assertSame([self::REFUSED], $scope['input_errors']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'write_config() must not run');
		$this->assertSame($stored, config_get_path(self::SS), 'config must be unchanged');
	}

	/**
	 * SafeSearch is the one page whose select handling keeps a posted list: a list of known choices passes the check, so the page
	 * reaches the refusal with a request a browser can send (field[]=Enable).
	 *
	 * @return array<string, array{string}>
	 */
	public static function postedSafeSearchFields(): array
	{
		return ['safesearch_enable' => ['safesearch_enable'], 'safesearch_youtube' => ['safesearch_youtube']];
	}

	#[DataProvider('postedSafeSearchFields')]
	public function testSafeSearchPostedListOfKnownChoicesIsAnInputErrorAndWritesNothing(string $field): void
	{
		$stored = ['safesearch_enable' => 'Disable', 'safesearch_youtube' => 'Disable'];
		$scope = $this->safeSearchSave($stored, [], [$field => ['Disable']]);

		$this->assertSame([self::REFUSED], $scope['input_errors']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'write_config() must not run');
		$this->assertSame($stored, config_get_path(self::SS), 'config must be unchanged');
	}

	public function testSafeSearchSaveWithoutAnUnflattenedValueIsWritten(): void
	{
		$stored = ['safesearch_enable' => 'Disable', 'safesearch_youtube' => 'Disable', 'safesearch_doh' => 'Disable'];
		$scope = $this->safeSearchSave($stored, []);

		$this->assertSame([], $scope['input_errors']);
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls']);
		$this->assertSame('Enable', config_get_path(self::SS . '/safesearch_enable'));
	}

	public function testDnsblRefusedSectionIsAnInputErrorWritesNothingAndReleasesTheLock(): void
	{
		// The worker runs the save that follows the page's validation, so a select posted as a list reaches the section unflattened.
		$result = $this->worker('DnsblSaveWorker', ['post' => ['action' => ['Deny_Both']]]);

		$this->assertSame([self::REFUSED], $result['inputErrors']);
		$this->assertTrue($result['returned'], 'the page renders the error instead of exiting');
		$this->assertSame([], $result['writes'], 'write_config() must not run');
		$this->assertFalse($result['lockHeld'], 'the config lock is released');
		$this->assertFalse($result['pendingMarked'], 'no pending change is marked');
		$this->assertSame($result['before'], $result['disk'], 'config.xml is unchanged');
	}

	public function testGeneralRefusedSectionIsAnInputErrorAndWritesNothing(): void
	{
		$result = $this->worker('GeneralSaveWorker', ['post' => ['skipfeed' => ['9']]]);

		$this->assertNotSame([], $result['inputErrors'], 'a refused section is an input error');
		$this->assertStringContainsString('No General settings were saved.', implode(' ', $result['inputErrors']));
		$this->assertTrue($result['returned'], 'the page renders the error instead of exiting');
		$this->assertSame([], $result['writes'], 'write_config() must not run');
		$this->assertNull($result['redirect']);
	}

	// ----- source level: the callers no behavioural harness reaches -----

	#[DataProvider('callers')]
	public function testSourceLevelCallerCatchesTheRefusalAndGatesTheWrite(string $file, string $kind): void
	{
		if ($kind !== 'source') {
			$this->assertSame('behaviour', $kind);
			return;
		}
		$src = php_strip_whitespace(dirname(__DIR__, 2) . '/' . $file);
		$this->assertSame(1, preg_match(
			'/try \{\s*PfbConfig::writeSection\([^;]*;\s*\} catch \(InvalidArgumentException \$e\) \{(?<body>(?:[^{}]|\{[^{}]*\})*)\}(?<after>.*?)write_config\(/s',
			$src, $m
		), 'writeSection() must sit in try { } catch (InvalidArgumentException), before write_config()');
		$this->assertStringContainsString("'" . self::REFUSED . "'", $m['body'], 'the catch reports the refusal');
		if (str_contains($m['body'], 'exit;')) {
			$this->assertStringContainsString('header(', $m['body'], 'a catch that exits redirects with the message');
		} else {
			$this->assertStringContainsString('$input_errors[]', $m['body']);
			$this->assertSame(1, preg_match('/if \(!\$input_errors\) \{[^}]*$/', $m['after']), 'write_config() must sit inside the error gate');
		}
	}

	// ----- helpers -----

	/**
	 * Run the SafeSearch page's real save block with $stored in config.xml and the page's loaded copy of the section changed by $section.
	 *
	 * @param array<string, string> $stored
	 * @param array<string, mixed>  $section
	 * @param array<string, mixed>  $posted fields posted in place of the default Enable / Disable pair
	 * @return array<string, mixed> the block's variables afterwards
	 */
	private function safeSearchSave(array $stored, array $section, array $posted = []): array
	{
		global $pfb;
		$GLOBALS['config'] = [];
		config_set_path(self::SS, $stored);
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$pfb['core_socket'] = "{$this->dir}/core.sock";
		$pfb['core_settings_failed'] = "{$this->dir}/core_settings_failed";
		$pfb['pending_marker'] = "{$this->dir}/pending";
		$pfb['bconfig'] = array_replace(PfbConfig::readSection(self::SS), $section);
		$_POST = array_replace(['save' => 'Save', 'safesearch_enable' => 'Enable', 'safesearch_youtube' => 'Disable'], $posted);
		try {
			return pfb_test_page_eval(
				pfb_test_page_region(self::WWW . 'pfblockerng_safesearch.php', '// Select field options', '// $input_errors is read')
				. '$input_errors = array(); global $pfb;'
				. pfb_test_page_region(self::WWW . 'pfblockerng_safesearch.php', "if (isset(\$_POST['save'])) {", '$pgtitle = '),
				[]
			);
		} finally {
			@unlink("{$this->dir}/pending");
			@unlink("{$this->dir}/core_settings_failed");
		}
	}

	/**
	 * @param array<string, mixed> $case
	 * @return array<string, mixed>
	 */
	private function worker(string $worker, array $case): array
	{
		$resultFile = "{$this->dir}/result.json";
		$run = pfb_test_run_process([PHP_BINARY, __DIR__ . "/support/{$worker}.php", 'plain', $resultFile, json_encode($case, JSON_THROW_ON_ERROR)], 60.0);
		$this->assertFileExists($resultFile, "worker did not report (exit {$run['exit']}): {$run['stderr']}{$run['stdout']}");
		return json_decode((string) file_get_contents($resultFile), TRUE, 512, JSON_THROW_ON_ERROR);
	}
}
