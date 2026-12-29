<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * DNSBL Category save: a list posted where the page reads one value, or a list inside a list, is an
 * input error that names the field, never a PHP error. One category posted as a plain value is saved.
 * A provider's password is stored without whitespace or control characters at its ends (#6298).
 *
 * The page cannot be required off-appliance, so its own option arrays and save block are extracted
 * from the shipped source and evaluated (PageStatementLoader.php) with one provider, "ut1".
 */
#[CoversNothing]
final class BlacklistPostedListValuesTest extends TestCase
{
	private const PAGE    = 'src/usr/local/www/pfblockerng/pfblockerng_blacklist.php';
	private const SECTION = 'installedpackages/pfblockerngblacklist';

	private bool $hadConfig = FALSE;
	private mixed $savedConfig = NULL;

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/PageStatementLoader.php';
		defined('DMYPWD') || define('DMYPWD', '********');	// guiconfig.inc's
	}

	protected function setUp(): void
	{
		$this->hadConfig   = array_key_exists('config', $GLOBALS);
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		$_POST = [];
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->savedConfig;
		} else {
			unset($GLOBALS['config']);
		}
	}

	/**
	 * Run the page's save block over a valid Save with $changes applied; NULL leaves a field out.
	 *
	 * @param array<string, mixed> $changes
	 * @return array{errors: list<string>, savemsg: string, diagnostics: list<string>}
	 */
	private static function save(array $changes): array
	{
		$_POST = $changes + [
			'enableall'		=> '',
			'disableall'		=> '',
			'save'			=> 'Save',
			'blacklist_enable'	=> 'Enable',
			'blacklist_lang'	=> 'DE',
			'blacklist_selected'	=> ['ut1'],
			'blacklist_freq'	=> 'Weekly',
			'blacklist_logging'	=> 'default',
			'blacklist_ut1'		=> ['cars'],
		];
		// Up to the config write, which is not under test: the errors decide whether it runs.
		$region = pfb_test_page_region(self::PAGE, 'if ($_POST && !$_POST[\'enableall\']', 'if ($config_mod && empty($input_errors))') . '}';

		$diagnostics = [];
		set_error_handler(static function (int $errno, string $errstr) use (&$diagnostics): bool {
			$diagnostics[] = $errstr;
			return TRUE;
		});
		try {
			$scope = pfb_test_page_eval(
				pfb_test_page_region(self::PAGE, '// Select field options', '// Unconditional (not just')
				. '$savemsg = \'\'; $input_errors = [];' . $region,
				[
					'pfb'			=> ['bconfig' => []],
					'blacklist_options'	=> ['ut1' => 'UT1'],
					'blacklist_types'	=> ['ut1' => [
						'TITLE' => 'UT1', 'XML' => 'ut1', 'FEED' => 'https://192.0.2.1/ut1.tgz', 'SIZE' => '1',
						'CATEGORIES' => ['adult', 'cars', 'porn'],
					]],
				]
			);
		} finally {
			restore_error_handler();
		}
		return ['errors' => $scope['input_errors'], 'savemsg' => $scope['savemsg'], 'diagnostics' => $diagnostics];
	}

	private static function stored(string $key): mixed
	{
		return config_get_path(self::SECTION . "/{$key}");
	}

	public function testValidValuesAreStoredAsPosted(): void
	{
		$result = self::save(['blacklist_ut1' => ['cars', 'porn']]);

		$this->assertSame([], $result['errors']);
		$this->assertSame([], $result['diagnostics']);
		$this->assertStringContainsString('ut1 category [ Porn ] enabled.', $result['savemsg']);
		$this->assertSame('Enable', self::stored('blacklist_enable'));
		$this->assertSame('DE', self::stored('blacklist_lang'));
		$this->assertSame('ut1', self::stored('blacklist_selected'));
		$this->assertSame('cars,porn', self::stored('item/0/selected'));
	}

	/** @return array<string, array{string, string}> the typed password, the stored one */
	public static function passwords(): array
	{
		return [
			'as typed'                       => ['p@ss word', 'p@ss word'],
			'a pasted tab at the end'        => ["p@ss\t", 'p@ss'],
			'a zero, which is falsy'         => [' 0 ', '0'],
			'spaces and a line break around' => ["\u{A0} p@ss \r\n", 'p@ss'],
			'control and invisible characters around' => ["\0\x1Bp@ss\x7F\u{200B}", 'p@ss'],
		];
	}

	#[DataProvider('passwords')]
	public function testAPasswordIsStoredWithoutWhatSurroundsIt(string $typed, string $stored): void
	{
		foreach ([$typed, $stored] as $confirm) {
			$GLOBALS['config'] = [];
			$result = self::save(['blacklist_ut1_password' => $typed, 'blacklist_ut1_password_confirm' => $confirm]);

			$this->assertSame([], $result['errors']);
			$this->assertSame($stored, self::stored('item/0/password'));
		}
	}

	public function testThePlaceholderOfAnUnchangedPasswordIsNotStoredAsThePassword(): void
	{
		$result = self::save(['blacklist_ut1_password' => DMYPWD, 'blacklist_ut1_password_confirm' => DMYPWD]);

		$this->assertSame([], $result['errors']);
		$this->assertNotSame(DMYPWD, self::stored('item/0/password'));
	}

	/** @return array<string, array{mixed, mixed}> the password, its confirmation */
	public static function passwordsThatDoNotMatch(): array
	{
		return ['another password' => ['p@ss', 'p@st'], 'equal as numbers only' => ['1e3', '1000'], 'lists' => [['x'], ['x']]];
	}

	#[DataProvider('passwordsThatDoNotMatch')]
	public function testPasswordsThatDoNotMatchAreAnInputError(mixed $password, mixed $confirm): void
	{
		$result = self::save(['blacklist_ut1_password' => $password, 'blacklist_ut1_password_confirm' => $confirm]);

		$this->assertSame(['[ UT1 ] The password does not match the confirm password!'], $result['errors']);
	}

	/** @return array<string, array{string}> */
	public static function refusedPasswords(): array
	{
		return ['a tab inside' => ["SEC\tRET"], 'an invisible character inside' => ["SEC\u{200B}RET"], 'not UTF-8' => ["SEC\xffRET"]];
	}

	#[DataProvider('refusedPasswords')]
	public function testAPasswordWithAControlCharacterInsideIsAnInputErrorAndNotLogged(string $typed): void
	{
		$prior = $GLOBALS['pfb']['errlog'] ?? NULL;
		$GLOBALS['pfb']['errlog'] = $log = (string) tempnam(sys_get_temp_dir(), 'pfb_blacklist_');
		try {
			$result = self::save(['blacklist_ut1_password' => $typed, 'blacklist_ut1_password_confirm' => $typed]);
			$this->assertSame(['[ UT1 ] The password contains a control character, such as a tab, or another character that cannot be shown.'], $result['errors']);
			$this->assertSame('', file_get_contents($log));
		} finally {
			unlink($log);
			$GLOBALS['pfb']['errlog'] = $prior;
		}
	}

	/** @return iterable<string, array{0: string, 1: mixed}> refused field, posted value */
	public static function malformedPosts(): iterable
	{
		yield 'enable: a list'                        => ['blacklist_enable', ['Enable']];
		yield 'enable: an empty list'                 => ['blacklist_enable', []];
		yield 'language: a list'                      => ['blacklist_lang', ['DE']];
		yield 'providers: a list inside the list'     => ['blacklist_selected', [['ut1']]];
		yield 'providers: a provider, then a list'    => ['blacklist_selected', ['ut1', ['ut1']]];
		yield 'categories: a list inside the list'    => ['blacklist_ut1', [['cars']]];
		yield 'categories: a category, then a list'   => ['blacklist_ut1', ['cars', ['porn']]];
	}

	#[DataProvider('malformedPosts')]
	public function testAMalformedValueIsAnInputErrorThatNamesTheField(string $field, mixed $posted): void
	{
		$result = self::save([$field => $posted]);

		$this->assertSame(["DNSBL Category: the {$field} selection is invalid!"], $result['errors']);
		$this->assertSame([], $result['diagnostics']);
	}

	/** The enable and language selects also submit the form without the Save button. */
	public function testAMalformedSelectWithoutTheSaveButtonIsAnInputError(): void
	{
		$result = self::save(['save' => NULL, 'blacklist_enable' => ['Enable'], 'blacklist_lang' => ['DE']]);

		$this->assertSame([
			'DNSBL Category: the blacklist_enable selection is invalid!',
			'DNSBL Category: the blacklist_lang selection is invalid!',
		], $result['errors']);
		$this->assertSame([], $result['diagnostics']);
	}

	/** @return iterable<string, array{0: string, 1: mixed, 2: string}> field, posted value, stored default */
	public static function selectsWithAnUnknownValue(): iterable
	{
		yield 'enable'    => ['blacklist_enable', 'bogus', 'Disable'];
		yield 'language'  => ['blacklist_lang', 'bogus', 'EN'];
		yield 'providers' => ['blacklist_selected', ['bogus'], ''];
	}

	/** Unchanged: a single value that is no option takes the select's default, and the rest of the Save is stored. */
	#[DataProvider('selectsWithAnUnknownValue')]
	public function testAnUnknownSingleValueStillTakesTheDefault(string $field, mixed $posted, string $default): void
	{
		$result = self::save([$field => $posted]);

		$this->assertSame([], $result['errors']);
		$this->assertSame($default, self::stored($field));
		$this->assertSame('cars', self::stored('item/0/selected'));
	}

	/** @return iterable<string, array{0: mixed}> */
	public static function unknownCategories(): iterable
	{
		yield 'in a list'     => [['bogus']];
		yield 'a plain value' => ['bogus'];
	}

	#[DataProvider('unknownCategories')]
	public function testAnUnknownCategoryIsAnInputError(mixed $posted): void
	{
		$result = self::save(['blacklist_ut1' => $posted]);

		$this->assertSame(['[ bogus ] is not a valid Selection!'], $result['errors']);
		$this->assertSame([], $result['diagnostics']);
	}

	/** @return iterable<string, array{0: string, 1: string}> category, expected savemsg part */
	public static function singleCategories(): iterable
	{
		yield 'an ordinary category' => ['cars', ''];
		yield 'a large category'     => ['porn', 'ut1 category [ Porn ] enabled.'];
	}

	#[DataProvider('singleCategories')]
	public function testSingleCategoryPostedWithoutAListIsStored(string $category, string $message): void
	{
		$result = self::save(['blacklist_ut1' => $category]);

		$this->assertSame([], $result['errors']);
		$this->assertSame([], $result['diagnostics']);
		$this->assertSame($category, self::stored('item/0/selected'));
		$message === ''
			? $this->assertSame('', $result['savemsg'])
			: $this->assertStringContainsString($message, $result['savemsg']);
	}
}
