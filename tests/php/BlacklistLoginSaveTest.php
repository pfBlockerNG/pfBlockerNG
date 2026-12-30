<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * DNSBL Category page, a provider with a login (#6302): an ordinary save keeps the stored password, a login is stored as it was
 * typed, one that cannot be stored is an input error, and a refused save shows what was typed.
 *
 * The page cannot be required off-appliance, so everything between the read of its section and its first output is extracted from
 * the shipped source and evaluated (PageStatementLoader.php) with one provider, "login".
 */
#[CoversNothing]
final class BlacklistLoginSaveTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_blacklist.php';
	private const SECTION = 'installedpackages/pfblockerngblacklist';
	private const AGAIN = 'A password change is not kept on this page: enter it again before you save.';

	private mixed $savedConfig = NULL;
	private array $savedPfb = [];
	private string $dir = '';

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/PageStatementLoader.php';
		defined('DMYPWD') || define('DMYPWD', '********');	// globals.inc's
	}

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		$this->dir = sys_get_temp_dir() . '/pfb_login_' . getmypid() . '_' . bin2hex(random_bytes(6));
		mkdir($this->dir, 0700, TRUE);
		$GLOBALS['pfb'] = ['pending_marker' => "{$this->dir}/pending", 'errlog' => "{$this->dir}/error.log"] + $this->savedPfb;
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$this->store('user', 'old');
	}

	protected function tearDown(): void
	{
		$_POST = [];
		unset($GLOBALS['pfb_test_write_config_result'], $GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_config_read_calls']);
		$GLOBALS['config'] = $this->savedConfig;
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	private function store(string $username, string $password): void
	{
		$GLOBALS['config'] = [];
		config_set_path(self::SECTION, ['blacklist_enable' => 'Enable', 'blacklist_lang' => 'EN', 'blacklist_selected' => 'login', 'blacklist_freq' => 'Never', 'blacklist_logging' => 'default',
			'item' => [['title' => 'Login', 'xml' => 'login', 'feed' => 'https://192.0.2.1/', 'size' => '1', 'selected' => 'cars', 'username' => $username, 'password' => $password]]]);
	}

	/**
	 * Open the page with a POST of the form as a browser sends it, with $changes made to it; NULL leaves a field out.
	 *
	 * @param array<string, mixed> $changes
	 * @param ?string $file a provider file that the page reads, in place of a provider that is read already
	 * @return array{errors: list<string>, shown: array<string, mixed>, sent: list<string>}
	 */
	private function save(array $changes = [], ?string $file = NULL): array
	{
		$_POST = array_filter($changes + ['enableall' => '', 'disableall' => '', 'save' => 'Save', 'blacklist_enable' => 'Enable', 'blacklist_lang' => 'EN', 'blacklist_selected' => ['login'],
			'blacklist_freq' => 'Never', 'blacklist_logging' => 'default', 'blacklist_login' => ['cars'], 'blacklist_login_username' => 'user',
			'blacklist_login_password' => DMYPWD, 'blacklist_login_password_confirm' => DMYPWD], static fn(mixed $value): bool => $value !== NULL);
		$region = pfb_test_page_region(self::PAGE, $file === NULL ? "\$pfb['bconfig']\t= " : '$blacklist_options = array();', '$pgtitle = array(');
		// Without a selected category the browser leaves the field out, and the page reads it as it is.
		set_error_handler(static fn(int $number, string $text): bool => str_starts_with($text, 'Undefined array key'), E_WARNING);
		try {
			$scope = pfb_test_page_eval('$sent = [];' . (string) preg_replace('/\bheader\((.*)\);$/m', '$sent[] = $1;', $region), [
				'pfb' => $GLOBALS['pfb'],
				'blacklist_options' => ['login' => 'Login'],
				'blacklist_types' => $file !== NULL ? [$file] : ['login' => ['TITLE' => 'Login', 'XML' => 'login', 'FEED' => 'https://192.0.2.1/', 'SIZE' => '1', 'REG' => 'r', 'CATEGORIES' => ['cars', 'games']]],
			]);
		} finally {
			restore_error_handler();
		}
		return ['errors' => $scope['input_errors'], 'shown' => $scope['pconfig'], 'sent' => $scope['sent']];
	}

	/** @param array<string, mixed> $changes */
	private function assertSaved(array $changes): void
	{
		$this->assertSame([], $this->save($changes)['errors']);
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'], 'the configuration is written');
		$GLOBALS['pfb_test_write_config_calls'] = [];
	}

	/** @return array{username: mixed, password: mixed} */
	private static function login(): array
	{
		$row = config_get_path(self::SECTION . '/item/0', []);
		return ['username' => $row['username'] ?? NULL, 'password' => $row['password'] ?? NULL];
	}

	/** @return array<string, array{string}> */
	public static function storedPasswords(): array
	{
		return ['a password' => ['old'], 'special characters' => ['a&b<c"\''], 'a zero, which is falsy' => ['0'], 'none' => ['']];
	}

	/** The form posts a placeholder for a password that was not touched, and an empty field when none is stored. */
	#[DataProvider('storedPasswords')]
	public function testChangingAnotherSettingKeepsTheStoredPassword(string $stored): void
	{
		$this->store('user', $stored);
		$password = $stored === '' ? '' : DMYPWD;
		foreach (['Weekly', 'EveryDay'] as $frequency) {
			$this->assertSaved(['blacklist_freq' => $frequency, 'blacklist_login_password' => $password, 'blacklist_login_password_confirm' => $password]);
			$this->assertSame($frequency, config_get_path(self::SECTION . '/blacklist_freq'));
			$this->assertSame(['username' => 'user', 'password' => $stored], self::login());
		}
	}

	/** The page shows the placeholder only for a password that is not empty, so a stored 0 must arrive as 0. */
	public function testAStoredZeroIsShown(): void
	{
		$this->store('0', '0');
		$_POST = [];
		$shown = $this->save(['save' => NULL, 'blacklist_enable' => NULL, 'blacklist_lang' => NULL])['shown'];
		$this->assertSame(['0', '0'], [$shown['blacklist_login_username'], $shown['blacklist_login_password']]);
	}

	/** @return array<string, array{string, string}> what was typed, what is stored */
	public static function typed(): array
	{
		return [
			'HTML characters'                 => ['a&b<c>"\'', 'a&b<c>"\''],
			'an entity'                       => ['a&amp;b', 'a&amp;b'],
			'letters beyond ASCII'            => ["stra\u{DF}e\u{20AC}", "stra\u{DF}e\u{20AC}"],
			'a space inside, a tab after it'  => ["x y\t", 'x y'],
			'a zero'                          => ['0', '0'],
			'nothing'                         => ['', ''],
		];
	}

	#[DataProvider('typed')]
	public function testALoginIsStoredAsItWasTyped(string $typed, string $stored): void
	{
		$this->assertSaved(['blacklist_login_username' => $typed, 'blacklist_login_password' => $typed, 'blacklist_login_password_confirm' => $typed]);
		$this->assertSame(['username' => $stored, 'password' => $stored], self::login());
		// The form then shows the stored user name, and the next save posts it again.
		$this->assertSaved(['blacklist_login_username' => $stored, 'blacklist_login_password' => $stored === '' ? '' : DMYPWD, 'blacklist_login_password_confirm' => $stored === '' ? '' : DMYPWD]);
		$this->assertSame(['username' => $stored, 'password' => $stored], self::login());
	}

	/** @return array<string, array{string}> */
	public static function refusedUsernames(): array
	{
		return ['a tab inside' => ["us\ter"], 'an invisible character inside' => ["us\u{200B}er"], 'not UTF-8' => ["us\xffer"]];
	}

	#[DataProvider('refusedUsernames')]
	public function testAUserNameWithAControlCharacterInsideIsAnInputErrorAndNotLogged(string $typed): void
	{
		$result = $this->save(['blacklist_login_username' => $typed]);

		$this->assertSame(['[ Login ] The user name contains a control character, such as a tab, or another character that cannot be shown.'], $result['errors']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'nothing is written');
		$this->assertSame([], $result['sent'], 'the page shows the form again');
		$this->assertFileDoesNotExist("{$this->dir}/error.log");
	}

	public function testARefusedSaveShowsWhatWasTypedAndTheStoredPassword(): void
	{
		$result = $this->save(['blacklist_freq' => 'Weekly', 'blacklist_login' => ['cars', 'games'], 'blacklist_login_username' => 'new', 'blacklist_login_password' => 'x', 'blacklist_login_password_confirm' => 'y']);

		$this->assertSame(['[ Login ] The password does not match the confirm password!', self::AGAIN], $result['errors']);
		$this->assertSame(['Weekly', ['cars', 'games'], 'new', 'old'], array_map(static fn(string $field): mixed => $result['shown'][$field],
			['blacklist_freq', 'blacklist_login', 'blacklist_login_username', 'blacklist_login_password']));
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'nothing is written');
	}

	public function testARefusedFirstLoginShowsTheTypedUserName(): void
	{
		$GLOBALS['config'] = [];	// the provider has no row yet
		$result = $this->save(['blacklist_login_username' => 'new', 'blacklist_login_password' => 'x', 'blacklist_login_password_confirm' => 'y']);

		$this->assertSame(['[ Login ] The password does not match the confirm password!', self::AGAIN], $result['errors']);
		$this->assertSame(['new', ''], [$result['shown']['blacklist_login_username'] ?? NULL, $result['shown']['blacklist_login_password'] ?? NULL]);
	}

	public function testARefusedSaveShowsThatEveryCategoryWasCleared(): void
	{
		$result = $this->save(['blacklist_login' => NULL, 'blacklist_login_username' => "us\ter"]);

		$this->assertCount(1, $result['errors'], 'an untouched password needs no reminder');
		$this->assertSame([], $result['shown']['blacklist_login']);
	}

	public function testAnEmptyPasswordThatStaysEmptyNeedsNoReminder(): void
	{
		$this->store('user', '');
		$this->assertCount(1, $this->save(['blacklist_login_username' => "us\ter", 'blacklist_login_password' => '', 'blacklist_login_password_confirm' => ''])['errors']);
	}

	/** Otherwise a refused save would tell anyone who can open the page whether a guess is right. */
	public function testTheReminderDoesNotTellWhetherAPasswordIsTheStoredOne(): void
	{
		foreach (['old', 'other'] as $typed) {
			$this->assertSame(self::AGAIN, $this->save(['blacklist_login_username' => "us\ter", 'blacklist_login_password' => $typed, 'blacklist_login_password_confirm' => $typed])['errors'][1] ?? NULL);
		}
	}

	/** @return array<string, array{list<string>, list<string>}> the lines before the categories, and after them */
	public static function headers(): array
	{
		$header = ['TITLE: Login', 'DESCR: d', 'XML: login', 'FEED: https://192.0.2.1/', 'SIZE: 1', 'WEBSITE: w', 'LICENSE: l'];
		return ['no REG line' => [$header, []], 'REG is the last header line' => [[...$header, 'REG: r'], []], 'REG is the first line' => [['REG: r', ...$header], []],
			'REG after the categories' => [$header, ['REG: r']]];
	}

	/** Issue #6347: with a REG line among the header lines, no category of the provider was valid. */
	#[DataProvider('headers')]
	public function testTheCategoriesOfAProviderFileAreValidWhereverItsRegLineIs(array $before, array $after): void
	{
		$file = "{$this->dir}/login_global_usage";
		file_put_contents($file, implode("\n", [...$before, "NAME:\tcars", "NAME EN:\tCars", "NAME:\tgames", "NAME EN:\tGames", ...$after]) . "\n");

		$this->assertSame([], $this->save(['blacklist_login' => ['cars', 'games']], $file)['errors']);
		$this->assertSame('cars,games', config_get_path(self::SECTION . '/item/0/selected'));
		$this->assertSame(['[ boats ] is not a valid Selection!'], $this->save(['blacklist_login' => ['cars', 'boats']], $file)['errors']);
	}

	public function testAWriteThatFailsShowsWhatWasTypedToo(): void
	{
		$GLOBALS['pfb_test_write_config_result'] = -1;
		$result = $this->save(['blacklist_freq' => 'Weekly', 'blacklist_login_password' => 'new', 'blacklist_login_password_confirm' => 'new']);

		$this->assertCount(2, $result['errors']);
		$this->assertStringContainsString('could not be written', $result['errors'][0]);
		$this->assertSame(self::AGAIN, $result['errors'][1]);
		$this->assertSame(['Weekly', 'old'], [$result['shown']['blacklist_freq'], $result['shown']['blacklist_login_password']]);
		$this->assertSame([], $result['sent']);
	}
}
