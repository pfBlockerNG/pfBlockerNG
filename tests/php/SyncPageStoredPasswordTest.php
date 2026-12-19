<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A Sync target's password is the login of another firewall, often an administrator's. The
 * page never sends a stored password back to the browser. A Save that leaves a password
 * blank keeps the password stored for the same target: the same protocol, host, port and
 * username, wherever that target sits in the list. A blank password for any other target
 * stores no password, so editing a target's address cannot send the stored secret elsewhere.
 * A newly typed password is stored as typed, apart from whitespace at its two ends, which is stripped.
 *
 * Every target field is posted as <field>-<row>, and the row number becomes a config path
 * segment. A field name that is not exactly one known field and a decimal row number is
 * ignored, so it can neither add a row nor write outside the posted row.
 *
 * The page cannot be require()d off-appliance, so its Save region and its password-field
 * statement are extracted from the shipped source and evaluated (PageStatementLoader.php),
 * as in SyncPageSaveGateTest. The live leg is tests/smoke/ui/test_sync_stored_password.py.
 */
final class SyncPageStoredPasswordTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_sync.php';
	private const SECTION = 'installedpackages/pfblockerngsync/config/0';
	private const EXIT_LINE = "header('Location: /pfblockerng/pfblockerng_sync.php');\n\t\t\texit;";

	private const PEER_A = [
		'varsyncprotocol'     => 'https',
		'varsyncipaddress'    => 'peer-a.example',
		'varsyncport'         => '443',
		'varsyncusername'     => 'syncer',
		'varsyncpassword'     => 'secret-a',
		'varsyncdestinenable' => 'on',
	];

	private const PEER_B = [
		'varsyncprotocol'     => 'http',
		'varsyncipaddress'    => 'peer-b.example',
		'varsyncport'         => '8080',
		'varsyncusername'     => 'other',
		'varsyncpassword'     => 'secret-b',
		'varsyncdestinenable' => 'on',
	];

	private mixed $savedConfig;
	private string $dbdir = '';

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/PageStatementLoader.php';
	}

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
		config_set_path(self::SECTION, [
			'varsynconchanges' => 'manual',
			'varsynctimeout'   => '150',
			'syncscope'        => 'policy',
			'row'              => [self::PEER_A, self::PEER_B],
		]);
		$this->dbdir = sys_get_temp_dir() . '/pfb_sync_pw_' . bin2hex(random_bytes(4));
		mkdir($this->dbdir);
		$GLOBALS['pfb_test_allowed_pages'] = ['system_hasync.php' => TRUE];
		unset($GLOBALS['pfb_test_write_config_calls']);
	}

	protected function tearDown(): void
	{
		$_POST = [];
		unset($GLOBALS['pfb_test_allowed_pages'], $GLOBALS['pfb_test_write_config_calls']);
		$GLOBALS['config'] = $this->savedConfig;
		foreach (glob($this->dbdir . '/*') ?: [] as $file) {
			unlink($file);
		}
		@rmdir($this->dbdir);
	}

	/**
	 * The POST fields of one target row, as the browser sends them.
	 *
	 * @param array<string, string> $row
	 * @return array<string, string>
	 */
	private static function rowPost(int $index, array $row): array
	{
		$post = [];
		foreach ($row as $field => $value) {
			$post["{$field}-{$index}"] = $value;
		}
		return $post;
	}

	/**
	 * @param array<string, string> ...$rows
	 * @return array<string, string>
	 */
	private static function savePost(array ...$rows): array
	{
		$post = ['save' => 'Save', 'varsynconchanges' => 'manual', 'varsynctimeout' => '150', 'syncscope' => 'policy'];
		foreach ($rows as $index => $row) {
			$post += self::rowPost($index, $row);
		}
		return $post;
	}

	/**
	 * @param array<string, string> $post
	 * @return array<string, mixed> the page's variables afterwards
	 */
	private function runSave(array $post): array
	{
		$region = pfb_test_page_region(self::PAGE, '// Select field options', '$pgtitle = array(');
		$this->assertSame(1, substr_count($region, self::EXIT_LINE), 'the Save region ends a save with one redirect and exit');
		$region = str_replace(self::EXIT_LINE, '$pfb_test_redirected = TRUE;', $region);
		$this->assertStringNotContainsString('exit', $region, 'no other exit may remain in the evaluated region');

		$_POST = $post;
		return pfb_test_page_eval($region, [
			'pfb' => ['sconfig' => PfbConfig::readSection(self::SECTION), 'dbdir' => $this->dbdir],
			'pfb_test_redirected' => FALSE,
		]);
	}

	/** @param array<string, mixed> $scope */
	private function assertSaved(array $scope): void
	{
		$this->assertSame([], $scope['input_errors'], 'the Save is accepted');
		$this->assertTrue($scope['pfb_test_redirected'], 'the Save completes');
	}

	/** @return array<int|string, mixed> the stored target rows */
	private function storedRows(): array
	{
		return config_get_path(self::SECTION . '/row', []);
	}

	/**
	 * Given  a stored target with a password
	 * When   the page renders that target for a user allowed to save it
	 * Then   the password field is empty
	 */
	public function testThePageNeverRendersAStoredPassword(): void
	{
		$statement = pfb_test_page_statement(self::PAGE, "/\\\$group->add\\(new Form_Input\\(\\s*'varsyncpassword-'/");
		$group = new class {
			public ?Form_Input $added = NULL;

			public function add(Form_Input $input): Form_Input
			{
				$this->added = $input;
				return $input;
			}
		};
		$scope = $this->runSave([]);
		pfb_test_page_eval($statement, ['group' => $group, 'row' => self::PEER_A, 'r_id' => 0, 'numrows' => 0, 'rowcounter' => 0] + $scope);

		$this->assertNotNull($group->added, 'the password statement adds its input to the row group');
		$this->assertSame('', $group->added->value);
		$this->assertStringNotContainsString('secret-a', (string) $group->added, 'the rendered input must not carry the stored password');
		$this->assertSame('Blank keeps any stored password', $group->added->attributes['placeholder'] ?? NULL, 'the placeholder says a blank field keeps a stored password');
		$this->assertSame('new-password', $group->added->attributes['autocomplete'] ?? NULL, 'the browser must not fill in the administrator\'s own saved login');
	}

	/**
	 * Given  two stored targets with passwords
	 * When   the page is saved with both passwords blank and nothing else changed
	 * Then   each target keeps its stored password
	 */
	public function testABlankPasswordKeepsTheStoredOneForTheSameTarget(): void
	{
		$scope = $this->runSave(self::savePost(['varsyncpassword' => ''] + self::PEER_A, ['varsyncpassword' => ''] + self::PEER_B));

		$this->assertSaved($scope);
		$rows = $this->storedRows();
		$this->assertSame('secret-a', $rows[0]['varsyncpassword']);
		$this->assertSame('secret-b', $rows[1]['varsyncpassword']);
	}

	/**
	 * Given  two stored targets with passwords
	 * When   the page is saved with the two targets in the other order and both passwords blank
	 * Then   each target keeps its own password at its new position
	 */
	public function testABlankPasswordFollowsItsTargetToANewPosition(): void
	{
		$scope = $this->runSave(self::savePost(['varsyncpassword' => ''] + self::PEER_B, ['varsyncpassword' => ''] + self::PEER_A));

		$this->assertSaved($scope);
		$rows = $this->storedRows();
		$this->assertSame(['peer-b.example', 'secret-b'], [$rows[0]['varsyncipaddress'], $rows[0]['varsyncpassword']]);
		$this->assertSame(['peer-a.example', 'secret-a'], [$rows[1]['varsyncipaddress'], $rows[1]['varsyncpassword']]);
	}

	/** @return array<string, array{string, string}> */
	public static function targetEdits(): array
	{
		return [
			'host'     => ['varsyncipaddress', 'elsewhere.example'],
			'port'     => ['varsyncport', '8443'],
			'username' => ['varsyncusername', 'admin'],
			'protocol' => ['varsyncprotocol', 'http'],
		];
	}

	/**
	 * Given  a stored target with a password
	 * When   the page is saved with that target's protocol, host, port or username changed and the password blank
	 * Then   the edited target stores no password, so the stored secret is never sent to another target
	 */
	#[DataProvider('targetEdits')]
	public function testABlankPasswordForAnEditedTargetStoresNoPassword(string $field, string $value): void
	{
		$this->assertSame('secret-a', $this->storedRows()[0]['varsyncpassword'], 'before: the target has a stored password');

		$scope = $this->runSave(self::savePost([$field => $value, 'varsyncpassword' => ''] + self::PEER_A, self::PEER_B));

		$this->assertSaved($scope);
		$rows = $this->storedRows();
		$this->assertSame($value, $rows[0][$field]);
		$this->assertSame('', $rows[0]['varsyncpassword']);
	}

	/**
	 * Given  a stored target with a password
	 * When   the page is saved with a new password that holds characters HTML escapes
	 * Then   the new password is stored exactly as typed
	 */
	public function testANewPasswordIsStoredAsTyped(): void
	{
		$typed = 'n3w&"\'<p>';

		$scope = $this->runSave(self::savePost(['varsyncpassword' => $typed] + self::PEER_A, self::PEER_B));

		$this->assertSaved($scope);
		$this->assertSame($typed, $this->storedRows()[0]['varsyncpassword']);
	}

	/**
	 * Given  two stored targets
	 * When   a Save also posts target fields whose names are not one known field and a decimal row number
	 * Then   those fields are ignored: no other row is stored and the posted rows keep their own values
	 */
	public function testAMalformedTargetFieldNameIsIgnored(): void
	{
		$post = self::savePost(self::PEER_A, self::PEER_B) + [
			'varsyncdestinenable-1/varsyncpassword' => 'on',
			'varsyncusername-0-x'                   => 'intruder',
			'varsyncport-01'                        => '1',
			'unknownfield-7'                        => 'x',
		];

		$scope = $this->runSave($post);

		$this->assertSaved($scope);
		$rows = $this->storedRows();
		$this->assertSame([0, 1], array_keys($rows), 'only the two posted rows are stored: ' . var_export(array_keys($rows), TRUE));
		$this->assertSame(self::PEER_A, $rows[0]);
		$this->assertSame(self::PEER_B, $rows[1]);
	}

	/** @return array<string, array{string, string}> */
	public static function boundaryWhitespacePasswords(): array
	{
		return [
			'spaces around Cyrillic'       => [" \u{43F}\u{430}\u{440}\u{43E}\u{43B}\u{44C} ", "\u{43F}\u{430}\u{440}\u{43E}\u{43B}\u{44C}"],
			'no-break spaces around'       => ["\u{A0}x\u{A0}", 'x'],
			'mixed whitespace around'      => ["\t\u{2003} pw\u{3000}\r\n", 'pw'],
			'inner space kept'             => [' n3w pass ', 'n3w pass'],
		];
	}

	/**
	 * Given  a stored target with a password
	 * When   the page is saved with a new password that starts or ends with whitespace of any kind
	 *        (a space, a no-break space, an em space, a tab, a line break)
	 * Then   the whitespace at both ends is removed before any other check, the rest is stored as typed,
	 *        and the Save is accepted: pfSense's config.xml parser would drop or reject it otherwise
	 */
	#[DataProvider('boundaryWhitespacePasswords')]
	public function testWhitespaceAtTheEndsOfATypedPasswordIsStripped(string $typed, string $stored): void
	{
		$scope = $this->runSave(self::savePost(['varsyncpassword' => $typed] + self::PEER_A, self::PEER_B));

		$this->assertSaved($scope);
		$this->assertSame($stored, $this->storedRows()[0]['varsyncpassword']);
	}

	/**
	 * Given  a stored target with a password
	 * When   the page is saved with a password of whitespace only for it, and for a new target
	 * Then   each password counts as blank: the stored target keeps its stored password, the new
	 *        target stores none, and no whitespace is stored
	 */
	public function testAWhitespaceOnlyPasswordCountsAsBlank(): void
	{
		$spaces = " \u{A0}\t\u{2003} ";
		$new = ['varsyncipaddress' => 'peer-c.example', 'varsyncpassword' => $spaces] + self::PEER_A;

		$scope = $this->runSave(self::savePost(['varsyncpassword' => $spaces] + self::PEER_A, self::PEER_B, $new));

		$this->assertSaved($scope);
		$this->assertSame(['secret-a', 'secret-b', ''], array_column($this->storedRows(), 'varsyncpassword'));
	}

	/** @return array<string, array{string}> */
	public static function unstorablePasswords(): array
	{
		return [
			'control character' => ["pa\x01ss"],
			'tab'               => ["pa\tss"],
			'invalid UTF-8'     => ["pa\xffss"],
			'DEL'               => ["pa\x7Fss"],
			'inner line break'  => ["p\nw"],
			'U+FFFE'            => ["pa\u{FFFE}ss"],
			'U+FFFF'            => ["pa\u{FFFF}ss"],
			'U+200D (format)'   => ["pa\u{200D}ss"],
			'U+FEFF (format)'   => ["pa\u{FEFF}ss"],
			'U+E000 (PUA)'      => ["pa\u{E000}ss"],
			'inner NBSP'        => ["p\u{A0}w"],
			'inner EM SPACE'    => ["p\u{2003}w"],
			'NBSP inside spaces' => [" p\u{A0}w "],
			'mid-string é'      => ["p\u{E9}w"],
			'euro sign'         => ["pw\u{20AC}"],
		];
	}

	/**
	 * Given  a stored target with a password
	 * When   the page is saved with a new password config.xml cannot hold as typed (a control
	 *        or format character, a noncharacter such as U+FFFF, a character pfSense 2.8 writes as a
	 *        named HTML entity such as a no-break space or é inside the password, or bytes that
	 *        are not UTF-8)
	 * Then   the Save is refused with an input error, nothing is written, and the refused page does
	 *        not show that password back in its field
	 */
	#[DataProvider('unstorablePasswords')]
	public function testAPasswordConfigCannotHoldIsRefused(string $typed): void
	{
		$scope = $this->runSave(self::savePost(['varsyncpassword' => $typed] + self::PEER_A, self::PEER_B));

		$this->assertContains('The password contains a character some pfSense versions cannot store in config.xml (such as a control character, é or a no-break space), or is not valid UTF-8.', $scope['input_errors']);
		$this->assertFalse($scope['pfb_test_redirected'], 'a refused Save must not complete');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? [], 'a refused Save must not write config.xml');

		$statement = pfb_test_page_statement(self::PAGE, "/\\\$group->add\\(new Form_Input\\(\\s*'varsyncpassword-'/");
		$group = new class {
			public ?Form_Input $added = NULL;

			public function add(Form_Input $input): Form_Input
			{
				$this->added = $input;
				return $input;
			}
		};
		pfb_test_page_eval($statement, ['group' => $group, 'row' => $scope['pfb']['sconfig']['row'][0], 'r_id' => 0, 'numrows' => 0, 'rowcounter' => 0] + $scope);
		$this->assertNotNull($group->added, 'the password statement adds its input to the row group');
		$this->assertSame('', $group->added->value, 'the refused password must not be shown back in its field');
	}

	/**
	 * Given  a stored target with a password, and a row with no stored password
	 * When   the page renders both rows
	 * Then   both password fields carry the same placeholder: pfSense's Add button copies the last
	 *        row's field into the new row, so no placeholder may promise a password for one row only
	 */
	public function testEveryRowGetsTheSamePlaceholder(): void
	{
		$statement = pfb_test_page_statement(self::PAGE, "/\\\$group->add\\(new Form_Input\\(\\s*'varsyncpassword-'/");
		$scope = $this->runSave([]);
		$placeholders = [];
		foreach ([0 => self::PEER_A, 2 => ['varsyncpassword' => '', 'varsyncipaddress' => 'new.example'] + self::PEER_A] as $r_id => $row) {
			$group = new class {
				public ?Form_Input $added = NULL;

				public function add(Form_Input $input): Form_Input
				{
					$this->added = $input;
					return $input;
				}
			};
			pfb_test_page_eval($statement, ['group' => $group, 'row' => $row, 'r_id' => $r_id, 'numrows' => 0, 'rowcounter' => 0] + $scope);
			$placeholders[$r_id] = $group->added?->attributes['placeholder'] ?? NULL;
		}

		$this->assertSame([0 => 'Blank keeps any stored password', 2 => 'Blank keeps any stored password'], $placeholders);
	}

	/**
	 * Given  a stored target with a password
	 * When   the page is saved with a new password of characters outside ASCII that config.xml stores
	 *        as they are (Cyrillic, CJK, an emoji)
	 * Then   the password is stored exactly as typed
	 */
	public function testAStorablePasswordOutsideAsciiIsStoredAsTyped(): void
	{
		$typed = "\u{43F}\u{430}\u{440}\u{43E}\u{43B}\u{44C}-\u{5BC6}\u{7801}-\u{1F511}";

		$scope = $this->runSave(self::savePost(['varsyncpassword' => $typed] + self::PEER_A, self::PEER_B));

		$this->assertSaved($scope);
		$this->assertSame($typed, $this->storedRows()[0]['varsyncpassword']);
	}
}
