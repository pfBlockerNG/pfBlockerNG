<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Nothing stops two Sync rows from naming the same protocol, host, port and username, each
 * with its own password. A Save that leaves both passwords blank keeps each stored password
 * on its own row: a stored password is handed to one blank row only, the row at the same
 * position first. A further blank row for that target gets no password.
 *
 * A target field name with a trailing newline is not a target field, so it cannot write a
 * row's password around the blank-keeps rule.
 *
 * Harness as in SyncPageStoredPasswordTest; the page's Save region is evaluated
 * (PageStatementLoader.php).
 */
final class SyncPageStoredPasswordClaimTest extends TestCase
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

	// The same target as PEER_A, stored a second time with its own password and disabled.
	private const PEER_A_SECOND = ['varsyncpassword' => 'secret-new', 'varsyncdestinenable' => ''] + self::PEER_A;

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
			'row'              => [self::PEER_A, self::PEER_A_SECOND],
		]);
		$this->dbdir = sys_get_temp_dir() . '/pfb_sync_claim_' . bin2hex(random_bytes(4));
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
		if ($row['varsyncdestinenable'] === '') {
			unset($post["varsyncdestinenable-{$index}"]);	// an unticked box is not posted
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
	 * Given  two stored rows for the same target, each with its own password
	 * When   the page is saved with both rows unchanged and both passwords blank
	 * Then   each row keeps its own password
	 */
	public function testEachRowForTheSameTargetKeepsItsOwnPassword(): void
	{
		$scope = $this->runSave(self::savePost(['varsyncpassword' => ''] + self::PEER_A, ['varsyncpassword' => ''] + self::PEER_A_SECOND));

		$this->assertSaved($scope);
		$rows = $this->storedRows();
		$this->assertSame('secret-a', $rows[0]['varsyncpassword']);
		$this->assertSame('secret-new', $rows[1]['varsyncpassword']);
		$this->assertSame(['on', ''], array_column($rows, 'varsyncdestinenable'));
	}

	/**
	 * Given  two stored rows for the same target, each with its own password
	 * When   the page is saved with a third row for that target and every password blank
	 * Then   the first two rows keep their own passwords and the third stores none
	 */
	public function testAStoredPasswordGoesToOneBlankRowOnly(): void
	{
		$blank = ['varsyncpassword' => ''];
		$scope = $this->runSave(self::savePost($blank + self::PEER_A, $blank + self::PEER_A_SECOND, $blank + self::PEER_A));

		$this->assertSaved($scope);
		$rows = $this->storedRows();
		$this->assertSame(['secret-a', 'secret-new', ''], array_column($rows, 'varsyncpassword'));
	}

	/**
	 * Given  a stored target with a password
	 * When   a Save posts the password blank and also a password field whose name ends in a newline
	 * Then   the newline field is ignored and the stored password is kept
	 */
	public function testATargetFieldNameWithATrailingNewlineIsIgnored(): void
	{
		$post = self::savePost(['varsyncpassword' => ''] + self::PEER_A, ['varsyncpassword' => ''] + self::PEER_A_SECOND);
		$post["varsyncpassword-0\n"] = 'newline-secret';

		$scope = $this->runSave($post);

		$this->assertSaved($scope);
		$this->assertSame('secret-a', $this->storedRows()[0]['varsyncpassword']);
	}

	/**
	 * Given  two stored rows for the same target, each with its own password
	 * When   the page is saved with a new password typed in the first row and the second left blank
	 * Then   the second row keeps its own password, not the first row's old one
	 */
	public function testABlankRowKeepsItsOwnPasswordWhenAnotherRowForTheTargetIsRetyped(): void
	{
		$scope = $this->runSave(self::savePost(['varsyncpassword' => 'typed-a'] + self::PEER_A, ['varsyncpassword' => ''] + self::PEER_A_SECOND));

		$this->assertSaved($scope);
		$this->assertSame(['typed-a', 'secret-new'], array_column($this->storedRows(), 'varsyncpassword'));
	}

	/**
	 * Given  two stored rows for the same target, the first with no password
	 * When   the page is saved with only the first row, its password blank
	 * Then   the row keeps its own empty password and does not take the removed row's
	 */
	public function testARowStoredWithoutAPasswordKeepsNone(): void
	{
		config_set_path(self::SECTION . '/row/0/varsyncpassword', '');

		$scope = $this->runSave(self::savePost(['varsyncpassword' => ''] + self::PEER_A));

		$this->assertSaved($scope);
		$rows = $this->storedRows();
		$this->assertSame([0], array_keys($rows), 'the removed row is gone');
		$this->assertSame('', $rows[0]['varsyncpassword']);
	}

	/**
	 * Given  two stored rows for the same target, each with its own password
	 * When   the page is saved with a new password typed in the first row, the second row blank,
	 *        and a third blank row for that target added
	 * Then   the first row stores the typed password, the second keeps its own, and the third
	 *        stores none: the first row's retired password goes to no row
	 */
	public function testARetypedRowsOldPasswordGoesToNoOtherRow(): void
	{
		$blank = ['varsyncpassword' => ''];
		$scope = $this->runSave(self::savePost(['varsyncpassword' => 'typed-a'] + self::PEER_A, $blank + self::PEER_A_SECOND, $blank + self::PEER_A));

		$this->assertSaved($scope);
		$this->assertSame(['typed-a', 'secret-new', ''], array_column($this->storedRows(), 'varsyncpassword'));
	}

	/**
	 * Given  two stored rows for the same target, each with its own password
	 * When   the administrator deletes the first row, so pfSense renumbers the second to row 0, and saves
	 *        with its password blank
	 * Then   the surviving row keeps its own password, not the deleted row's
	 */
	public function testDeletingTheFirstOfTwoRowsForATargetKeepsTheSurvivorsPassword(): void
	{
		$scope = $this->runSave(self::savePost(['varsyncstoredrow' => '1', 'varsyncpassword' => ''] + self::PEER_A_SECOND));

		$this->assertSaved($scope);
		$rows = $this->storedRows();
		$this->assertSame([0], array_keys($rows), 'only the surviving row is stored');
		$this->assertSame('secret-new', $rows[0]['varsyncpassword']);
		$this->assertArrayNotHasKey('varsyncstoredrow', $rows[0], 'the stored-row field is not a target setting');
	}

	/**
	 * Given  two stored rows for the same target, each with its own password
	 * When   a Save posts both rows blank, each naming the first stored row as the one it came from
	 * Then   the first stored password still goes to one row only, and the other row keeps the second
	 */
	public function testTwoRowsNamingOneStoredRowDoNotBothTakeItsPassword(): void
	{
		$blank = ['varsyncstoredrow' => '0', 'varsyncpassword' => ''];
		$scope = $this->runSave(self::savePost($blank + self::PEER_A, $blank + self::PEER_A_SECOND));

		$this->assertSaved($scope);
		$this->assertSame(['secret-a', 'secret-new'], array_column($this->storedRows(), 'varsyncpassword'));
	}
}
