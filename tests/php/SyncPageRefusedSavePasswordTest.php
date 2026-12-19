<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * A Save refused for an input error in another field must not lose a password the
 * administrator just typed. The refused page shows the typed password back in its own row's
 * field, so fixing the other field and saving again stores it. A stored password is still never
 * rendered, and every row carries the same neutral placeholder.
 *
 * Harness as in SyncPageStoredPasswordTest: the page's Save region and its password-field
 * statement are evaluated (PageStatementLoader.php). A refused Save writes nothing, so the next
 * request starts from config.xml as it was; each test restores the config to model that.
 */
final class SyncPageRefusedSavePasswordTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_sync.php';
	private const SECTION = 'installedpackages/pfblockerngsync/config/0';
	private const EXIT_LINE = "header('Location: /pfblockerng/pfblockerng_sync.php');\n\t\t\texit;";
	private const USERNAME_ERROR = 'The username contains invalid characters.';
	private const PLACEHOLDER = 'Blank keeps any stored password';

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

	// A target that is not stored yet.
	private const PEER_C = [
		'varsyncprotocol'     => 'https',
		'varsyncipaddress'    => 'peer-c.example',
		'varsyncport'         => '443',
		'varsyncusername'     => 'syncer',
		'varsyncpassword'     => '',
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
		$this->dbdir = sys_get_temp_dir() . '/pfb_sync_refused_' . bin2hex(random_bytes(4));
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
	 * @param list<array<string, string>> $rows
	 * @return array<string, string>
	 */
	private static function savePost(array $rows): array
	{
		$post = ['save' => 'Save', 'varsynconchanges' => 'manual', 'varsynctimeout' => '150', 'syncscope' => 'policy'];
		foreach ($rows as $index => $row) {
			foreach ($row as $field => $value) {
				$post["{$field}-{$index}"] = $value;
			}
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

	/**
	 * Run a Save that must be refused, and put the config back as config.xml still holds it.
	 *
	 * @param array<string, string> $post
	 * @return array<string, mixed> the page's variables afterwards
	 */
	private function runRefusedSave(array $post): array
	{
		$disk = $GLOBALS['config'];
		$scope = $this->runSave($post);
		$GLOBALS['config'] = $disk;

		$this->assertContains(self::USERNAME_ERROR, $scope['input_errors'], 'the Save is refused for the username');
		$this->assertFalse($scope['pfb_test_redirected'], 'a refused Save must not complete');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? [], 'a refused Save must not write config.xml');
		return $scope;
	}

	/**
	 * Render every target row's password field as the page does after the Save region.
	 *
	 * @param array<string, mixed> $scope
	 * @return array<int|string, Form_Input> the password input of each rendered row
	 */
	private function renderedPasswordFields(array $scope): array
	{
		$statement = pfb_test_page_statement(self::PAGE, "/\\\$group->add\\(new Form_Input\\(\\s*'varsyncpassword-'/");
		$fields = [];
		foreach ($scope['pfb']['sconfig']['row'] as $r_id => $row) {
			$group = new class {
				public ?Form_Input $added = NULL;

				public function add(Form_Input $input): Form_Input
				{
					$this->added = $input;
					return $input;
				}
			};
			pfb_test_page_eval($statement, ['group' => $group, 'row' => $row, 'r_id' => $r_id, 'numrows' => 0, 'rowcounter' => 0] + $scope);
			$this->assertNotNull($group->added, "row {$r_id}: the password statement adds its input to the row group");
			$fields[$r_id] = $group->added;
		}
		return $fields;
	}

	/**
	 * Given  a stored target with a password
	 * When   the administrator types a new password for it and a password for a new target, and the
	 *        Save is refused because the new target's username has a typo
	 * Then   the refused page shows each typed password back in its own row, and saving again with the
	 *        username fixed stores both typed passwords
	 */
	public function testARefusedSaveKeepsTheTypedPasswordsForTheNextSave(): void
	{
		$typo = ['varsyncusername' => 'sync er', 'varsyncpassword' => 'secret-c'] + self::PEER_C;
		$refused = $this->runRefusedSave(self::savePost([['varsyncpassword' => 'rotated-a'] + self::PEER_A, $typo]));

		$fields = $this->renderedPasswordFields($refused);
		$this->assertSame([0, 1], array_keys($fields));
		$this->assertSame('rotated-a', $fields[0]->value, 'the refused page shows the typed password for the stored target');
		$this->assertSame('secret-c', $fields[1]->value, 'the refused page shows the typed password for the new target');
		$this->assertSame(self::PLACEHOLDER, $fields[1]->attributes['placeholder'] ?? NULL, 'the new target gets the one neutral placeholder');

		// The browser posts the refused page back with the username fixed and each password field as rendered.
		$scope = $this->runSave(self::savePost([
			['varsyncpassword' => (string) $fields[0]->value] + self::PEER_A,
			['varsyncpassword' => (string) $fields[1]->value] + self::PEER_C,
		]));

		$this->assertSame([], $scope['input_errors'], 'the second Save is accepted');
		$this->assertTrue($scope['pfb_test_redirected'], 'the second Save completes');
		$this->assertSame(['rotated-a', 'secret-c'], array_column(config_get_path(self::SECTION . '/row', []), 'varsyncpassword'));
	}

	/**
	 * Given  two stored targets with passwords
	 * When   a Save with both passwords blank is refused because the second target's username has a typo
	 * Then   no rendered field carries a stored password, and both rows carry the same neutral placeholder
	 */
	public function testARefusedSaveNeverRendersAStoredPassword(): void
	{
		$refused = $this->runRefusedSave(self::savePost([
			['varsyncpassword' => ''] + self::PEER_A,
			['varsyncusername' => 'oth er', 'varsyncpassword' => ''] + self::PEER_B,
		]));

		$fields = $this->renderedPasswordFields($refused);
		foreach ($fields as $r_id => $field) {
			$this->assertSame('', $field->value, "row {$r_id}: a blank password renders empty");
			$this->assertStringNotContainsString('secret-', (string) $field, "row {$r_id}: no stored password in the rendered input");
		}
		$this->assertSame(self::PLACEHOLDER, $fields[0]->attributes['placeholder'] ?? NULL);
		$this->assertSame(self::PLACEHOLDER, $fields[1]->attributes['placeholder'] ?? NULL);
	}

	/**
	 * Render every target row's stored-row field as the page does after the Save region.
	 *
	 * @param array<string, mixed> $scope
	 * @return array<int|string, mixed> the value of each rendered row's stored-row field
	 */
	private function renderedStoredRowFields(array $scope): array
	{
		$statement = pfb_test_page_statement(self::PAGE, "/\\\$group->add\\(new class\\(\\s*'varsyncstoredrow-'/");
		$values = [];
		foreach ($scope['pfb']['sconfig']['row'] as $r_id => $row) {
			$group = new class {
				public ?Form_Input $added = NULL;

				public function add(Form_Input $input): Form_Input
				{
					$this->added = $input;
					return $input;
				}
			};
			pfb_test_page_eval($statement, ['group' => $group, 'row' => $row, 'r_id' => $r_id] + $scope);
			$this->assertNotNull($group->added, "row {$r_id}: the stored-row statement adds its input to the row group");
			$this->assertSame('hidden', $group->added->type, "row {$r_id}: the stored-row field is hidden");
			$values[$r_id] = $group->added->value;
		}
		return $values;
	}

	/**
	 * Given  two stored targets
	 * When   the page renders them, and when a Save posting them in the other order is refused
	 * Then   each row carries the position of the stored row it came from, and the refused page keeps
	 *        the posted positions, because pfSense renumbers rows when one is deleted
	 */
	public function testEachRowCarriesTheStoredRowItCameFrom(): void
	{
		$this->assertSame([0 => '0', 1 => '1'], $this->renderedStoredRowFields($this->runSave([])));

		$refused = $this->runRefusedSave(self::savePost([
			['varsyncstoredrow' => '1', 'varsyncpassword' => ''] + self::PEER_B,
			['varsyncstoredrow' => '0', 'varsyncusername' => 'sync er', 'varsyncpassword' => ''] + self::PEER_A,
		]));

		$this->assertSame([0 => '1', 1 => '0'], $this->renderedStoredRowFields($refused));
	}
}
