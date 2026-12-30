<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The Sync page saves the replication targets and the sync scope, with the stored target passwords.
 * Saving the page therefore needs core's System: High Availability Sync privilege, as pfSense
 * requires for its own XMLRPC sync targets.
 * A user holding only the pfBlockerNG page privilege may open the page, but may not save
 * it and is not shown the stored target passwords.
 *
 * The page cannot be require()d off-appliance, so its own Save region (from the select
 * options through the end of the POST handler) and its password-field statement are
 * extracted from the shipped source and evaluated (PageStatementLoader.php). The privilege
 * check is the real isAllowedPage() call, steered by its double. The redirect's exit is
 * the only line rewritten, so a successful save ends the evaluation instead of the run.
 * The live scoped-operator leg is tests/smoke/ui/test_sync.py.
 *
 * Also here: an added target is stored enabled when its box was ticked (#6344), and the page saves without a target
 * unless the mode is manual (#6345).
 */
final class SyncPageSaveGateTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_sync.php';
	private const SECTION = 'installedpackages/pfblockerngsync/config/0';
	private const EXIT_LINE = "header('Location: /pfblockerng/pfblockerng_sync.php');\n\t\t\texit;";

	/** The target an administrator saved, with its stored password. */
	private const STORED_ROW = [
		'varsyncprotocol'     => 'https',
		'varsyncipaddress'    => 'peer.example',
		'varsyncport'         => '443',
		'varsyncusername'     => 'syncer',
		'varsyncpassword'     => 'stored-secret',
		'varsyncdestinenable' => 'on',
	];

	/** A Save that repoints target 0 at another host and widens the scope to every setting. */
	private const REPOINT_POST = [
		'save'                  => 'Save',
		'varsynconchanges'      => 'manual',
		'varsynctimeout'        => '150',
		'syncscope'             => 'all',
		'varsyncprotocol-0'     => 'https',
		'varsyncipaddress-0'    => 'other.example',
		'varsyncport-0'         => '443',
		'varsyncusername-0'     => 'syncer',
		'varsyncpassword-0'     => 'stored-secret',
		'varsyncdestinenable-0' => 'on',
	];

	private mixed $savedConfig;
	private string $dbdir = '';
	private bool $hadPendingMarker = FALSE;
	private mixed $savedPendingMarker = NULL;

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
			'row'              => [self::STORED_ROW],
		]);
		$this->dbdir = sys_get_temp_dir() . '/pfb_sync_gate_' . bin2hex(random_bytes(4));
		mkdir($this->dbdir);
		// The notice region prints the pending-changes box from the marker; keep it in this test's folder,
		// so a marker on the machine running the suite cannot add a box.
		$this->hadPendingMarker   = array_key_exists('pending_marker', $GLOBALS['pfb'] ?? []);
		$this->savedPendingMarker = $GLOBALS['pfb']['pending_marker'] ?? NULL;
		$GLOBALS['pfb']['pending_marker'] = $this->dbdir . '/pfb_pending_changes';
		// This node accepts a peer's policy; only a completed Save turns that off.
		file_put_contents($this->dbdir . '/pfb_sync_receive.json', json_encode(['accepted_digest' => 'peer-digest', 'last' => NULL]));
		unset($GLOBALS['pfb_test_allowed_pages'], $GLOBALS['pfb_test_write_config_calls']);
	}

	protected function tearDown(): void
	{
		$_POST = [];
		unset($GLOBALS['pfb_test_allowed_pages'], $GLOBALS['pfb_test_write_config_calls']);
		$GLOBALS['config'] = $this->savedConfig;
		if ($this->hadPendingMarker) {
			$GLOBALS['pfb']['pending_marker'] = $this->savedPendingMarker;
		} else {
			unset($GLOBALS['pfb']['pending_marker']);
		}
		foreach (glob($this->dbdir . '/*') ?: [] as $file) {
			unlink($file);
		}
		@rmdir($this->dbdir);
	}

	/**
	 * Run the page's Save region with $post as the request.
	 *
	 * @param array<string, string> $post
	 * @return array<string, mixed> the page's variables afterwards
	 */
	private function runSaveRegion(array $post): array
	{
		$region = pfb_test_page_region(self::PAGE, '// Select field options', '$pgtitle = array(');
		$this->assertSame(1, substr_count($region, self::EXIT_LINE), 'the Save region ends a save with one redirect and exit');
		$region = str_replace(self::EXIT_LINE, '$pfb_test_redirected = TRUE;', $region);
		$this->assertStringNotContainsString('exit', $region, 'no other exit may remain in the evaluated region');

		$_POST = $post;
		return pfb_test_page_eval($region, [
			'pfb' => ['sconfig' => PfbConfig::readSection(self::SECTION), 'dbdir' => $this->dbdir],
			'pconfig' => ['varsynconchanges' => 'manual', 'varsynctimeout' => '150', 'syncscope' => 'policy'],	// as stored
			'pfb_test_redirected' => FALSE,
		]);
	}

	/**
	 * Render one field of target 0 with the variables the page's top half left behind.
	 *
	 * @param array<string, mixed> $scope
	 * @param array<string, string> $row
	 */
	private function renderedInput(string $field, array $scope, array $row = self::STORED_ROW): mixed
	{
		$statement = pfb_test_page_statement(self::PAGE, "/\\\$group->add\\(new Form_Input\\(\\s*'{$field}-'/");
		$group = new class {
			public ?Form_Input $added = NULL;

			public function add(Form_Input $input): Form_Input
			{
				$this->added = $input;
				return $input;
			}
		};
		pfb_test_page_eval($statement, $scope + ['group' => $group, 'row' => $row, 'r_id' => 0, 'numrows' => 0, 'rowcounter' => 0]);
		$this->assertNotNull($group->added, 'the statement adds its input to the row group');
		return $group->added->value;
	}

	/**
	 * Run the page's notice region (from the pending-changes box through the start of the form) for
	 * the viewer the privilege double describes, and return the info boxes it printed.
	 *
	 * @param array<string, mixed> $scope the variables a Save region left behind (none for a plain view)
	 * @return list<array{0: string, 1: string}> [message, class] of each box
	 */
	private function renderedInfoBoxes(array $scope = []): array
	{
		$region = pfb_test_page_region(self::PAGE, 'pfb_print_pending_changes_box();', '$form = new Form(');
		$GLOBALS['pfb_test_info_boxes'] = [];
		try {
			pfb_test_page_eval($region, $scope + [
				'pfb' => ['sconfig' => PfbConfig::readSection(self::SECTION), 'outpostdir' => $this->dbdir],
				'pfb_sync_may_save' => isAllowedPage('system_hasync.php'),
				'pconfig' => ['syncscope' => 'policy', 'varsynconchanges' => 'manual'],
			]);
			return $GLOBALS['pfb_test_info_boxes'];
		} finally {
			unset($GLOBALS['pfb_test_info_boxes']);
		}
	}

	/**
	 * Given  a stored target and a user refused core's HA Sync page (only the pfBlockerNG privilege)
	 * When   that user saves the page with the target repointed and the scope set to every setting
	 * Then   the Save is refused with an input error, and the stored section, config.xml and the
	 *        receive state are left exactly as they were
	 */
	public function testAUserRefusedHaSyncCannotSaveTheSyncPage(): void
	{
		$GLOBALS['pfb_test_allowed_pages'] = ['system_hasync.php' => FALSE];
		$before = config_get_path(self::SECTION);
		$this->assertSame('peer.example', $before['row'][0]['varsyncipaddress'], 'before: the administrator\'s target is stored');

		$scope = $this->runSaveRegion(self::REPOINT_POST);

		$this->assertFalse($scope['pfb_test_redirected'], 'a refused Save must not complete');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? [], 'a refused Save must not write config.xml');
		$this->assertSame($before, config_get_path(self::SECTION), 'a refused Save must leave every stored Sync field untouched');
		$this->assertSame('peer-digest', pfb_sync_receive_state_read($this->dbdir)['accepted_digest'], 'a refused Save must not stop this node accepting its peer\'s policy');
		$this->assertContains(
			'Saving the Sync settings requires the System: High Availability Sync privilege.',
			$scope['input_errors'],
			'the refusal is reported to the user: ' . var_export($scope['input_errors'], TRUE)
		);
	}

	/**
	 * Given  a user allowed core's HA Sync page (an administrator, or a user granted that privilege)
	 * When   that user saves the same request
	 * Then   the target and scope are stored and the page redirects, as before
	 */
	public function testAUserAllowedHaSyncSavesTheSyncPage(): void
	{
		$GLOBALS['pfb_test_allowed_pages'] = ['system_hasync.php' => TRUE];

		$scope = $this->runSaveRegion(self::REPOINT_POST);

		$this->assertSame([], $scope['input_errors']);
		$this->assertTrue($scope['pfb_test_redirected'], 'an allowed Save completes with the redirect');
		$this->assertSame(['[pfBlockerNG] save XMLRPC sync settings'], $GLOBALS['pfb_test_write_config_calls'] ?? []);
		$this->assertSame('other.example', config_get_path(self::SECTION . '/row/0/varsyncipaddress'));
		$this->assertSame('all', config_get_path(self::SECTION . '/syncscope'));
		$this->assertNull(pfb_sync_receive_state_read($this->dbdir)['accepted_digest'], 'an allowed Save is the role flip that stops accepting the peer\'s policy');
	}

	/**
	 * Given  a stored target password
	 * When   the page is rendered for a user refused core's HA Sync page
	 * Then   the password field is empty, so the page never carries the stored secret
	 */
	public function testAUserRefusedHaSyncIsNotShownTheStoredPassword(): void
	{
		$GLOBALS['pfb_test_allowed_pages'] = ['system_hasync.php' => FALSE];

		$this->assertSame('', $this->renderedInput('varsyncpassword', $this->runSaveRegion([])));
	}

	/**
	 * Given  a user refused core's HA Sync page, who may open the Sync page but not save it
	 * When   the page is rendered for that user (a plain view, with no Save attempted)
	 * Then   a notice says the settings cannot be saved and that the recovery is granting the
	 *        "WebCfg - System: High Availability Sync" privilege, so the refusal is not first met after a Save
	 */
	public function testAUserRefusedHaSyncIsToldHowToGetTheSavePrivilege(): void
	{
		$GLOBALS['pfb_test_allowed_pages'] = ['system_hasync.php' => FALSE];

		$boxes = $this->renderedInfoBoxes();

		$notices = array_values(array_filter($boxes, static fn (array $box): bool => str_contains($box[0], 'WebCfg - System: High Availability Sync')));
		$this->assertCount(1, $notices, 'exactly one notice names the privilege to grant: ' . var_export($boxes, TRUE));
		$this->assertStringContainsString('cannot be saved', $notices[0][0], 'the notice says Save is unavailable to this viewer');
		$this->assertSame('warning', $notices[0][1]);
	}

	/**
	 * Given  a user allowed core's HA Sync page (an administrator, or a user granted that privilege)
	 * When   the page is rendered for that user
	 * Then   no notice about the privilege is shown, since that user can save
	 */
	public function testAUserAllowedHaSyncIsNotShownTheSavePrivilegeNotice(): void
	{
		$GLOBALS['pfb_test_allowed_pages'] = ['system_hasync.php' => TRUE];

		$this->assertSame([], $this->renderedInfoBoxes());
	}

	/**
	 * Given  a user refused core's HA Sync page who saves the page (the Save is refused with an input error)
	 * When   the page is rendered again from that request
	 * Then   the input error and the notice naming the privilege to grant both stand, so the viewer
	 *        learns what happened and how to recover
	 */
	public function testARefusedSaveRendersTheInputErrorAndTheSavePrivilegeNotice(): void
	{
		$GLOBALS['pfb_test_allowed_pages'] = ['system_hasync.php' => FALSE];

		$scope = $this->runSaveRegion(self::REPOINT_POST);
		$boxes = $this->renderedInfoBoxes($scope);

		$this->assertContains('Saving the Sync settings requires the System: High Availability Sync privilege.', $scope['input_errors']);
		$notices = array_values(array_filter($boxes, static fn (array $box): bool => str_contains($box[0], 'WebCfg - System: High Availability Sync')));
		$this->assertCount(1, $notices, 'the notice follows a refused Save too: ' . var_export($boxes, TRUE));
	}

	/**
	 * Given  a stored target and a user refused core's HA Sync page
	 * When   that user saves a request that only repoints the target row and leaves the scope as stored
	 *        (so the scope's own write privilege has nothing to refuse)
	 * Then   the page gate alone refuses it: the row, config.xml and the receive state are untouched
	 */
	public function testAUserRefusedHaSyncCannotRepointATargetEvenWithTheScopeUnchanged(): void
	{
		$GLOBALS['pfb_test_allowed_pages'] = ['system_hasync.php' => FALSE];
		$before = config_get_path(self::SECTION);

		$scope = $this->runSaveRegion(['syncscope' => 'policy'] + self::REPOINT_POST);

		$this->assertFalse($scope['pfb_test_redirected'], 'a refused Save must not complete');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? [], 'a refused Save must not write config.xml');
		$this->assertSame($before, config_get_path(self::SECTION), 'the target row must keep the administrator\'s host');
		$this->assertSame('peer-digest', pfb_sync_receive_state_read($this->dbdir)['accepted_digest']);
	}

	/** Issue #6344: pfSense's Add button blanks the value of every input it copies, so the ticked box of an added target is posted empty. An unticked box is not posted. */
	public function testAnAddedTargetIsStoredEnabledWhenItsBoxWasTicked(): void
	{
		$GLOBALS['pfb_test_allowed_pages'] = ['system_hasync.php' => TRUE];
		$added = ['varsyncprotocol' => 'https', 'varsyncipaddress' => 'added.example', 'varsyncport' => '443', 'varsyncusername' => 'syncer', 'varsyncpassword' => 'typed', 'varsyncstoredrow' => ''];
		$post = self::REPOINT_POST;
		foreach ([1 => ['varsyncdestinenable' => ''] + $added, 2 => $added] as $index => $row) {
			foreach ($row as $field => $value) {
				$post["{$field}-{$index}"] = $value;
			}
		}

		$scope = $this->runSaveRegion($post);

		$this->assertSame([], $scope['input_errors']);
		$this->assertSame(['on', 'on', ''], array_column(config_get_path(self::SECTION . '/row'), 'varsyncdestinenable'));
	}

	/** @return array<string, array{string}> */
	public static function modesWithoutTargets(): array
	{
		return ['sync off' => ['disabled'], 'the system backup server' => ['auto']];
	}

	/** Issue #6345: without a target, the page shows one empty row and the browser posts it. Only the manual mode uses the rows. */
	#[DataProvider('modesWithoutTargets')]
	public function testTheOtherSettingsAreSavedWithoutATarget(string $mode): void
	{
		$GLOBALS['pfb_test_allowed_pages'] = ['system_hasync.php' => TRUE];
		config_set_path(self::SECTION . '/row', []);

		$scope = $this->runSaveRegion(['varsynconchanges' => $mode, 'varsynctimeout' => '300', 'varsyncipaddress-0' => '', 'varsyncpassword-0' => ''] + self::REPOINT_POST);

		$this->assertSame([], $scope['input_errors']);
		$this->assertTrue($scope['pfb_test_redirected'], 'the Save completes with the redirect');
		$this->assertSame([$mode, '300', 'all'], [config_get_path(self::SECTION . '/varsynconchanges'), (string) config_get_path(self::SECTION . '/varsynctimeout'), config_get_path(self::SECTION . '/syncscope')]);
		$this->assertSame('', config_get_path(self::SECTION . '/row/0/varsyncipaddress'), 'the row the page shows next has a host to print');
	}

	/** A blank host is stored blank: after Delete, the row number is that of another stored target, whose host must not come back. */
	#[DataProvider('modesWithoutTargets')]
	public function testABlankHostDoesNotKeepTheOneStoredAtItsRowNumber(string $mode): void
	{
		$GLOBALS['pfb_test_allowed_pages'] = ['system_hasync.php' => TRUE];

		$scope = $this->runSaveRegion(['varsynconchanges' => $mode, 'varsyncipaddress-0' => '', 'varsyncpassword-0' => ''] + self::REPOINT_POST);

		$this->assertSame([], $scope['input_errors']);
		$this->assertSame(['', ''], [config_get_path(self::SECTION . '/row/0/varsyncipaddress'), config_get_path(self::SECTION . '/row/0/varsyncpassword')]);
	}

	/** @return array<string, array{string, string}> */
	public static function refusedHosts(): array
	{
		return [
			'no host in the manual mode'                 => ['manual', ''],
			'an invalid host with sync off'              => ['disabled', 'peer a'],
			'an invalid host, the system backup server' => ['auto', 'peer&name'],
			'only an invisible character with sync off'  => ['disabled', "\u{200B}"],
		];
	}

	/** The form comes back as it was posted, so the next Save is refused too, and with the same mode. */
	#[DataProvider('refusedHosts')]
	public function testARefusedHostIsShownWithTheRestOfTheFormAsPosted(string $mode, string $host): void
	{
		$GLOBALS['pfb_test_allowed_pages'] = ['system_hasync.php' => TRUE];

		$scope = $this->runSaveRegion(['varsynconchanges' => $mode, 'varsynctimeout' => '300', 'varsyncipaddress-0' => $host] + self::REPOINT_POST);

		$this->assertSame(['The Target IP Address is invalid.'], $scope['input_errors']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? [], 'nothing is written');
		$this->assertSame($host, $this->renderedInput('varsyncipaddress', $scope, $scope['pfb']['sconfig']['row'][0]));
		$this->assertEquals(['varsynconchanges' => $mode, 'varsynctimeout' => '300', 'syncscope' => 'all'], $scope['pconfig']);
	}

	/** There is no option to show for an invalid scope: the stored one stays chosen. */
	public function testAnInvalidScopeLeavesTheStoredOneChosen(): void
	{
		$GLOBALS['pfb_test_allowed_pages'] = ['system_hasync.php' => TRUE];

		$scope = $this->runSaveRegion(['syncscope' => 'bogus'] + self::REPOINT_POST);

		$this->assertSame(['The Sync scope is invalid.'], $scope['input_errors']);
		$this->assertSame('policy', $scope['pconfig']['syncscope']);
	}
}
