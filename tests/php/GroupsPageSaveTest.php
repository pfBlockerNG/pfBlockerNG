<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/ProcessRunner.php';

/**
 * issue #3945 -- the Groups pages (pfblockerng_category_edit.php: the group save; pfblockerng_category.php: the delete, the
 * field/order update and the empty-row cleanup) write the groups' sections of config.xml with write_config(), which writes the whole
 * copy of config.xml the request read when it started; they take no lock and read nothing again (issue #5330). Each request that
 * writes tells Core once, and only after a write that was made (a delete that also removes an empty first row writes twice and tells
 * Core once, at the end of the delete):
 *   - a write pfSense refuses or fails says so (an input error, the delete's message, the update's AJAX error array), and no side
 *     effect of the action (the sync-status ledger, the pending Update, Core's notice) happens;
 *   - the row at the posted index must still be the group the request meant: the editor's form posts the name of the group it loaded
 *     (aliasname_loaded, empty for a new group) and the save compares it with the row the request read, the delete with the group
 *     name the list page posts. Another group at that index (the first group was deleted since the form was shown) is never
 *     overwritten or deleted;
 *   - the list's bulk update posts, with every row it changes or reorders, the name of the group the page showed there (aliasname-N, a
 *     GeoIP row's continent); a row posted without its name, or under a name that is not the group at that index now, refuses the
 *     whole update on the AJAX error channel and nothing is written;
 *   - the sync-status ledger of a removed or renamed group is closed only after the write was made.
 *
 * Each case runs the pages' real code in a child process (support/GroupsPageWorker.php), because the pages end with exit().
 */
final class GroupsPageSaveTest extends TestCase
{
	private const DNSBL = 'pfblockerngdnsbl';

	private string $dir;
	/** @var ?array{0: resource, 1: array<int, resource>, 2: string} */
	private ?array $standIn = NULL;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_groups_save_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
	}

	protected function tearDown(): void
	{
		if ($this->standIn !== NULL) {
			[$process, $pipes] = $this->standIn;
			proc_terminate($process);
			fclose($pipes[1]);
			fclose($pipes[2]);
			proc_close($process);
		}
		rmdir_recursive($this->dir);
	}

	/**
	 * @param array<string, mixed> $case the worker's case
	 * @return array<string, mixed> the worker's result
	 */
	private function worker(string $page, string $scenario, array $case = []): array
	{
		$result = "{$this->dir}/result.json";
		@unlink($result);
		$process = pfb_test_run_process([PHP_BINARY, __DIR__ . '/support/GroupsPageWorker.php', $page, $scenario, $result, json_encode($case, JSON_THROW_ON_ERROR)], 60.0);
		$this->assertFileExists($result, "the worker reported nothing (exit {$process['exit']}): {$process['stderr']}{$process['stdout']}");
		return json_decode((string) file_get_contents($result), TRUE, 512, JSON_THROW_ON_ERROR);
	}

	/** @return list<mixed> the groups of one section of a config.xml */
	private static function groupList(array $config, string $conf = self::DNSBL): array
	{
		return $config['installedpackages'][$conf]['config'] ?? [];
	}

	/** @return list<string> the groups' names, '(empty)' for an empty entry */
	private static function names(array $config, string $conf = self::DNSBL): array
	{
		return array_map(static fn (mixed $group): string => $group['aliasname'] ?? '(empty)', self::groupList($config, $conf));
	}

	/** @return array<string, mixed> the group named $name */
	private static function group(array $config, string $name, string $conf = self::DNSBL): array
	{
		foreach (self::groupList($config, $conf) as $group) {
			if (($group['aliasname'] ?? NULL) === $name) {
				return $group;
			}
		}
		return [];
	}

	/** @return list<string> the names of the events (read, write) in order */
	private static function eventNames(array $result): array
	{
		return array_map(static fn (array $event): string => $event[0], $result['events']);
	}

	// ----- the group editor's save -----

	/** @return array<string, array{string, string, string}> the group type, its section, its name in the save message */
	public static function editorTypes(): array
	{
		return ['DNSBL' => ['dnsbl', 'pfblockerngdnsbl', 'DNSBL'], 'IPv4' => ['ipv4', 'pfblockernglistsv4', 'IPv4']];
	}

	#[DataProvider('editorTypes')]
	public function testAGroupSaveWritesItsPostedFieldsOnce(string $type, string $conf, string $label): void
	{
		$result = $this->worker('edit', 'plain', ['type' => $type]);
		$this->assertSame('Bravo group', self::group($result['before'], 'Bravo', $conf)['description'], 'before-state: Bravo as stored');

		// Then the edited group is saved as posted, and the other group is as it was
		$bravo = self::group($result['disk'], 'Bravo', $conf);
		$this->assertSame('edited on the page', $bravo['description'] ?? NULL, 'the posted description is saved');
		$this->assertSame('Weekly', $bravo['cron'] ?? NULL, 'so is the posted schedule');
		$this->assertSame('https://example.invalid/bravo-edited.txt', $bravo['row'][0]['url'] ?? NULL, 'and the posted feed row');
		$this->assertSame(self::group($result['before'], 'Alpha', $conf), self::group($result['disk'], 'Alpha', $conf));
		$this->assertSame(["pfBlockerNG: Saved [ Type:{$label}, Name:Bravo ] configuration"], $result['writes'], 'one write');
		$this->assertSame(['write'], self::eventNames($result), 'one write, no read of config.xml');
	}

	/** issue #5976: each feed stores the scripts chosen for it, and none for None; one that an earlier release stored on the group goes. */
	public function testAGroupSaveStoresEachFeedsScripts(): void
	{
		// The feed at row 1 is stored with a script, and None is chosen for it
		$stored = ['header' => 'Feed1', 'url' => 'https://example.invalid/', 'state' => 'Enabled', 'format' => 'auto', 'script_pre' => 'ip_pre_was.sh', 'script_post' => 'ip_post_was.sh'];
		$row = static fn (int $n, string $pre): array => ["state-{$n}" => 'Enabled', "header-{$n}" => "Feed{$n}", "url-{$n}" => 'https://example.invalid/', "format-{$n}" => 'auto',
			"script_pre-{$n}" => $pre, "script_post-{$n}" => ''];
		$result = $this->worker('edit', 'plain', ['type' => 'ipv4', 'bravo' => ['script_pre' => 'ip_pre_old.sh', 'script_post' => 'ip_post_old.sh', 'row' => [['header' => 'Feed0'] + $stored, $stored]],
			'post' => $row(0, "ip_pre_a'b.sh") + $row(1, '')]);

		$bravo = self::group($result['disk'], 'Bravo', 'pfblockernglistsv4');
		$this->assertSame([], array_intersect_key($bravo, ['script_pre' => '', 'script_post' => '']));
		$scripts = static fn (array $feed): array => array_intersect_key($feed, ['script_pre' => '', 'script_post' => '']);
		$this->assertSame([['script_pre' => "ip_pre_a'b.sh"], []], array_map($scripts, $bravo['row']), 'a name is stored as it is');
	}

	/** issue #5692: the page sorts the rows, so the catalog feed that a stored row has says nothing about the feed posted at its number. */
	public function testAGroupSaveStoresTheCatalogCellsOfEachPostedFeed(): void
	{
		$stored = ['url' => 'https://example.invalid/', 'state' => 'Enabled', 'format' => 'auto'];
		$linked = ['id' => '0b9c5e6e-7d3f-4c55-9d0e-6a1f2b3c4d5e', 'catalog_feed' => 'one', 'catalog_source' => 'on', 'catalog_script' => 'on'];
		$row = static fn (int $n, string $name, array $cells): array => ["state-{$n}" => 'Enabled', "header-{$n}" => $name, "url-{$n}" => 'https://example.invalid/', "format-{$n}" => 'auto',
			"id-{$n}" => $cells['id'] ?? '', "catalog_feed-{$n}" => $cells['catalog_feed'] ?? '', "catalog_source-{$n}" => $cells['catalog_source'] ?? '', "catalog_script-{$n}" => $cells['catalog_script'] ?? ''];
		$result = $this->worker('edit', 'plain', ['type' => 'ipv4', 'bravo' => ['row' => [['header' => 'Linked'] + $linked + $stored, ['header' => 'Custom'] + $stored]],
			'post' => $row(0, 'Custom', []) + $row(1, 'Linked', $linked)]);

		$rows = self::group($result['disk'], 'Bravo', 'pfblockernglistsv4')['row'];
		$this->assertSame([[], $linked], array_map(static fn (array $feed): array => array_intersect_key($feed, $linked), $rows));
		$this->assertSame(['Custom', 'Linked'], array_column($rows, 'header'));
	}

	/** @return array<string, array{string}> the worker's scenario: pfSense's write_config() answers FALSE (refused) or -1 (not written) */
	public static function refusedWrites(): array
	{
		return ['the write is refused' => ['write_refused'], 'config.xml could not be written' => ['write_failed']];
	}

	#[DataProvider('refusedWrites')]
	public function testAGroupSaveWhoseWriteFailsSaysSoAndTellsCoreNothing(string $scenario): void
	{
		$result = $this->worker('edit', $scenario);

		$this->assertCount(1, $result['inputErrors']);
		$this->assertStringContainsString('could not be written', $result['inputErrors'][0]);
		$this->assertTrue($result['returned'], 'the form is rendered again with what was posted');
		$this->assertSame($result['before'], $result['disk'], 'nothing is saved');
		$this->assertFalse($result['pendingMarked']);
		$this->assertNull($result['settingsFailed'], 'config.xml did not change: Core is not told');
	}

	/** issue #3999: a DNSBL group's posted custom list, different from the stored (empty) one */
	private const CUSTOM_EDIT = ['post' => ['action' => 'unbound', 'custom' => 'example.com']];

	#[DataProvider('refusedWrites')]
	public function testACustomListSaveWhoseWriteFailsRequestsNoRebuild(string $scenario): void
	{
		$result = $this->worker('edit', $scenario, self::CUSTOM_EDIT);

		$this->assertStringContainsString('could not be written', $result['inputErrors'][0] ?? '', 'the save was not written');
		$this->assertFalse($result['rebuildMarker'], 'a custom list that was never stored must not be rebuilt on the next pass');
	}

	/** issue #4450: Core rebuilds the stored custom list on the next Update; the page writes no flag in Core's list folder */
	public function testAWrittenCustomListSaveFlagsNothingInCoresListFolder(): void
	{
		$result = $this->worker('edit', 'plain', self::CUSTOM_EDIT);

		$this->assertSame([], $result['inputErrors']);
		$this->assertSame(base64_encode('example.com'), $result['disk']['installedpackages']['pfblockerngdnsbl']['config'][1]['custom'], 'the custom list is stored');
		$this->assertFalse($result['rebuildMarker'], 'no rebuild flag');
	}

	/** @return array<string, array{string}> the name the form is posted under: the loaded group's own name, or a rename */
	public static function postedNamesOfAReplacedGroup(): array
	{
		return ['a save under its own name' => ['Alpha'], 'a rename' => ['AlphaRenamed']];
	}

	#[DataProvider('postedNamesOfAReplacedGroup')]
	public function testAGroupSaveNeverOverwritesAnotherGroupThatReplacedTheOneTheFormLoaded(string $name): void
	{
		// Given the form loaded for Alpha at row 0, and Alpha deleted before this request read config.xml: Bravo is row 0 in its own read
		$result = $this->worker('edit', 'first_deleted_before', ['rowid' => 0, 'post' => ['aliasname' => $name, 'aliasname_loaded' => 'Alpha'], 'ledger' => ['Alpha', 'Bravo']]);
		$this->assertSame(['Bravo'], self::names($result['before']), 'before-state: the request read Bravo at row 0');

		// Then the save is refused: Bravo is not overwritten, renamed or closed
		$this->assertCount(1, $result['inputErrors']);
		$this->assertStringContainsString('changed by another save', $result['inputErrors'][0]);
		$this->assertTrue($result['returned']);
		$this->assertSame([], $result['writes']);
		$this->assertSame($result['before'], $result['disk'], 'config.xml is as the other save left it');
		$this->assertSame(['DNSBL_Alpha/download', 'DNSBL_Bravo/download'], $result['ledger'], 'no ledger entry is closed');
		$this->assertSame([], self::eventNames($result));
	}

	/** @return array<string, array{mixed}> what a save of Bravo (row 1) can post as the group its form loaded, none of it Bravo's name */
	public static function unusableLoadedNames(): array
	{
		return [
			'no loaded name' => [NULL],
			'an empty loaded name' => [''],
			'a loaded name that is an array' => [['Bravo']],
			'the name of another group' => ['Alpha'],
		];
	}

	#[DataProvider('unusableLoadedNames')]
	public function testAGroupSaveThatDoesNotNameTheGroupItLoadedIsRefusedAndWritesNothing(mixed $loaded): void
	{
		// Given a save of Bravo whose request carries no usable name for the group the form loaded
		$result = $this->worker('edit', 'plain', ['post' => ['aliasname_loaded' => $loaded], 'ledger' => TRUE]);
		$this->assertSame('Bravo', $result['before']['installedpackages']['pfblockerngdnsbl']['config'][1]['aliasname'], 'before-state: Bravo is stored at row 1');
		$this->assertSame(['DNSBL_Bravo/download'], $result['ledgerBefore'], 'before-state: Bravo has an open entry');

		// Then it is refused and nothing is written
		$this->assertCount(1, $result['inputErrors']);
		$this->assertStringContainsString('changed by another save', $result['inputErrors'][0]);
		$this->assertTrue($result['returned']);
		$this->assertSame([], $result['writes']);
		$this->assertSame($result['before'], $result['disk'], 'nothing is saved');
		$this->assertSame(['DNSBL_Bravo/download'], $result['ledger'], 'no ledger entry is closed');
		$this->assertSame([], self::eventNames($result));
		$this->assertFalse($result['pendingMarked']);
		$this->assertNull($result['settingsFailed'], 'Core is not told');
	}

	public function testALoadedNameThatOnlyComparesEqualAsANumberIsNotTheStoredName(): void
	{
		// Given Bravo stored as '1e1', and a form that loaded a group called '10': PHP's loose == calls them equal, both are valid names
		$result = $this->worker('edit', 'plain', ['bravoName' => '1e1', 'post' => ['aliasname' => '1e1', 'aliasname_loaded' => '10']]);
		$this->assertSame('1e1', $result['before']['installedpackages']['pfblockerngdnsbl']['config'][1]['aliasname'], 'before-state: Bravo is stored as 1e1');

		// Then the save is refused: the names are compared as the strings they are
		$this->assertCount(1, $result['inputErrors']);
		$this->assertStringContainsString('changed by another save', $result['inputErrors'][0]);
		$this->assertSame([], $result['writes']);
		$this->assertSame($result['before'], $result['disk'], 'nothing is saved');
	}

	public function testAFormLoadedForAGroupThatIsGoneIsNotSavedBackAsANewGroup(): void
	{
		// Given the form loaded for Bravo, which was deleted before this request read config.xml: its old row 1 is free
		$result = $this->worker('edit', 'plain', ['rowid' => 2, 'post' => ['aliasname' => 'Bravo', 'aliasname_loaded' => 'Bravo']]);
		$this->assertSame(['Alpha', 'Bravo'], self::names($result['before']), 'before-state: row 2 is free');

		// Then it is refused: the group is not created again
		$this->assertCount(1, $result['inputErrors']);
		$this->assertStringContainsString('changed by another save', $result['inputErrors'][0]);
		$this->assertSame([], $result['writes']);
		$this->assertSame($result['before'], $result['disk'], 'nothing is saved');
	}

	public function testARenameIsSavedWhenTheFormLoadedTheStoredNameOfThatGroup(): void
	{
		// Given Bravo, loaded under its stored name, saved under another name
		$result = $this->worker('edit', 'plain', ['post' => ['aliasname' => 'BravoRenamed', 'aliasname_loaded' => 'Bravo'], 'ledger' => TRUE]);
		$this->assertSame(['DNSBL_Bravo/download'], $result['ledgerBefore'], 'before-state: the old name has an open entry');

		// Then the group is renamed, and only now is the old name's ledger entry closed
		$this->assertSame([], $result['inputErrors']);
		$this->assertSame(['Alpha', 'BravoRenamed'], self::names($result['disk']));
		$this->assertSame('edited on the page', self::group($result['disk'], 'BravoRenamed')['description'] ?? NULL, 'the posted fields are saved');
		$this->assertSame([], $result['ledger'], "the old name's entry is closed");
	}

	public function testAGroupWhoseNameHasMarkupCharactersIsSavedWhenTheFormLoadedItByThatName(): void
	{
		// Given Bravo stored under a name with quote and markup characters (an imported or restored name), loaded and posted as it is stored
		$name = 'Br"a<v>&o';
		$result = $this->worker('edit', 'plain', ['bravoName' => $name, 'post' => ['aliasname' => $name, 'aliasname_loaded' => $name]]);
		$this->assertSame($name, $result['before']['installedpackages']['pfblockerngdnsbl']['config'][1]['aliasname'], 'before-state: the name is stored as it is');

		// Then the group is saved, under the same name byte for byte
		$this->assertSame([], $result['inputErrors']);
		$this->assertSame(['Alpha', $name], self::names($result['disk']));
		$this->assertSame('edited on the page', self::group($result['disk'], $name)['description'] ?? NULL);
	}

	public function testANewGroupIsSavedAtARowIndexThatIsStillFree(): void
	{
		// Given a new group for row 2, which the form found free (it loads no group: an empty loaded name)
		$result = $this->worker('edit', 'plain', ['rowid' => 2, 'post' => ['aliasname' => 'Delta']]);
		$this->assertSame(['Alpha', 'Bravo'], self::names($result['before']), 'before-state: row 2 is free');

		// Then it is saved there
		$this->assertSame([], $result['inputErrors']);
		$this->assertSame(['Alpha', 'Bravo', 'Delta'], self::names($result['disk']));
		$this->assertSame(['pfBlockerNG: Saved [ Type:DNSBL, Name:Delta ] configuration'], $result['writes']);
	}

	public function testARenameClosesTheOldNamesLedgerEntryOnceTheWriteIsMade(): void
	{
		$result = $this->worker('edit', 'plain', ['post' => ['aliasname' => 'BravoRenamed'], 'ledger' => TRUE]);
		$this->assertSame(['DNSBL_Bravo/download'], $result['ledgerBefore'], 'before-state: the old name has an open entry');

		$this->assertSame(['Alpha', 'BravoRenamed'], self::names($result['disk']), 'the group is renamed');
		$this->assertSame([], $result['ledger'], "the old name's entry is closed");
	}

	#[DataProvider('refusedWrites')]
	public function testARenameWhoseWriteFailsKeepsTheOldNamesLedgerEntryOpen(string $scenario): void
	{
		$result = $this->worker('edit', $scenario, ['post' => ['aliasname' => 'BravoRenamed'], 'ledger' => TRUE]);
		$this->assertSame(['DNSBL_Bravo/download'], $result['ledgerBefore'], 'before-state: the old name has an open entry');

		$this->assertSame(['Alpha', 'Bravo'], self::names($result['disk']), 'the group is not renamed');
		$this->assertSame(['DNSBL_Bravo/download'], $result['ledger'], 'it keeps its name, so its entry stays open');
	}

	public function testACoreNoticeFollowsTheWriteOfAGroupSave(): void
	{
		$socket = $this->core();

		$result = $this->worker('edit', 'plain', ['core' => ['socket' => $socket], 'timeline' => "{$this->dir}/timeline"]);

		$this->assertSame(['write', 'SettingsChanged'], $this->timeline(), 'Core is told once the write is made');
		$this->assertNull($result['settingsFailed']);
	}

	// ----- the group list: delete -----

	public function testADeleteRemovesTheGroupAndClosesItsLedgerEntry(): void
	{
		// Given a delete of Bravo, with Bravo's ledger entry open
		$result = $this->worker('list', 'plain', ['post' => ['act' => 'del', 'type' => 'dnsbl', 'rowid' => '1', 'aliasname' => 'Bravo'], 'ledger' => TRUE]);
		$this->assertSame(['Alpha', 'Bravo'], self::names($result['before']), 'before-state: Bravo is stored');
		$this->assertSame(['DNSBL_Bravo/download'], $result['ledgerBefore'], 'before-state: the ledger entry is open');

		// Then Bravo is gone and nothing else moved
		$this->assertSame(['Alpha'], self::names($result['disk']));
		$this->assertSame(self::group($result['before'], 'Alpha'), self::group($result['disk'], 'Alpha'));
		$this->assertSame('Removed [ Type: DNSBL Groups, Name: Bravo ]', $result['savemsg']);
		$this->assertSame([], $result['ledger'], "the removed group's ledger entry is closed");
		$this->assertSame(['write'], self::eventNames($result));
		$this->assertTrue($result['pendingMarked'], 'the removal applies at the next Update');
	}

	#[DataProvider('refusedWrites')]
	public function testADeleteWhoseWriteFailsSaysSoAndTellsCoreNothing(string $scenario): void
	{
		$result = $this->worker('list', $scenario, ['post' => ['act' => 'del', 'type' => 'dnsbl', 'rowid' => '1', 'aliasname' => 'Bravo'], 'ledger' => TRUE]);
		$this->assertSame(['DNSBL_Bravo/download'], $result['ledgerBefore'], 'before-state: the ledger entry is open');

		$this->assertStringContainsString('The group was not deleted', (string) $result['savemsg']);
		$this->assertStringContainsString('could not be written', (string) $result['savemsg']);
		$this->assertSame(['DNSBL_Bravo/download'], $result['ledger'], 'the group stays, so its ledger entry stays open');
		$this->assertSame($result['before'], $result['disk']);
		$this->assertNull($result['settingsFailed'], 'config.xml did not change: Core is not told');
		$this->assertFalse($result['pendingMarked']);
	}

	/** @return array<string, array{array<string, string|list<string>>}> what the list page's delete posts, apart from the action */
	public static function deletesOfTheWrongGroup(): array
	{
		return [
			'the name of another group' => [['rowid' => '1', 'aliasname' => 'Alpha']],
			'no name at all' => [['rowid' => '1']],
			'an empty name' => [['rowid' => '1', 'aliasname' => '']],
			'a name that is no word' => [['rowid' => '1', 'aliasname' => 'Bravo; drop']],
			'an array for the name' => [['rowid' => '1', 'aliasname' => ['Bravo']]],
		];
	}

	/** @param array<string, string|list<string>> $post */
	#[DataProvider('deletesOfTheWrongGroup')]
	public function testADeleteThatDoesNotNameTheGroupAtTheRowIsRefused(array $post): void
	{
		$result = $this->worker('list', 'plain', ['post' => ['act' => 'del', 'type' => 'dnsbl'] + $post, 'ledger' => TRUE]);

		$this->assertSame('The group was not deleted: it was changed by another save. Reload the page and try again.', $result['savemsg']);
		$this->assertSame([], $result['writes']);
		$this->assertSame(['Alpha', 'Bravo'], self::names($result['disk']), 'both groups are still there');
		$this->assertSame(['DNSBL_Bravo/download'], $result['ledger']);
	}

	public function testAnEmptyRowCleanupAndADeleteInOneRequestWriteTwice(): void
	{
		// Given a delete of Bravo that finds an empty <config></config> row first
		$result = $this->worker('list', 'plain', ['post' => ['act' => 'del', 'type' => 'dnsbl', 'rowid' => '1', 'aliasname' => 'Bravo'], 'emptyFirstRow' => TRUE]);
		$this->assertSame(['(empty)', 'Alpha', 'Bravo'], self::names($result['before']), 'before-state: the request read the empty first row');

		// Then the cleanup and the delete both write
		$this->assertSame(['write', 'write'], self::eventNames($result));
		$this->assertSame(['pfBlockerNG: Removed empty rowdata', 'pfBlockerNG: Removed [ DNSBL Groups | Bravo ]'], $result['writes']);
		$this->assertSame(['Alpha'], self::names($result['disk']));
	}

	public function testACoreNoticeFollowsTheWriteOfADelete(): void
	{
		$socket = $this->core();

		$this->worker('list', 'plain', ['post' => ['act' => 'del', 'type' => 'dnsbl', 'rowid' => '1', 'aliasname' => 'Bravo'], 'core' => ['socket' => $socket], 'timeline' => "{$this->dir}/timeline"]);

		$this->assertSame(['write', 'SettingsChanged'], $this->timeline());
	}

	// ----- the group list: field and order update (the AJAX save) -----

	public function testAFieldUpdateIsSavedAndLeavesTheOtherGroupAsItWas(): void
	{
		$result = $this->worker('list', 'plain', ['post' => ['act' => 'update', 'type' => 'dnsbl', 'rowid' => '1', 'postdata' => 'aliasname-1=Bravo&action-1=Disabled&cron-1=Weekly']]);
		$this->assertSame('unbound', self::group($result['before'], 'Bravo')['action'], 'before-state: Bravo is enabled');

		$bravo = self::group($result['disk'], 'Bravo');
		$this->assertSame('Disabled', $bravo['action'], 'the posted action is saved');
		$this->assertSame('Weekly', $bravo['cron'], 'so is the posted schedule');
		$this->assertSame(self::group($result['before'], 'Alpha'), self::group($result['disk'], 'Alpha'));
		$this->assertSame(['pfBlockerNG: Saved page order format/settings for [ DNSBL Groups ]'], $result['writes']);
		$this->assertSame(['write'], self::eventNames($result));
		$this->assertTrue($result['pendingMarked'], 'the change applies at the next Update');
	}

	public function testAReorderIsSaved(): void
	{
		$result = $this->worker('list', 'plain', ['post' => ['act' => 'update', 'type' => 'dnsbl', 'ids' => 'ids[0]=r1&ids[1]=r0', 'postdata' => 'aliasname-0=Alpha&aliasname-1=Bravo']]);
		$this->assertSame(['Alpha', 'Bravo'], self::names($result['before']), 'before-state: the order as the page read it');

		$this->assertSame(['Bravo', 'Alpha'], self::names($result['disk']), 'the posted order');
		$this->assertSame(['write'], self::eventNames($result));
		$this->assertTrue($result['pendingMarked'], 'the new order applies at the next Update');
	}

	public function testAGeoipFieldUpdateIsSavedInItsContinentsSection(): void
	{
		// Given Africa (row 1) updated
		$result = $this->worker('list', 'plain', ['type' => 'geoip', 'post' => ['act' => 'update', 'type' => 'geoip', 'rowid' => '1', 'postdata' => 'aliasname-1=Africa&action-1=Deny_Inbound']]);
		$this->assertSame('Disabled', $result['before']['installedpackages']['pfblockerngafrica']['config'][0]['action'], 'before-state: Africa is Disabled');

		$this->assertSame('Deny_Inbound', $result['disk']['installedpackages']['pfblockerngafrica']['config'][0]['action'], 'the posted action is saved');
		$this->assertSame($result['before']['installedpackages']['pfblockerngeurope'], $result['disk']['installedpackages']['pfblockerngeurope'], 'another continent is as it was');
		$this->assertSame(['write'], self::eventNames($result));
	}

	/** @return array<string, array{array<string, string>}> */
	public static function updates(): array
	{
		return [
			'a field change' => [['postdata' => 'aliasname-1=Bravo&action-1=Disabled']],
			'a reorder' => [['ids' => 'ids[0]=r1&ids[1]=r0', 'postdata' => 'aliasname-0=Alpha&aliasname-1=Bravo']],
		];
	}

	/** @return list<string> what the AJAX error channel printed */
	private function ajaxErrors(array $result): array
	{
		$errors = json_decode($result['output'], TRUE);
		$this->assertIsArray($errors, "the AJAX error channel is a JSON array: {$result['output']}");
		return array_map('strval', $errors);
	}

	/** @return array<string, array{array<string, string>}> an update that posts no group name for the rows it changes or reorders */
	public static function unnamedUpdates(): array
	{
		return [
			'a field change' => [['postdata' => 'action-1=Disabled']],
			'a cron change' => [['postdata' => 'cron-1=Weekly']],
			'a reorder' => [['ids' => 'ids[0]=r1&ids[1]=r0']],
			'a reorder whose postdata names only one row' => [['ids' => 'ids[0]=r1&ids[1]=r0', 'postdata' => 'aliasname-1=Bravo']],
		];
	}

	/** @param array<string, string> $post */
	#[DataProvider('unnamedUpdates')]
	public function testAnUpdateThatPostsNoGroupNameForARowItChangesIsRefused(array $post): void
	{
		$result = $this->worker('list', 'plain', ['post' => ['act' => 'update', 'type' => 'dnsbl', 'rowid' => '0'] + $post]);

		$errors = $this->ajaxErrors($result);
		$this->assertStringContainsString('without its group name', $errors[0] ?? '');
		$this->assertSame([], $result['writes']);
		$this->assertSame($result['before'], $result['disk'], 'nothing is saved');
		$this->assertFalse($result['pendingMarked']);
		$this->assertNull($result['settingsFailed'], 'Core is not told');
	}

	/** @return array<string, array{array<string, string>}> updates that name the groups the page showed: Alpha at row 0, Bravo at row 1 */
	public static function namedUpdates(): array
	{
		return [
			'a field change of row 0' => [['postdata' => 'aliasname-0=Alpha&action-0=Disabled']],
			'a field change of both rows' => [['postdata' => 'aliasname-0=Alpha&aliasname-1=Bravo&action-0=Disabled&action-1=Disabled']],
			'a reorder' => [['ids' => 'ids[0]=r1&ids[1]=r0', 'postdata' => 'aliasname-0=Alpha&aliasname-1=Bravo']],
		];
	}

	/** @param array<string, string> $post */
	#[DataProvider('namedUpdates')]
	public function testAnUpdateNamingAGroupAnotherSaveDeletedIsRefusedAndChangesNothing(array $post): void
	{
		// Given Alpha deleted since the page was shown: Bravo is row 0 now, and there is no row 1
		$result = $this->worker('list', 'first_deleted_before', ['post' => ['act' => 'update', 'type' => 'dnsbl', 'rowid' => '0'] + $post]);
		$this->assertSame(['Bravo'], self::names($result['before']), 'before-state: row 0 is Bravo');

		$errors = $this->ajaxErrors($result);
		$this->assertStringContainsString('changed by another save', $errors[0] ?? '', 'the AJAX error channel says the page is out of date');
		$this->assertSame([], $result['writes']);
		$this->assertSame($result['before'], $result['disk'], 'nothing is saved: Bravo keeps its action and its place');
		$this->assertFalse($result['pendingMarked']);
		$this->assertNull($result['settingsFailed'], 'Core is not told');
		$this->assertSame([], self::eventNames($result));
	}

	/** @return array<string, array{array<string, string>, string}> the update, and what the AJAX error channel says */
	public static function misnamedUpdates(): array
	{
		return [
			'a field change under the other group\'s name' => [['postdata' => 'aliasname-0=Bravo&aliasname-1=Alpha&action-1=Disabled'], 'changed by another save'],
			'a reorder under swapped names' => [['ids' => 'ids[0]=r1&ids[1]=r0', 'postdata' => 'aliasname-0=Bravo&aliasname-1=Alpha'], 'changed by another save'],
			'a name that is not a string' => [['postdata' => 'aliasname-1[]=Bravo&action-1=Disabled'], 'without its group name'],
		];
	}

	/** @param array<string, string> $post */
	#[DataProvider('misnamedUpdates')]
	public function testAnUpdateWhoseNamesAreNotTheGroupsAtTheirRowsIsRefused(array $post, string $says): void
	{
		$result = $this->worker('list', 'plain', ['post' => ['act' => 'update', 'type' => 'dnsbl', 'rowid' => '0'] + $post]);

		$this->assertStringContainsString($says, $this->ajaxErrors($result)[0] ?? '');
		$this->assertSame([], $result['writes']);
		$this->assertSame($result['before'], $result['disk'], 'nothing is saved');
	}

	/** @return array<string, array{string}> an `ids` that names its first row in a way the Groups list never posts (it posts rN), the second row r0 */
	public static function handBuiltIds(): array
	{
		return [
			'a bare number' => ['ids[0]=1&ids[1]=r0'],
			'a trailing r' => ['ids[0]=r1r&ids[1]=r0'],
			'a doubled r' => ['ids[0]=rr1&ids[1]=r0'],
			'an r without digits' => ['ids[0]=r&ids[1]=r0'],
			'a negative number' => ['ids[0]=r-1&ids[1]=r0'],
			'a trailing space' => ['ids[0]=r1%20&ids[1]=r0'],
			'an array' => ['ids[0][]=r1&ids[1]=r0'],
			'another letter than r' => ['ids[0]=x1&ids[1]=r0'],
			'an upper-case R' => ['ids[0]=R1&ids[1]=r0'],
		];
	}

	#[DataProvider('handBuiltIds')]
	public function testAReorderWhoseRowIsNotWrittenAsRNIsRefusedEvenWithValidNamesForTheOtherRows(string $ids): void
	{
		// Given a reorder that swaps the two groups, whose second row is a plain r0 named correctly, and whose first row is hand-built
		$result = $this->worker('list', 'plain', ['post' => ['act' => 'update', 'type' => 'dnsbl', 'rowid' => '0', 'ids' => $ids, 'postdata' => 'aliasname-0=Alpha&aliasname-1=Bravo']]);
		$this->assertSame(['Alpha', 'Bravo'], self::names($result['before']), 'before-state: Alpha is row 0, Bravo row 1');

		// Then the AJAX error channel names the row, and the order is not written
		$errors = $this->ajaxErrors($result);
		$this->assertStringContainsString('IDS Failed Rowid', implode("\n", $errors), 'the update says which part of ids it refused');
		$this->assertSame([], $result['writes']);
		$this->assertSame($result['before'], $result['disk'], 'nothing is saved');
		$this->assertFalse($result['pendingMarked']);
		$this->assertNull($result['settingsFailed'], 'Core is not told');
	}

	public function testAGeoipUpdateNamingAnotherContinentThanTheRowIsRefused(): void
	{
		// Given Africa at row 1, posted under Europe's name
		$result = $this->worker('list', 'plain', ['type' => 'geoip', 'post' => ['act' => 'update', 'type' => 'geoip', 'rowid' => '1', 'postdata' => 'aliasname-1=Europe&action-1=Deny_Inbound']]);

		$errors = $this->ajaxErrors($result);
		$this->assertStringContainsString('changed by another save', $errors[0] ?? '');
		$this->assertSame([], $result['writes']);
		$this->assertSame('Disabled', $result['disk']['installedpackages']['pfblockerngafrica']['config'][0]['action'], 'Africa keeps its action');
	}

	public function testAGeoipUpdateWithoutTheContinentNameIsRefused(): void
	{
		$result = $this->worker('list', 'plain', ['type' => 'geoip', 'post' => ['act' => 'update', 'type' => 'geoip', 'rowid' => '1', 'postdata' => 'action-1=Deny_Inbound']]);

		$this->assertStringContainsString('without its group name', $this->ajaxErrors($result)[0] ?? '');
		$this->assertSame([], $result['writes']);
		$this->assertSame($result['before'], $result['disk']);
	}

	public function testAnUpdateLeavesTheStoredNameOfAGroupWithMarkupCharactersAsItIs(): void
	{
		// Given a group stored under a name with quote and markup characters (an imported or restored name), named as it is stored
		$name = 'Br"a<v>&o';
		$result = $this->worker('list', 'plain', ['bravoName' => $name, 'post' => ['act' => 'update', 'type' => 'dnsbl', 'rowid' => '1', 'postdata' => 'aliasname-1=' . rawurlencode($name) . '&action-1=Disabled']]);
		$this->assertSame($name, $result['before']['installedpackages']['pfblockerngdnsbl']['config'][1]['aliasname'], 'before-state: the name is stored as it is');

		// Then the action is saved, and the name is not rewritten as the HTML-escaped text the update filters its values to
		$this->assertSame('', $result['output'], 'no error is printed');
		$this->assertSame('Disabled', $result['disk']['installedpackages']['pfblockerngdnsbl']['config'][1]['action']);
		$this->assertSame($name, $result['disk']['installedpackages']['pfblockerngdnsbl']['config'][1]['aliasname'], 'the name is the group\'s identity: it stays byte for byte');
	}

	#[DataProvider('refusedWrites')]
	public function testAnUpdateWhoseWriteFailsSaysSoAndTellsCoreNothing(string $scenario): void
	{
		$result = $this->worker('list', $scenario, ['post' => ['act' => 'update', 'type' => 'dnsbl', 'rowid' => '1', 'postdata' => 'aliasname-1=Bravo&action-1=Disabled']]);

		$errors = json_decode($result['output'], TRUE);
		$this->assertIsArray($errors, "the AJAX error channel is a JSON array: {$result['output']}");
		$this->assertStringContainsString('could not be written', (string) ($errors[0] ?? ''));
		$this->assertNull($result['settingsFailed'], 'config.xml did not change: Core is not told');
		$this->assertFalse($result['pendingMarked']);
	}

	// ----- the group list: the empty-row cleanup -----

	public function testTheEmptyRowCleanupRemovesTheEmptyFirstRow(): void
	{
		// Given a page view that read an empty <config></config> first row
		$result = $this->worker('list', 'plain', ['get' => ['type' => 'dnsbl'], 'emptyFirstRow' => TRUE]);
		$this->assertSame(['(empty)', 'Alpha', 'Bravo'], self::names($result['before']), 'before-state: the request read the empty first row');

		// Then the empty row is removed
		$this->assertSame(['Alpha', 'Bravo'], self::names($result['disk']));
		$this->assertSame(['pfBlockerNG: Removed empty rowdata'], $result['writes']);
		$this->assertSame(['write'], self::eventNames($result));
		$this->assertTrue($result['returned'], 'the page goes on to render');
	}

	public function testAGroupListViewWithNothingToCleanWritesNothing(): void
	{
		$result = $this->worker('list', 'plain', ['get' => ['type' => 'dnsbl']]);

		$this->assertSame([], $result['events'], 'nothing is read or written');
		$this->assertSame([], $result['writes']);
		$this->assertTrue($result['returned']);
	}

	// ----- Core's notice -----

	/** Start a Core stand-in on a socket that records into the timeline file; returns the socket. */
	private function core(): string
	{
		$socket = "{$this->dir}/api.sock";
		$script = ['SettingsChanged' => [200, ['initialized' => TRUE, 'revision' => 4, 'projections' => []]]];
		$this->standIn = pfb_test_start_process([PHP_BINARY, __DIR__ . '/support/CoreSettingsStandIn.php', $socket, "{$this->dir}/timeline", json_encode($script, JSON_THROW_ON_ERROR)]);
		$deadline = hrtime(TRUE) + 10_000_000_000;
		for ($out = ''; !str_contains($out, 'ready'); usleep(1000)) {
			$out .= (string) stream_get_contents($this->standIn[1][1]);
			if (hrtime(TRUE) > $deadline) {
				throw new RuntimeException('STUCK/ENVIRONMENT: the stand-in never listened');
			}
		}
		return $socket;
	}

	/** @return list<string> the read/write events of the page and the requests Core got, as they happened */
	private function timeline(): array
	{
		$lines = @file("{$this->dir}/timeline", FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
		return array_map(static fn (string $line): string => ($entry = json_decode($line, TRUE, 512, JSON_THROW_ON_ERROR))['event'] ?? $entry['method'], $lines);
	}
}
