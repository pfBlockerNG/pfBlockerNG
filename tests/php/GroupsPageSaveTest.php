<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

require_once __DIR__ . '/support/ProcessRunner.php';

/**
 * issue #3945 -- the group list (pfblockerng_category.php: the delete, the field/order update and the empty-row cleanup) writes the groups' sections of
 * config.xml with write_config(), which writes the whole copy of config.xml the request read when it started; it takes no lock and reads nothing again
 * (issue #5330). Each request that writes tells Core once, and only after a write that was made (a delete that also removes an empty first row writes
 * twice and tells Core once, at the end of the delete):
 *   - a write pfSense refuses or fails says so (the delete's message, the update's AJAX error array), and no side effect of the action (the sync-status
 *     ledger, the pending Update, Core's notice) happens;
 *   - the row at the posted index must still be the group the request meant: the delete compares it with the group name the list page posts. Another
 *     group at that index (the first group was deleted since) is never deleted;
 *   - the bulk update posts, with every row it changes or reorders, the name of the group the page showed there (aliasname-N, a GeoIP row's continent);
 *     a row posted without its name, or under a name that is not the group at that index now, refuses the whole update on the AJAX error channel and
 *     nothing is written;
 *   - the sync-status ledger of a removed group is closed only after the write was made.
 *
 * Each case runs the page's real code in a child process (support/GroupsPageWorker.php), because the page ends with exit(). The group editor's save is
 * pfb_group_save() (FeedPagesTest).
 */
final class GroupsPageSaveTest extends TestCase
{
	private const DNSBL = 'pfblockernggroupsdnsbl';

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
	private function worker(string $scenario, array $case = []): array
	{
		$result = "{$this->dir}/result.json";
		@unlink($result);
		$process = pfb_test_run_process([PHP_BINARY, __DIR__ . '/support/GroupsPageWorker.php', $scenario, $result, json_encode($case, JSON_THROW_ON_ERROR)], 60.0);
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

	/** @return array<string, array{string}> the worker's scenario: pfSense's write_config() answers FALSE (refused) or -1 (not written) */
	public static function refusedWrites(): array
	{
		return ['the write is refused' => ['write_refused'], 'config.xml could not be written' => ['write_failed']];
	}

	// ----- the group list: delete -----

	public function testADeleteRemovesTheGroupAndClosesItsLedgerEntry(): void
	{
		// Given a delete of Bravo, with Bravo's ledger entry open
		$result = $this->worker('plain', ['post' => ['act' => 'del', 'type' => 'dnsbl', 'rowid' => '1', 'aliasname' => 'Bravo'], 'ledger' => TRUE]);
		$this->assertSame(['Alpha', 'Bravo'], self::names($result['before']), 'before-state: Bravo is stored');
		$this->assertSame(['DNSBL_Bravo/download'], $result['ledgerBefore'], 'before-state: the ledger entry is open');

		// Then Bravo is gone and nothing else moved
		$this->assertSame(['Alpha'], self::names($result['disk']));
		$this->assertSame(self::group($result['before'], 'Alpha'), self::group($result['disk'], 'Alpha'));
		$this->assertSame('Removed [ Type: DNSBL Groups, Name: Bravo ]', $result['savemsg']);
		$this->assertTrue($result['deleted'], 'the page shows a delete that worked as a success');
		$this->assertSame([], $result['ledger'], "the removed group's ledger entry is closed");
		$this->assertSame(['write'], self::eventNames($result));
		$this->assertTrue($result['pendingMarked'], 'the removal applies at the next Update');
	}

	#[DataProvider('refusedWrites')]
	public function testADeleteWhoseWriteFailsSaysSoAndTellsCoreNothing(string $scenario): void
	{
		$result = $this->worker($scenario, ['post' => ['act' => 'del', 'type' => 'dnsbl', 'rowid' => '1', 'aliasname' => 'Bravo'], 'ledger' => TRUE]);
		$this->assertSame(['DNSBL_Bravo/download'], $result['ledgerBefore'], 'before-state: the ledger entry is open');

		$this->assertStringContainsString('The group was not deleted', (string) $result['savemsg']);
		$this->assertStringContainsString('could not be written', (string) $result['savemsg']);
		$this->assertFalse($result['deleted'], 'issue #6408: the page shows a refusal as one');
		$this->assertSame(['DNSBL_Bravo/download'], $result['ledger'], 'the group stays, so its ledger entry stays open');
		$this->assertSame($result['before'], $result['disk']);
		$this->assertNull($result['settingsFailed'], 'config.xml did not change: Core is not told');
		$this->assertFalse($result['pendingMarked']);
	}

	/** Issue #6408: a delete of a row that is not there is a refusal too. */
	public function testADeleteOfARowThatIsGoneIsRefused(): void
	{
		$result = $this->worker('plain', ['post' => ['act' => 'del', 'type' => 'dnsbl', 'rowid' => '7', 'aliasname' => 'Bravo']]);

		$this->assertStringContainsString('not found', (string) $result['savemsg']);
		$this->assertFalse($result['deleted']);
		$this->assertSame([], $result['writes']);
	}

	/** Issue #6408: the page that a delete comes back to shows a refusal in a red box, and a delete that worked in a green one. */
	public function testThePageShowsARefusedDeleteAsAnError(): void
	{
		$page = 'src/usr/local/www/pfblockerng/pfblockerng_category.php';
		$this->assertStringContainsString("urlencode(\$savemsg) . (\$pfb_deleted ? '' : '&refused=1'));", pfb_test_page_source($page));
		$saved = $_GET;
		try {
			foreach ([[['refused' => '1'], 'danger'], [[], 'success']] as [$get, $class]) {
				$_GET = $get + ['savemsg' => 'The message', 'type' => 'dnsbl'];
				$GLOBALS['pfb_test_info_boxes'] = [];
				$scope = pfb_test_page_eval(pfb_test_page_region($page, 'if (isset($_GET)) {', 'if (isset($_POST)) {'), ['rowid' => 0, 'gtype' => '']);
				pfb_test_page_eval(pfb_test_page_region($page, 'if (isset($savemsg)) {', '?>'), $scope);
				$this->assertSame([['The message', $class]], $GLOBALS['pfb_test_info_boxes']);
			}
		} finally {
			$_GET = $saved;
			unset($GLOBALS['pfb_test_info_boxes']);
		}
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
		$result = $this->worker('plain', ['post' => ['act' => 'del', 'type' => 'dnsbl'] + $post, 'ledger' => TRUE]);

		$this->assertSame('The group was not deleted: it was changed by another save. Reload the page and try again.', $result['savemsg']);
		$this->assertFalse($result['deleted'], 'issue #6408: the page shows a refusal as one');
		$this->assertSame([], $result['writes']);
		$this->assertSame(['Alpha', 'Bravo'], self::names($result['disk']), 'both groups are still there');
		$this->assertSame(['DNSBL_Bravo/download'], $result['ledger']);
	}

	public function testAnEmptyRowCleanupAndADeleteInOneRequestWriteTwice(): void
	{
		// Given a delete of Bravo that finds an empty <config></config> row first
		$result = $this->worker('plain', ['post' => ['act' => 'del', 'type' => 'dnsbl', 'rowid' => '1', 'aliasname' => 'Bravo'], 'emptyFirstRow' => TRUE]);
		$this->assertSame(['(empty)', 'Alpha', 'Bravo'], self::names($result['before']), 'before-state: the request read the empty first row');

		// Then the cleanup and the delete both write
		$this->assertSame(['write', 'write'], self::eventNames($result));
		$this->assertSame(['pfBlockerNG: Removed empty rowdata', 'pfBlockerNG: Removed [ DNSBL Groups | Bravo ]'], $result['writes']);
		$this->assertSame(['Alpha'], self::names($result['disk']));
	}

	public function testACoreNoticeFollowsTheWriteOfADelete(): void
	{
		$socket = $this->core();

		$this->worker('plain', ['post' => ['act' => 'del', 'type' => 'dnsbl', 'rowid' => '1', 'aliasname' => 'Bravo'], 'core' => ['socket' => $socket], 'timeline' => "{$this->dir}/timeline"]);

		$this->assertSame(['write', 'SettingsChanged'], $this->timeline());
	}

	// ----- the group list: field and order update (the AJAX save) -----

	public function testAFieldUpdateIsSavedAndLeavesTheOtherGroupAsItWas(): void
	{
		$result = $this->worker('plain', ['post' => ['act' => 'update', 'type' => 'dnsbl', 'rowid' => '1', 'postdata' => 'aliasname-1=Bravo&action-1=Disabled&block_response-1=nxdomain&block_log-1=off']]);
		$this->assertSame('unbound', self::group($result['before'], 'Bravo')['action'], 'before-state: Bravo is enabled');

		$bravo = self::group($result['disk'], 'Bravo');
		$this->assertSame('Disabled', $bravo['action'], 'the posted action is saved');
		$this->assertSame(['nxdomain', 'off'], [$bravo['block_response'], $bravo['block_log']], 'so are the posted answer and logging');
		$this->assertSame(self::group($result['before'], 'Alpha'), self::group($result['disk'], 'Alpha'));
		$this->assertSame(['pfBlockerNG: Saved page order format/settings for [ DNSBL Groups ]'], $result['writes']);
		$this->assertSame(['write'], self::eventNames($result));
		$this->assertTrue($result['pendingMarked'], 'the change applies at the next Update');
	}

	public function testAReorderIsSaved(): void
	{
		$result = $this->worker('plain', ['post' => ['act' => 'update', 'type' => 'dnsbl', 'ids' => 'ids[0]=r1&ids[1]=r0', 'postdata' => 'aliasname-0=Alpha&aliasname-1=Bravo']]);
		$this->assertSame(['Alpha', 'Bravo'], self::names($result['before']), 'before-state: the order as the page read it');

		$this->assertSame(['Bravo', 'Alpha'], self::names($result['disk']), 'the posted order');
		$this->assertSame(['write'], self::eventNames($result));
		$this->assertTrue($result['pendingMarked'], 'the new order applies at the next Update');
	}

	public function testAGeoipFieldUpdateIsSavedInItsContinentsSection(): void
	{
		// Given Africa (row 1) updated
		$result = $this->worker('plain', ['type' => 'geoip', 'post' => ['act' => 'update', 'type' => 'geoip', 'rowid' => '1', 'postdata' => 'aliasname-1=Africa&action-1=Deny_Inbound']]);
		$this->assertSame('Disabled', $result['before']['installedpackages']['pfblockerngafrica']['config'][0]['action'], 'before-state: Africa is Disabled');

		$this->assertSame('Deny_Inbound', $result['disk']['installedpackages']['pfblockerngafrica']['config'][0]['action'], 'the posted action is saved');
		$this->assertSame($result['before']['installedpackages']['pfblockerngeurope'], $result['disk']['installedpackages']['pfblockerngeurope'], 'another continent is as it was');
		$this->assertSame(['write'], self::eventNames($result));
	}

	/** @return array<string, array{string, array<string, mixed>, string, list<string>}> the type, the case that stores the group, its name, the texts shown */
	public static function openInboundRules(): array
	{
		[$protocol, $target] = ['group.error.permit_protocol', 'group.error.permit_target'];
		return [
			'an IPv4 group' => ['ipv4', ['bravo' => ['action' => 'Deny_Inbound']], 'Bravo', [$protocol, $target]],
			'an IPv4 group with the protocol any' => ['ipv4', ['bravo' => ['action' => 'Deny_Inbound', 'autoproto_in' => 'any', 'autoports_in' => 'on', 'aliasports_in' => 'Ports']], 'Bravo', ['rules.advanced.in.error.protocol', $protocol]],
			'an IPv4 group with a port and no protocol' => ['ipv4', ['bravo' => ['action' => 'Deny_Inbound', 'autoproto_in' => '', 'autoports_in' => 'on', 'aliasports_in' => 'Ports']], 'Bravo', ['rules.advanced.in.error.protocol', $protocol]],
			'an IPv4 group with a port alias that its box does not use' => ['ipv4', ['bravo' => ['action' => 'Deny_Inbound', 'autoproto_in' => 'tcp', 'aliasports_in' => 'Ports']], 'Bravo', [$target]],
			'an IPv4 group with a destination alias that its box does not use' => ['ipv4', ['bravo' => ['action' => 'Deny_Inbound', 'autoproto_in' => 'tcp', 'aliasaddr_in' => 'Hosts']], 'Bravo', [$target]],
			'an IPv4 group with both boxes on and no alias' => ['ipv4', ['bravo' => ['action' => 'Deny_Inbound', 'autoproto_in' => 'tcp', 'autoports_in' => 'on', 'autoaddr_in' => 'on']], 'Bravo', [$target]],
			'an IPv4 group with a protocol alone' => ['ipv4', ['bravo' => ['action' => 'Deny_Inbound', 'autoproto_in' => 'tcp']], 'Bravo', [$target]],
			'an IPv4 group with a port alias and a protocol without ports' => ['ipv4', ['bravo' => ['action' => 'Deny_Inbound', 'autoproto_in' => 'icmp', 'autoports_in' => 'on', 'aliasports_in' => 'Ports']], 'Bravo', [$target]],
			'a continent' => ['geoip', ['africa' => ['action' => 'Deny_Inbound']], 'Africa', [$protocol, $target]],
		];
	}

	/** @return array<string, mixed> the stored group or continent at row 1 */
	private static function rowOne(array $config, string $type): array
	{
		return $type === 'geoip' ? $config['installedpackages']['pfblockerngafrica']['config'][0] : self::group($config, 'Bravo', 'pfblockernggroupsv4');
	}

	/** Issue #6448: the summary refuses Permit Inbound and Permit Both for an inbound rule that the editors refuse, and stores nothing. */
	#[DataProvider('openInboundRules')]
	public function testTheSummaryRefusesAPermitWhoseInboundRuleWouldPassEverything(string $type, array $case, string $name, array $texts): void
	{
		foreach (['Permit_Inbound', 'Permit_Both'] as $action) {
			$result = $this->worker('plain', $case + ['type' => $type, 'post' => ['act' => 'update', 'type' => $type, 'postdata' => "aliasname-1={$name}&action-1={$action}"]]);

			$this->assertSame([...array_map('pfb_text', $texts), pfb_text('rules.permit_wan.error.impact')], $this->ajaxErrors($result));
			$this->assertSame('Deny_Inbound', self::rowOne($result['disk'], $type)['action'], 'the stored action stays');
			$this->assertSame([], $result['writes']);
		}
	}

	/** @return array<string, array{string, array<string, mixed>, string}> */
	public static function closedInboundRules(): array
	{
		$closed = ['action' => 'Deny_Inbound', 'autoproto_in' => 'tcp', 'autoports_in' => 'on', 'aliasports_in' => 'Ports'];
		return [
			'an IPv4 group with a protocol and a port' => ['ipv4', ['bravo' => $closed], 'Bravo'],
			'a continent with a protocol and a destination' => ['geoip', ['africa' => ['autoports_in' => '', 'aliasports_in' => '', 'autoaddr_in' => 'on', 'aliasaddr_in' => 'Hosts'] + $closed], 'Africa'],
		];
	}

	#[DataProvider('closedInboundRules')]
	public function testTheSummarySavesAPermitWhoseInboundRuleHasAProtocolAndATarget(string $type, array $case, string $name): void
	{
		$result = $this->worker('plain', $case + ['type' => $type, 'post' => ['act' => 'update', 'type' => $type, 'postdata' => "aliasname-1={$name}&action-1=Permit_Inbound"]]);

		$this->assertSame('Permit_Inbound', self::rowOne($result['disk'], $type)['action']);
	}

	/** A group that already holds such a permit keeps it: the summary posts every row, and another change of the page must still save. */
	public function testAStoredOpenPermitDoesNotRefuseAnotherChangeOfTheSummary(): void
	{
		$result = $this->worker('plain', ['type' => 'ipv4', 'bravo' => ['action' => 'Permit_Both'],
			'post' => ['act' => 'update', 'type' => 'ipv4', 'postdata' => 'aliasname-0=Alpha&action-0=Deny_Both&aliasname-1=Bravo&action-1=Permit_Both']]);

		$this->assertSame('Deny_Both', self::group($result['disk'], 'Alpha', 'pfblockernggroupsv4')['action']);
		$this->assertSame('Permit_Both', self::group($result['disk'], 'Bravo', 'pfblockernggroupsv4')['action']);
	}

	/** @return array<string, array{string, array<string, mixed>, string, list<string>, list<string>}> the type, the stored row, its name, the refused actions, the texts */
	public static function rowsThatTheirEditorRefuses(): array
	{
		$closed = ['action' => 'Deny_Inbound', 'autoproto_in' => 'tcp', 'autoaddr_in' => 'on', 'aliasaddr_in' => 'Hosts'];
		return [
			'Invert Source' => ['ipv4', ['bravo' => ['autoaddrnot_in' => 'on'] + $closed], 'Bravo', ['Deny_Both', 'Permit_Inbound'], [pfb_text('group.error.invert.in')]],
			'Invert Destination' => ['ipv4', ['bravo' => ['autoaddrnot_out' => 'on'] + $closed], 'Bravo', ['Permit_Outbound'], [pfb_text('group.error.invert.out')]],
			'a destination alias that pfSense no longer has' => ['ipv4', ['bravo' => ['aliasaddr_in' => 'Gone'] + $closed], 'Bravo', ['Permit_Inbound'],
				[pfb_text('rules.alias.error.missing', ['field' => pfb_text('rules.alias.destination_in')])]],
			'a continent without a country' => ['geoip', ['africa' => ['countries4' => ''] + $closed], 'Africa', ['Deny_Both', 'Permit_Inbound'], [pfb_text('geoip.error.no_countries')]],
		];
	}

	/** Issue #6549: a change of action in the summary gets the checks that the editor of the row makes on its stored settings. */
	#[DataProvider('rowsThatTheirEditorRefuses')]
	public function testTheSummaryRefusesAChangeOfActionThatTheEditorOfTheRowRefuses(string $type, array $case, string $name, array $actions, array $texts): void
	{
		foreach ($actions as $action) {
			$result = $this->worker('plain', $case + ['type' => $type, 'post' => ['act' => 'update', 'type' => $type, 'postdata' => "aliasname-1={$name}&action-1={$action}"]]);

			$this->assertSame($texts, $this->ajaxErrors($result), $action);
			$this->assertSame('Deny_Inbound', self::rowOne($result['disk'], $type)['action'], 'the stored action stays');
			$this->assertSame([], $result['writes']);
		}
	}

	/** Turning a row off is never refused. */
	#[DataProvider('rowsThatTheirEditorRefuses')]
	public function testTheSummaryTurnsOffARowThatItsEditorRefuses(string $type, array $case, string $name, array $actions, array $texts): void
	{
		$result = $this->worker('plain', $case + ['type' => $type, 'post' => ['act' => 'update', 'type' => $type, 'postdata' => "aliasname-1={$name}&action-1=Disabled"]]);

		$this->assertSame('Disabled', self::rowOne($result['disk'], $type)['action']);
	}

	/** A Permit Outbound has no inbound rule, so the summary saves it. */
	public function testTheSummarySavesAPermitOutbound(): void
	{
		$result = $this->worker('plain', ['type' => 'ipv4', 'post' => ['act' => 'update', 'type' => 'ipv4', 'postdata' => 'aliasname-1=Bravo&action-1=Permit_Outbound']]);

		$this->assertSame('Permit_Outbound', self::group($result['disk'], 'Bravo', 'pfblockernggroupsv4')['action']);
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
			'a logging change' => [['postdata' => 'block_response-1=nxdomain&block_log-1=off']],
			'a reorder' => [['ids' => 'ids[0]=r1&ids[1]=r0']],
			'a reorder whose postdata names only one row' => [['ids' => 'ids[0]=r1&ids[1]=r0', 'postdata' => 'aliasname-1=Bravo']],
		];
	}

	/** @param array<string, string> $post */
	#[DataProvider('unnamedUpdates')]
	public function testAnUpdateThatPostsNoGroupNameForARowItChangesIsRefused(array $post): void
	{
		$result = $this->worker('plain', ['post' => ['act' => 'update', 'type' => 'dnsbl', 'rowid' => '0'] + $post]);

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
		$result = $this->worker('first_deleted_before', ['post' => ['act' => 'update', 'type' => 'dnsbl', 'rowid' => '0'] + $post]);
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
		$result = $this->worker('plain', ['post' => ['act' => 'update', 'type' => 'dnsbl', 'rowid' => '0'] + $post]);

		$this->assertStringContainsString($says, $this->ajaxErrors($result)[0] ?? '');
		$this->assertSame([], $result['writes']);
		$this->assertSame($result['before'], $result['disk'], 'nothing is saved');
	}

	/** @return array<string, array{string}> an `ids` that names its first row in a way the Groups list never posts (it posts rN), the second row r0 */
	public static function handBuiltIds(): array
	{
		return [
			'a bare number' => ['ids[0]=1&ids[1]=r0', '1 does not name a row of the table'],
			'a trailing r' => ['ids[0]=r1r&ids[1]=r0', 'r1r does not name a row of the table'],
			'a doubled r' => ['ids[0]=rr1&ids[1]=r0', 'rr1 does not name a row of the table'],
			'an r without digits' => ['ids[0]=r&ids[1]=r0', 'r does not name a row of the table'],
			'a negative number' => ['ids[0]=r-1&ids[1]=r0', 'r-1 does not name a row of the table'],
			'a trailing space' => ['ids[0]=r1%20&ids[1]=r0', 'r1  does not name a row of the table'],
			'an array' => ['ids[0][]=r1&ids[1]=r0', 'the name of a row is not text'],
			'another letter than r' => ['ids[0]=x1&ids[1]=r0', 'x1 does not name a row of the table'],
			'an upper-case R' => ['ids[0]=R1&ids[1]=r0', 'R1 does not name a row of the table'],
		];
	}

	#[DataProvider('handBuiltIds')]
	public function testAReorderWhoseRowIsNotWrittenAsRNIsRefusedEvenWithValidNamesForTheOtherRows(string $ids, string $why): void
	{
		// Given a reorder that swaps the two groups, whose second row is a plain r0 named correctly, and whose first row is hand-built
		$result = $this->worker('plain', ['post' => ['act' => 'update', 'type' => 'dnsbl', 'rowid' => '0', 'ids' => $ids, 'postdata' => 'aliasname-0=Alpha&aliasname-1=Bravo']]);
		$this->assertSame(['Alpha', 'Bravo'], self::names($result['before']), 'before-state: Alpha is row 0, Bravo row 1');

		// Then the AJAX error channel names the row, and the order is not written
		$errors = $this->ajaxErrors($result);
		$this->assertStringContainsString("The new order was not saved, because {$why}", implode("\n", $errors), 'the update says which part of ids it refused');
		$this->assertSame([], $result['writes']);
		$this->assertSame($result['before'], $result['disk'], 'nothing is saved');
		$this->assertFalse($result['pendingMarked']);
		$this->assertNull($result['settingsFailed'], 'Core is not told');
	}

	public function testAGeoipUpdateNamingAnotherContinentThanTheRowIsRefused(): void
	{
		// Given Africa at row 1, posted under Europe's name
		$result = $this->worker('plain', ['type' => 'geoip', 'post' => ['act' => 'update', 'type' => 'geoip', 'rowid' => '1', 'postdata' => 'aliasname-1=Europe&action-1=Deny_Inbound']]);

		$errors = $this->ajaxErrors($result);
		$this->assertStringContainsString('changed by another save', $errors[0] ?? '');
		$this->assertSame([], $result['writes']);
		$this->assertSame('Disabled', $result['disk']['installedpackages']['pfblockerngafrica']['config'][0]['action'], 'Africa keeps its action');
	}

	public function testAGeoipUpdateWithoutTheContinentNameIsRefused(): void
	{
		$result = $this->worker('plain', ['type' => 'geoip', 'post' => ['act' => 'update', 'type' => 'geoip', 'rowid' => '1', 'postdata' => 'action-1=Deny_Inbound']]);

		$this->assertStringContainsString('without its group name', $this->ajaxErrors($result)[0] ?? '');
		$this->assertSame([], $result['writes']);
		$this->assertSame($result['before'], $result['disk']);
	}

	/** The page puts these answers into the document as HTML. */
	public function testARefusedValueIsEscapedInTheAnswer(): void
	{
		foreach (['action', 'block_response', 'block_log'] as $field) {
			$result = $this->worker('plain', ['post' => ['act' => 'update', 'type' => 'dnsbl', 'rowid' => '1', 'postdata' => "aliasname-1=Bravo&{$field}-1=" . rawurlencode('<b>x</b>')]]);
			$errors = implode("\n", json_decode($result['output'], TRUE));
			$this->assertStringContainsString('&lt;b&gt;x&lt;/b&gt;', $errors);
			$this->assertStringNotContainsString('<b>', $errors);
		}
	}

	public function testAnUpdateLeavesTheStoredNameOfAGroupWithMarkupCharactersAsItIs(): void
	{
		// Given a group stored under a name with quote and markup characters (an imported or restored name), named as it is stored
		$name = 'Br"a<v>&o';
		$result = $this->worker('plain', ['bravoName' => $name, 'post' => ['act' => 'update', 'type' => 'dnsbl', 'rowid' => '1', 'postdata' => 'aliasname-1=' . rawurlencode($name) . '&action-1=Disabled']]);
		$this->assertSame($name, $result['before']['installedpackages']['pfblockernggroupsdnsbl']['config'][1]['aliasname'], 'before-state: the name is stored as it is');

		// Then the action is saved, and the name is not rewritten as the HTML-escaped text the update filters its values to
		$this->assertSame('', $result['output'], 'no error is printed');
		$this->assertSame('Disabled', $result['disk']['installedpackages']['pfblockernggroupsdnsbl']['config'][1]['action']);
		$this->assertSame($name, $result['disk']['installedpackages']['pfblockernggroupsdnsbl']['config'][1]['aliasname'], 'the name is the group\'s identity: it stays byte for byte');
	}

	#[DataProvider('refusedWrites')]
	public function testAnUpdateWhoseWriteFailsSaysSoAndTellsCoreNothing(string $scenario): void
	{
		$result = $this->worker($scenario, ['post' => ['act' => 'update', 'type' => 'dnsbl', 'rowid' => '1', 'postdata' => 'aliasname-1=Bravo&action-1=Disabled']]);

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
		$result = $this->worker('plain', ['get' => ['type' => 'dnsbl'], 'emptyFirstRow' => TRUE]);
		$this->assertSame(['(empty)', 'Alpha', 'Bravo'], self::names($result['before']), 'before-state: the request read the empty first row');

		// Then the empty row is removed
		$this->assertSame(['Alpha', 'Bravo'], self::names($result['disk']));
		$this->assertSame(['pfBlockerNG: Removed empty rowdata'], $result['writes']);
		$this->assertSame(['write'], self::eventNames($result));
		$this->assertTrue($result['returned'], 'the page goes on to render');
	}

	public function testAGroupListViewWithNothingToCleanWritesNothing(): void
	{
		$result = $this->worker('plain', ['get' => ['type' => 'dnsbl']]);

		$this->assertSame([], $result['events'], 'nothing is read or written');
		$this->assertSame([], $result['writes']);
		$this->assertTrue($result['returned']);
	}

	/** Issue #6162: an Exempt group takes no typed network that is too wide, so Core judges the switch to it; another action asks nothing. */
	public function testTheSwitchToExemptIsCheckedByCore(): void
	{
		$fault = ['field' => 'changes.feeds/ipv4.feeds[0].text', 'message' => 'm', 'code' => 'typed_exempt_size', 'params' => ['line' => 1, 'min' => 8, 'max' => 32, 'value' => '0.0.0.0/1']];
		$case = ['type' => 'ipv4', 'core' => ['socket' => $this->core(['ValidateSettings' => [400, ['error' => ['code' => 'invalid_argument', 'message' => 'x', 'fieldErrors' => [$fault]]]]])],
			'config' => ['installedpackages/pfblockerngfeedsv4/config' => [['id' => 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'name' => 'Typed', 'text' => base64_encode('0.0.0.0/1'), 'state' => 'Enabled']]]];
		$post = static fn(string $action): array => ['post' => ['act' => 'update', 'type' => 'ipv4', 'postdata' => "aliasname-1=Bravo&action-1={$action}"]];

		$result = $this->worker('plain', $case + $post('Exempt'));
		$this->assertSame(['Typed: Line 1: &quot;0.0.0.0/1&quot; is outside the size that a group with the action Exempt takes: /8 to /32.'], json_decode($result['output'], TRUE));
		$this->assertSame($result['before'], $result['disk']);

		$result = $this->worker('plain', $case + $post('Alias_Native'));
		$this->assertSame('', $result['output']);
		$this->assertSame('Alias_Native', self::group($result['disk'], 'Bravo', 'pfblockernggroupsv4')['action']);
	}

	// ----- Core's notice -----

	/** Start a Core stand-in on a socket that records into the timeline file, with $more answers; returns the socket. */
	private function core(array $more = []): string
	{
		$socket = "{$this->dir}/api.sock";
		$script = ['SettingsChanged' => [200, ['initialized' => TRUE, 'revision' => 4, 'projections' => []]]] + $more;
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
