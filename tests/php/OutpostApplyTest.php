<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/ProcessRunner.php';

/**
 * issue #4037 (slice 8e): the version 2 apply. Core's request on stdin names the resources to apply; the Outpost fetches each
 * from the Core API, brings its mirror and its pf table to the generation served, keeps its cursor, and reports per resource
 * on fd 3 (docs/misc/core-api-protocol.md, "Update command, version 2").
 *
 * Each scenario runs in the child process of corpus A (support/OutpostApplyCorpusWorker.php) over the PHPUnit doubles, with
 * everything it writes under its own directory: a first step runs today's update pass to build the alias, its rules and its
 * table, and a later step runs the version 2 apply against a Core API served by support/CoreApiStandIn.php from a script.
 */
#[CoversFunction('pfb_outpost_apply')]
#[CoversFunction('pfb_core_update_serve')]
final class OutpostApplyTest extends TestCase
{
	private const ABUSE = 'ip-set/Abuse/ipv4';

	private const BETA = 'ip-set/Beta/ipv4';

	private const OLD = ['192.0.2.1', '192.0.2.2', '198.51.100.0/24'];

	private const NEW = ['192.0.2.1', '198.51.100.0/24', '203.0.113.9'];

	/** @var list<string> */
	private array $dirs = [];

	protected function tearDown(): void
	{
		foreach ($this->dirs as $dir) {
			rmdir_recursive($dir);
		}
	}

	// ---- scenario builders --------------------------------------------------------------------

	/** $lines as a body: one member per line in byte order, each ending in a newline. */
	private static function body(array $lines): string
	{
		sort($lines, SORT_STRING);
		return implode('', array_map(static fn (string $l): string => "{$l}\n", $lines));
	}

	private static function digest(array $lines): string
	{
		return hash('xxh128', self::body($lines));
	}

	/** An IP group of config.xml with an AS number, so it is an alias the configuration expects. */
	private static function group(string $name, string $action = 'Deny_Both'): array
	{
		return ['aliasname' => $name, 'action' => $action, 'cron' => 'EveryDay', 'aliaslog' => 'enabled', 'autoproto_in' => '',
			'autoproto_out' => '', 'agateway_in' => 'default', 'agateway_out' => 'default',
			'item' => [['kind' => 'asn', 'asn' => 'AS64500', 'state' => 'Enabled', 'name' => 'AS64500_Example']]];
	}

	/**
	 * The first step: an apply that fetches each group's set whole builds the groups' aliases, rules and tables, as the
	 * first Update after the cutover (#3977) does. Each set holds one address. The step after it starts with no
	 * cursor file unless it writes one (runSteps()): the scenarios were written against a first step that kept none.
	 */
	private static function prime(array $groups): array
	{
		$directions = ['Deny_Inbound' => ['ingress'], 'Deny_Outbound' => ['egress']];
		$resources = $core = [];
		foreach ($groups as $group) {
			$id = "ip-set/{$group['aliasname']}/ipv4";
			$resource = self::resource($id, '1', 1, self::requested($group['action']));
			if (isset($resource['direction'])) {
				$resource['direction'] = $directions[$group['action']] ?? $resource['direction'];
			}
			$resources[] = $resource;
			array_push($core, self::full($id, '1', ['192.0.2.1']), self::text(['192.0.2.1']));
		}
		return ['config' => ['installedpackages/pfblockernggroupsv4/config' => $groups,
			'installedpackages/pfblockerng/config/0/pfb_alias_delta_mode' => 'delta'],
			'apply' => ['request' => self::request($resources), 'core' => $core], 'prime' => TRUE];
	}

	/** The files and kernel table of an alias at a generation the cursor file records. */
	private static function at(array $cursors): array
	{
		$files = [];
		$kernel = [];
		$entries = [];
		foreach ($cursors as $id => [$generation, $lines]) {
			$alias = pfb_core_update_v2_alias($id);
			$files["{aliasdir}/{$alias}.txt"] = explode("\n", rtrim(self::body($lines), "\n"));
			$kernel[$alias] = 'mirror';
			$entries[$id] = ['generation' => $generation, 'digest' => self::digest($lines), 'entries' => count($lines)];
		}
		$files['{outpostdir}/pfb_apply_cursors.json'] = [json_encode(['schema' => 1, 'resources' => $entries], JSON_UNESCAPED_SLASHES)];
		return ['files' => $files, 'kernel' => $kernel];
	}

	private static function request(array $resources, array $more = []): array
	{
		return array_replace(['version' => 2, 'trigger' => 'manual', 'scope' => 'ip', 'resources' => $resources], $more);
	}

	private static function resource(string $id, string $generation, int $entries, string $action = 'deny'): array
	{
		return ['id' => $id, 'generation' => $generation, 'action' => $action, 'entries' => $entries]
			+ ($action === 'alias_only' ? [] : ['direction' => ['ingress', 'egress']]);
	}

	/** The request's action for a group's. */
	private static function requested(string $action): string
	{
		return str_starts_with($action, 'Alias_') ? 'alias_only' : strtolower(strstr($action, '_', TRUE));
	}

	private static function items(string $id, array $item): array
	{
		return ['status' => 200, 'type' => 'application/json', 'body' => json_encode(['resources' => [$id => $item]])];
	}

	private static function full(string $id, string $generation, array $lines): array
	{
		return self::items($id, ['kind' => 'full', 'generation' => $generation, 'digest' => self::digest($lines), 'entries' => count($lines),
			'metadata' => ['action' => 'deny']]);
	}

	private static function delta(string $id, string $generation, string $from, array $add, array $remove, array $result): array
	{
		return self::items($id, ['kind' => 'delta', 'generation' => $generation, 'from' => $from, 'addEntries' => count($add),
			'removeEntries' => count($remove), 'digest' => self::digest($result), 'entries' => count($result),
			'metadata' => ['action' => 'deny']]);
	}

	private static function unchanged(string $id, string $generation): array
	{
		return self::items($id, ['kind' => 'unchanged', 'generation' => $generation]);
	}

	private static function text(array $lines): array
	{
		return ['status' => 200, 'type' => 'text/plain; charset=utf-8', 'body' => $lines === [] ? '' : self::body($lines)];
	}

	/** The scenario's steps, run by the corpus worker; one record per step. */
	private function runSteps(array $steps): array
	{
		$work = sys_get_temp_dir() . '/pfb_outpost_v2_' . bin2hex(random_bytes(6));
		mkdir($work, 0700, TRUE);
		$this->dirs[] = $work;
		if (!empty($steps[0]['prime'])) {
			unset($steps[0]['prime']);
			$steps[1]['files']['{outpostdir}/pfb_apply_cursors.json'] ??= NULL;
		}
		file_put_contents("{$work}/scenario.json", json_encode(['description' => 'OutpostApplyTest', 'steps' => $steps], JSON_THROW_ON_ERROR));
		$process = pfb_test_run_process([PHP_BINARY, __DIR__ . '/support/OutpostApplyCorpusWorker.php', "{$work}/scenario.json", $work,
			"{$work}/result.json"], 300.0);
		$this->assertSame(0, $process['exit'], "the worker failed: {$process['stderr']}");
		$records = json_decode((string) file_get_contents("{$work}/result.json"), TRUE, 64, JSON_THROW_ON_ERROR);
		$this->assertCount(count($steps), $records);
		return $records;
	}

	/** The step that builds the groups, then the apply step: the apply's record. */
	private function applyOnce(array $apply, array $groups = ['Abuse']): array
	{
		return $this->runSteps([self::prime(array_map(static fn (string $name): array => self::group($name), $groups)), $apply])[1];
	}

	/** @return list<array{0: string, 1: string}> the id and stage of each failed resource on the record's result line */
	private static function failedPairs(array $record): array
	{
		return array_map(static fn (array $f): array => [$f['id'], $f['stage']], $record['resultLines'][0]['failed'] ?? []);
	}

	/** The table-changing pfctl calls of a record, each with the lines of its -f file. */
	private static function pushes(array $record): array
	{
		return array_values(array_filter($record['pfctl'], static fn (array $call): bool =>
			preg_match('/ -T (add|delete|replace|kill)\b/', $call['call']) === 1));
	}

	/** @return array<string, string> id => generation of the cursor file */
	private static function generations(array $record): array
	{
		return array_map(static fn (array $c): string => $c['generation'], $record['cursors']['resources'] ?? []);
	}

	// ---- the coverage matrix and the cursors ---------------------------------------------------

	/** WHEN a delta is applied THEN the mirror's digest equals the reply's and the table equals the canonical set. */
	public function testADeltaIsAppliedFromItsPartsAndAdvancesTheCursor(): void
	{
		$apply = self::at([self::ABUSE => ['1', self::OLD]]) + ['pendingToken' => 'tok-1', 'apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)], ['scope' => 'both', 'pendingToken' => 'tok-1']),
			'core'    => [self::delta(self::ABUSE, '2', '1', ['203.0.113.9'], ['192.0.2.2'], self::NEW), self::text(['203.0.113.9']),
				self::text(['192.0.2.2'])],
		]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame(0, $r['coreServed'], 'Core served the GetResources item and both parts');
		$this->assertSame(['resources' => [self::ABUSE => ['generation' => '1', 'digest' => self::digest(self::OLD)]]], $r['coreRequests'][0]['params'],
			'the cursor sent is the stored generation with the digest of the mirror on disk');
		$this->assertSame([['call' => '-t pfB_Abuse_v4 -T add -f <tmp>/pfb_add_*', 'lines' => ['203.0.113.9']],
			['call' => '-t pfB_Abuse_v4 -T delete -f <tmp>/pfb_del_*', 'lines' => ['192.0.2.2']]],
			array_map(static fn (array $c): array => ['call' => (string) preg_replace('#-f \S+/(pfb_(?:add|del)_)\S*#', '-f <tmp>/$1*', $c['call']), 'lines' => $c['lines']], self::pushes($r)),
			'mode delta: the add part, then the remove part');
		$this->assertSame(self::NEW, $r['mirrors']['pfB_Abuse_v4.txt']);
		$this->assertSame(self::digest(self::NEW), hash('xxh128', self::body($r['mirrors']['pfB_Abuse_v4.txt'])));
		$this->assertSame(self::NEW, $r['kernel']['pfB_Abuse_v4'], 'pfctl -T show equals the canonical set');
		$this->assertSame(['schema' => 1, 'resources' => [self::ABUSE => ['generation' => '2', 'digest' => self::digest(self::NEW), 'entries' => 3]]],
			$r['cursors']);
		$this->assertSame([['version' => 2, 'applied' => [self::ABUSE => '2'], 'changedAliases' => ['pfB_Abuse_v4'], 'ipChanged' => FALSE,
			'dnsblChanged' => FALSE]], $r['resultLines']);
		$this->assertFalse($r['pending'], "the request's pending token is settled");
	}

	/** A full reply, or no cursor for the table, replaces the table from the new mirror whatever the mode. */
	public function testAFullReplyReplacesTheTable(): void
	{
		$apply = ['apply' => [
			'request' => self::request([self::resource(self::ABUSE, '5', 3)]),
			'core'    => [self::full(self::ABUSE, '5', self::NEW), self::text(self::NEW)],
		]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame(['resources' => [self::ABUSE => []]], $r['coreRequests'][0]['params'], 'no cursor: the empty cursor');
		$this->assertCount(1, self::pushes($r));
		$this->assertStringContainsString('-t pfB_Abuse_v4 -T replace -f ', self::pushes($r)[0]['call']);
		$this->assertSame(self::NEW, self::pushes($r)[0]['lines']);
		$this->assertSame(self::NEW, $r['kernel']['pfB_Abuse_v4']);
		$this->assertSame([self::ABUSE => '5'], self::generations($r));
		$this->assertSame([self::ABUSE => '5'], $r['resultLines'][0]['applied']);
	}

	/** An unchanged reply fetches nothing and calls no pfctl; the resource is applied at its generation. */
	public function testAnUnchangedResourceIsNeitherFetchedNorPushed(): void
	{
		$apply = self::at([self::ABUSE => ['2', self::OLD]]) + ['apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)]),
			'core'    => [self::unchanged(self::ABUSE, '2')],
		]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertCount(1, $r['coreRequests'], 'no GetResourceBody');
		$this->assertSame([], self::pushes($r));
		$this->assertSame([['version' => 2, 'applied' => [self::ABUSE => '2'], 'ipChanged' => FALSE]], $r['resultLines']);
	}

	/** WHEN pfctl fails for one table THEN its cursor stays, the others advance, the exit status is 1, and the pending marker is kept. */
	public function testOneFailedTableKeepsItsCursorWhileTheOthersAdvance(): void
	{
		$apply = self::at([self::ABUSE => ['1', self::OLD], self::BETA => ['1', self::OLD]]) + ['pendingToken' => 'tok-2',
			'pfctlFail' => ['pfB_Beta_v4.add'], 'apply' => [
				'request' => self::request([self::resource(self::ABUSE, '2', 3), self::resource(self::BETA, '2', 3)], ['pendingToken' => 'tok-2']),
				'core'    => [self::delta(self::ABUSE, '2', '1', ['203.0.113.9'], ['192.0.2.2'], self::NEW), self::text(['203.0.113.9']),
					self::text(['192.0.2.2']), self::delta(self::BETA, '2', '1', ['203.0.113.9'], ['192.0.2.2'], self::NEW),
					self::text(['203.0.113.9']), self::text(['192.0.2.2'])],
			]];
		$r = $this->applyOnce($apply, ['Abuse', 'Beta']);

		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertSame([self::ABUSE => '2', self::BETA => '1'], self::generations($r));
		$this->assertSame([self::ABUSE => '2'], $r['resultLines'][0]['applied']);
		$this->assertSame([[self::BETA, 'apply']], self::failedPairs($r));
		$this->assertTrue($r['pending'], 'a failed apply settles no pending change');
	}

	// ---- deferral ------------------------------------------------------------------------------

	/** @return array<string, array{array<string, mixed>}> an apply step that cannot reach every resource */
	public static function deferrals(): array
	{
		return [
			'the apply lock is held'       => [['lockHeld' => TRUE]],
			'the Core API does not answer' => [[]],
		];
	}

	/** WHEN the apply lock is held or the Core API does not answer THEN the apply exits 75, writes no result line and moves nothing. */
	#[DataProvider('deferrals')]
	public function testADeferredApplyWritesNoResultLineAndMovesNothing(array $apply): void
	{
		$r = $this->applyOnce(self::at([self::ABUSE => ['1', self::OLD]]) + ['apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)])] + $apply]);

		$this->assertSame(PFB_EXIT_LOCKED, $r['exit'], $r['log']);
		$this->assertSame([], $r['resultLines']);
		$this->assertSame([self::ABUSE => '1'], self::generations($r));
		$this->assertSame([], self::pushes($r));
		$this->assertSame(self::OLD, $r['mirrors']['pfB_Abuse_v4.txt']);
	}

	/** @return array<string, array{0: array<string, mixed>, 1: int, 2: bool}> a step of the apply trigger that does not complete, its exit status, and whether it puts the flag back */
	public static function applyTriggersThatDoNotComplete(): array
	{
		$request = self::request([self::resource(self::ABUSE, '2', 3)], ['trigger' => 'apply']);
		return [
			'deferred: Core does not answer' => [['apply' => ['request' => $request]], PFB_EXIT_LOCKED, TRUE],
			'failed: pfctl fails for the table' => [['pfctlFail' => ['pfB_Abuse_v4.add'], 'apply' => ['request' => $request,
				'core' => [self::delta(self::ABUSE, '2', '1', ['203.0.113.9'], ['192.0.2.2'], self::NEW), self::text(['203.0.113.9']),
					self::text(['192.0.2.2'])]]], 1, FALSE],
		];
	}

	/**
	 * The apply trigger clears the due-ledger flag first and puts it back when the apply defers; a failed apply leaves it clear,
	 * as Core owes it (issue #4598).
	 */
	#[DataProvider('applyTriggersThatDoNotComplete')]
	public function testTheApplyTriggerClearsTheDueFlagAndRestoresItWhenTheApplyDoesNotComplete(array $step, int $exit, bool $restored): void
	{
		$incomplete = self::at([self::ABUSE => ['1', self::OLD]]) + ['pending' => TRUE] + $step;
		$applied = ['pending' => TRUE, 'apply' => ['request' => self::request([self::resource(self::ABUSE, '2', 3)], ['trigger' => 'apply']),
			'core' => [self::unchanged(self::ABUSE, '2')]]];
		[, $i, $a] = $this->runSteps([self::prime([self::group('Abuse')]), $incomplete, self::at([self::ABUSE => ['2', self::OLD]]) + $applied]);

		$this->assertSame($exit, $i['exit'], $i['log']);
		$this->assertFalse($i['fetches']['ledgerPending'], 'the flag is clear before the apply fetches anything');
		$this->assertSame($restored, $i['ledgerPending'], 'a deferred apply keeps the pending apply flag; a failed one is Core\'s to retry');
		$this->assertSame(0, $a['exit'], $a['log']);
		$this->assertFalse($a['fetches']['ledgerPending'], 'the flag is clear before the apply fetches anything');
		$this->assertFalse($a['ledgerPending'], 'a completed apply clears it');
	}

	// ---- the pending marker --------------------------------------------------------------------

	/** WHEN a change is marked pending while the apply runs THEN the marker survives; only the request's pendingToken is settled. */
	public function testAChangeMarkedAfterTheSnapshotSurvivesTheApply(): void
	{
		$apply = self::at([self::ABUSE => ['2', self::OLD]]) + ['pendingToken' => 'tok-newer', 'apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)], ['pendingToken' => 'tok-older']),
			'core'    => [self::unchanged(self::ABUSE, '2')],
		]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertTrue($r['pending'], 'the later mark is still pending');
	}

	/** @return array<string, array{0: string, 1: array<string, mixed>, 2: ?string, 3: string, 4: bool, 5?: string}> trigger, the step's pending state, the request's token, the apply record after, still pending, the scope */
	public static function triggersThatSettle(): array
	{
		return [
			// issue #6095: these two build all of a change that waits, as an apply does
			'a retry with the change it read'        => ['retry', ['pendingToken' => 'tok-7', 'due' => TRUE], 'tok-7', 'applied', FALSE, 'both'],
			'a scheduled Update with the change it read' => ['scheduled', ['pendingToken' => 'tok-7', 'due' => TRUE], 'tok-7', 'applied', FALSE, 'both'],
			// a change marked after they read the settings
			'a retry that hands no token'            => ['retry', ['pending' => TRUE], NULL, 'waiting', TRUE, 'both'],
			'a scheduled Update that hands no token' => ['scheduled', ['pending' => TRUE], NULL, 'waiting', TRUE, 'both'],
			// a change marked after they read the token of the one before
			'a retry with an older token'            => ['retry', ['pendingToken' => 'tok-8', 'due' => TRUE], 'tok-7', 'waiting', TRUE, 'both'],
			'a scheduled Update with an older token' => ['scheduled', ['pendingToken' => 'tok-8', 'due' => TRUE], 'tok-7', 'waiting', TRUE, 'both'],
			'a manual Update with an older token'    => ['manual', ['pendingToken' => 'tok-8', 'due' => TRUE], 'tok-7', 'waiting', TRUE, 'both'],
			'an apply Update with an older token'    => ['apply', ['pendingToken' => 'tok-8', 'due' => TRUE], 'tok-7', 'waiting', TRUE, 'both'],
			'a manual Update walks every feed'       => ['manual', ['pendingToken' => 'tok-7', 'due' => TRUE], 'tok-7', 'applied', FALSE, 'both'],
			'a manual Update of one scope'           => ['manual', ['pending' => TRUE], NULL, 'waiting', TRUE, 'ip'],
			// issue #5831: a Reload beside a Domain/AS list, which it does not resolve
			'a manual Update that hands no token'    => ['manual', ['pending' => TRUE], NULL, 'waiting', TRUE, 'both'],
			// the due flag alone, so that the scope decides, not the change that waits
			'a retry with nothing marked'            => ['retry', ['due' => TRUE], NULL, 'applied', FALSE, 'both'],
			'a scheduled Update with nothing marked' => ['scheduled', ['due' => TRUE], NULL, 'applied', FALSE, 'both'],
			'one scope with nothing marked'          => ['manual', ['due' => TRUE], NULL, 'waiting', FALSE, 'ip'],
			'both scopes with nothing marked'        => ['manual', ['due' => TRUE], NULL, 'applied', FALSE, 'both'],
			'an apply Update builds what is pending' => ['apply', ['pendingToken' => 'tok-7', 'due' => TRUE], 'tok-7', 'applied', FALSE, 'both'],
		];
	}

	/**
	 * issues #4621 and #6095: only an Update of both scopes builds all of a pending change, so only that one settles it. WHEN an HA receive
	 * waits for its apply and that of a one-scope manual Update, or of an Update that does not hand its token (issue #5831), completes THEN the
	 * receive's apply record stays waiting and the change stays pending, the due flag included.
	 */
	#[DataProvider('triggersThatSettle')]
	public function testOnlyAnUpdateOfBothScopesSettlesAReceivesPendingChange(string $trigger, array $pending, ?string $token, string $record, bool $still,
	    string $scope = 'ip'): void
	{
		$apply = self::at([self::ABUSE => ['2', self::OLD]]) + ['openRecord' => TRUE] + $pending + ['apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)], ['trigger' => $trigger, 'scope' => $scope, 'pendingToken' => $token]),
			'core'    => [self::unchanged(self::ABUSE, '2')],
		]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame($record, $r['applyRecord']['outcome'] ?? NULL, "a {$trigger} Update's apply record");
		$this->assertSame($still, $r['pending'], "after a {$trigger} Update, the change is pending");
		$this->assertSame($record === 'waiting' && $trigger !== 'apply', $r['ledgerPending'],
			"the due flag after a {$trigger} Update: an apply takes it as it starts");
	}

	/**
	 * issue #4263 (owner, 2026-11-23): WHEN the pending marker holds a token that is not 1 to 64 printable ASCII characters, and
	 * Core hands it back THEN the apply replaces the token by a fresh mark, files an issue the status page shows, and applies the
	 * request; what was pending stays pending for the next apply to settle.
	 */
	public function testAMarkerWithAnInvalidTokenIsDiscardedAndTheApplyProceeds(): void
	{
		$bad = "bad token\n";
		$apply = self::at([self::ABUSE => ['1', self::OLD]]) + ['pendingToken' => $bad, 'apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)], ['pendingToken' => $bad]),
			'core'    => [self::full(self::ABUSE, '2', self::NEW), self::text(self::NEW)],
		]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame([self::ABUSE => '2'], self::generations($r), 'the request was applied');
		$this->assertSame(self::NEW, $r['kernel']['pfB_Abuse_v4']);
		$this->assertTrue($r['pending'], 'the marker holds a fresh mark, still pending');
		$entry = json_decode($r['syncStatus']['pfb_sync_status.json'] ?? '{}', TRUE)['ip']['pending-marker']['core'] ?? NULL;
		$this->assertIsArray($entry, 'the status page shows the issue: ' . ($r['syncStatus']['pfb_sync_status.json'] ?? 'no ledger'));
		$this->assertStringStartsWith('pending_token_invalid: ', $entry['message']);
		$this->assertNotEmpty(array_filter($r['notices'], static fn (array $n): bool => str_contains($n['notice'], 'pending-marker')),
			'the issue is filed as a notice');
	}

	/** An empty marker is a mark still to be versioned, not a bad token: the apply keeps it and files no issue for it. */
	public function testAnEmptyMarkerIsNoBadTokenAndIsKept(): void
	{
		$apply = self::at([self::ABUSE => ['2', self::OLD]]) + ['pendingToken' => '', 'apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)]),
			'core'    => [self::unchanged(self::ABUSE, '2')],
		]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertTrue($r['pending'], 'the empty marker is still pending');
		$this->assertStringNotContainsString('pending-marker', $r['syncStatus']['pfb_sync_status.json'] ?? '');
	}

	/**
	 * issue #4599: GIVEN the resync recorded an install lifecycle, WHEN an Update carrying it applies THEN the record is
	 * dropped.
	 */
	public function testAnAppliedUpdateDropsTheLifecycleItCarried(): void
	{
		$lifecycle = ['lifecycle' => 'install', 'pkgOp' => 'upgrade'];
		$apply = self::at([self::ABUSE => ['2', self::OLD]]);
		$apply['files']['{outpostdir}/pfb_resync_lifecycle.json'] = [json_encode($lifecycle)];
		$apply['apply'] = ['request' => self::request([self::resource(self::ABUSE, '2', 3)], ['lifecycle' => $lifecycle]),
			'core' => [self::unchanged(self::ABUSE, '2')]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertFalse($r['lifecycleRecorded']);
	}

	/**
	 * issue #4599: GIVEN the resync recorded an install lifecycle, WHEN the Update carrying it defers (Core
	 * serves no resource body) THEN the record stays: a deferred Update runs no post hook, and the next apply carries it again.
	 */
	public function testADeferredUpdateKeepsTheLifecycleItCarried(): void
	{
		$lifecycle = ['lifecycle' => 'install', 'pkgOp' => 'upgrade'];
		$apply = self::at([self::ABUSE => ['1', self::OLD]]);
		$apply['files']['{outpostdir}/pfb_resync_lifecycle.json'] = [json_encode($lifecycle)];
		$apply['apply'] = ['request' => self::request([self::resource(self::ABUSE, '2', 3)], ['lifecycle' => $lifecycle])];
		$r = $this->applyOnce($apply);

		$this->assertSame(PFB_EXIT_LOCKED, $r['exit'], $r['log']);
		$this->assertTrue($r['lifecycleRecorded'], 'the deferred Update dropped the install lifecycle it carried');
	}

	/**
	 * issue #4599: GIVEN the resync recorded an install lifecycle, WHEN the apply carrying it fails THEN the record stays: a
	 * failed apply runs no post hook either, and the apply Core owes (#4598) carries it again.
	 */
	public function testAFailedApplyKeepsTheLifecycleItCarried(): void
	{
		$lifecycle = ['lifecycle' => 'install', 'pkgOp' => 'upgrade'];
		$apply = ['files' => ['{outpostdir}/pfb_resync_lifecycle.json' => [json_encode($lifecycle)]],
			'apply' => ['request' => self::request([self::resource('ip-set/Ghost/ipv4', '1', 3)], ['lifecycle' => $lifecycle])]];
		$r = $this->applyOnce($apply);

		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertTrue($r['lifecycleRecorded'], 'the failed apply dropped the install lifecycle it carried');
	}

	// ---- issues --------------------------------------------------------------------------------

	/**
	 * WHEN the request carries issues THEN each appears once as a notice and as an ADR-61 ledger entry of its stage, and a later
	 * clean request closes them. A message of 900 KiB with markup reaches both as text of at most 1,024 bytes.
	 */
	public function testIssuesAreFiledOnceAndAClearRequestClosesThem(): void
	{
		$issue = ['resource' => 'feed/ipv4:Foo_v4', 'stage' => 'download', 'code' => 'curl_incomplete',
			'message' => str_repeat('<b>broken</b> ', intdiv(900 * 1024, 14))];
		$with = ['apply' => ['request' => self::request([], ['issues' => [$issue]])]];
		$clear = ['apply' => ['request' => self::request([])]];
		[, $first, $again, $closed] = $this->runSteps([self::prime([self::group('Abuse')]), $with, $with, $clear]);

		// the notices of the issue: over the doubles the copied-object detector also files one on a node's second apply (a reread
		// config.xml gives a rule's tracker as a string, the double keeps the integer), as today's update pass does
		$mine = static fn (array $record): array => array_values(array_filter($record['notices'],
			static fn (array $n): bool => str_contains($n['notice'], 'feed/ipv4:Foo_v4')));
		$this->assertSame(0, $first['exit'], $first['log']);
		$this->assertCount(1, $mine($first), 'the issue is filed as a notice');
		$notice = $mine($first)[0]['notice'];
		$this->assertStringContainsString('feed/ipv4:Foo_v4', $notice);
		$this->assertStringContainsString('<b>broken</b>', $notice, 'markup reaches the notice as text');
		// each carries the message after a prefix of its own: the message itself is what the limit bounds
		$shown = 'pfBlockerNG Update [ feed/ipv4:Foo_v4 ] download curl_incomplete: ';
		$this->assertStringStartsWith($shown, $notice);
		$this->assertGreaterThan(1000, strlen($notice) - strlen($shown), 'before: the message was cut, not dropped');
		$this->assertLessThanOrEqual(PFB_CORE_UPDATE_V2_MESSAGE_BYTES, strlen($notice) - strlen($shown), 'the notice\'s message is bounded');
		$ledger = json_decode($first['syncStatus']['pfb_sync_status.json'], TRUE);
		$entry = $ledger['ip']['feed/ipv4:Foo_v4']['download'] ?? NULL;
		$this->assertIsArray($entry, 'the issue is an ADR-61 entry of its stage: ' . $first['syncStatus']['pfb_sync_status.json']);
		$this->assertStringStartsWith('curl_incomplete: ', $entry['message']);
		$this->assertLessThanOrEqual(PFB_CORE_UPDATE_V2_MESSAGE_BYTES, strlen($entry['message']) - strlen('curl_incomplete: '), 'the entry\'s message is bounded');

		$this->assertSame([], $mine($again), 'an issue already filed is not filed again');
		$this->assertArrayHasKey('feed/ipv4:Foo_v4', json_decode($again['syncStatus']['pfb_sync_status.json'], TRUE)['ip'] ?? []);

		$this->assertArrayNotHasKey('feed/ipv4:Foo_v4', json_decode($closed['syncStatus']['pfb_sync_status.json'] ?? '{}', TRUE)['ip'] ?? [],
			'a clean request closes the entry it opened');
	}

	// ---- resources the apply refuses -----------------------------------------------------------

	/** An id that maps to no alias the configuration expects is not applied: it fails with stage apply and is never fetched. */
	public function testAResourceOfNoConfiguredAliasFails(): void
	{
		$apply = ['apply' => ['request' => self::request([self::resource('ip-set/Ghost/ipv4', '1', 3)])]];
		$r = $this->applyOnce($apply);

		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertSame(0, $r['fetches']['calls'], 'nothing was fetched');
		$this->assertSame([['ip-set/Ghost/ipv4', 'apply']], self::failedPairs($r));
	}

	/** A full body that would exceed the firewall's table entries limit is not fetched and fails with stage apply. */
	public function testAResourceOverTheTableEntriesLimitIsNotFetched(): void
	{
		$apply = ['apply' => ['request' => self::request([self::resource(self::ABUSE, '9', 3000000)])]];
		$r = $this->applyOnce($apply);

		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertSame(0, $r['fetches']['calls'], 'nothing was fetched');
		$this->assertSame([[self::ABUSE, 'apply']], self::failedPairs($r));
		$this->assertStringContainsString('table entries limit', $r['resultLines'][0]['failed'][0]['message']);
	}

	/** A resource whose action disagrees with the settings is not applied and keeps its cursor. */
	public function testAResourceWhoseActionIsNotTheSettingsFails(): void
	{
		$apply = self::at([self::ABUSE => ['1', self::OLD]]) + ['apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3, 'permit')])]];
		$r = $this->applyOnce($apply);

		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertSame(0, $r['fetches']['calls'], 'nothing was fetched');
		$this->assertSame([[self::ABUSE, 'apply']], self::failedPairs($r));
		$this->assertSame([self::ABUSE => '1'], self::generations($r));
	}

	// ---- removal -------------------------------------------------------------------------------

	/** A removed resource's table is killed, its mirror unlinked and its cursor dropped; the removal is reported. */
	public function testARemovedResourceIsTornDown(): void
	{
		$apply = self::at([self::BETA => ['3', self::OLD]]) + ['config' => ['installedpackages/pfblockernggroupsv4/config' => [self::group('Abuse')]],
			'apply' => ['request' => self::request([], ['removed' => [self::BETA]])]];
		$r = $this->applyOnce($apply, ['Abuse', 'Beta']);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertArrayNotHasKey('pfB_Beta_v4', $r['kernel']);
		$this->assertArrayNotHasKey('pfB_Beta_v4.txt', $r['mirrors']);
		$this->assertSame([], self::generations($r));
		$this->assertSame([self::BETA], $r['resultLines'][0]['removed']);
		$this->assertNotContains('pfB_Beta_v4', array_column($r['aliases'], 'name'));
	}

	/** The config of Beta with $rows for its feeds and nothing else, beside Abuse. */
	private static function betaWithFeeds(array ...$rows): array
	{
		$feeds = $items = [];
		foreach ($rows as $n => [$state, $name, $url]) {
			$id = "00000000-0000-4000-8000-00000000000{$n}";
			$feeds[] = ['id' => $id, 'name' => $name, 'state' => $state === 'Hold' ? 'Hold' : 'Enabled', 'url' => $url, 'cron' => 'EveryDay'];
			$items[] = ['kind' => 'feed', 'feed' => $id, 'state' => $state === 'Disabled' ? 'Disabled' : 'Enabled'];
		}
		return ['installedpackages/pfblockerngfeedsv4/config' => $feeds,
			'installedpackages/pfblockernggroupsv4/config' => [self::group('Abuse'), ['item' => $items] + self::group('Beta')]];
	}

	/**
	 * Issue #4656: a group whose feeds are all off is no alias, as in Core, so its removal is applied and its blocking ends.
	 *
	 * Scenario: GIVEN Beta's table filled, WHEN its feeds are set to Disabled, their URLs kept, and Core's request removes its set
	 * THEN the table, the mirror and the alias go, and the apply exits 0.
	 */
	public function testAGroupWhoseFeedsAreAllOffIsTornDown(): void
	{
		$r = $this->applyOnce(self::at([self::BETA => ['3', self::OLD]]) + [
			'config' => self::betaWithFeeds(['Disabled', 'One', 'https://one.test/l'], ['Disabled', 'Two', 'https://two.test/l']),
			'apply' => ['request' => self::request([], ['removed' => [self::BETA]])]], ['Abuse', 'Beta']);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame([self::BETA], $r['resultLines'][0]['removed'] ?? NULL);
		$this->assertArrayNotHasKey('pfB_Beta_v4', $r['kernel']);
		$this->assertArrayNotHasKey('pfB_Beta_v4.txt', $r['mirrors']);
		$this->assertNotContains('pfB_Beta_v4', array_column($r['aliases'], 'name'));
	}

	/**
	 * Issue #4656: a group with a feed that is on is an alias, as in Core, also below a row that is off or has no URL.
	 *
	 * Scenario: GIVEN Beta's first row off, WHEN Core's request holds the set of its second, enabled feed THEN the set is applied.
	 */
	#[DataProvider('firstRowsThatAreOff')]
	public function testAGroupWithOneFeedOnIsApplied(string $url, string $state): void
	{
		$r = $this->applyOnce(['config' => self::betaWithFeeds(['Disabled', 'One', $url], [$state, 'Two', 'https://two.test/l']),
			'apply' => ['request' => self::request([self::resource(self::BETA, '4', 3)]),
				'core' => [self::full(self::BETA, '4', self::NEW), self::text(self::NEW)]]], ['Abuse', 'Beta']);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame([self::BETA => '4'], $r['resultLines'][0]['applied']);
		$this->assertSame(self::NEW, $r['mirrors']['pfB_Beta_v4.txt'] ?? NULL);
	}

	/** @return array<string, array{string, string}> the URL of the first row, and the state of the second */
	public static function firstRowsThatAreOff(): array
	{
		return ['with a URL' => ['https://one.test/l', 'Enabled'], 'without a URL' => ['', 'Enabled'], 'above a feed on Hold' => ['', 'Hold']];
	}

	// ---- what a later apply keeps ----------------------------------------------------------------

	/** A later apply keeps the alias objects the first one registered for the aliases it holds. */
	public function testALaterApplyKeepsTheAliasObjectsTheFirstRegistered(): void
	{
		$apply = self::at([self::ABUSE => ['2', self::OLD], self::BETA => ['4', self::NEW]]) + ['apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3), self::resource(self::BETA, '4', 3)]),
			'core'    => [self::unchanged(self::ABUSE, '2'), self::unchanged(self::BETA, '4')],
		]];
		[$pass, $r] = $this->runSteps([self::prime([self::group('Abuse'), self::group('Beta')]), $apply]);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame(['pfB_Abuse_v4', 'pfB_Beta_v4'], array_column($pass['aliases'], 'name'), 'before: the first apply registered both');
		$this->assertSame($pass['aliases'], $r['aliases']);
	}

	/**
	 * ADR-38: a `pkg add` install leaves the package's <logging> block out of config.xml, so the update pass registered it on
	 * every run; the apply that replaced the pass does so too, or the syslog export never reaches its dedicated file.
	 */
	public function testAnApplyRegistersTheSyslogRoutingAPkgAddInstallLeftOut(): void
	{
		$apply = ['config' => ['installedpackages/package' => [['name' => 'pfBlockerNG', 'configurationfile' => 'pfblockerng.xml']]],
			'apply' => ['request' => self::request([])]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertContains('[pfBlockerNG] register syslog routing', $r['writeConfig'], 'the apply registers the <logging> block');
	}

	/**
	 * The metrics export reports when the latest update pass started and ended (pfblockerng_update_last_*_timestamp_seconds).
	 * The update pass recorded both; the apply that replaced it at the end of each Update records them too.
	 */
	public function testAnApplyRecordsItsStartAndEndForTheMetricsExport(): void
	{
		$before = time();
		$r = $this->applyOnce(['apply' => ['request' => self::request([])]]);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertGreaterThanOrEqual($before, $r['passStatus']['last_start'], 'the apply records its start');
		$this->assertGreaterThanOrEqual($r['passStatus']['last_start'], $r['passStatus']['last_end'], 'and its end, after it');
	}

	/** An earlier Update's start and end, as the metrics export reads them. */
	private const EARLIER_PASS = ['host/usr/local/etc/pfb_pass_status.json' => ['{"last_start":100,"last_end":200}']];

	/**
	 * The update pass recorded its end on every exit, a deferral included, so a start later than the end means hung or killed
	 * only. Scenario: GIVEN an earlier Update's timing, WHEN a manual Update's apply defers THEN it records
	 * its start and an end no earlier. WHEN a manual Update's apply throws THEN it records both too.
	 */
	public function testAnApplyRecordsItsEndOnADeferralAndOnAnException(): void
	{
		$before = time();
		$deferral = self::at([self::ABUSE => ['1', self::OLD]]) + ['apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)])]];
		$deferral['files'] += self::EARLIER_PASS;
		$deferred = $this->applyOnce($deferral);

		$this->assertSame(PFB_EXIT_LOCKED, $deferred['exit'], 'before: the apply deferred');
		$this->assertGreaterThanOrEqual($before, $deferred['passStatus']['last_start'], 'the deferred apply records its start');
		$this->assertGreaterThanOrEqual($deferred['passStatus']['last_start'], $deferred['passStatus']['last_end'], 'and its end');

		$throw = self::at([self::ABUSE => ['2', self::OLD]]) + ['config' => ['system/maximumtableentries' => ''],
			'writeConfigThrow' => ['pfBlockerNG: save max Firewall table entries limit'],
			'apply' => ['request' => self::request([self::resource(self::ABUSE, '2', 3)])]];
		$throw['files'] += self::EARLIER_PASS;
		$thrown = $this->applyOnce($throw);

		$this->assertStringContainsString('throws, as the scenario asks', $thrown['log'], 'before: the apply threw');
		$this->assertGreaterThanOrEqual($before, $thrown['passStatus']['last_start'], 'the apply that threw records its start');
		$this->assertGreaterThanOrEqual($thrown['passStatus']['last_start'], $thrown['passStatus']['last_end'], 'and its end');
	}

	/**
	 * The update pass recorded no timing for a settings save ($pfb['save']), whose apply did no feed work: the apply trigger, the
	 * save's Update, leaves the earlier Update's timing as it was.
	 */
	public function testTheApplyTriggerRecordsNoUpdateTiming(): void
	{
		$apply = self::at([self::ABUSE => ['2', self::OLD]]) + ['apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)], ['trigger' => 'apply']),
			'core' => [self::unchanged(self::ABUSE, '2')]]];
		$apply['files'] += self::EARLIER_PASS;
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame(['last_start' => 100, 'last_end' => 200], $r['passStatus'], 'the earlier Update\'s timing stands');
	}

	/**
	 * Issue #4798: pfB-DNS is a service apart from the Update. An apply with pfB-DNS serving and Resolver Addresses whose automatic VIP
	 * no row backs runs no pfB-DNS step: no start check (pfb_dns_proxy_ensure_running()), and no Resolver VIP or advertisement write (the save, the HA receive and the
	 * maintenance keep those).
	 */
	public function testTheApplyRunsNoPfbDnsServiceStep(): void
	{
		$gen = 'installedpackages/pfblockerng/config/0';
		$apply = ['config' => ["{$gen}/enable_cb" => 'on', 'installedpackages/pfblockerngdns/config/0/pfb_dns' => 'on', 'unbound/enable' => '',
			'unbound/python_script' => '', "{$gen}/pfb_dns_listen_vip" => 'on', "{$gen}/pfb_dns_listen_interface" => 'lan', "{$gen}/pfb_dns_listen_vip4" => 'auto',
			"{$gen}/pfb_dns_listen_auto4" => '192.0.2.53'],
			'apply' => ['request' => self::request([], ['scope' => 'dnsbl']), 'proxyRunning' => TRUE]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertStringNotContainsString('pfB-DNS:', $r['log'], 'no start check');
		$this->assertSame([], array_values(array_filter(array_map(static fn (mixed $call): string => is_array($call) ? (string) ($call[0] ?? $call['desc'] ?? '') : (string) $call,
			$r['writeConfig']), static fn (string $desc): bool => str_contains($desc, 'auto-VIP') || str_contains($desc, 'listener advertisements'))),
			'no Resolver VIP or advertisement write');
		$this->assertSame([], array_values(array_filter(array_column($r['notices'], 'notice'), static fn (string $notice): bool => str_contains($notice, 'pfB-DNS'))),
			'no startup notice: nothing judged what pfB-DNS serves');
	}

	/** The DNS step hands the DNS-redirect and DoT/DoQ writers its mode, in that order: with DNSBL off each removes its rows. */
	public function testTheDnsStepHandsBothWritersItsModeInTodaysOrder(): void
	{
		$dnsbl = 'installedpackages/pfblockerngdnsblsettings/config/0';
		$apply = ['config' => ["{$dnsbl}/dnsbl_redir" => 'on', "{$dnsbl}/dnsbl_redir_int" => 'lan', "{$dnsbl}/dnsbl_dot_block" => 'on',
			"{$dnsbl}/dnsbl_dot_block_int" => 'lan',
			'nat/rule' => [['descr' => 'pfB_DNS_Redirect_lan_v4', 'interface' => 'lan'], ['descr' => 'pfB_DNS_Redirect_lan_v6', 'interface' => 'lan']],
			'filter/rule' => [['descr' => 'pfB_DoT_Block_lan', 'interface' => 'lan']]],
			'apply' => ['request' => self::request([], ['scope' => 'dnsbl'])]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame([], $r['nat'], 'the redirect rows are removed');
		$this->assertNotContains('pfB_DoT_Block_lan', array_column($r['rules'], 'descr'), 'the DoT/DoQ row is removed');
		$this->assertSame(['pfBlockerNG: saving DNS-redirect rule changes', 'pfBlockerNG: saving DoT/DoQ block rule changes'],
			array_values(array_filter(array_map(static fn (mixed $call): string => is_array($call) ? (string) ($call[0] ?? $call['desc'] ?? '') : (string) $call,
				$r['writeConfig']), static fn (string $desc): bool => str_contains($desc, 'DNS-redirect') || str_contains($desc, 'DoT/DoQ'))));
	}

	/**
	 * Issue #6053: the DNS step writes its rules before the IP rules are compared. WHEN an apply creates, modifies or removes some
	 * THEN its log names them and the reload; WHEN it only moves one THEN the log says that the order changed; WHEN nothing changes THEN
	 * the log says that the reload is skipped.
	 */
	public function testTheLogNamesTheDnsRulesThatChangeAndTheirReload(): void
	{
		$dnsbl = 'installedpackages/pfblockerngdnsblsettings/config/0';
		$apply = ['apply' => ['request' => self::request([], ['scope' => 'dnsbl'])]];
		$on    = ['installedpackages/pfblockerngdns/config/0/pfb_dns' => 'on', "{$dnsbl}/pfb_dnsbl" => 'on', 'unbound/enable' => '',
			"{$dnsbl}/dnsbl_redir" => 'on', "{$dnsbl}/dnsbl_redir_int" => 'lan', "{$dnsbl}/dnsbl_dot_block" => 'on', "{$dnsbl}/dnsbl_dot_block_int" => 'lan'];
		$prime = self::prime([self::group('Abuse')]);
		[$first, $created, $same, $modified, $switched, $removed] = $this->runSteps([$prime, ['config' => $on] + $apply, $apply,
			['config' => ["{$dnsbl}/dnsbl_dot_block_action" => 'block']] + $apply,
			['config' => ["{$dnsbl}/dnsbl_redir_int" => 'wan', "{$dnsbl}/dnsbl_dot_block_int" => 'wan']] + $apply,
			['config' => ["{$dnsbl}/dnsbl_redir" => '', "{$dnsbl}/dnsbl_dot_block" => '']] + $apply]);
		$rules = $created['rules'];
		$dot   = array_pop($rules);
		$this->assertSame('pfB_DoT_Block_lan', $dot['descr']);
		$moved = $this->runSteps([$prime, ['config' => $on + ['nat/rule' => $created['nat'],
			'filter/rule' => [...$rules, ['type' => 'pass', 'interface' => 'lan', 'descr' => 'My rule'], $dot]]] + $apply])[1];

		$redir  = 'DNS redirect rule changes found';
		$block  = 'DoT/DoQ block rule changes found';
		$reload = 'Applying Filter Reload';
		foreach ([
			[$first, ['Firewall rule changes found, applying Filter Reload', 'Created: pfB_Abuse_v4', 'Alias tables: skipped (Filter Reload']],
			[$created, [$redir, 'Created: pfB_DNS_Redirect_lan_v4', 'Created: pfB_DNS_Redirect_lan_v6', $block, 'Created: pfB_DoT_Block_lan', $reload]],
			[$same, ['No changes to Firewall rules, skipping Filter Reload']],
			[$modified, [$block, 'Modified: pfB_DoT_Block_lan', $reload]],
			[$switched, [$redir, 'Created: pfB_DNS_Redirect_wan_v4', 'Created: pfB_DNS_Redirect_wan_v6',
				'Removed: pfB_DNS_Redirect_lan_v4', 'Removed: pfB_DNS_Redirect_lan_v6',
				$block, 'Created: pfB_DoT_Block_wan', 'Removed: pfB_DoT_Block_lan', $reload]],
			[$removed, [$redir, 'Removed: pfB_DNS_Redirect_wan_v4', 'Removed: pfB_DNS_Redirect_wan_v6', $block, 'Removed: pfB_DoT_Block_wan', $reload]],
			[$moved, [$block, 'Rule order changed', $reload]],
		] as [$r, $lines]) {
			$this->assertSame(0, $r['exit'], $r['log']);
			preg_match_all('/(?:Created|Modified|Removed): \S+|Rule order changed|.* rule changes found$|.*Filter Reload/m', preg_replace('/^<d> <t> /m', '', $r['log']), $logged);
			$this->assertSame($lines, $logged[0], $r['log']);
		}
	}

	// ---- the coverage matrix, continued ----------------------------------------------------------

	/** A resource whose direction disagrees with the settings is not applied and keeps its cursor. */
	public function testAResourceWhoseDirectionIsNotTheSettingsFails(): void
	{
		$apply = self::at([self::ABUSE => ['1', self::OLD]]) + ['apply' => ['request' => self::request([self::resource(self::ABUSE, '2', 3)])]];
		$r = $this->runSteps([self::prime([self::group('Abuse', 'Deny_Inbound')]), $apply])[1];

		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertSame(0, $r['fetches']['calls'], 'nothing was fetched');
		$this->assertSame([[self::ABUSE, 'apply']], self::failedPairs($r));
		$this->assertSame([self::ABUSE => '1'], self::generations($r));
	}

	/**
	 * #3813, #4598: with a reload needed that could not be launched, every resource is reported failed, reloadLaunched is FALSE,
	 * and the apply marks nothing pending: Core owns the retry.
	 */
	public function testEveryResourceFailsWhenTheNeededReloadIsNotLaunched(): void
	{
		$apply = self::at([self::ABUSE => ['2', self::OLD]]) + ['reload' => 'missing',
			'config' => ['installedpackages/pfblockernggroupsv4/config' => [self::group('Abuse'), self::group('Beta')]],
			'apply' => ['request' => self::request([self::resource(self::ABUSE, '2', 3), self::resource(self::BETA, '1', 3)]),
				'core' => [self::unchanged(self::ABUSE, '2'), self::full(self::BETA, '1', self::NEW), self::text(self::NEW)]]];
		$r = $this->applyOnce($apply);

		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertContains('pfB_Beta_v4', array_column($r['aliases'], 'name'), 'before: the new alias and its rule need a reload');
		$this->assertFalse($r['resultLines'][0]['reloadLaunched'] ?? NULL, 'the needed reload was not launched');
		$this->assertArrayNotHasKey('applied', $r['resultLines'][0], 'nothing is applied');
		$this->assertEqualsCanonicalizing([[self::ABUSE, 'apply'], [self::BETA, 'apply']], self::failedPairs($r), 'each resource is reported failed');
		$this->assertFalse($r['pending'], 'no pending mark is the retry signal: Core retries the failed resources');
	}

	/**
	 * #4597, #4598: GIVEN a rule change whose firewall reload cannot be launched, WHEN Core's retry asks for the reload, THEN that
	 * apply launches it, though config.xml already holds the new rules.
	 */
	public function testAReloadThatFailedToLaunchIsLaunchedByTheRetryCoreAsksFor(): void
	{
		$abuse = [self::resource(self::ABUSE, '1', 1)];
		$change = ['config' => ['installedpackages/pfblockernggroupsv4/config' => [self::group('Abuse', 'Deny_Both')]], 'reload' => 'missing',
			'apply' => ['request' => self::request($abuse), 'core' => [self::full(self::ABUSE, '1', ['192.0.2.1']), self::text(['192.0.2.1'])]]];
		// Core's retry of the failed resource, asking for the reload the failed apply reported not launched
		$retry = ['reload' => 'ok', 'apply' => ['request' => self::request($abuse, ['reload' => TRUE]), 'core' => [self::unchanged(self::ABUSE, '1')]]];
		[, $failed, $retried] = $this->runSteps([self::prime([self::group('Abuse', 'Deny_Inbound')]), $change, $retry]);

		$this->assertSame(1, $failed['exit'], $failed['log']);
		$this->assertFalse($failed['resultLines'][0]['reloadLaunched'] ?? NULL, 'before: the reload was needed and not launched');
		$this->assertSame([[self::ABUSE, 'apply']], self::failedPairs($failed), 'the resource the reload was for failed');
		$this->assertFalse($failed['pending'], 'the failed launch marks nothing pending');
		$this->assertSame(0, $retried['exit'], $retried['log']);
		$this->assertTrue($retried['resultLines'][0]['reloadLaunched'] ?? NULL, 'the retry launches the firewall reload the failed apply owed');
		$this->assertSame([self::ABUSE => '1'], $retried['resultLines'][0]['applied'] ?? NULL);
	}

	/** #4598: WHEN the rule change kills a loaded table no rule uses and the kill fails THEN the resource of that table fails. */
	public function testAnInactiveTableWhoseKillFailsFailsItsResource(): void
	{
		$alias = ['id' => self::BETA, 'generation' => '1', 'action' => 'alias_only', 'entries' => 3];
		$apply = self::at([self::ABUSE => ['1', ['192.0.2.1']], self::BETA => ['1', self::OLD]]) + ['pfctlFail' => ['pfB_Beta_v4.kill'],
			'config' => ['installedpackages/pfblockernggroupsv4/config' => [self::group('Abuse', 'Deny_Both'), self::group('Beta', 'Alias_Deny')]],
			'apply' => ['request' => self::request([self::resource(self::ABUSE, '1', 1), $alias]),
				'core' => [self::unchanged(self::ABUSE, '1'), self::unchanged(self::BETA, '1')]]];
		$r = $this->runSteps([self::prime([self::group('Abuse', 'Deny_Inbound')]), $apply])[1];

		$this->assertContains('pfB_Beta_v4 kill', self::verbs($r), 'before: the rule change killed the table no rule uses');
		$this->assertArrayHasKey('pfB_Beta_v4', $r['kernel'], 'before: the kill failed');
		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertSame([[self::BETA, 'apply']], self::failedPairs($r));
		$this->assertSame([self::ABUSE => '1'], $r['resultLines'][0]['applied'] ?? NULL);
	}

	/**
	 * #4598: GIVEN a rule change whose kill of a table no rule uses failed, WHEN Core's retry applies the same generations, THEN the
	 * table is brought to its mirror, as the retired tick did, its ledger entry closes and its resource is applied.
	 */
	public function testCoresRetryRepairsATableWhoseKillFailed(): void
	{
		$alias = ['id' => self::BETA, 'generation' => '1', 'action' => 'alias_only', 'entries' => 3];
		$resources = [self::resource(self::ABUSE, '1', 1), $alias];
		$unchanged = [self::unchanged(self::ABUSE, '1'), self::unchanged(self::BETA, '1')];
		$apply = self::at([self::ABUSE => ['1', ['192.0.2.1']], self::BETA => ['1', self::OLD]]) + ['pfctlFail' => ['pfB_Beta_v4.kill'],
			'config' => ['installedpackages/pfblockernggroupsv4/config' => [self::group('Abuse', 'Deny_Both'), self::group('Beta', 'Alias_Deny')]],
			'apply' => ['request' => self::request($resources), 'core' => $unchanged]];
		$apply['kernel']['pfB_Beta_v4'] = array_slice(self::OLD, 1);	// the table no longer holds its mirror
		$retry = ['apply' => ['request' => self::request($resources), 'core' => $unchanged]];
		[, $failed, $retried] = $this->runSteps([self::prime([self::group('Abuse', 'Deny_Inbound')]), $apply, $retry]);

		$this->assertSame([[self::BETA, 'apply']], self::failedPairs($failed), 'before: the kill failed');
		$this->assertStringContainsString('pfB_Beta_v4', implode('', $failed['syncStatus']), 'before: its ledger entry is open');
		$this->assertSame(0, $retried['exit'], $retried['log']);
		$this->assertSame(['pfB_Beta_v4 replace'], self::verbs($retried), 'the retry replaces the table from its mirror');
		$this->assertSame(self::OLD, $retried['kernel']['pfB_Beta_v4']);
		$this->assertStringNotContainsString('pfB_Beta_v4', implode('', $retried['syncStatus']), 'its ledger entry is closed');
		$this->assertSame([self::ABUSE => '1', self::BETA => '1'], $retried['resultLines'][0]['applied'] ?? NULL);
	}

	/**
	 * Issue #1508: the Alerts page's IP unlock marker is retired (Core keeps the unlocked address out of its table's set), so a
	 * marker file left behind re-blocks nothing: only the requested table is pushed, and the IP side reports no change of its own.
	 */
	public function testALeftoverIpUnlockMarkerReblocksNoTable(): void
	{
		$apply = self::at([self::ABUSE => ['2', self::OLD], self::BETA => ['1', self::OLD]]);
		$apply['files']['ip_unlock'] = [''];	// the retired marker of the Alerts page's IP unlock, left behind
		$apply['apply'] = ['request' => self::request([self::resource(self::ABUSE, '2', 3)]), 'core' => [self::unchanged(self::ABUSE, '2')]];
		$r = $this->applyOnce($apply, ['Abuse', 'Beta']);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame([], self::pushes($r), 'an unchanged table is not replaced');
		$this->assertSame([], $r['resultLines'][0]['changedAliases'] ?? []);
		$this->assertFalse($r['resultLines'][0]['ipChanged']);
	}

	/**
	 * Review of #4994: a re-block marker an earlier release left, which an install without the feed-pass lock did not act on, is
	 * the apply's under that lock: each loaded table gets its alias file back whole and the marker goes, so the next apply puts
	 * back nothing.
	 */
	public function testAnApplyPutsBackTheTablesOfAReblockMarkerAndConsumesIt(): void
	{
		$apply = self::at([self::ABUSE => ['2', self::OLD], self::BETA => ['1', self::OLD]]);
		$apply['kernel']['pfB_Beta_v4'] = ['192.0.2.1', '198.51.100.0/24'];	// 192.0.2.2 still out of its table, unlocked before the upgrade
		$apply['files']['{dbdir}/../ip_unlock.reblock'] = [''];	// the marker sits in the package's database folder
		$apply['apply'] = ['request' => self::request([self::resource(self::ABUSE, '2', 3)]), 'core' => [self::unchanged(self::ABUSE, '2')]];
		[, $first, $second] = $this->runSteps([self::prime([self::group('Abuse'), self::group('Beta')]), $apply,
			['apply' => $apply['apply']]]);

		$this->assertSame(0, $first['exit'], $first['log']);
		$this->assertContains('pfB_Beta_v4 replace', self::verbs($first), 'the marker did not put the Beta table back');
		$this->assertSame(self::OLD, $first['kernel']['pfB_Beta_v4'], 'the Beta table is not its alias file again');
		$this->assertSame(0, $second['exit'], $second['log']);
		$this->assertSame([], self::pushes($second), 'the marker stayed: the next apply put the tables back again');
	}

	/** An empty kernel table is replaced from the mirror, though the cursor would allow a delta. */
	public function testAnEmptyKernelTableIsReplacedWhateverTheMode(): void
	{
		$apply = self::at([self::ABUSE => ['1', self::OLD]]);
		$apply['kernel']['pfB_Abuse_v4'] = [];
		$apply['apply'] = ['request' => self::request([self::resource(self::ABUSE, '2', 3)]),
			'core' => [self::delta(self::ABUSE, '2', '1', ['203.0.113.9'], ['192.0.2.2'], self::NEW), self::text(['203.0.113.9']), self::text(['192.0.2.2'])]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertCount(1, self::pushes($r));
		$this->assertStringContainsString('-t pfB_Abuse_v4 -T replace -f ', self::pushes($r)[0]['call']);
		$this->assertSame(self::NEW, $r['kernel']['pfB_Abuse_v4']);
	}

	/** @return list<string> $count addresses of 10.0.0.0/24 */
	private static function hosts(int $count, int $from = 1): array
	{
		return array_map(static fn (int $i): string => "10.0.0.{$i}", range($from, $from + $count - 1));
	}

	/** @return array<string, array{0: string, 1: list<string>, 2: list<string>, 3: string}> mode, adds, removes, the pfctl verbs */
	public static function deltaModes(): array
	{
		return [
			'auto, churn under 5%: a delta' => ['auto', ['10.0.1.1'], [], 'add'],
			'auto, churn at 5%: a replace'  => ['auto', ['10.0.1.1'], ['10.0.0.1'], 'replace'],
			'replace: a replace'            => ['replace', ['10.0.1.1'], [], 'replace'],
			'delta: a delta'                => ['delta', ['10.0.1.1'], ['10.0.0.1'], 'add delete'],
		];
	}

	/** The operator's delta mode and the churn decide between a delta and a replace of a table of 40 members. */
	#[DataProvider('deltaModes')]
	public function testTheDeltaModeAndTheChurnDecideHowTheTableIsPushed(string $mode, array $add, array $remove, string $verbs): void
	{
		$old = self::hosts(40);
		$new = array_values(array_diff([...$old, ...$add], $remove));
		$apply = self::at([self::ABUSE => ['1', $old]]) + ['config' => ['installedpackages/pfblockerng/config/0/pfb_alias_delta_mode' => $mode],
			'apply' => ['request' => self::request([self::resource(self::ABUSE, '2', count($new))]),
				'core' => [self::delta(self::ABUSE, '2', '1', $add, $remove, $new), self::text($add), self::text($remove)]]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame($verbs, implode(' ', array_map(static fn (array $c): string => (string) preg_replace('/^.* -T (\w+) .*$/', '$1', $c['call']),
			self::pushes($r))));
		$sorted = $new;
		sort($sorted, SORT_STRING);
		$this->assertSame($sorted, $r['kernel']['pfB_Abuse_v4']);
		$this->assertSame([self::ABUSE => '2'], $r['resultLines'][0]['applied']);
	}

	/** @return array<string, array{0: string, 1: bool, 2: bool}> scope, whether the IP resources are fetched, whether DNSBL is applied */
	public static function scopes(): array
	{
		return ['ip' => ['ip', TRUE, FALSE], 'dnsbl' => ['dnsbl', FALSE, TRUE], 'both' => ['both', TRUE, TRUE]];
	}

	/** The scope decides what the apply acts on: the IP resources, the DNSBL statistics and dnsblChanged, or both. */
	#[DataProvider('scopes')]
	public function testTheScopeDecidesWhatIsApplied(string $scope, bool $ip, bool $dnsbl): void
	{
		$groups = [['name' => 'Ads', 'entries' => 120, 'changed' => TRUE], ['name' => 'Malware', 'entries' => 7, 'changed' => FALSE]];
		$apply = self::at([self::ABUSE => ['2', self::OLD]]) + ['apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)], ['scope' => $scope, 'dnsbl' => ['generation' => '9', 'groups' => $groups, 'regexes' => 2]]),
			'core'    => $ip ? [self::unchanged(self::ABUSE, '2')] : []]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame($ip ? 1 : 0, $r['fetches']['calls'], 'the IP resources are fetched only in scope ip and both');
		$this->assertCount($ip ? 1 : 0, $r['coreRequests']);
		$this->assertSame($ip ? [self::ABUSE => '2'] : NULL, $r['resultLines'][0]['applied'] ?? NULL);
		$this->assertSame($dnsbl ? ['DNSBL_Ads' => '120', 'DNSBL_Malware' => '7', 'DNSBL_Regex' => '2'] : NULL, $r['dnsblStats'],
			'the statistics rows of the groups Core published, and of the regexes its snapshot holds');
		$this->assertSame($dnsbl ? TRUE : NULL, $r['resultLines'][0]['dnsblChanged'] ?? NULL, 'a group Core changed changes DNSBL');
	}

	/**
	 * Issue #5821: Core reports each Group Policy it left out of the snapshot with the request, and the statistics leave it out too.
	 *
	 * Scenario: GIVEN two Group Policies that each allow a TLD WHEN the request says that one lacks a DNSBL group THEN DNSBL_TLD_Allow
	 * counts the other's TLD alone.
	 */
	public function testAGroupPolicyThatCoreLeftOutIsNotCounted(): void
	{
		$fields = pfb_core_policy_clients_fields();
		$empty = array_map(static fn (array $field): mixed => match ($field[1]) {
			'objects' => [], 'toggle' => FALSE, 'range' => $field[2][2], 'enum' => array_key_first($field[2]), default => ''}, $fields['policies'][2][1]);
		$policy = static fn (string $id): array => ['id' => $id, 'name' => $id, 'enabled' => TRUE, 'tldAllow' => 'on', 'tldAllowList' => [['tld' => $id]]] + $empty;
		$clients = ['policies' => [$policy('left-out'), $policy('applies')]] + array_fill_keys(array_keys($fields), []);
		$r = $this->applyOnce([
			'config' => ['installedpackages/pfblockerngdnsblsettings/config/0/pfb_client_policies' => pfb_core_policy_clients_stored($clients)],
			'apply'  => ['request' => self::request([], ['scope' => 'dnsbl',
				'dnsbl'  => ['generation' => '9', 'groups' => [['name' => 'Ads', 'entries' => 120, 'changed' => FALSE]]],
				'issues' => [['resource' => 'policy/left-out', 'stage' => 'apply', 'code' => 'policy_group_missing', 'message' => 'it does not apply']]])]]);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame(['DNSBL_Ads' => '120', 'DNSBL_TLD_Allow' => '1'], $r['dnsblStats']);
	}

	/**
	 * Issue #4564: an apply of scope dnsbl loads DNSBLIP's sets, which the DNSBL build's lists make, and no other IP resource.
	 *
	 * Scenario: GIVEN DNSBL and pfB-DNS on with DNSBLIP's action Deny_Both, and the IP group Abuse built
	 * WHEN an apply of scope dnsbl is handed ip-set/Abuse/ipv4 and ip-set/DNSBLIP/ipv4
	 * THEN it fetches ip-set/DNSBLIP/ipv4 alone, writes pfB_DNSBLIP_v4's mirror from it, and reports the alias changed and
	 * the set applied.
	 */
	public function testADnsblScopeAppliesTheDnsblipSetsAlone(): void
	{
		$dnsblip = 'ip-set/DNSBLIP/ipv4';
		$dnsbl = 'installedpackages/pfblockerngdnsblsettings/config/0';
		$apply = ['config' => ['installedpackages/pfblockerngdns/config/0/pfb_dns' => 'on', 'unbound/enable' => '', 'unbound/python_script' => '',
			"{$dnsbl}/pfb_dnsbl" => 'on', "{$dnsbl}/action" => 'Deny_Both'], 'apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3), self::resource($dnsblip, '1', 1)], ['scope' => 'dnsbl']),
			'core'    => [self::full($dnsblip, '1', ['151.101.1.7']), self::text(['151.101.1.7'])]]];
		$r = $this->applyOnce($apply);

		$this->assertSame([$dnsblip], array_keys($r['coreRequests'][0]['params']['resources'] ?? []), 'only DNSBLIP\'s set is fetched');
		$this->assertCount(2, $r['coreRequests'], 'the item and its body, nothing of Abuse');
		$this->assertSame(['151.101.1.7'], $r['mirrors']['pfB_DNSBLIP_v4.txt'] ?? NULL, 'pfB_DNSBLIP_v4\'s mirror holds the set');
		$this->assertSame([$dnsblip => '1'], $r['resultLines'][0]['applied'] ?? NULL);
		$this->assertSame(['pfB_DNSBLIP_v4'], $r['resultLines'][0]['changedAliases'] ?? NULL);
	}

	/**
	 * Issue #4564: an apply of scope dnsbl acts on no removal but DNSBLIP's.
	 *
	 * Scenario: GIVEN the IP group Abuse built and DNSBLIP off WHEN an apply of scope dnsbl is handed the removals of
	 * ip-set/Abuse/ipv4 and ip-set/DNSBLIP/ipv4 THEN it removes DNSBLIP's set alone, reports no failure for Abuse, and
	 * pfB_Abuse_v4's mirror stays.
	 */
	public function testADnsblScopeActsOnNoOtherRemoval(): void
	{
		$dnsblip = 'ip-set/DNSBLIP/ipv4';
		$r = $this->applyOnce(['apply' => ['request' => self::request([], ['scope' => 'dnsbl', 'removed' => [self::ABUSE, $dnsblip]])]]);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame([], self::failedPairs($r), 'the Abuse removal is not acted on, so config.xml holding Abuse refuses nothing');
		$this->assertSame([$dnsblip], $r['resultLines'][0]['removed'] ?? [], 'DNSBLIP\'s set alone is removed');
		$this->assertArrayHasKey('pfB_Abuse_v4.txt', $r['mirrors'], 'pfB_Abuse_v4 keeps its mirror');
	}

	/** dnsblChanged is FALSE when no group changed and the Resolver's configuration did not. */
	public function testDnsblIsUnchangedWhenNoGroupChanged(): void
	{
		$r = $this->applyOnce(['apply' => ['request' => self::request([], ['scope' => 'dnsbl', 'dnsbl' => ['generation' => '9',
			'groups' => [['name' => 'Ads', 'entries' => 120, 'changed' => FALSE]]]])]]);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame(['version' => 2, 'ipChanged' => FALSE, 'dnsblChanged' => FALSE], $r['resultLines'][0]);
	}

	/** The geo-catalog's body renders the GeoIP pages. */
	public function testTheGeoCatalogRendersTheGeoipPages(): void
	{
		$rows = array_map(static fn (array $row): string => json_encode($row, JSON_THROW_ON_ERROR), [
			['kind' => 'country', 'page' => 'Africa', 'family' => 4, 'position' => 1, 'iso' => 'AA', 'country' => 'Alpha', 'networks' => 2],
			['kind' => 'page', 'page' => 'Africa', 'continent' => 'Africa']]);
		$apply = ['apply' => ['request' => self::request([['id' => 'geo-catalog', 'generation' => '3']]),
			'core' => [self::full('geo-catalog', '3', $rows), self::text($rows)]]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertContains('pfblockerng_Africa.php', $r['geoPages']);
		$this->assertSame(['geo-catalog' => '3'], $r['resultLines'][0]['applied']);
	}

	/** An aggregate and a continent are aliases the configuration expects: each is applied and registered. */
	public function testAnAggregateAndAContinentAreApplied(): void
	{
		$agg = 'ip-aggregate/deny/ipv4';
		$africa = 'ip-set/Africa/ipv4';
		$apply = ['config' => ['installedpackages/pfblockerng/config/0/pfb_agg_types' => 'Deny',
			'installedpackages/pfblockerngafrica/config/0' => ['action' => 'Deny_Both', 'countries4' => 'AA', 'aliaslog' => 'enabled']],
			'apply' => ['request' => self::request([['id' => $agg, 'generation' => '1', 'action' => 'alias_only', 'entries' => 3],
				self::resource($africa, '1', 3)]),
				'core' => [self::full($agg, '1', self::NEW), self::text(self::NEW), self::full($africa, '1', self::OLD), self::text(self::OLD)]]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame([$agg => '1', $africa => '1'], $r['resultLines'][0]['applied']);
		$this->assertContains('pfB_Deny_Aggregated_v4', array_column($r['aliases'], 'name'));
		$this->assertContains('pfB_Africa_v4', array_column($r['aliases'], 'name'));
		$this->assertSame(self::NEW, $r['kernel']['pfB_Deny_Aggregated_v4'] ?? $r['mirrors']['pfB_Deny_Aggregated_v4.txt']);
	}

	// ---- the first review round's findings -------------------------------------------------------

	/** A table whose push fails, though no ledger entry records it (the ledger cannot be written), fails and keeps its cursor. */
	public function testATableWhosePushFailsKeepsItsCursorWithoutALedgerEntry(): void
	{
		$apply = self::at([self::ABUSE => ['1', self::OLD], self::BETA => ['1', self::OLD]]);
		$apply['files']['{outpostdir}/pfb_sync_status.json/unwritable'] = [];	// a folder at the ledger's path: no entry is written
		$apply += ['pfctlFail' => ['pfB_Beta_v4.add'], 'apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3), self::resource(self::BETA, '2', 3)]),
			'core'    => [self::delta(self::ABUSE, '2', '1', ['203.0.113.9'], ['192.0.2.2'], self::NEW), self::text(['203.0.113.9']),
				self::text(['192.0.2.2']), self::delta(self::BETA, '2', '1', ['203.0.113.9'], ['192.0.2.2'], self::NEW),
				self::text(['203.0.113.9']), self::text(['192.0.2.2'])]]];
		$r = $this->applyOnce($apply, ['Abuse', 'Beta']);

		$this->assertArrayNotHasKey('pfb_sync_status.json', $r['syncStatus'], 'before: no ledger entry was written');
		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertSame([self::ABUSE => '2', self::BETA => '1'], self::generations($r));
		$this->assertSame([self::ABUSE => '2'], $r['resultLines'][0]['applied']);
		$this->assertSame([[self::BETA, 'apply']], self::failedPairs($r));
	}

	/** @return array<string, array{string, list<string>, list<string>, 3?: bool}> the group's action, the pfctl verbs that fail, the table's calls, and whether the body is full */
	public static function failedUpdates(): array
	{
		$rows = [];
		foreach (['Deny_Both', 'Permit_Both', 'Match_Both', 'Alias_Native'] as $action) {
			$rows["{$action}: the add of a delta"] = [$action, ['add'], ['add', 'replace']];
			$rows["{$action}: the delete of a delta"] = [$action, ['delete'], ['add', 'delete', 'replace']];
		}
		$rows['the replace by a full body, and the restore'] = ['Deny_Both', ['replace'], ['replace', 'replace'], TRUE];
		$rows['the add of a delta, and the restore'] = ['Deny_Both', ['add', 'replace'], ['add', 'replace']];
		return $rows;
	}

	/**
	 * Issue #5132 (owner): WHEN the update of a table fails THEN one replace loads its last good generation from the mirror kept
	 * for it, whatever its lists do, and the mirror holds that generation again, also when that replace fails too. The failure is
	 * reported, the cursor and the open entry stay.
	 *
	 * @param list<string> $fails
	 * @param list<string> $verbs
	 */
	#[DataProvider('failedUpdates')]
	public function testAFailedUpdateLoadsTheLastGenerationBack(string $action, array $fails, array $verbs, bool $full = FALSE): void
	{
		$core = $full
			? [self::full(self::ABUSE, '2', self::NEW), self::text(self::NEW)]
			: [self::delta(self::ABUSE, '2', '1', ['203.0.113.9'], ['192.0.2.2'], self::NEW), self::text(['203.0.113.9']), self::text(['192.0.2.2'])];
		[$first, $r] = $this->runSteps([self::prime([self::group('Abuse', $action)]), self::at([self::ABUSE => ['1', self::OLD]]) + [
			'pfctlFail' => array_map(static fn (string $v): string => "pfB_Abuse_v4.{$v}", $fails), 'apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3, self::requested($action))]), 'core' => $core]]]);
		$this->assertSame([], self::failedPairs($first), 'before: a group of that action was applied');

		$this->assertSame(array_map(static fn (string $v): string => "pfB_Abuse_v4 {$v}", $verbs), self::verbs($r));
		$this->assertSame(self::OLD, self::pushes($r)[count($verbs) - 1]['lines'], 'the last call loads the last good generation');
		$this->assertSame(['pfB_Abuse_v4.txt' => self::OLD], $r['mirrors'], 'a filter reload loads it too');
		$this->assertSame([[self::ABUSE, 'apply']], self::failedPairs($r));
		$this->assertSame([self::ABUSE => '1'], self::generations($r));
		$this->assertStringContainsString('pfB_Abuse_v4', json_encode($r['syncStatus']));
	}

	/**
	 * Issue #5132: GIVEN an apply that stopped after the new mirror took its place and before pf was touched WHEN the next apply's
	 * replace fails THEN the generation pf held is loaded back, not the mirror that never reached pf.
	 */
	public function testAnApplyAfterAnInterruptedOneKeepsTheGenerationPfHeld(): void
	{
		$apply = ['request' => self::request([self::resource(self::ABUSE, '2', 3), self::resource(self::BETA, '1', 3)]),
			'core' => [self::full(self::ABUSE, '2', self::NEW), self::text(self::NEW), self::full(self::BETA, '1', self::NEW), self::text(self::NEW)]];
		[, $stopped, $retried] = $this->runSteps([self::prime([self::group('Abuse')]),
			self::at([self::ABUSE => ['1', self::OLD]]) + ['apply' => $apply, 'writeConfigThrow' => ['pfBlockerNG: saving Aliases'],
				'config' => ['installedpackages/pfblockernggroupsv4/config' => [self::group('Abuse'), self::group('Beta')]]],
			['apply' => $apply, 'pfctlFail' => ['pfB_Abuse_v4.replace']]]);

		$this->assertSame([], self::verbs($stopped), 'before: the first apply stopped before pf');
		$this->assertSame(self::NEW, $stopped['mirrors']['pfB_Abuse_v4.txt'], 'before: and after the new mirror took its place');
		$this->assertSame(['pfB_Abuse_v4 replace', 'pfB_Abuse_v4 replace'], self::verbs($retried));
		$this->assertSame([self::NEW, self::OLD], array_column(self::pushes($retried), 'lines'));
		$this->assertSame(['pfB_Abuse_v4.txt' => self::OLD, 'pfB_Beta_v4.txt' => self::NEW], $retried['mirrors']);
		$this->assertSame([self::ABUSE => '1', self::BETA => '1'], self::generations($retried));
	}

	/** Issue #5132: GIVEN an apply that stopped after its push WHEN the next apply's push fails THEN the generation that push loaded comes back, not the one before it. */
	public function testAnApplyInterruptedAfterItsPushKeepsWhatItPushed(): void
	{
		$third = ['192.0.2.77'];
		[, $stopped, $retried] = $this->runSteps([self::prime([self::group('Abuse')]),
			self::at([self::ABUSE => ['1', self::OLD]]) + ['config' => ['cron/item' => [['command' => '/usr/local/www/pfblockerng/pfblockerng.php tick ']]],
				'cronThrow' => TRUE,
				'apply' => ['request' => self::request([self::resource(self::ABUSE, '2', 3)]),
					'core' => [self::full(self::ABUSE, '2', self::NEW), self::text(self::NEW)]]],
			['pfctlFail' => ['pfB_Abuse_v4.replace'], 'apply' => ['request' => self::request([self::resource(self::ABUSE, '3', 1)]),
				'core' => [self::full(self::ABUSE, '3', $third), self::text($third)]]]]);

		$this->assertSame(['pfB_Abuse_v4 replace'], self::verbs($stopped), 'before: the first apply pushed');
		$this->assertStringContainsString('throws, as the scenario asks', $stopped['log'], 'before: and stopped after it');
		$this->assertSame([$third, self::NEW], array_column(self::pushes($retried), 'lines'));
		$this->assertSame(['pfB_Abuse_v4.txt' => self::NEW], $retried['mirrors']);
	}

	/** Issue #5394: GIVEN the user's NAT rules name pfB_ aliases without a family suffix WHEN an apply runs THEN each rule keeps the alias it names. */
	public function testAnApplyLeavesTheAliasesInTheUsersNatRulesAlone(): void
	{
		$nat = [['descr' => 'mine', 'source' => ['any' => ''], 'destination' => ['address' => 'pfB_DNSBL_VIPs', 'port' => '80']],
			['descr' => 'mine too', 'source' => ['address' => 'pfB_Europe', 'not' => ''], 'destination' => ['address' => 'pfB_Abuse_v4']]];
		$r = $this->applyOnce(self::at([self::ABUSE => ['1', self::OLD]]) + ['config' => ['nat/rule' => $nat],
			'apply' => ['request' => self::request([self::resource(self::ABUSE, '2', 3)]),
				'core' => [self::full(self::ABUSE, '2', self::NEW), self::text(self::NEW)]]]);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame(['pfB_Abuse_v4 replace'], self::verbs($r), 'before: the apply ran');
		$this->assertSame($nat, $r['nat']);
	}

	/** Issue #5394: GIVEN the user's firewall rule names a pfB_ alias without a family suffix WHEN an apply writes the rules THEN it keeps the alias it names. */
	public function testAnApplyLeavesTheAliasesInTheUsersFirewallRulesAlone(): void
	{
		$rules = [['descr' => 'mine', 'type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''],
			'destination' => ['address' => 'pfB_DNSBL_VIPs']]];
		$r = $this->applyOnce(self::at([self::ABUSE => ['1', self::OLD]]) + ['config' => ['filter/rule' => $rules],
			'apply' => ['request' => self::request([self::resource(self::ABUSE, '2', 3)]),
				'core' => [self::full(self::ABUSE, '2', self::NEW), self::text(self::NEW)]]]);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertContains('pfB_Abuse_v4 auto rule', array_column($r['rules'], 'descr'), 'before: the apply wrote the rules');
		$this->assertSame($rules, array_values(array_filter($r['rules'], static fn (array $rule): bool => $rule['descr'] === 'mine')));
	}

	/** Issue #5132: GIVEN a table whose first load failed WHEN the next generation fails too THEN the mirror pf never held is not loaded back. */
	public function testAFailedFirstLoadIsNoGenerationToLoadBack(): void
	{
		$third = ['192.0.2.77'];
		$r = $this->applyOnce(['files' => ['{aliasdir}/pfB_Abuse_v4.txt' => self::NEW], 'kernel' => ['pfB_Abuse_v4' => NULL],
			'pfctlFail' => ['pfB_Abuse_v4.replace'], 'apply' => ['request' => self::request([self::resource(self::ABUSE, '3', 1)]),
				'core' => [self::full(self::ABUSE, '3', $third), self::text($third)]]]);

		$this->assertSame(['pfB_Abuse_v4 replace'], self::verbs($r));
		$this->assertSame(['pfB_Abuse_v4.txt' => $third], $r['mirrors']);
	}

	/** Issue #5132: GIVEN a table pf holds, whose cursor was lost, WHEN its update fails THEN its mirror is loaded back: the table shows that pf held one. */
	public function testAFailedUpdateWithoutACursorLoadsTheMirrorOfAFilledTableBack(): void
	{
		$apply = self::at([self::ABUSE => ['1', self::OLD]]);
		$apply['files']['{outpostdir}/pfb_apply_cursors.json'] = NULL;
		$r = $this->applyOnce($apply + ['pfctlFail' => ['pfB_Abuse_v4.replace'], 'apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)]), 'core' => [self::full(self::ABUSE, '2', self::NEW), self::text(self::NEW)]]]);

		$this->assertSame([self::NEW, self::OLD], array_column(self::pushes($r), 'lines'));
		$this->assertSame(['pfB_Abuse_v4.txt' => self::OLD], $r['mirrors']);
	}

	/** Issue #5132: WHEN an apply runs THEN the mirror kept for an alias that is gone goes, so that a later group of that name cannot load it. */
	public function testTheKeptMirrorOfAGoneAliasIsRemoved(): void
	{
		$apply = self::at([self::ABUSE => ['1', self::OLD]]) + ['apply' => ['request' => self::request([self::resource(self::ABUSE, '1', 3)]),
			'core' => [self::unchanged(self::ABUSE, '1')]]];
		$apply['files']['{aliasdir}/pfB_Gone_v4.txt.old'] = self::NEW;
		$this->assertSame(['pfB_Abuse_v4.txt' => self::OLD], $this->applyOnce($apply)['mirrors']);
	}

	/** Issue #5132: WHEN pf refuses an aggregate, which no rule names, in an apply that changes rules THEN its last generation comes back before the reload, and it fails. */
	public function testAnAggregateThatFailsInARuleChangeKeepsItsLastGeneration(): void
	{
		$agg = 'ip-aggregate/deny/ipv4';
		$groups = [self::group('Abuse'), self::group('Beta')];
		$apply = self::at([$agg => ['1', self::OLD]]) + ['pfctlFail' => ['pfB_Deny_Aggregated_v4.replace'],
			'config' => ['installedpackages/pfblockerng/config/0/pfb_agg_types' => 'Deny', 'installedpackages/pfblockernggroupsv4/config' => $groups],
			'apply' => ['request' => self::request([['id' => $agg, 'generation' => '2', 'action' => 'alias_only', 'entries' => 3], self::resource(self::BETA, '1', 3)]),
				'core' => [self::full($agg, '2', self::NEW), self::text(self::NEW), self::full(self::BETA, '1', self::NEW), self::text(self::NEW)]]];
		$r = $this->applyOnce($apply);

		$this->assertSame(['pfB_Deny_Aggregated_v4 replace', 'pfB_Deny_Aggregated_v4 replace'], self::verbs($r));
		$this->assertSame(self::OLD, $r['mirrors']['pfB_Deny_Aggregated_v4.txt'], 'the reload loads the last generation');
		$this->assertSame([[$agg, 'apply']], self::failedPairs($r));
		$this->assertSame([$agg => '1', self::BETA => '1'], self::generations($r));
	}

	/** Issue #5132: WHEN the old mirror cannot be kept (here a folder has its name) THEN it is not replaced: the resource fails and its table is not touched. */
	public function testAMirrorThatCannotBeKeptIsNotReplaced(): void
	{
		$apply = self::at([self::ABUSE => ['1', self::OLD]]) + ['apply' => ['request' => self::request([self::resource(self::ABUSE, '2', 3)]),
			'core' => [self::full(self::ABUSE, '2', self::NEW), self::text(self::NEW)]]];
		$apply['files']['{aliasdir}/pfB_Abuse_v4.txt.old/in_the_way'] = [];
		$r = $this->applyOnce($apply);

		$this->assertSame([], self::verbs($r));
		$this->assertSame(self::OLD, $r['mirrors']['pfB_Abuse_v4.txt']);
		$this->assertArrayNotHasKey('pfB_Abuse_v4.txt.new', $r['mirrors']);
		$this->assertSame([[self::ABUSE, 'apply']], self::failedPairs($r));
		$this->assertSame([self::ABUSE => '1'], self::generations($r));
	}

	/** Issue #5132: WHEN the first load of a table fails THEN there is nothing to load back: the failure is reported, no cursor is written and the new mirror stays for the next apply's replace. */
	public function testAFailedFirstLoadHasNothingToLoadBack(): void
	{
		$r = $this->applyOnce(['files' => ['{aliasdir}/pfB_Abuse_v4.txt' => NULL], 'kernel' => ['pfB_Abuse_v4' => NULL],
			'pfctlFail' => ['pfB_Abuse_v4.replace'], 'apply' => ['request' => self::request([self::resource(self::ABUSE, '2', 3)]),
				'core' => [self::full(self::ABUSE, '2', self::NEW), self::text(self::NEW)]]]);

		$this->assertSame(['pfB_Abuse_v4 replace'], self::verbs($r));
		$this->assertSame(['pfB_Abuse_v4.txt' => self::NEW], $r['mirrors']);
		$this->assertSame([[self::ABUSE, 'apply']], self::failedPairs($r));
		$this->assertSame([], self::generations($r));
	}

	/**
	 * WHEN the Core API stops serving part way through the fetch THEN the apply exits 75 having changed nothing: no mirror, no
	 * table, no cursor, no NAT rule, no DNSBL statistics row and no issue filed.
	 */
	public function testADeferralPartWayThroughTheFetchChangesNothing(): void
	{
		$dnsbl = 'installedpackages/pfblockerngdnsblsettings/config/0';
		$nat = [['descr' => 'pfB_DNS_Redirect_lan_v4', 'interface' => 'lan']];
		$apply = self::at([self::ABUSE => ['1', self::OLD], self::BETA => ['1', self::OLD]]) + ['config' => ['nat/rule' => $nat,
			"{$dnsbl}/dnsbl_redir" => 'on', "{$dnsbl}/dnsbl_redir_int" => 'lan'], 'apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3), self::resource(self::BETA, '2', 3)], ['scope' => 'both',
				'dnsbl' => ['generation' => '9', 'groups' => [['name' => 'Ads', 'entries' => 120, 'changed' => TRUE]]],
				'issues' => [['resource' => 'feed/ipv4:Foo_v4', 'stage' => 'download', 'code' => 'curl_incomplete', 'message' => 'cut']]]),
			'core'    => [self::delta(self::ABUSE, '2', '1', ['203.0.113.9'], ['192.0.2.2'], self::NEW), self::text(['203.0.113.9']),
				self::text(['192.0.2.2']), ['status' => 503, 'type' => 'application/json',
				'body' => json_encode(['error' => ['code' => 'unavailable', 'message' => 'the store is not open']])]]]];
		$r = $this->applyOnce($apply, ['Abuse', 'Beta']);

		$this->assertSame(PFB_EXIT_LOCKED, $r['exit'], $r['log']);
		$this->assertCount(4, $r['coreRequests'], 'before: Abuse was fetched whole and Beta asked for');
		$this->assertSame([], $r['resultLines']);
		$this->assertSame(['pfB_Abuse_v4.txt' => self::OLD, 'pfB_Beta_v4.txt' => self::OLD], $r['mirrors'], 'no mirror moved and none is left staged');
		$this->assertSame([], self::pushes($r));
		$this->assertSame([self::ABUSE => '1', self::BETA => '1'], self::generations($r));
		$this->assertSame($nat, $r['nat'], 'the DNS step did not run');
		$this->assertNull($r['dnsblStats'], 'no DNSBL statistics row was written');
		$this->assertSame([], array_filter($r['notices'], static fn (array $n): bool => str_contains($n['notice'], 'feed/ipv4:Foo_v4')));
		$this->assertStringNotContainsString('feed/ipv4:Foo_v4', $r['syncStatus']['pfb_sync_status.json'] ?? '');
	}

	private const REFUSED = ['resource' => self::ABUSE, 'stage' => 'script', 'code' => 'list_script_refused',
		'message' => "[ Abuse ] pre-script 'pfblockerng.sh' is not a list script of this group type and slot, or its file no longer exists; the lists of the feeds that use it are not updated and their last ones stay"];

	/** The refused-list-script notices an apply raised, and the notifications sent for them. */
	private static function listScriptNotices(array $r): array
	{
		$named = static fn (string $text): bool => str_contains($text, "pre-script 'pfblockerng.sh'");
		return [array_values(array_filter($r['notices'], static fn (array $n): bool => $named($n['notice']))),
			array_values(array_filter($r['remote'], $named))];
	}

	/**
	 * Owner decision: a refused list script is raised once per Update. WHEN the apply defers (a lock is held, Core does not
	 * answer) THEN it raises no notice and sends no notification: Core runs the Update again, and that run raises them.
	 */
	#[DataProvider('deferrals')]
	public function testADeferredApplyRaisesNoRefusedListScriptNotice(array $apply): void
	{
		$r = $this->applyOnce(self::at([self::ABUSE => ['1', self::OLD]]) + ['apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)], ['trigger' => 'scheduled', 'issues' => [self::REFUSED]])] + $apply]);

		$this->assertSame(PFB_EXIT_LOCKED, $r['exit'], $r['log']);
		$this->assertSame([[], []], self::listScriptNotices($r));
	}

	/** WHEN the apply runs its Update THEN it raises one notice for a refused list script, sent once through the notification channels. */
	public function testAnAppliedUpdateRaisesOneRefusedListScriptNoticeSentOnce(): void
	{
		$r = $this->applyOnce(['apply' => ['request' => self::request([], ['issues' => [self::REFUSED]])]]);

		$this->assertSame(0, $r['exit'], $r['log']);
		[$notices, $sent] = self::listScriptNotices($r);
		$this->assertCount(1, $notices);
		$this->assertSame('/pfblockerng/pfblockerng_category.php?type=ipv4', $notices[0]['url']);
		$this->assertSame([$notices[0]['notice']], $sent);
	}

	/** Core's issue of stage apply is filed where the tick's reconciler, which re-applies every open ip and dnsbl apply entry, does not act. */
	public function testCoresApplyIssueIsNoEntryTheTickReconcilerActsOn(): void
	{
		$issue = ['resource' => self::ABUSE, 'stage' => 'apply', 'code' => 'publish_failed', 'message' => 'the store refused the body'];
		$r = $this->applyOnce(['apply' => ['request' => self::request([], ['issues' => [$issue]])]]);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertCount(1, array_filter($r['notices'], static fn (array $n): bool => str_contains($n['notice'], self::ABUSE . ' ] apply publish_failed')),
			'the notice names Core\'s stage');
		$ledger = json_decode($r['syncStatus']['pfb_sync_status.json'] ?? '{}', TRUE);
		$this->assertSame(['core'], array_keys($ledger['ip'][self::ABUSE] ?? []), 'the entry is of stage core');
		$open = [];
		foreach ($ledger as $facility => $items) {
			foreach ($items as $item => $stages) {
				if (isset($stages['apply'])) {
					$open[] = "{$facility}/{$item}";
				}
			}
		}
		$this->assertSame([], $open, 'no apply entry is open');
	}

	/**
	 * Issue #4038: the Core Updater names a Blacklist category's feed feed/blacklist:<provider>:<category>. WHEN a request carries
	 * issues of a category, a DNSBL feed and an IP feed THEN the category's and the DNSBL feed's are dnsbl entries, the IP feed's
	 * an ip entry.
	 */
	public function testACategorysIssueIsADnsblEntry(): void
	{
		$issues = [];
		foreach (['feed/blacklist:UT1:ads', 'feed/dnsbl:Foo', 'feed/ipv4:Foo_v4'] as $resource) {
			$issues[] = ['resource' => $resource, 'stage' => 'download', 'code' => 'curl_incomplete', 'message' => 'cut'];
		}
		$r = $this->applyOnce(['apply' => ['request' => self::request([], ['issues' => $issues])]]);

		$this->assertSame(0, $r['exit'], $r['log']);
		$ledger = json_decode($r['syncStatus']['pfb_sync_status.json'] ?? '{}', TRUE);
		$this->assertSame(['feed/blacklist:UT1:ads', 'feed/dnsbl:Foo'], array_keys($ledger['dnsbl'] ?? []),
			'the dnsbl entries: ' . json_encode($ledger));
		$this->assertSame(['feed/ipv4:Foo_v4'], array_keys($ledger['ip'] ?? []), 'the ip entries: ' . json_encode($ledger));
	}

	/** WHEN the scheduler dispatcher lock is held elsewhere THEN the apply defers with no result line and leaves no lock of its own held. */
	public function testADispatcherLockHeldElsewhereDefersTheApply(): void
	{
		// nothing listens for Core: the fetch count, not a Core that waits for a request, shows that nothing was asked
		$apply = self::at([self::ABUSE => ['2', self::OLD]]) + ['apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)]), 'dispatchLockHeld' => TRUE]];
		$r = $this->applyOnce($apply);

		$this->assertSame(PFB_EXIT_LOCKED, $r['exit'], $r['log']);
		$this->assertSame([], $r['resultLines']);
		$this->assertSame(0, $r['fetches']['calls'], 'nothing was fetched');
		$this->assertSame([FALSE, FALSE], [$r['locks']['feedPass'], $r['locks']['dispatch']], 'the apply released what it took');
	}

	/** The cron-disable sentinel stops a scheduled apply (exit 75, nothing fetched) and leaves a manual one alone. */
	public function testTheCronDisableSentinelStopsOnlyAScheduledApply(): void
	{
		$sentinel = self::at([self::ABUSE => ['2', self::OLD]]);
		$sentinel['files']['{outpostdir}/.pfb_cron_disable'] = [];
		$manual = $sentinel + ['apply' => ['request' => self::request([self::resource(self::ABUSE, '2', 3)]), 'core' => [self::unchanged(self::ABUSE, '2')]]];
		$scheduled = $sentinel + ['apply' => ['request' => self::request([self::resource(self::ABUSE, '2', 3)], ['trigger' => 'scheduled'])]];
		[, $m, $s] = $this->runSteps([self::prime([self::group('Abuse')]), $manual, $scheduled]);

		$this->assertSame(0, $m['exit'], $m['log']);
		$this->assertSame([self::ABUSE => '2'], $m['resultLines'][0]['applied'], 'before: a manual apply runs');
		$this->assertSame(PFB_EXIT_LOCKED, $s['exit'], $s['log']);
		$this->assertStringContainsString('/.pfb_cron_disable disables scheduled work', $s['log'], 'the sentinel, not the absent Core, defers it');
		$this->assertSame(0, $s['fetches']['calls'], 'nothing was fetched');
		$this->assertSame([], $s['resultLines'] ?? []);
	}

	/** A removal whose kill fails keeps the resource's cursor and its ledger entry, with no mirror: Core's retry kills the table. */
	public function testARemovalWhoseKillFailsIsRetriedAsAKill(): void
	{
		$apply = self::at([self::BETA => ['3', self::OLD]]) + ['pfctlFail' => ['pfB_Beta_v4.kill'],
			'config' => ['installedpackages/pfblockernggroupsv4/config' => [self::group('Abuse')]],
			'apply' => ['request' => self::request([], ['removed' => [self::BETA]])]];
		$r = $this->applyOnce($apply, ['Abuse', 'Beta']);

		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertSame([[self::BETA, 'apply']], self::failedPairs($r));
		$this->assertSame([self::BETA => '3'], self::generations($r));
		$this->assertArrayHasKey('pfB_Beta_v4', $r['kernel'], 'the table is still loaded');
		$this->assertArrayNotHasKey('pfB_Beta_v4.txt', $r['mirrors'], 'no mirror: the retry kills a table that has none');
		$this->assertArrayHasKey('apply', json_decode($r['syncStatus']['pfb_sync_status.json'], TRUE)['ip']['pfB_Beta_v4'] ?? []);
	}

	/** A failed resource is recorded on the received policy's apply record as a resource failure, not as an unconfirmed reload. */
	public function testAFailedResourceIsRecordedAsSuch(): void
	{
		$apply = self::at([self::ABUSE => ['1', self::OLD]]) + ['openRecord' => TRUE, 'pfctlFail' => ['pfB_Abuse_v4.add'], 'apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)], ['scope' => 'both']),
			'core'    => [self::delta(self::ABUSE, '2', '1', ['203.0.113.9'], ['192.0.2.2'], self::NEW), self::text(['203.0.113.9']), self::text(['192.0.2.2'])]]];
		$r = $this->applyOnce($apply);

		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertSame(['outcome' => 'failed', 'reason' => 'a resource was not applied; pending changes kept'], $r['applyRecord']);
	}

	/** A body over the table entries limit fails its resource and never reaches the mirror, which keeps the generation it holds. */
	public function testABodyOverTheTableEntriesLimitNeverReachesTheMirror(): void
	{
		$four = [...self::NEW, '203.0.113.10'];
		$apply = self::at([self::ABUSE => ['1', self::OLD]]) + ['config' => ['system/maximumtableentries' => '3'], 'apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)]),
			'core'    => [self::full(self::ABUSE, '2', $four), self::text($four)]]];
		$r = $this->applyOnce($apply);

		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertCount(2, $r['coreRequests'], 'before: the body was fetched');
		$this->assertSame([[self::ABUSE, 'apply']], self::failedPairs($r));
		$this->assertStringContainsString('table entries limit', $r['resultLines'][0]['failed'][0]['message']);
		$this->assertSame(['pfB_Abuse_v4.txt' => self::OLD], $r['mirrors'], 'the mirror is untouched and nothing is left staged');
		$this->assertSame([self::ABUSE => '1'], self::generations($r));
		$this->assertSame([], self::pushes($r));
	}

	/** An apply step of Abuse, unchanged at $lines, under a table entries limit of $limit; the notices filed before it stand. */
	private static function underLimit(int $limit, array $lines, array $more = []): array
	{
		return array_replace_recursive(self::at([self::ABUSE => ['2', $lines]]), ['config' => ['system/maximumtableentries' => (string) $limit],
			'keepNotices' => TRUE, 'apply' => ['request' => self::request([self::resource(self::ABUSE, '2', count($lines))]),
			'core' => [self::unchanged(self::ABUSE, '2')]]], $more);
	}

	/** @return list<string> the texts of the record's notices about the table entries limit */
	private static function limitNotices(array $record): array
	{
		return array_column(array_filter($record['notices'], static fn (array $n): bool => $n['id'] === 'pfBlockerNG table entries limit'), 'notice');
	}

	/**
	 * issue #5240: a filter reload needs every table twice. GIVEN a table that is not pfBlockerNG's, WHEN all tables together
	 * hold more than half of the limit THEN one notice says so and stands while that lasts, whatever the number of entries does
	 * in the meantime; another limit replaces its text, a listing that fails leaves it, and a limit that is high enough closes it.
	 */
	public function testTablesNearTheEntriesLimitHaveOneNoticeUntilThereIsRoomAgain(): void
	{
		$five = [...self::NEW, '203.0.113.10', '203.0.113.11'];
		$steps = [
			'at the threshold'        => self::underLimit(8, self::OLD, ['kernel' => ['bogons' => ['198.18.0.0/15']]]),
			'above it'                => self::underLimit(7, self::OLD),
			'more entries'            => self::underLimit(7, $five),
			'a limit still too low'   => self::underLimit(11, $five),
			'the pfctl listing fails' => self::underLimit(12, $five, ['pfctlFail' => ['vvsTables']]),
			'a limit that is enough'  => self::underLimit(12, $five),
		];
		$records = array_combine(['prime', ...array_keys($steps)], $this->runSteps([self::prime([self::group('Abuse')]), ...array_values($steps)]));
		foreach ($records as $name => $r) {
			$this->assertSame(0, $r['exit'], "{$name}: {$r['log']}");
		}

		$text = static fn (int $entries, int $limit, int $raise): string => "The firewall's tables need {$entries} entries, and the limit is {$limit}. "
			. 'A filter reload needs room for every table twice, so it can fail when the tables need more than half of the limit. '
			. "Raise Firewall Maximum Table Entries in System > Advanced > Firewall & NAT to {$raise} or more, or use fewer or smaller lists.";
		$this->assertSame(['prime' => [], 'at the threshold' => [], 'above it' => [$text(4, 7, 12)], 'more entries' => [$text(4, 7, 12)],
			'a limit still too low' => [$text(6, 11, 18)], 'the pfctl listing fails' => [$text(6, 11, 18)], 'a limit that is enough' => []],
			array_map(self::limitNotices(...), $records));
		$this->assertCount(0, $records['more entries']['remote'], 'nothing is sent again while the notice stands');
		$this->assertContains('/system_advanced_firewall.php', array_column($records['above it']['notices'], 'url'), 'the notice links to the setting');
	}

	/** issue #5240: a resource whose alias the configuration does not hold loads no table, so its entries do not count. */
	public function testEntriesOfAnAliasTheConfigurationDoesNotHoldRaiseNoLimitNotice(): void
	{
		$r = $this->applyOnce(['config' => ['system/maximumtableentries' => '1000'],
			'apply' => ['request' => self::request([self::resource('ip-set/Ghost/ipv4', '1', 900)])]]);

		$this->assertSame([['ip-set/Ghost/ipv4', 'apply']], self::failedPairs($r), $r['log']);
		$this->assertSame([], self::limitNotices($r));
	}

	/** issue #5240: a table that pf refused to grow still counts at the size it needs, so an apply that fails warns too. */
	public function testAFailedApplyStillWarnsOfTheTableEntriesLimit(): void
	{
		$four = [...self::OLD, '203.0.113.9'];
		$apply = self::at([self::ABUSE => ['1', self::OLD]]) + ['config' => ['system/maximumtableentries' => '7'],
			'pfctlFail' => ['pfB_Abuse_v4.add'], 'apply' => ['request' => self::request([self::resource(self::ABUSE, '2', 4)]),
				'core' => [self::delta(self::ABUSE, '2', '1', ['203.0.113.9'], [], $four), self::text(['203.0.113.9']), self::text([])]]];
		$r = $this->applyOnce($apply);

		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertSame(self::OLD, $r['kernel']['pfB_Abuse_v4'], 'pf still holds the three entries, which are below the threshold');
		$this->assertCount(1, self::limitNotices($r));
		$this->assertStringContainsString('need 4 entries, and the limit is 7.', self::limitNotices($r)[0]);
	}

	/** 40 % of 8 GiB of memory, at 164 bytes an entry. */
	private const CEILING = 20951059;

	/** An apply step whose tables need $needed entries, on a firewall with 8 GiB unless told otherwise. */
	private static function needing(int $needed, string $setting, ?string $own = NULL, array $more = []): array
	{
		return array_replace_recursive(self::at([self::ABUSE => ['2', self::OLD]]), [
			'config' => ['system/maximumtableentries' => $setting, 'installedpackages/pfblockerngapply/config/0/pfb_table_limit' => $own],
			'sysctl' => ['hw.physmem' => '8589934592', 'net.pf.request_maxcount' => $setting],
			'apply' => ['request' => self::request([self::resource(self::ABUSE, '2', $needed)]), 'core' => [self::unchanged(self::ABUSE, '2')]]], $more);
	}

	/** @return list<list<string>> the options each pfctl call loaded from its stdin */
	private static function optionLoads(array $record): array
	{
		return array_column(array_filter($record['pfctl'], static fn (array $c): bool => $c['call'] === '-m -O -f -'), 'lines');
	}

	/** The shortage notice: 'plain' ends with the number to raise the limit to, 'critical' names the ceiling, with that number when there is one. */
	private static function shortage(string $kind, int $needed, int $limit, int $ceiling, ?int $to): string
	{
		$raise = "Raise Firewall Maximum Table Entries in System > Advanced > Firewall & NAT to {$to}";
		return $kind === 'plain'
			? "The firewall's tables need {$needed} entries, and the limit is {$limit}. A filter reload needs room for every table twice, so it can fail when "
				. "the tables need more than half of the limit. {$raise} or more, or use fewer or smaller lists."
			: "Critical: the firewall's tables need {$needed} entries, and the limit is {$limit}. pfBlockerNG plans for at most {$ceiling} entries on this firewall. "
				. 'A filter reload needs room for every table twice, so it can fail, and a table that does not fit keeps the entries it had. '
				. ($to === NULL ? 'Use fewer or smaller lists, or add memory.' : "{$raise}, and use fewer or smaller lists or add memory.");
	}

	/** @return list<string> the texts of the record's notices that pfBlockerNG raised the limit */
	private static function raisedNotices(array $record): array
	{
		return array_column(array_filter($record['notices'], static fn (array $n): bool => $n['id'] === 'pfBlockerNG table entries limit raised'), 'notice');
	}

	/**
	 * issue #5290: pfBlockerNG's default takes the place of an empty setting and of pfSense's 400000, and the limit grows with
	 * the tables up to the memory's ceiling, but only from those, from 2000000 and from a number pfBlockerNG set itself.
	 *
	 * Scenario: GIVEN a setting and the number pfBlockerNG recorded, WHEN an Update needs so many entries THEN the limit is what
	 * the row says, in pf, in net.pf.request_maxcount and in config.xml; a raise while the tables needed more than half of the old
	 * limit says so, from the limit pf had; the shortage notice is the plain one, the critical one or none. The load of the limit
	 * carries the options pfctl would reset: keepcounters, the skipped interfaces and the syncookies.
	 */
	public function testTheTableEntriesLimitGrowsWithTheTables(): void
	{
		$half = intdiv(self::CEILING, 2);
		$small = ['sysctl' => ['hw.physmem' => '536870912']];	// 512 MiB: the ceiling stays 2,000,000
		$options = ['set skip on pfsync0', 'set skip on { lo0 }', 'set syncookies adaptive (start 60%, end 30%)'];
		$rules = ['set limit table-entries 400000', 'set optimization normal', ...$options, 'set keepcounters', 'pass out all label "USER_RULE: skip syncookies keepcounters"'];
		$fresh = ['pfEntries' => '200000'];	// pf's own default, in force while the setting is empty
		// name => [entries needed, setting, recorded, limit after, raise notice, shortage notice, more, the number the notice recommends]
		$rows = [
			'empty, at half'                     => [100000, '', NULL, 2000000, FALSE, '', $fresh],
			'empty, over half'                   => [100001, '', NULL, 2000000, TRUE, '', $fresh],
			'empty, over half of the default'    => [1000001, '', NULL, 3000003, TRUE, '', $fresh],
			'empty, and pf has more'             => [1500000, '', NULL, 3000000, FALSE, '', ['pfEntries' => '3000000']],
			'empty, over half of what pf has'    => [1500001, '', NULL, 4500003, TRUE, '', ['pfEntries' => '3000000']],
			'empty, and pf is at the ceiling'    => [$half + 1, '', NULL, self::CEILING, FALSE, 'critical', ['pfEntries' => (string) self::CEILING]],
			'the default of pfSense, at half'    => [200000, '400000', NULL, 2000000, FALSE, ''],
			'the default of pfSense, no room'    => [200001, '400000', NULL, 2000000, TRUE, ''],
			'the default of pfSense, over half'  => [1000001, '400000', NULL, 3000003, TRUE, ''],
			'2000000 at half'                    => [1000000, '2000000', NULL, 2000000, FALSE, ''],
			'2000000 over half'                  => [1000001, '2000000', NULL, 3000003, TRUE, ''],
			'its own number below half'          => [1500001, '3000003', '3000003', 3000003, FALSE, ''],
			'its own number over half'           => [1500002, '3000003', '3000003', 4500006, TRUE, ''],
			'an administrator at half'           => [1500000, '3000000', '3000003', 3000000, FALSE, ''],
			'an administrator over half'         => [1500001, '3000000', '3000003', 3000000, FALSE, 'plain', [], 4500003],
			'one whose tables near the ceiling'  => [7000000, '10000000', NULL, 10000000, FALSE, 'plain', [], self::CEILING],
			'an administrator over the ceiling'  => [$half + 1, '3000000', NULL, 3000000, FALSE, 'critical', ['apply' => ['core' => NULL]], self::CEILING],	// refused before a fetch
			'a very high one at half the ceiling' => [$half, '4294967295', NULL, 4294967295, FALSE, ''],
			'a very high one over it'            => [$half + 1, '4294967295', NULL, 4294967295, FALSE, 'critical'],
			'up to the ceiling'                  => [8000000, '2000000', NULL, self::CEILING, TRUE, ''],
			'over half of the ceiling'           => [$half + 1, '2000000', NULL, self::CEILING, TRUE, 'critical'],
			'at the ceiling already'             => [$half + 1, (string) self::CEILING, (string) self::CEILING, self::CEILING, FALSE, 'critical'],
			'its own number above the ceiling'   => [1000, '30000000', '30000000', 30000000, FALSE, ''],
			'little memory, at half'             => [1000000, '2000000', NULL, 2000000, FALSE, '', $small],
			'little memory, over half'           => [1000001, '2000000', NULL, 2000000, FALSE, 'critical', $small],
		];
		$steps = array_map(static fn (array $row): array => self::needing($row[0], $row[1], $row[2], ($row[6] ?? []) + ['rulesDebug' => $rules]), $rows);
		$records = array_combine(['prime', ...array_keys($rows)], $this->runSteps([self::prime([self::group('Abuse')]), ...array_values($steps)]));
		foreach ($rows as $name => [$needed, $setting, $own, $limit, $raised, $shortage]) {
			$r = $records[$name];
			$this->assertSame(isset($rows[$name][6]['apply']) ? 1 : 0, $r['exit'], "{$name}: {$r['log']}");
			$changed = $setting !== (string) $limit;
			$this->assertSame([(string) $limit, $changed ? (string) $limit : $own, (string) $limit], $r['tableLimit'], $name);
			$this->assertSame($changed ? [['set keepcounters', "set limit table-entries {$limit}", ...$options]] : [], self::optionLoads($r), "{$name} (the record sorts the lines)");
			$from = $setting ?: $rows[$name][6]['pfEntries'];
			$this->assertSame($raised ? ["pfBlockerNG raised Firewall Maximum Table Entries from {$from} to {$limit}. The firewall's tables need {$needed} entries, "
				. 'and a filter reload needs room for every table twice.'] : [], self::raisedNotices($r), $name);
			$ceiling = isset($rows[$name][6]['sysctl']) ? 2000000 : self::CEILING;
			$this->assertSame($shortage === '' ? [] : [self::shortage($shortage, $needed, $limit, $ceiling, $rows[$name][7] ?? NULL)], self::limitNotices($r), $name);
		}
	}

	/**
	 * issue #5290: every table of the firewall shares the limit. GIVEN CrowdSec's table and one of a group that has left, WHEN an
	 * Update removes the group THEN CrowdSec's entries count, and the removed table's do not.
	 */
	public function testTheNeedCountsForeignTablesAndNotTheRemovedOnes(): void
	{
		$needing = static fn (int $more): array => self::needing(1000000 - 5 + $more, '2000000', NULL, [
			'kernel' => ['crowdsec' => [...self::NEW, '203.0.113.10', '203.0.113.11'], 'pfB_Beta_v4' => self::OLD],
			'apply' => ['request' => ['removed' => [self::BETA]]]]);
		[, $at, $over] = $this->runSteps([self::prime([self::group('Abuse')]), $needing(0), $needing(1)]);

		$this->assertSame(0, $at['exit'], $at['log']);
		$this->assertSame('2000000', $at['tableLimit'][0], 'exactly half: Abuse and CrowdSec, without Beta');
		$this->assertSame('3000003', $over['tableLimit'][0], 'one entry more');
	}

	/** issue #5290: GIVEN a list that outgrew the limit, WHEN its Update applies THEN pf has the new limit before any table changes. */
	public function testTheLimitIsRaisedBeforeTheFirstTableIsLoaded(): void
	{
		$apply = self::needing(1000001, '2000000', NULL, self::at([self::ABUSE => ['1', self::OLD]]));
		$apply['apply'] = ['request' => self::request([self::resource(self::ABUSE, '2', 1000001)], ['reload' => TRUE]),
			'core' => [self::full(self::ABUSE, '2', self::NEW), self::text(self::NEW)]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertCount(1, self::pushes($r), 'before: the Update changed a table');
		$this->assertTrue($r['resultLines'][0]['reloadLaunched'], 'and reloaded the filter after it');
		$calls = array_column($r['pfctl'], 'call');
		$push = array_key_first(array_filter($calls, static fn (string $c): bool => preg_match('/ -T (add|delete|replace|kill)\b/', $c) === 1));
		$raise = array_search('-m -O -f -', $calls, TRUE);
		$this->assertIsInt($raise, implode("\n", $calls));
		$this->assertLessThan($push, $raise, implode("\n", $calls));
	}

	/** issue #5290: GIVEN a group config.xml still holds, WHEN a request removes it THEN its table stays, so its entries count. */
	public function testTheNeedCountsATableWhoseRemovalIsNotApplied(): void
	{
		$apply = self::needing(1000001 - 3, '2000000', NULL, ['kernel' => ['pfB_Beta_v4' => self::OLD], 'apply' => ['request' => ['removed' => [self::BETA]]]]);
		[, $r] = $this->runSteps([self::prime([self::group('Abuse'), self::group('Beta')]), $apply]);

		$this->assertSame(self::OLD, $r['kernel']['pfB_Beta_v4'] ?? NULL, 'before: the removal was not applied');
		$this->assertSame('3000003', $r['tableLimit'][0]);
	}

	/** issue #5290: a raise is said once and stands until it is dismissed; growth within the new limit says nothing more, and the next raise replaces it. */
	public function testARaiseIsSaidOnceAndOnlyTheNewestStands(): void
	{
		$again = static fn (int $needed, bool $keep = TRUE): array => array_diff_key(self::needing($needed, '3000003'), ['config' => 1]) + ['keepNotices' => $keep];
		[, $raise, $same, $next, $dismissed] = $this->runSteps([self::prime([self::group('Abuse')]), self::needing(1000001, '2000000'),
			$again(1200000), $again(1500002), $again(1600000, FALSE)]);

		$alerts = static fn (array $r): array => array_values(array_filter($r['remote'], static fn (string $text): bool => str_contains($text, 'Table Entries')));

		$this->assertCount(1, self::raisedNotices($raise));
		$this->assertSame(self::raisedNotices($raise), $alerts($raise), 'the alert goes to the notification channels too');
		$this->assertSame(self::raisedNotices($raise), self::raisedNotices($same), 'the notice stands');
		$this->assertSame([], $alerts($same));
		$this->assertCount(1, self::raisedNotices($next), 'the newest one alone');
		$this->assertStringContainsString('from 3000003 to 4500006.', implode(self::raisedNotices($next)));
		$this->assertSame([], self::raisedNotices($dismissed), 'a dismissed one does not come back');
	}

	/** issue #5290: GIVEN a limit far above the ceiling WHEN the tables stay over half of the ceiling THEN the critical notice stands and is not sent again. */
	public function testACriticalNoticeStandsWhileTheTablesGrow(): void
	{
		$needed = intdiv(self::CEILING, 2) + 1;
		[, $first, $more] = $this->runSteps([self::prime([self::group('Abuse')]), self::needing($needed, '4294967295'),
			self::needing($needed + 1, '4294967295', NULL, ['keepNotices' => TRUE])]);

		$this->assertSame([self::shortage('critical', $needed, 4294967295, self::CEILING, NULL)], self::limitNotices($first));
		$this->assertSame(self::limitNotices($first), self::limitNotices($more));
		$this->assertSame([], array_filter($more['remote'], static fn (string $text): bool => str_contains($text, 'the limit is')));
	}

	/**
	 * issue #5290: the number pfBlockerNG set belongs to this node. GIVEN a node that accepted a policy, WHEN it raises its limit THEN
	 * what the scopes All settings and Lists send is unchanged: neither carries the number, so no peer's copy replaces it.
	 */
	public function testARaiseChangesNothingTheLegacySyncScopesSend(): void
	{
		$r = $this->applyOnce(self::needing(1000001, '2000000', NULL, ['received' => TRUE]));

		$this->assertSame('3000003', $r['tableLimit'][0], 'before: the limit was raised');
		$this->assertTrue($r['receivedCurrent']);
	}

	/**
	 * issue #5290: pf first, then net.pf.request_maxcount, then config.xml. A step that fails leaves the ones after it undone when
	 * they would promise room pf does not have, and the next Update tries again.
	 */
	public function testAFailedRaiseLeavesTheLimitInForceAndIsTriedAgain(): void
	{
		$over = static fn (array $more = []): array => self::needing(1000001, '2000000', NULL, $more);
		$desc = 'pfBlockerNG: save max Firewall table entries limit';
		$half = intdiv(self::CEILING, 2);
		$refused = " pf refused when pfBlockerNG raised it itself; pfBlockerNG's log has the reason.";
		[, $pf, $retry, $sysctl, $higher, $denied, $unwritten, $config, $critical] = $this->runSteps([self::prime([self::group('Abuse')]), $over(['pfctlFail' => ['limit']]), $over(),
			$over(['sysctlFail' => TRUE]), $over(['sysctl' => ['net.pf.request_maxcount' => '9000000']]),
			$over(['writeConfigFail' => [$desc]]), $over(['writeConfigFail' => [$desc], 'writeConfigFailAs' => -1]),
			$over(['writeConfigThrow' => [$desc], 'apply' => ['core' => NULL]]),
			self::needing($half + 1, '2000000', NULL, ['pfctlFail' => ['limit'], 'apply' => ['core' => NULL]])]);

		$this->assertSame(0, $pf['exit'], $pf['log']);
		$this->assertSame(['2000000', NULL, '2000000'], $pf['tableLimit'], 'pf refused: nothing else changes');
		$this->assertStringContainsString('Cannot set table-entries limit', $pf['log']);
		$this->assertSame([], self::raisedNotices($pf));
		$this->assertSame([self::shortage('plain', 1000001, 2000000, self::CEILING, 3000003) . $refused], self::limitNotices($pf), 'the administrator is told');
		$this->assertSame([self::shortage('critical', $half + 1, 2000000, self::CEILING, self::CEILING) . $refused], self::limitNotices($critical));
		$this->assertSame('3000003', $retry['tableLimit'][0], 'the next Update raises it');
		$this->assertSame([['set limit table-entries 3000003']], self::optionLoads($retry), 'without a rules.debug there is nothing to carry');

		$this->assertSame(['3000003', '3000003', '2000000'], $sysctl['tableLimit'], 'the setting is kept: pfSense sets the sysctl from it at boot');
		$this->assertStringContainsString('net.pf.request_maxcount', $sysctl['log']);
		$this->assertSame('9000000', $higher['tableLimit'][2], 'a higher sysctl is never lowered');

		foreach (['returns FALSE' => $denied, 'returns -1' => $unwritten] as $result => $unsaved) {
			$this->assertSame(0, $unsaved['exit'], "{$result}: {$unsaved['log']}");
			$this->assertCount(1, self::optionLoads($unsaved), "{$result}: pf has the limit");
			$this->assertStringContainsString("pf's table entries limit is now 3000003, but config.xml could not be saved", $unsaved['log'], $result);
			$this->assertStringNotContainsString('Firewall Maximum Table Entries', $unsaved['log'], "{$result}: nothing says that the setting changed");
			$this->assertSame([], [...self::raisedNotices($unsaved), ...self::limitNotices($unsaved)], $result);
		}

		$this->assertSame(1, $config['exit']);
		$this->assertCount(1, self::optionLoads($config), 'config.xml comes last: pf has the room by then');
		$this->assertSame('3000003', $config['tableLimit'][2]);
		$this->assertSame([], self::pushes($config));
	}

	/** issue #5290: GIVEN a shortage notice that stands WHEN pf refuses a raise at the same limit THEN the notice says so, once. */
	public function testARefusalReplacesTheStandingShortageNotice(): void
	{
		$refused = self::needing(1500001, '3000000', '3000000', ['pfctlFail' => ['limit'], 'keepNotices' => TRUE]);
		[, $stands, $first, $again] = $this->runSteps([self::prime([self::group('Abuse')]), self::needing(1500001, '3000000'), $refused, $refused]);

		$text = self::shortage('plain', 1500001, 3000000, self::CEILING, 4500003);
		$this->assertSame([$text], self::limitNotices($stands), 'before: a notice without a refusal');
		$this->assertSame(["{$text} pf refused when pfBlockerNG raised it itself; pfBlockerNG's log has the reason."], array_values(self::limitNotices($first)));
		$this->assertSame(self::limitNotices($first), self::limitNotices($again));
		$this->assertSame([], array_filter($again['remote'], static fn (string $sent): bool => str_contains($sent, 'the limit is')), 'nothing is sent again');
	}

	/** issue #5290: GIVEN a shortage notice WHEN pfBlockerNG is turned off THEN its tables go, so no limit is raised, and the notice is closed. */
	public function testTurningPfBlockerNgOffRaisesNoLimit(): void
	{
		$off = ['config' => ['installedpackages/pfblockerng/config/0/enable_cb' => '', 'system/maximumtableentries' => '400000'],
			'keepNotices' => TRUE, 'apply' => ['request' => self::request([], ['trigger' => 'apply'])]];
		[, $on, $r] = $this->runSteps([self::prime([self::group('Abuse')]), self::needing(1500001, '3000000'), $off]);

		$this->assertCount(1, self::limitNotices($on), 'before: a shortage');
		$this->assertSame([], $r['aliases'], 'before: this apply removes the aliases');
		$this->assertTrue($r['resultLines'][0]['reloadLaunched'], 'and the filter reload drops their tables');
		$this->assertSame('400000', $r['tableLimit'][0]);
		$this->assertSame([], self::optionLoads($r));
		$this->assertSame([], self::limitNotices($r));
	}

	/** issue #5290: GIVEN an empty setting WHEN pf does not list its tables THEN nothing is decided, and the apply goes on with the default. */
	public function testAListingThatFailsChangesNoLimit(): void
	{
		$r = $this->applyOnce(self::needing(1000001, '', NULL, ['pfctlFail' => ['vvsTables']]));

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame('', $r['tableLimit'][0]);
		$this->assertSame([], self::optionLoads($r));
		$this->assertSame([], [...self::raisedNotices($r), ...self::limitNotices($r)]);
	}

	/** @return array<string, array{array<string, mixed>}> what tells the apply a resource left, for a group config.xml still holds */
	public static function removalsOfAGroupTheConfigurationHolds(): array
	{
		return [
			'the request removes it' => [['request' => self::request([], ['removed' => [self::BETA]])]],
			'Core answers not_found' => [['request' => self::request([self::resource(self::BETA, '4', 3)]),
				'core' => [self::items(self::BETA, ['error' => ['code' => 'not_found', 'message' => 'no such resource']])]]],
		];
	}

	/**
	 * The first review round's decision on #4037: a resource that left Core's configuration while config.xml still holds its
	 * group is not applied. It fails with stage apply and keeps its table, mirror, cursor and alias.
	 */
	#[DataProvider('removalsOfAGroupTheConfigurationHolds')]
	public function testARemovalOfAGroupTheConfigurationHoldsIsNotApplied(array $request): void
	{
		$r = $this->applyOnce(self::at([self::ABUSE => ['2', self::OLD], self::BETA => ['3', self::OLD]]) + ['apply' => $request], ['Abuse', 'Beta']);

		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertSame([[self::BETA, 'apply']], self::failedPairs($r));
		$this->assertStringContainsString("the Update's settings still hold pfB_Beta_v4", $r['resultLines'][0]['failed'][0]['message']);
		$this->assertArrayNotHasKey('removed', $r['resultLines'][0]);
		$this->assertSame(self::OLD, $r['kernel']['pfB_Beta_v4'] ?? NULL);
		$this->assertSame(self::OLD, $r['mirrors']['pfB_Beta_v4.txt'] ?? NULL);
		$this->assertSame([self::ABUSE => '2', self::BETA => '3'], self::generations($r));
		$this->assertContains('pfB_Beta_v4', array_column($r['aliases'], 'name'));
	}

	/** WHEN the apply throws THEN the apply trigger leaves the due-ledger flag clear and the lock released: Core owes the apply (issue #4598). */
	public function testTheApplyTriggerLeavesTheRetryOfAThrownApplyToCore(): void
	{
		$apply = self::at([self::ABUSE => ['2', self::OLD]]) + ['pending' => TRUE, 'config' => ['system/maximumtableentries' => ''],
			'writeConfigThrow' => ['pfBlockerNG: save max Firewall table entries limit'],
			'apply' => ['request' => self::request([self::resource(self::ABUSE, '2', 3)], ['trigger' => 'apply'])]];
		$r = $this->applyOnce($apply);

		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertStringContainsString('throws, as the scenario asks', $r['log'], 'before: the apply threw');
		$this->assertFalse($r['ledgerPending']);
		$this->assertTrue($r['pending'], 'the change marked pending before the apply stays pending');
		$this->assertFalse($r['locks']['feedPass']);
	}

	// ---- the Resolver reload, its archive and its accounting ---------------------------------------

	/** @return array<string, array{0: array<string, mixed>, 1: int}> what pfb_apply_dns() reports => the Resolver reloads */
	public static function dnsStepReports(): array
	{
		return [
			'the Unbound configuration changed' => [['mode' => 'enabled', 'update' => TRUE], 1],
			'the python integration changed'    => [['mode' => 'enabled', 'python' => TRUE], 1],
			'nothing changed'                   => [['mode' => 'enabled'], 0],
		];
	}

	/** WHEN the DNS step reports a change THEN the Resolver is reloaded with its mode; WHEN nothing changed THEN it is not. */
	#[DataProvider('dnsStepReports')]
	public function testTheResolverIsReloadedOnlyWhenTheDnsStepReportsAChange(array $dns, int $reloads): void
	{
		$r = $this->applyOnce(['apply' => ['request' => self::request([], ['scope' => 'dnsbl']),
			'seams' => ['dns' => $dns, 'unbound' => []]]]);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertCount($reloads, $r['seamCalls']['unbound']);
		if ($reloads === 1) {
			$this->assertSame(['enabled', !empty($dns['update']), !empty($dns['python'])], $r['seamCalls']['unbound'][0]);
		}
	}

	/** @return array<string, array{0: array<string, mixed>, 1: array<string, mixed>}> */
	public static function archiveCases(): array
	{
		$changed = ['mode' => 'enabled', 'update' => TRUE, 'active' => TRUE];
		// the boot registrations are in place, so the apply's own registration steps change nothing
		$aliastables = '/usr/local/pkg/pfblockerng/pfblockerng.sh aliastables restore';
		$ram = ['system/use_mfs_tmpvar' => '', 'system/earlyshellcmd' => [$aliastables],
			'installedpackages/shellcmdsettings/config' => [['cmd' => $aliastables, 'cmdtype' => 'earlyshellcmd', 'description' => 'pfBlockerNG']]];
		return [
			'DNSBL changed on a RAM-disk /var' => [$changed, $ram],
			'/var is not a RAM disk'           => [$changed, []],
		];
	}

	/**
	 * #3977: pfB-DNS writes its Core cache under /var/unbound/pfb_dns on its own poll, so the RAM-disk archive is written
	 * only at pfB-DNS's stop, with pfB-DNS stopped. A reload in the apply, with pfB-DNS running, archives nothing.
	 */
	#[DataProvider('archiveCases')]
	public function testTheApplyLeavesTheDnsblArchiveToPfbDnsStop(array $dns, array $config): void
	{
		$r = $this->applyOnce(['config' => $config, 'apply' => ['request' => self::request([], ['scope' => 'dnsbl']),
			'seams' => ['dns' => $dns, 'unbound' => [], 'cache' => TRUE]]]);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame(0, $r['seamCalls']['cache'], 'the apply must not archive while pfB-DNS may be writing its cache');
	}

	/** @return array<string, array{0: string}> */
	public static function failedAccountings(): array
	{
		return ['the accounting-failed flag is set' => ['flag'], 'the accounting retry marker is set' => ['marker']];
	}

	/** WHEN the Resolver step's accounting failed THEN the apply exits 1, keeps the changes pending and records a failure. */
	#[DataProvider('failedAccountings')]
	public function testAFailedAccountingIsNotSettledAsApplied(string $effect): void
	{
		$apply = ['pendingToken' => 'tok-5', 'openRecord' => TRUE, 'apply' => ['request' => self::request([], ['scope' => 'both', 'pendingToken' => 'tok-5'] + self::dnsblGroups()),
			'seams' => ['dns' => ['mode' => 'enabled', 'update' => TRUE], 'unbound' => ['effect' => $effect]]]];
		$r = $this->applyOnce($apply);

		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertTrue($r['pending'], 'the changes stay pending');
		$this->assertSame('failed', $r['applyRecord']['outcome'] ?? NULL);
	}

	/** @return array{dnsbl: array<string, mixed>} the groups of a DNSBL request, so its statistics are written */
	private static function dnsblGroups(): array
	{
		return ['dnsbl' => ['generation' => '9', 'groups' => [['name' => 'Ads', 'entries' => 120, 'changed' => FALSE]]]];
	}

	/** @return array<string, array{0: array<string, mixed>, 1: array<string, mixed>}> what is stored before the apply and the DNS step reports => the Resolver reloads */
	public static function reloadsTheDnsStepDoesNotReport(): array
	{
		return [
			'an accounting retry is recorded' => [['retryMarker' => TRUE], ['mode' => 'enabled']],
		];
	}

	/** WHEN an accounting retry is recorded THEN the Resolver reloads although the DNS step reports no change. */
	#[DataProvider('reloadsTheDnsStepDoesNotReport')]
	public function testTheResolverReloadsForARetryTheDnsStepDoesNotReport(array $before, array $dns): void
	{
		$r = $this->applyOnce(['apply' => $before + ['request' => self::request([], ['scope' => 'dnsbl'] + self::dnsblGroups()),
			'seams' => ['dns' => $dns, 'unbound' => []]]]);

		$this->assertSame([['enabled', FALSE, FALSE]], $r['seamCalls']['unbound'], $r['log']);
	}

	/** WHEN the accounting retry marker is stale and the apply's own accounting succeeded and DNSBL is disabled THEN the marker is cleared and the apply exits 0, as does the next one. */
	public function testTheAccountingRetryMarkerIsClearedOnceDnsblIsDisabled(): void
	{
		$apply = ['apply' => ['request' => self::request([], ['scope' => 'dnsbl'] + self::dnsblGroups()),
			'seams' => ['dns' => ['mode' => 'disabled'], 'unbound' => []]]];
		[, $first, $second] = $this->runSteps([self::prime([self::group('Abuse')]),
			['apply' => ['retryMarker' => TRUE] + $apply['apply']], $apply]);

		$this->assertSame(0, $first['exit'], $first['log']);
		$this->assertNull($first['retryMarker'], 'the stale marker is cleared');
		$this->assertSame(0, $second['exit'], $second['log']);
	}

	/** WHEN the reload did not converge THEN the marker stays and the changes stay pending. */
	public function testTheAccountingRetryMarkerStaysWhileTheReloadHasNotConverged(): void
	{
		$r = $this->applyOnce(['apply' => ['retryMarker' => TRUE, 'request' => self::request([], ['scope' => 'dnsbl'] + self::dnsblGroups()),
			'seams' => ['dns' => ['mode' => 'enabled'], 'unbound' => []]]]);

		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertSame('accounting', $r['retryMarker']);
	}

	/** WHEN the DNSBL statistics cannot be written THEN the Resolver is not reloaded, as in the pass, and the apply exits 1; a stale publish flag does not suppress a reload. */
	public function testAFailedStatisticsStepSuppressesTheReloadAndAStalePublishFlagDoesNot(): void
	{
		$request = self::request([], ['scope' => 'dnsbl'] + self::dnsblGroups());
		$seams = ['dns' => ['mode' => 'enabled', 'update' => TRUE], 'unbound' => []];
		$failed = $this->applyOnce(['apply' => ['statsFail' => TRUE, 'request' => $request, 'seams' => $seams]]);
		$stale = $this->applyOnce(['apply' => ['publishFailed' => TRUE, 'request' => $request, 'seams' => $seams]]);

		$this->assertSame(1, $failed['exit'], $failed['log']);
		$this->assertSame([], $failed['seamCalls']['unbound'], 'no reload after the failed statistics');
		$this->assertCount(1, $stale['seamCalls']['unbound'], 'the flag of an earlier run is reset: ' . $stale['log']);
	}

	/**
	 * WHEN a step's DNSBL statistics cannot be written THEN the next step of the same worker writes its rows: the failure ends with
	 * its step. The next step runs with DNSBL disabled, so the accounting retry its predecessor recorded is reconciled.
	 */
	public function testAFailedStatisticsStepDoesNotCarryOverToTheNextApply(): void
	{
		$request = self::request([], ['scope' => 'dnsbl'] + self::dnsblGroups());
		[, $failed, $next] = $this->runSteps([self::prime([self::group('Abuse')]),
			['apply' => ['statsFail' => TRUE, 'request' => $request, 'seams' => ['dns' => ['mode' => 'enabled'], 'unbound' => []]]],
			['apply' => ['request' => $request, 'seams' => ['dns' => ['mode' => 'disabled'], 'unbound' => []]]]]);

		$this->assertSame(1, $failed['exit'], 'before: the first step could not write its statistics: ' . $failed['log']);
		$this->assertNull($failed['dnsblStats']);
		$this->assertSame(['DNSBL_Ads' => '120'], $next['dnsblStats'], 'the next step writes its rows');
		$this->assertSame(0, $next['exit'], $next['log']);
	}

	/** @return array<string, array{0: string}> the DNS step's mode */
	public static function dnsModes(): array
	{
		return ['DNSBL is enabled' => ['enabled'], 'DNSBL is disabled' => ['disabled']];
	}

	/** WHEN the request has no dnsbl body THEN the apply cannot reconcile a stale accounting marker: it neither fails on it nor clears it. */
	#[DataProvider('dnsModes')]
	public function testARequestWithNoDnsblBodyNeitherFailsOnNorClearsTheRetryMarker(string $mode): void
	{
		$r = $this->applyOnce(['apply' => ['retryMarker' => TRUE, 'request' => self::request([], ['scope' => 'dnsbl']),
			'seams' => ['dns' => ['mode' => $mode], 'unbound' => []]]]);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame('accounting', $r['retryMarker'], 'the pass reconciles the marker');
	}

	/** @return array<string, array{0: bool, 1: int}> the DNS step's report => the Resolver reloads, with a temporary unlock stored */
	public static function reloadsWithAStoredUnlock(): array
	{
		return ['the DNS step reports no change' => [FALSE, 0], 'the DNS step reports a change' => [TRUE, 1]];
	}

	/** WHEN only a temporary unlock is stored THEN the Resolver is not reloaded; WHEN it reloads for another reason THEN it does, as the pass does. */
	#[DataProvider('reloadsWithAStoredUnlock')]
	public function testAStoredTemporaryUnlockAloneDoesNotReloadTheResolver(bool $update, int $reloads): void
	{
		$r = $this->applyOnce(['apply' => ['unlock' => TRUE, 'request' => self::request([], ['scope' => 'dnsbl'] + self::dnsblGroups()),
			'seams' => ['dns' => ['mode' => 'enabled', 'update' => $update], 'unbound' => []]]]);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertCount($reloads, $r['seamCalls']['unbound'], $r['log']);
	}

	/** @return array<string, array{0: bool, 1: int, 2: ?string}> */
	public static function proxyStates(): array
	{
		return ['the proxy runs: converged' => [TRUE, 0, NULL], 'the proxy is down: not converged' => [FALSE, 1, 'accounting']];
	}

	/** WHEN the marker is stale and the host hosts DNSBL THEN it is cleared only once the reload converged (the proxy runs); without that it stays. */
	#[DataProvider('proxyStates')]
	public function testTheAccountingRetryMarkerIsClearedOnlyWhenTheHostRunsTheConvergedReload(bool $running, int $exit, ?string $marker): void
	{
		// pfB-DNS hosts DNSBL in Unbound mode: the dns seam's `active` turns pfBlockerNG, DNSBL, pfB-DNS and the Resolver on (#4303)
		$r = $this->applyOnce(['config' => ['unbound/python_script' => ''],
			'apply' => ['retryMarker' => TRUE, 'proxyRunning' => $running, 'request' => self::request([], ['scope' => 'dnsbl'] + self::dnsblGroups()),
				'seams' => ['dns' => ['mode' => 'enabled', 'active' => TRUE], 'unbound' => []]]]);

		$this->assertCount(1, $r['seamCalls']['unbound'], 'before: the retry reloads the Resolver: ' . $r['log']);
		$this->assertSame($exit, $r['exit'], $r['log']);
		$this->assertSame($marker, $r['retryMarker']);
	}

	/** WHEN the Resolver reloaded because a retry was recorded THEN the result line says DNSBL changed. */
	public function testDnsblChangedIsReportedWhenTheResolverReloadedForARetry(): void
	{
		$r = $this->applyOnce(['apply' => ['retryMarker' => TRUE, 'request' => self::request([], ['scope' => 'dnsbl'] + self::dnsblGroups()),
			'seams' => ['dns' => ['mode' => 'enabled'], 'unbound' => []]]]);

		$this->assertCount(1, $r['seamCalls']['unbound'], 'before: the Resolver reloaded: ' . $r['log']);
		$this->assertTrue($r['resultLines'][0]['dnsblChanged']);
	}

	/** @return array<string, array{0: string, 1: bool, 2: bool}> trigger, due flag before, due flag after a deferral that marks nothing pending */
	public static function deferralsAndTheDueFlag(): array
	{
		return [
			'manual: Core does not retry it'               => ['manual', FALSE, TRUE],
			'apply that cleared the flag: puts it back'    => ['apply', TRUE, TRUE],
			'apply that found no flag: sets none'          => ['apply', FALSE, FALSE],
			'scheduled: Core retries it on its next tick'  => ['scheduled', FALSE, FALSE],
			'retry: Core retries it on its next tick'      => ['retry', FALSE, FALSE],
		];
	}

	/** WHEN the Core API does not answer THEN the due flag is set for the triggers Core does not retry, only if the apply cleared it for the apply trigger, and nothing is marked pending. */
	#[DataProvider('deferralsAndTheDueFlag')]
	public function testADeferralSetsTheDueFlagOnlyForTheTriggersCoreDoesNotRetry(string $trigger, bool $before, bool $after): void
	{
		$r = $this->applyOnce(self::at([self::ABUSE => ['1', self::OLD]]) + ['pending' => $before, 'apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)], ['trigger' => $trigger])]]);

		$this->assertSame(PFB_EXIT_LOCKED, $r['exit'], $r['log']);
		$this->assertSame($after, $r['ledgerPending']);
		$this->assertSame($before, $r['pending'], 'the deferral marks no change pending');
	}

	/** WHEN a scheduled apply defers (a lock is held, Core does not answer) THEN it marks nothing pending: Core's next tick retries it. */
	#[DataProvider('deferrals')]
	public function testADeferredApplyLeavesThePendingStateAlone(array $apply): void
	{
		$r = $this->applyOnce(self::at([self::ABUSE => ['1', self::OLD]]) + ['apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)], ['trigger' => 'scheduled'])] + $apply]);

		$this->assertSame(PFB_EXIT_LOCKED, $r['exit'], $r['log']);
		$this->assertFalse($r['pending'], 'the deferral does not mark changes pending');
		$this->assertFalse($r['ledgerPending'], 'nor the due flag');
	}

	/** WHEN the result line cannot be written THEN the apply record says failed, not applied, and the changes stay pending. */
	public function testAnUnwrittenResultLineIsNotRecordedAsApplied(): void
	{
		$apply = self::at([self::ABUSE => ['2', self::OLD]]) + ['pendingToken' => 'tok-6', 'openRecord' => TRUE, 'apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)], ['scope' => 'both', 'pendingToken' => 'tok-6']),
			'core' => [self::unchanged(self::ABUSE, '2')], 'seams' => ['reportFails' => TRUE]]];
		$r = $this->applyOnce($apply);

		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertTrue($r['pending']);
		$this->assertSame('failed', $r['applyRecord']['outcome'] ?? NULL);
	}

	/**
	 * WHEN an apply fails THEN the due flag a GUI change set is not cleared by the settlement; only the apply trigger, which
	 * clears it before it runs, leaves it clear: Core owes the failed apply (issue #4598).
	 */
	#[DataProvider('triggersOfAnApply')]
	public function testAFailedApplyClearsNoDueFlagItDidNotTake(string $trigger): void
	{
		$apply = self::at([self::ABUSE => ['1', self::OLD]]) + ['pending' => TRUE, 'pfctlFail' => ['pfB_Abuse_v4.add'], 'apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)], ['trigger' => $trigger]),
			'core'    => [self::delta(self::ABUSE, '2', '1', ['203.0.113.9'], ['192.0.2.2'], self::NEW), self::text(['203.0.113.9']),
				self::text(['192.0.2.2'])]]];
		$r = $this->applyOnce($apply);

		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertSame($trigger !== 'apply', $r['ledgerPending'], "the due flag after a failed {$trigger} apply");
	}

	/** @return array<string, array{0: string}> */
	public static function triggersOfAnApply(): array
	{
		return ['manual' => ['manual'], 'scheduled' => ['scheduled'], 'apply' => ['apply']];
	}

	/**
	 * #4598 (owner, 2026-12-11): the Outpost keeps no retry state. WHEN an apply fails, whatever failed THEN it exits 1 and marks
	 * nothing pending and sets no due flag: Core saw the failure and owes the apply itself.
	 */
	#[DataProvider('failuresOfAnApply')]
	public function testAFailedApplyLeavesTheRetryToCore(array $apply, array $groups): void
	{
		$r = $this->applyOnce($apply, $groups);

		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertFalse($r['pending'], 'the failed apply marks no change pending');
		$this->assertFalse($r['ledgerPending'], 'nor sets the due flag');
	}

	/** @return array<string, array{0: array<string, mixed>, 1: list<string>}> */
	public static function failuresOfAnApply(): array
	{
		$delta = [self::delta(self::ABUSE, '2', '1', ['203.0.113.9'], ['192.0.2.2'], self::NEW), self::text(['203.0.113.9']), self::text(['192.0.2.2'])];
		return [
			'a resource fails'                => [self::at([self::ABUSE => ['1', self::OLD]]) + ['pfctlFail' => ['pfB_Abuse_v4.add'], 'apply' => [
				'request' => self::request([self::resource(self::ABUSE, '2', 3)]), 'core' => $delta]], ['Abuse']],
			'the DNSBL accounting fails'      => [['apply' => ['statsFail' => TRUE, 'request' => self::request([], ['scope' => 'dnsbl'] + self::dnsblGroups()),
				'seams' => ['dns' => ['mode' => 'enabled', 'update' => TRUE], 'unbound' => []]]], ['Abuse']],
			'the result line is not written'  => [self::at([self::ABUSE => ['2', self::OLD]]) + ['apply' => [
				'request' => self::request([self::resource(self::ABUSE, '2', 3)]), 'core' => [self::unchanged(self::ABUSE, '2')],
				'seams' => ['reportFails' => TRUE]]], ['Abuse']],
			'the apply throws'                => [self::at([self::ABUSE => ['1', self::OLD], self::BETA => ['1', self::OLD]]) + ['apply' => [
				'request' => self::request([self::resource(self::ABUSE, '2', 3), self::resource(self::BETA, '2', 3)]), 'core' => $delta,
				'seams' => ['fetchThrowAt' => 2]]], ['Abuse', 'Beta']],
		];
	}

	/** WHEN the apply throws part way through the fetch THEN no staged mirror is left beside the old ones and nothing moved. */
	public function testAnExceptionAfterTheFirstStagedMirrorLeavesNoStagedFile(): void
	{
		$apply = self::at([self::ABUSE => ['1', self::OLD], self::BETA => ['1', self::OLD]]) + ['apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3), self::resource(self::BETA, '2', 3)]),
			'core'    => [self::delta(self::ABUSE, '2', '1', ['203.0.113.9'], ['192.0.2.2'], self::NEW), self::text(['203.0.113.9']),
				self::text(['192.0.2.2'])],
			'seams'   => ['fetchThrowAt' => 2]]];
		$r = $this->applyOnce($apply, ['Abuse', 'Beta']);

		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertStringContainsString('the fetch throws, as the scenario asks', $r['log']);
		$this->assertSame(['pfB_Abuse_v4.txt' => self::OLD, 'pfB_Beta_v4.txt' => self::OLD], $r['mirrors'], 'no mirror moved and none is left staged');
		$this->assertSame([], self::pushes($r));
	}

	// ---- what a push, a fetch, a removal and the settlement report -------------------------------

	/** @return array{status: int, type: string, body: string} Core's answer that the store cannot serve what was asked */
	private static function unavailable(): array
	{
		return ['status' => 503, 'type' => 'application/json', 'body' => json_encode(['error' => ['code' => 'unavailable', 'message' => 'the body fails verification']])];
	}

	/** @return list<array<string, mixed>> Core's delta of Abuse from generation 1 to 2, with both parts */
	private static function abuseDelta(): array
	{
		return [self::delta(self::ABUSE, '2', '1', ['203.0.113.9'], ['192.0.2.2'], self::NEW), self::text(['203.0.113.9']), self::text(['192.0.2.2'])];
	}

	/** @return list<string> the pfctl verb of each table-changing call of a record, with its table */
	private static function verbs(array $record): array
	{
		return array_map(static fn (array $c): string => (string) preg_replace('/^-t (\S+) -T (\w+).*$/', '$1 $2', $c['call']), self::pushes($record));
	}

	/** Issue #1508: WHEN the retired IP unlock marker is left behind and a delta arrives THEN the delta is pushed, not a replace. */
	public function testALeftoverIpUnlockMarkerLeavesADeltaADelta(): void
	{
		$apply = self::at([self::ABUSE => ['1', self::OLD]]);
		$apply['files']['ip_unlock'] = [''];	// the retired marker of the Alerts page's IP unlock, left behind
		$apply['apply'] = ['request' => self::request([self::resource(self::ABUSE, '2', 3)]), 'core' => self::abuseDelta()];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertNotContains('pfB_Abuse_v4 replace', self::verbs($r), 'mode delta: no replace');
		$this->assertSame(self::NEW, $r['kernel']['pfB_Abuse_v4']);
		$this->assertSame([self::ABUSE => '2'], $r['resultLines'][0]['applied']);
	}

	/** WHEN Core answers a resource but cannot serve its body THEN the apply defers (exit 75): no result line, and no mirror, table or cursor moves. */
	public function testABodyCoreCannotServeDefersTheApply(): void
	{
		$apply = self::at([self::ABUSE => ['1', self::OLD], self::BETA => ['1', self::OLD]]) + ['apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3), self::resource(self::BETA, '2', 3)]),
			'core'    => [self::full(self::ABUSE, '2', self::NEW), self::text(self::NEW), self::full(self::BETA, '2', self::NEW), self::unavailable()]]];
		$r = $this->applyOnce($apply, ['Abuse', 'Beta']);

		$this->assertCount(4, $r['coreRequests'], "before: Abuse was fetched whole and Beta's body asked for");
		$this->assertSame(PFB_EXIT_LOCKED, $r['exit'], $r['log']);
		$this->assertSame([], $r['resultLines']);
		$this->assertSame(['pfB_Abuse_v4.txt' => self::OLD, 'pfB_Beta_v4.txt' => self::OLD], $r['mirrors'], 'no mirror moved and none is left staged');
		$this->assertSame([], self::pushes($r));
		$this->assertSame([self::ABUSE => '1', self::BETA => '1'], self::generations($r));
	}

	/** WHEN Core's answer names one resource it cannot serve THEN that resource fails and the others are applied: one unreadable resource does not hide the others. */
	public function testAResourceCoreAnswersUnavailableFailsAlone(): void
	{
		$apply = self::at([self::ABUSE => ['2', self::OLD], self::BETA => ['1', self::OLD]]) + ['apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3), self::resource(self::BETA, '2', 3)]),
			'core'    => [self::unchanged(self::ABUSE, '2'), self::items(self::BETA, ['error' => ['code' => 'unavailable', 'message' => 'damaged']])]]];
		$r = $this->applyOnce($apply, ['Abuse', 'Beta']);

		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertSame([[self::BETA, 'fetch']], self::failedPairs($r));
		$this->assertSame([self::ABUSE => '2'], $r['resultLines'][0]['applied']);
	}

	/** @return array<string, array{0: ?list<string>}> a kernel table its resource's mirror is not empty for */
	public static function lostTables(): array
	{
		return ['the table is empty' => [[]], 'the table is gone' => [NULL]];
	}

	/** WHEN Core answers unchanged but pf lost the table THEN the table is replaced from the verified mirror and the resource is applied. */
	#[DataProvider('lostTables')]
	public function testAnUnchangedResourceWhoseTableWasLostIsReplacedFromItsMirror(?array $kernel): void
	{
		$apply = self::at([self::ABUSE => ['2', self::OLD]]);
		$apply['kernel']['pfB_Abuse_v4'] = $kernel;
		$apply['apply'] = ['request' => self::request([self::resource(self::ABUSE, '2', 3)]), 'core' => [self::unchanged(self::ABUSE, '2')]];
		$r = $this->applyOnce($apply);

		$this->assertCount(1, $r['coreRequests'], 'before: Core answered unchanged and no body was fetched');
		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame(['pfB_Abuse_v4 replace'], self::verbs($r));
		$this->assertSame(self::OLD, self::pushes($r)[0]['lines'], 'the mirror is what the table is replaced from');
		$this->assertSame(self::OLD, $r['kernel']['pfB_Abuse_v4'] ?? NULL);
		$this->assertSame([self::ABUSE => '2'], $r['resultLines'][0]['applied']);
		$this->assertSame(['pfB_Abuse_v4'], $r['resultLines'][0]['changedAliases'] ?? NULL);
		$this->assertSame([self::ABUSE => '2'], self::generations($r));
	}

	/** An empty set at generation $generation as the apply leaves it (issue #4196): the placeholder in its mirror and table. */
	private static function emptyAt(string $id, string $generation): array
	{
		$apply = self::at([$id => [$generation, []]]);
		$alias = pfb_core_update_v2_alias($id);
		$apply['files']["{aliasdir}/{$alias}.txt"] = ['127.1.7.7'];
		return $apply;
	}

	/** WHEN a set goes from empty to members by a delta THEN the table is replaced from the mirror: a delta would keep the placeholder. */
	public function testASetLeavingTheEmptySetIsReplacedWithoutThePlaceholder(): void
	{
		$apply = self::emptyAt(self::ABUSE, '1');
		$apply['apply'] = ['request' => self::request([self::resource(self::ABUSE, '2', 3)]),
			'core' => [self::delta(self::ABUSE, '2', '1', self::NEW, [], self::NEW), self::text(self::NEW), self::text([])]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame(['resources' => [self::ABUSE => ['generation' => '1', 'digest' => self::digest([])]]], $r['coreRequests'][0]['params'],
			'the placeholder mirror is the empty body its cursor records');
		$this->assertSame(['pfB_Abuse_v4 replace'], self::verbs($r), 'mode delta, yet a replace from the mirror');
		$this->assertSame(self::NEW, $r['mirrors']['pfB_Abuse_v4.txt']);
		$this->assertSame(self::NEW, $r['kernel']['pfB_Abuse_v4']);
		$this->assertSame([self::ABUSE => '2'], $r['resultLines'][0]['applied']);
	}

	/** WHEN a set's last members go by a delta THEN its mirror and table hold the placeholder, as today's pass leaves an empty list. */
	public function testASetReachingTheEmptySetHoldsThePlaceholder(): void
	{
		$apply = self::at([self::ABUSE => ['1', self::OLD]]);
		$apply['apply'] = ['request' => self::request([self::resource(self::ABUSE, '2', 0)]),
			'core' => [self::delta(self::ABUSE, '2', '1', [], self::OLD, []), self::text([]), self::text(self::OLD)]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame(['pfB_Abuse_v4 replace'], self::verbs($r));
		$this->assertSame(['127.1.7.7'], $r['mirrors']['pfB_Abuse_v4.txt']);
		$this->assertSame(['127.1.7.7'], $r['kernel']['pfB_Abuse_v4']);
		$this->assertSame(['schema' => 1, 'resources' => [self::ABUSE => ['generation' => '2', 'digest' => self::digest([]), 'entries' => 0]]],
			$r['cursors'], "the cursor records Core's empty body");
		$this->assertSame([self::ABUSE => '2'], $r['resultLines'][0]['applied']);
	}

	/** WHEN Core answers unchanged for an empty set whose table pf lost THEN the table gets its placeholder back. */
	public function testAnEmptySetWhoseTableWasLostGetsItsPlaceholderBack(): void
	{
		$apply = self::emptyAt(self::ABUSE, '2');
		$apply['kernel']['pfB_Abuse_v4'] = NULL;
		$apply['apply'] = ['request' => self::request([self::resource(self::ABUSE, '2', 0)]), 'core' => [self::unchanged(self::ABUSE, '2')]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame(['pfB_Abuse_v4 replace'], self::verbs($r));
		$this->assertSame(['127.1.7.7'], $r['kernel']['pfB_Abuse_v4'] ?? NULL);
		$this->assertSame([self::ABUSE => '2'], $r['resultLines'][0]['applied']);
	}

	/** WHEN an empty aggregate is unchanged THEN nothing is pushed: an aggregate is never padded, so its empty table is its set. */
	public function testAnUnchangedEmptyAggregateIsNotPushed(): void
	{
		$agg = 'ip-aggregate/deny/ipv4';
		$apply = self::at([$agg => ['1', []]]);
		$apply['files']['{aliasdir}/pfB_Deny_Aggregated_v4.txt'] = [];
		$apply['kernel']['pfB_Deny_Aggregated_v4'] = [];
		$apply['config'] = ['installedpackages/pfblockerng/config/0/pfb_agg_types' => 'Deny'];
		$apply['apply'] = ['request' => self::request([['id' => $agg, 'generation' => '1', 'action' => 'alias_only', 'entries' => 0]]),
			'core' => [self::unchanged($agg, '1')]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame([], self::verbs($r), 'an empty aggregate table is not lost');
		$this->assertSame([$agg => '1'], $r['resultLines'][0]['applied']);
		$this->assertArrayNotHasKey('changedAliases', $r['resultLines'][0]);
	}

	/**
	 * #4598: GIVEN an unchanged empty aggregate whose table a failed operation left with an entry, its ledger entry open, WHEN
	 * Core's retry applies it THEN the table is replaced from its empty mirror and its ledger entry closes.
	 */
	public function testCoresRetryReplacesAnEmptyAggregateWhoseOperationFailed(): void
	{
		$agg = 'ip-aggregate/deny/ipv4';
		$apply = self::at([$agg => ['1', []]]);
		$apply['files']['{aliasdir}/pfB_Deny_Aggregated_v4.txt'] = [];
		$apply['files']['{outpostdir}/pfb_sync_status.json'] = [json_encode(['ip' => ['pfB_Deny_Aggregated_v4' => ['apply' =>
			['stage' => 'apply', 'message' => 'pfctl did not bring pfB_Deny_Aggregated_v4 to its mirror']]]])];
		$apply['kernel']['pfB_Deny_Aggregated_v4'] = ['192.0.2.9'];
		$apply['config'] = ['installedpackages/pfblockerng/config/0/pfb_agg_types' => 'Deny'];
		$apply['apply'] = ['request' => self::request([['id' => $agg, 'generation' => '1', 'action' => 'alias_only', 'entries' => 0]]),
			'core' => [self::unchanged($agg, '1')]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame(['pfB_Deny_Aggregated_v4 replace'], self::verbs($r), 'the table is replaced from its mirror');
		$this->assertSame([], $r['kernel']['pfB_Deny_Aggregated_v4'] ?? NULL);
		$this->assertStringNotContainsString('pfB_Deny_Aggregated_v4', implode('', $r['syncStatus']), 'its ledger entry is closed');
		$this->assertSame([$agg => '1'], $r['resultLines'][0]['applied']);
	}

	/** @return array<string, array{0: array<string, mixed>, 1: int}> an apply that fetched a delta's parts, and its exit status */
	public static function appliesThatFetchedParts(): array
	{
		$both = self::request([self::resource(self::ABUSE, '2', 3), self::resource(self::BETA, '1', 3)]);
		return [
			'the apply completes'           => [['request' => self::request([self::resource(self::ABUSE, '2', 3)]), 'core' => self::abuseDelta()], 0],
			'Core stops serving: deferred'  => [['request' => $both, 'core' => [...self::abuseDelta(), self::unavailable()]], PFB_EXIT_LOCKED],
			'the next fetch throws'         => [['request' => $both, 'core' => self::abuseDelta(), 'seams' => ['fetchThrowAt' => 2]], 1],
		];
	}

	/**
	 * GIVEN the folder an earlier version's apply left aside (issue #5087) WHEN the apply ends, whether it completed, deferred or
	 * threw THEN neither that folder nor a delta part it fetched is left on disk.
	 */
	#[DataProvider('appliesThatFetchedParts')]
	public function testNoDeltaPartIsLeftOnDisk(array $apply, int $exit): void
	{
		$step = self::at([self::ABUSE => ['1', self::OLD]]) + ['apply' => $apply];
		$step['files']['{outpostdir}/outpost_apply.old/0/add'] = ['192.0.2.7'];
		$r = $this->applyOnce($step, ['Abuse', 'Beta']);

		$this->assertGreaterThanOrEqual(3, count($r['coreRequests']), 'before: both parts of the delta were fetched');
		$this->assertSame($exit, $r['exit'], $r['log']);
		$this->assertSame([], $r['workFiles']);
	}

	/** WHEN the cursor of a removed resource cannot be dropped THEN it is reported failed, not removed; its retry, with the table gone already, drops it. */
	public function testARemovalWhoseCursorCannotBeDroppedFailsAndItsRetryDropsIt(): void
	{
		$removal = ['config' => ['installedpackages/pfblockernggroupsv4/config' => [self::group('Abuse')]],
			'apply' => ['request' => self::request([], ['removed' => [self::BETA]])]];
		$blocked = self::at([self::BETA => ['3', self::OLD]]);
		$blocked['files']['{outpostdir}/pfb_apply_cursors.json.tmp/blocked'] = [];	// a folder where the cursor file's temporary goes
		[, $first, $retry] = $this->runSteps([self::prime([self::group('Abuse'), self::group('Beta')]), $blocked + $removal,
			['files' => ['{outpostdir}/pfb_apply_cursors.json.tmp' => NULL]] + $removal]);

		$this->assertArrayNotHasKey('pfB_Beta_v4', $first['kernel'], 'before: the table was killed');
		$this->assertSame(1, $first['exit'], $first['log']);
		$this->assertSame([[self::BETA, 'apply']], self::failedPairs($first));
		$this->assertArrayNotHasKey('removed', $first['resultLines'][0]);
		$this->assertSame([self::BETA => '3'], self::generations($first), 'the cursor is still recorded');
		$this->assertSame(0, $retry['exit'], $retry['log']);
		$this->assertSame([self::BETA], $retry['resultLines'][0]['removed'] ?? NULL);
		$this->assertSame([], self::generations($retry));
	}

	/** WHEN a rule change makes the apply replace a table itself and pfctl fails, though no ledger entry records it, THEN the resource fails and keeps its cursor and its last generation. */
	public function testARuleChangeReplaceThatFailsKeepsTheCursor(): void
	{
		$apply = self::at([self::ABUSE => ['1', self::OLD]]);
		$apply['files']['{outpostdir}/pfb_sync_status.json/unwritable'] = [];	// a folder at the ledger's path: no entry is written
		$apply += ['pfctlFail' => ['pfB_Abuse_v4.replace'],
			'config' => ['installedpackages/pfblockernggroupsv4/config' => [self::group('Abuse'), self::group('Beta')]],
			'apply' => ['request' => self::request([self::resource(self::ABUSE, '2', 3), self::resource(self::BETA, '1', 3)]),
				'core' => [self::full(self::ABUSE, '2', self::NEW), self::text(self::NEW), self::full(self::BETA, '1', self::NEW), self::text(self::NEW)]]];
		$r = $this->applyOnce($apply);

		$this->assertSame(['pfB_Abuse_v4 replace', 'pfB_Abuse_v4 replace'], self::verbs($r), 'the rule change replaced the loaded table directly, then put it back');
		$this->assertSame(['pfB_Abuse_v4.txt' => self::OLD, 'pfB_Beta_v4.txt' => self::NEW], $r['mirrors'], 'the reload loads the last generation of the table that failed');
		$this->assertArrayNotHasKey('pfb_sync_status.json', $r['syncStatus'], 'before: no ledger entry was written');
		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertSame([[self::ABUSE, 'apply']], self::failedPairs($r));
		$this->assertSame([self::ABUSE => '1', self::BETA => '1'], self::generations($r));
		$this->assertSame(['pfB_Beta_v4'], $r['resultLines'][0]['changedAliases'], 'the table that failed is not reported changed');
	}

	/** WHEN one table's push fails THEN changedAliases names only the tables that were pushed. */
	public function testChangedAliasesNamesOnlyTheTablesPushed(): void
	{
		$apply = self::at([self::ABUSE => ['1', self::OLD], self::BETA => ['1', self::OLD]]) + ['pfctlFail' => ['pfB_Beta_v4.add'], 'apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3), self::resource(self::BETA, '2', 3)]),
			'core'    => [...self::abuseDelta(), self::delta(self::BETA, '2', '1', ['203.0.113.9'], ['192.0.2.2'], self::NEW),
				self::text(['203.0.113.9']), self::text(['192.0.2.2'])]]];
		$r = $this->applyOnce($apply, ['Abuse', 'Beta']);

		$this->assertSame([[self::BETA, 'apply']], self::failedPairs($r), 'before: the push of Beta failed');
		$this->assertSame(['pfB_Abuse_v4'], $r['resultLines'][0]['changedAliases']);
	}

	/** WHEN the settlement cannot clear the due flag THEN the apply exits 1; the result line still reports what was applied. */
	public function testASettlementThatCannotClearTheDueFlagFailsTheApply(): void
	{
		$apply = self::at([self::ABUSE => ['2', self::OLD]]);
		$apply['files']['{outpostdir}/pfb_due_ledger.json'] = [json_encode(['cron' => ['last_run' => 0, 'next_due' => 0, 'jitter' => 0, 'pending_apply' => TRUE]])];
		$apply['files']['{outpostdir}/pfb_due_ledger.json.lock/blocked'] = [];	// a folder at the ledger's lock: no ledger write succeeds
		$apply += ['openRecord' => TRUE, 'apply' => ['request' => self::request([self::resource(self::ABUSE, '2', 3)], ['scope' => 'both']),
			'core' => [self::unchanged(self::ABUSE, '2')]]];
		$r = $this->applyOnce($apply);

		$this->assertTrue($r['ledgerPending'], 'before: the due flag could not be cleared');
		$this->assertSame(1, $r['exit'], $r['log']);
		$this->assertSame([self::ABUSE => '2'], $r['resultLines'][0]['applied'], 'the resources applied are still reported');
		$this->assertSame('failed', $r['applyRecord']['outcome'] ?? NULL);
	}

	/** WHEN Core's reply spells the requested generation otherwise ("7" for "007") THEN applied echoes the request's string and the cursor keeps Core's. */
	public function testAppliedEchoesTheRequestsGenerationString(): void
	{
		$rows = array_map(static fn (array $row): string => json_encode($row, JSON_THROW_ON_ERROR), [
			['kind' => 'country', 'page' => 'Africa', 'family' => 4, 'position' => 1, 'iso' => 'AA', 'country' => 'Alpha', 'networks' => 2],
			['kind' => 'page', 'page' => 'Africa', 'continent' => 'Africa']]);
		$apply = ['apply' => ['request' => self::request([self::resource(self::ABUSE, '007', 3), ['id' => 'geo-catalog', 'generation' => '003']]),
			'core' => [self::full(self::ABUSE, '7', self::NEW), self::text(self::NEW), self::full('geo-catalog', '3', $rows), self::text($rows)]]];
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$applied = $r['resultLines'][0]['applied'];
		ksort($applied);
		$cursors = self::generations($r);
		ksort($cursors);
		$this->assertSame(['geo-catalog' => '003', self::ABUSE => '007'], $applied);
		$this->assertSame(['geo-catalog' => '3', self::ABUSE => '7'], $cursors);
	}

	// ---- the version dispatch ------------------------------------------------------------------

	/** A version 2 request the contract refuses runs nothing, writes no result and no settings, and exits 2, with the version 2 reason. */
	public function testARefusedVersionTwoRequestExitsTwoWithItsReason(): void
	{
		$unset = ['config' => ['system/maximumtableentries' => '']];	// an apply that runs writes the table entries limit's default
		[, $r, $valid] = $this->runSteps([self::prime([self::group('Abuse')]),
			$unset + ['apply' => ['request' => self::request([]) + ['force' => 'none']]], ['apply' => ['request' => self::request([])]]]);
		$writes = static fn (array $record): array => array_map(static fn (mixed $call): string => is_array($call)
			? (string) ($call[0] ?? $call['desc'] ?? '') : (string) $call, $record['writeConfig']);

		$this->assertSame(2, $r['exit'], $r['log']);
		$this->assertNull($r['resultLines'], 'no result file');
		$this->assertStringContainsString('the request has the unknown field "force"', $r['log']);
		$this->assertSame([], $writes($r), 'a refused request writes no settings');
		$this->assertContains('pfBlockerNG: save max Firewall table entries limit', $writes($valid), 'before: a request that runs writes the default');
	}

	// ---- orphan mirrors (owner, 2026-11-29, ledger W15) ----------------------------------------------------------------

	/** A mirror no alias owns, its aggregate sidecars, a file pfBlockerNG does not own, and a pfB file that is no mirror. */
	private const STRAY = ['{aliasdir}/pfB_Gone_v4.txt' => ['192.0.2.7'], '{aliasdir}/pfB_Gone_v4.txt.members' => ['x'],
		'{aliasdir}/pfB_Gone_v4.txt.tmp' => ['x'], '{aliasdir}/UserAlias.txt' => ['192.0.2.8'], '{aliasdir}/pfB_Gone_v4.notes' => ['x']];

	/**
	 * issue #3977: pfSense's delayed rc.update_urltables can write back the mirror of an alias an apply has just removed; the
	 * update pass's teardown deleted such a file on its next run, and so does every apply now.
	 *
	 * Scenario: GIVEN the mirror of an alias the configuration no longer holds, with an aggregate's sidecars, beside the mirror of
	 * an expected alias, a file of an alias that is not pfBlockerNG's, and a pfB file that is no mirror, WHEN an apply runs THEN the
	 * stray mirror and its sidecars go and every other file stays.
	 */
	public function testAnApplyDeletesTheMirrorNoExpectedAliasNamesAndNothingElse(): void
	{
		$apply = self::at([self::ABUSE => ['2', self::OLD]]) + ['apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)]), 'core' => [self::unchanged(self::ABUSE, '2')]]];
		$apply['files'] += self::STRAY;
		$r = $this->applyOnce($apply);

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame(['UserAlias.txt', 'pfB_Abuse_v4.txt', 'pfB_Gone_v4.notes'], array_keys($r['mirrors']),
			'the stray mirror and its sidecars go; the expected mirror, a foreign file and a file that is no mirror stay');
	}

	/** Scenario: GIVEN a stray mirror, WHEN an apply defers, or throws before it knows the aliases THEN nothing is deleted. */
	public function testAnApplyThatDefersOrFailsDeletesNothing(): void
	{
		$deferral = self::at([self::ABUSE => ['1', self::OLD]]) + ['apply' => [
			'request' => self::request([self::resource(self::ABUSE, '2', 3)])]];
		$deferral['files'] += self::STRAY;
		$deferred = $this->applyOnce($deferral);
		$this->assertSame(PFB_EXIT_LOCKED, $deferred['exit'], 'before: the apply deferred');
		$this->assertArrayHasKey('pfB_Gone_v4.txt', $deferred['mirrors'], 'a deferred apply deletes nothing');

		$throw = self::at([self::ABUSE => ['2', self::OLD]]) + ['config' => ['system/maximumtableentries' => ''],
			'writeConfigThrow' => ['pfBlockerNG: save max Firewall table entries limit'],
			'apply' => ['request' => self::request([self::resource(self::ABUSE, '2', 3)])]];
		$throw['files'] += self::STRAY;
		$thrown = $this->applyOnce($throw);
		$this->assertStringContainsString('throws, as the scenario asks', $thrown['log'], 'before: the apply threw');
		$this->assertArrayHasKey('pfB_Gone_v4.txt', $thrown['mirrors'], 'an apply that failed deletes nothing');
	}

	/** Every alias kind the apply keeps names its mirror in the expected set, which the sweep leaves: only another pfB mirror goes. */
	public function testTheSweepKeepsTheMirrorOfEveryExpectedAliasKind(): void
	{
		$dir = sys_get_temp_dir() . '/pfb_mirror_sweep_' . bin2hex(random_bytes(6));
		mkdir($dir, 0700, TRUE);
		$this->dirs[] = $dir;
		// a continent, a deny, permit, match and native group, the DNSBL IP group and an aggregate, and one stray
		$kept = ['pfB_Africa_v4', 'pfB_Deny1_v4', 'pfB_Permit1_v6', 'pfB_Match1_v4', 'pfB_Native1_v4', 'pfB_DNSBLIP_v4', 'pfB_Deny_Aggregated_v6'];
		foreach ([...$kept, 'pfB_Stray_v4'] as $alias) {
			file_put_contents("{$dir}/{$alias}.txt", "192.0.2.1\n");
		}
		touch("{$dir}/pfB_Deny_Aggregated_v6.txt.members");

		pfb_outpost_mirror_sweep(array_fill_keys($kept, []), $dir);

		$left = array_map('basename', glob("{$dir}/*") ?: []);
		sort($left);
		$want = [...array_map(static fn (string $a): string => "{$a}.txt", $kept), 'pfB_Deny_Aggregated_v6.txt.members'];
		sort($want);
		$this->assertSame($want, $left, 'only the stray mirror goes; an expected aggregate keeps its sidecar');
	}
}
