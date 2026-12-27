<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/ProcessRunner.php';

/**
 * Issue #1621 -- a Group Policy names the DNSBL groups it blocks by. In the group list a group that a policy uses is neither deleted nor disabled: the page
 * names the policies and writes nothing. Each case runs the page's real code in a child process (support/GroupsPageWorker.php). The editor's save is
 * pfb_group_save() (FeedPagesTest).
 */
final class DnsblGroupInPolicyTest extends TestCase
{
	private const CLIENTS = 'installedpackages/pfblockerngdnsblsettings/config/0/pfb_client_policies';

	private string $dir;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_group_in_policy_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->dir);
	}

	/** What the list does with $case while the policy "Evening" uses the DNSBL group $used, or the groups $uses, and those of $only serve policies only. */
	private function worker(string $used, array $case, ?array $uses = NULL, array $only = ['Alpha', 'Bravo']): array
	{
		$groups = static fn(array $names): array => array_map(static fn(string $n): array => ['group' => $n], $names);
		$policy = ['id' => 'p', 'name' => 'Evening', 'description' => '', 'enabled' => TRUE, 'userGroups' => [['group' => 'g']], 'schedule' => '', 'scheduleLabel' => '',
			'bypassAll' => FALSE, 'dnsblGroups' => $groups($uses ?? [$used]), 'permit' => [], 'deny' => [], 'permitRegex' => [], 'denyRegex' => [], 'regex' => 'fallthrough', 'tldWildcard' => 'fallthrough',
			'tldExclusions' => [], 'tldAllow' => 'fallthrough', 'tldAllowList' => [], 'top1m' => 'fallthrough', 'top1mCount' => 1000, 'top1mInclusions' => [], 'idnMode' => 'fallthrough', 'idnBlockMalicious' => TRUE,
			'idnEscalateSuspicious' => FALSE, 'cnameValidation' => 'fallthrough', 'noAaaa' => 'fallthrough', 'noAaaaList' => [], 'safeSearch' => 'fallthrough',
			'safeSearchYoutube' => 'fallthrough',
			'safeSearchDoh' => 'fallthrough', 'safeSearchDohList' => [], 'logging' => 'disabled_log', 'ztaMode' => 'fallthrough', 'ztaExempt' => ''];
		$case['config'] = ($case['config'] ?? []) + [self::CLIENTS => base64_encode((string) json_encode(['users' => [], 'userGroups' => [['id' => 'g', 'name' => 'Kids',
			'description' => '', 'users' => [], 'networks' => [['network' => '192.0.2.0/24']], 'aliases' => []]], 'policies' => [$policy],
			'policyOnlyGroups' => $groups($only)]))];
		$result = "{$this->dir}/" . bin2hex(random_bytes(6)) . '.json';	// one per run: a run that reports nothing is not taken for the last one
		$process = pfb_test_run_process([PHP_BINARY, __DIR__ . '/support/GroupsPageWorker.php', 'plain', $result, json_encode($case, JSON_THROW_ON_ERROR)], 60.0);
		$this->assertFileExists($result, "the worker reported nothing (exit {$process['exit']}): {$process['stderr']}{$process['stdout']}");
		return json_decode((string) file_get_contents($result), TRUE, 512, JSON_THROW_ON_ERROR);
	}

	/** @return array{0: list<string>, 1: list<string>} the groups the stored policy uses, and those for policies only */
	private static function references(array $config): array
	{
		$clients = json_decode((string) base64_decode($config['installedpackages']['pfblockerngdnsblsettings']['config'][0]['pfb_client_policies']), TRUE);
		return [array_column($clients['policies'][0]['dnsblGroups'], 'group'), array_column($clients['policyOnlyGroups'], 'group')];
	}

	private function assertRefused(array $result, string $said): void
	{
		$this->assertStringContainsString('"Evening"', $said);
		$this->assertSame([], $result['writes'], 'nothing is written');
		$this->assertSame($result['before'], $result['disk']);
		$this->assertFalse($result['pendingMarked']);
	}

	public function testDisablingAUsedGroupInTheListIsRefused(): void
	{
		$post = static fn(int $row, string $name): array => ['post' => ['act' => 'update', 'type' => 'dnsbl',
			'postdata' => http_build_query(["action-{$row}" => 'Disabled', "aliasname-{$row}" => $name])]];
		$result = $this->worker('Bravo', $post(1, 'Bravo'));
		$this->assertRefused($result, implode("\n", json_decode($result['output'], TRUE) ?? []));
		$this->assertCount(1, $this->worker('Bravo', $post(0, 'Alpha'))['writes'], 'a group no policy uses is disabled');
	}

	public function testDeletingAUsedGroupIsRefusedAndAnotherIsForgotten(): void
	{
		$post = static fn(int $row, string $name): array => ['post' => ['act' => 'del', 'type' => 'dnsbl', 'rowid' => (string) $row, 'aliasname' => $name]];
		$result = $this->worker('Bravo', $post(1, 'Bravo'));
		$this->assertRefused($result, (string) $result['savemsg']);

		$result = $this->worker('Bravo', $post(0, 'Alpha'));
		$this->assertCount(1, $result['writes']);
		$this->assertSame([['Bravo'], ['Bravo']], self::references($result['disk']));
	}

	/** Issue #4111: deleting either of the two leaves a group of that name, which goes on serving policies only and keeps its open failure. */
	public function testDeletingOneOfTwoGroupsOfANameForgetsNothing(): void
	{
		foreach (['0' => 'second', '1' => 'Alpha group'] as $row => $left) {
			$result = $this->worker('Bravo', ['bravoName' => 'Alpha', 'bravo' => ['description' => 'second'], 'ledger' => ['Alpha'],
				'post' => ['act' => 'del', 'type' => 'dnsbl', 'rowid' => (string) $row, 'aliasname' => 'Alpha']], NULL, ['Alpha']);
			$this->assertSame([$left => 'Alpha'], array_column($result['disk']['installedpackages']['pfblockernggroupsdnsbl']['config'], 'aliasname', 'description'), "row {$row}");
			$this->assertSame([['Bravo'], ['Alpha']], self::references($result['disk']), "row {$row}");
			$this->assertSame(['DNSBL_Alpha/download'], $result['ledger'], "row {$row}");
		}
	}

	/** An IP group may have the name of a DNSBL group: no policy uses it. */
	public function testAnIpGroupOfThatNameIsDeleted(): void
	{
		$result = $this->worker('Bravo', ['type' => 'ipv4', 'post' => ['act' => 'del', 'type' => 'ipv4', 'rowid' => '1', 'aliasname' => 'Bravo']]);
		$this->assertCount(1, $result['writes']);
		$this->assertSame([['Bravo'], ['Alpha', 'Bravo']], self::references($result['disk']));
	}
}
