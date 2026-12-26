<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/ProcessRunner.php';

/**
 * Issue #1621 -- a Group Policy names the DNSBL groups and Blacklist categories it blocks by. On the pages that own those, renaming
 * a group renames it in its policies with the same write, and a group that a policy uses is neither deleted nor disabled: the page names the
 * policies and writes nothing. Each case runs a page's real code in a child process (support/GroupsPageWorker.php).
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

	/** What $page does with $case while the policy "Evening" uses the DNSBL group $used, or the groups $uses, and those of $only serve policies only. */
	private function worker(string $page, string $used, array $case, ?array $uses = NULL, array $only = ['Alpha', 'Bravo']): array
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
		$process = pfb_test_run_process([PHP_BINARY, __DIR__ . '/support/GroupsPageWorker.php', $page, 'plain', $result, json_encode($case, JSON_THROW_ON_ERROR)], 60.0);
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

	public function testRenamingAGroupRenamesItInItsPoliciesWithOneWrite(): void
	{
		$result = $this->worker('edit', 'Bravo', ['post' => ['aliasname' => 'Delta', 'action' => 'unbound']]);
		$this->assertSame([], $result['inputErrors']);
		$this->assertCount(1, $result['writes']);
		$this->assertSame([['Delta'], ['Alpha', 'Delta']], self::references($result['disk']));
	}

	/** The policies hold a name once, also when they already name, as a missing group, what the group is renamed to: Core reads no list with a name twice. */
	public function testRenamingAGroupToANameThePoliciesHoldLeavesItOnce(): void
	{
		$result = $this->worker('edit', 'Bravo', ['post' => ['aliasname' => 'Delta', 'action' => 'unbound']], ['Bravo', 'Delta'], ['Alpha', 'Delta', 'Bravo']);
		$this->assertCount(1, $result['writes']);
		$this->assertSame([['Delta'], ['Alpha', 'Delta']], self::references($result['disk']));
	}

	/** A policy cannot hold a longer name: renamed so, the group would make every stored policy unreadable. */
	public function testAGroupIsNotRenamedToWhatAPolicyCannotHold(): void
	{
		$result = $this->worker('edit', 'Bravo', ['post' => ['aliasname' => str_repeat('a', 129), 'action' => 'unbound']]);
		$this->assertStringContainsString('128 characters', implode("\n", $result['inputErrors']));
		$this->assertSame([], $result['writes']);
		$this->assertSame([[str_repeat('a', 128)], ['Alpha', str_repeat('a', 128)]],
			self::references($this->worker('edit', 'Bravo', ['post' => ['aliasname' => str_repeat('a', 128), 'action' => 'unbound']])['disk']));
	}

	public function testDisablingAUsedGroupInItsEditorIsRefused(): void
	{
		$result = $this->worker('edit', 'Bravo', ['post' => ['action' => 'Disabled']]);
		$this->assertRefused($result, implode("\n", $result['inputErrors']));
		$this->assertTrue($result['returned'], 'the form comes back');

		$this->assertCount(1, $this->worker('edit', 'Alpha', ['post' => ['action' => 'Disabled']])['writes'], 'a group no policy uses is disabled');
	}

	public function testDisablingAUsedGroupInTheListIsRefused(): void
	{
		$post = static fn(int $row, string $name): array => ['post' => ['act' => 'update', 'type' => 'dnsbl',
			'postdata' => http_build_query(["action-{$row}" => 'Disabled', "aliasname-{$row}" => $name])]];
		$result = $this->worker('list', 'Bravo', $post(1, 'Bravo'));
		$this->assertRefused($result, implode("\n", json_decode($result['output'], TRUE) ?? []));
		$this->assertCount(1, $this->worker('list', 'Bravo', $post(0, 'Alpha'))['writes'], 'a group no policy uses is disabled');
	}

	public function testDeletingAUsedGroupIsRefusedAndAnotherIsForgotten(): void
	{
		$post = static fn(int $row, string $name): array => ['post' => ['act' => 'del', 'type' => 'dnsbl', 'rowid' => (string) $row, 'aliasname' => $name]];
		$result = $this->worker('list', 'Bravo', $post(1, 'Bravo'));
		$this->assertRefused($result, (string) $result['savemsg']);

		$result = $this->worker('list', 'Bravo', $post(0, 'Alpha'));
		$this->assertCount(1, $result['writes']);
		$this->assertSame([['Bravo'], ['Bravo']], self::references($result['disk']));
	}

	/**
	 * Issue #4111: two stored groups can share a name, which the editor refuses now. The name stands for the first, the one that Core uses:
	 * the policies follow a rename of the first, which closes its open failure, and both stay when the second is renamed.
	 */
	public function testRenamingOneOfTwoGroupsOfANameMovesThePoliciesOnlyWithTheFirst(): void
	{
		$rename = fn(int $row): array => $this->worker('edit', 'Alpha', ['bravoName' => 'Alpha', 'ledger' => ['Alpha'], 'rowid' => $row,
			'post' => ['aliasname' => 'Delta', 'action' => 'unbound']], NULL, ['Alpha']);
		$result = $rename(1);
		$this->assertSame(['Alpha', 'Delta'], array_column($result['disk']['installedpackages']['pfblockerngdnsbl']['config'], 'aliasname'));
		$this->assertSame([['Alpha'], ['Alpha']], self::references($result['disk']));
		$this->assertSame(['DNSBL_Alpha/download'], $result['ledger']);

		$result = $rename(0);
		$this->assertSame(['Delta', 'Alpha'], array_column($result['disk']['installedpackages']['pfblockerngdnsbl']['config'], 'aliasname'));
		$this->assertSame([['Delta'], ['Delta']], self::references($result['disk']));
		$this->assertSame([], $result['ledger']);
	}

	/** Issue #4111: deleting either of the two leaves a group of that name, which goes on serving policies only and keeps its open failure. */
	public function testDeletingOneOfTwoGroupsOfANameForgetsNothing(): void
	{
		foreach (['0' => 'second', '1' => 'Alpha group'] as $row => $left) {
			$result = $this->worker('list', 'Bravo', ['bravoName' => 'Alpha', 'bravo' => ['description' => 'second'], 'ledger' => ['Alpha'],
				'post' => ['act' => 'del', 'type' => 'dnsbl', 'rowid' => (string) $row, 'aliasname' => 'Alpha']], NULL, ['Alpha']);
			$this->assertSame([$left => 'Alpha'], array_column($result['disk']['installedpackages']['pfblockerngdnsbl']['config'], 'aliasname', 'description'), "row {$row}");
			$this->assertSame([['Bravo'], ['Alpha']], self::references($result['disk']), "row {$row}");
			$this->assertSame(['DNSBL_Alpha/download'], $result['ledger'], "row {$row}");
		}
	}

	/** An IP group may have the name of a DNSBL group: no policy uses it. */
	public function testAnIpGroupOfThatNameIsDeleted(): void
	{
		$result = $this->worker('list', 'Bravo', ['type' => 'ipv4', 'post' => ['act' => 'del', 'type' => 'ipv4', 'rowid' => '1', 'aliasname' => 'Bravo']]);
		$this->assertCount(1, $result['writes']);
		$this->assertSame([['Bravo'], ['Alpha', 'Bravo']], self::references($result['disk']));
		$result = $this->worker('edit', 'Bravo', ['type' => 'ipv4', 'post' => ['aliasname' => 'Delta', 'action' => 'Disabled']]);
		$this->assertCount(1, $result['writes']);
		$this->assertSame([['Bravo'], ['Alpha', 'Bravo']], self::references($result['disk']));
	}

	/** @return array<string, array{0: string, 1: array<string, mixed>, 2: bool}> the category the policy uses, the posted form, whether it is refused */
	public static function categories(): array
	{
		return [
			'the category is deselected'     => ['UT1', ['post' => ['blacklist_selected' => ['other']]], TRUE],
			'all categories are disabled'    => ['UT1', ['post' => ['blacklist_enable' => 'Disable']], TRUE],
			'disabled by the auto-submit'    => ['UT1', ['arm' => 'auto', 'post' => ['blacklist_enable' => 'Disable']], TRUE],
			'the category stays'             => ['UT1', ['post' => ['blacklist_selected' => ['ut1', 'other']]], FALSE],
			'one no policy uses goes'        => ['Alpha', ['post' => ['blacklist_selected' => ['other']]], FALSE],
		];
	}

	#[DataProvider('categories')]
	public function testACategoryThatAPolicyUsesStaysOn(string $used, array $case, bool $refused): void
	{
		$result = $this->worker('blacklist', $used, $case + ['config' => ['installedpackages/pfblockerngblacklist' => ['blacklist_enable' => 'Enable', 'blacklist_lang' => 'EN',
			'blacklist_selected' => 'ut1', 'blacklist_freq' => 'Never', 'blacklist_logging' => 'default',
			'item' => [['xml' => 'ut1', 'title' => 'UT1', 'feed' => 'https://example.invalid/ut1.tgz', 'selected' => 'adult'], ['xml' => 'other', 'title' => 'Other', 'feed' => 'https://example.invalid/other.tgz', 'selected' => '']]]]]);
		if ($refused) {
			$this->assertRefused($result, implode("\n", $result['inputErrors']));
		} else {
			$this->assertSame([], $result['inputErrors']);
			$this->assertCount(1, $result['writes']);
		}
	}
}
