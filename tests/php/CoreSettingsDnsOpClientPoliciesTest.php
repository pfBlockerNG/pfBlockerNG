<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #1621: the dns op also answers what Group Policies point at: the members of each Host or Network alias a User Group names, and
 * pfSense's Schedules.
 */
#[CoversFunction('pfb_core_client_policy_aliases')]
#[CoversFunction('pfb_core_client_policy_schedules')]
final class CoreSettingsDnsOpClientPoliciesTest extends TestCase
{
	private array $saved = [];
	private string $dir;

	protected function setUp(): void
	{
		foreach (['config', 'pfb', 'aliastable', 'pfb_test_expanded', 'pfb_test_expand_throws'] as $name) {
			$this->saved[$name] = $GLOBALS[$name] ?? NULL;
		}
		$this->dir = sys_get_temp_dir() . '/pfb_client_policies_' . bin2hex(random_bytes(8));
		mkdir($this->dir, 0700);
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['pfctl'] = "{$this->dir}/pfctl";
		// a table exists when its file does, as pfctl -t <table> -T show and pfctl -s Tables answer; a directory is one that cannot be read
		file_put_contents($GLOBALS['pfb']['pfctl'], "#!/bin/sh\ncd " . escapeshellarg($this->dir) . " || exit 1\n[ ! -e down ] || exit 1\n" .
			"[ \"\$1\" != -s ] || { [ ! -e late ] || mv late table.Named; for f in table.*; do [ ! -e \"\$f\" ] || echo \"\${f#table.}\"; done; exit 0; }\ncat \"table.\$2\" 2>/dev/null\n");
		chmod($GLOBALS['pfb']['pfctl'], 0755);
	}

	protected function tearDown(): void
	{
		foreach ($this->saved as $name => $value) {
			$GLOBALS[$name] = $value;
		}
		rmdir_recursive($this->dir);
	}

	/** config.xml with $aliases (name => [type, address]). */
	private function seed(array $aliases): void
	{
		$rows = [];
		foreach ($aliases as $name => [$type, $address]) {
			$rows[] = ['name' => $name, 'type' => $type, 'address' => $address];
		}
		$GLOBALS['config'] = ['aliases' => ['alias' => $rows]];
	}

	private function reply(): array
	{
		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'dns'], '/nonexistent', static fn(): array => []);
		$this->assertArrayHasKey('resolver', $reply['dns'] ?? [], json_encode($reply));
		return json_decode((string) json_encode($reply), TRUE);
	}

	/** All of them, not those the stored User Groups name: the policies Core serves may name others until the next Update. */
	public function testTheMembersOfTheHostAndNetworkAliases(): void
	{
		$this->seed(['Consoles' => ['host', '192.0.2.7 2001:DB8:0::7'], 'Kids' => ['network', '192.0.2.0/28 Consoles'], 'Empty' => ['host', ''],
			'Unused' => ['host', '203.0.113.1'], 'Ports' => ['port', '80'], 'Feed' => ['urltable', 'https://example.com/list'],
			'pfB_Own' => ['network', '198.51.100.0/24']]);
		$GLOBALS['pfb_test_expanded'] = ['Consoles' => ['192.0.2.7', '2001:DB8:0::7'],
			'Kids' => ['192.0.2.0/28', '\\', '192.0.2.7', '192.0.2.7', 'bad', '192.0.2.0/33', '192.0.2.0/', 'fe80::1%em0', '2001:db8::/032'], 'Unused' => ['203.0.113.1']];

		$this->assertSame(['Consoles' => ['192.0.2.7/32', '2001:db8::7/128'], 'Kids' => ['192.0.2.0/28', '192.0.2.7/32', '2001:db8::/32'], 'Empty' => [],
			'Unused' => ['203.0.113.1/32']],
			$this->reply()['aliases'], 'no alias of another type or of pfBlockerNG\'s own');
	}

	/** pfSense expands an alias with a host name among its members to nothing: its firewall table holds what the name resolves to. */
	public function testAnAliasWithAHostNameIsReadFromItsTable(): void
	{
		$this->seed(['Named' => ['host', 'nas.example.com'], 'Unresolved' => ['host', 'gone.example.com']]);
		file_put_contents("{$this->dir}/table.Named", "   192.0.2.9\n   2001:db8::9\n   192.0.2.64/26\n");

		$this->assertSame(['Named' => ['192.0.2.9/32', '2001:db8::9/128', '192.0.2.64/26'], 'Unresolved' => []], $this->reply()['aliases']);
	}

	public function testPfSensesSchedules(): void
	{
		$this->seed([]);
		$GLOBALS['config']['schedules']['schedule'] = [
			['name' => 'Work', 'descr' => 'x', 'schedlabel' => 'y', 'timerange' => [['position' => '1,2,3,4,5', 'hour' => '8:00-17:00', 'rangedescr' => 'Week'],
				['month' => '12,12', 'day' => '24,25', 'hour' => '0:00-23:59']]],
			['name' => 'None', 'timerange' => ''], '', ['name' => ''],
		];

		$reply = $this->reply();
		$this->assertSame([], $reply['aliases']);
		$this->assertSame(['Work' => [['position' => '1,2,3,4,5', 'hour' => '8:00-17:00'], ['month' => '12,12', 'day' => '24,25', 'hour' => '0:00-23:59']], 'None' => []],
			$reply['schedules']);
	}

	/** Core reads both as objects: none of either is one too, never a list. */
	public function testNoneOfEitherIsAnEmptyObject(): void
	{
		$GLOBALS['config'] = [];

		$reply = (string) json_encode(pfb_core_settings_backend(['version' => 1, 'op' => 'dns'], '/nonexistent', static fn(): array => []));
		$this->assertStringContainsString('"aliases":{}', $reply);
		$this->assertStringContainsString('"schedules":{}', $reply);
	}

	/** A time range without a field Core knows is an empty object too: a list there would have Core refuse the whole answer. */
	public function testATimeRangeWithoutAFieldIsAnEmptyObject(): void
	{
		$GLOBALS['config'] = ['schedules' => ['schedule' => [['name' => 'Odd', 'timerange' => [['rangedescr' => 'Week']]]]]];

		$reply = (string) json_encode(pfb_core_settings_backend(['version' => 1, 'op' => 'dns'], '/nonexistent', static fn(): array => []));
		$this->assertStringContainsString('"schedules":{"Odd":[{}]}', $reply);
	}

	/** pfB-DNS serves by the same answer: aliases that cannot be read never cost it its facts, and are left out, so that Core keeps those it has. */
	public function testAliasesThatCannotBeReadLeaveTheDnsFacts(): void
	{
		$this->seed(['Consoles' => ['host', '192.0.2.7']]);
		$GLOBALS['pfb_test_expand_throws'] = TRUE;

		$reply = $this->reply();
		$this->assertArrayNotHasKey('aliases', $reply);
		$this->assertSame([], $reply['schedules']);
		$this->assertStringContainsString('no expansion', (string) file_get_contents("{$this->dir}/error.log"));
	}

	/** A table that is there and cannot be read is not an empty alias, and neither is one when pfctl answers nothing at all. */
	public function testATableThatCannotBeReadLeavesTheAliasesOut(): void
	{
		$this->seed(['Named' => ['host', 'nas.example.com']]);
		mkdir("{$this->dir}/table.Named");
		$this->assertArrayNotHasKey('aliases', $this->reply());
		$this->assertStringContainsString('Named', (string) file_get_contents("{$this->dir}/error.log"));
		rmdir("{$this->dir}/table.Named");
		$this->assertSame(['Named' => []], $this->reply()['aliases'], 'there is no such table');
		touch("{$this->dir}/down");
		$this->assertArrayNotHasKey('aliases', $this->reply());
	}

	/** A table that appears between the two questions to pfctl is read then: it is no table that cannot be read. */
	public function testATableMadeWhileItIsAskedForIsRead(): void
	{
		$this->seed(['Named' => ['host', 'nas.example.com']]);
		file_put_contents("{$this->dir}/late", "   192.0.2.9\n");
		$this->assertSame(['Named' => ['192.0.2.9/32']], $this->reply()['aliases']);
	}
}
