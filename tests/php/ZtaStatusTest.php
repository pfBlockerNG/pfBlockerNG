<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/** Issue #5744 -- what the Zero Trust section says of pfB-ZTA's rules, and the notice of a firewall that refuses them. */
#[CoversFunction('pfb_zta_status')]
#[CoversFunction('pfb_zta_strongest_mode')]
#[CoversFunction('pfb_core_settings_backend')]
#[CoversFunction('pfb_core_settings_request_refusal')]
final class ZtaStatusTest extends TestCase
{
	private array $saved = [];
	private string $dir;

	protected function setUp(): void
	{
		$this->saved = [$GLOBALS['config'] ?? NULL, $GLOBALS['pfb'] ?? NULL];
		$this->dir = sys_get_temp_dir() . '/pfb_zta_status_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['core_crash_file'] = "{$this->dir}/crashes";
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb_test_file_notices'] = [];
	}

	protected function tearDown(): void
	{
		[$GLOBALS['config'], $GLOBALS['pfb']] = $this->saved;
		unset($GLOBALS['pfb_test_file_notices']);
		rmdir_recursive($this->dir);
	}

	public function testTheStatusSaysWhatCoreReportsForTheStoredMode(): void
	{
		$on = ['zta' => ['state' => 'on']];
		foreach ([
			'off'             => ['off', ['zta' => ['state' => 'off']], ''],
			'enforce'         => ['enforce', $on, 'Active: rejects'],
			'monitor'         => ['monitor', $on, 'Active: logs'],
			'tag'             => ['tag', $on, 'Active: tags'],
			'on their way'    => ['enforce', ['zta' => ['state' => 'pending']], 'being set up'],
			'refused'         => ['enforce', ['zta' => ['state' => 'refused', 'error' => 'exit status 1: <b>syntax error']], 'refuses the rules: exit status 1: &lt;b&gt;syntax error'],
			'nothing to do'   => ['enforce', ['zta' => ['state' => 'off']], 'Not active'],
			'Core is silent'  => ['enforce', NULL, 'does not answer. The mode Reject rejects no connection while the service is stopped, but keeps rejecting while the service restarts after a crash.'],
			'and Monitor is on' => ['monitor', NULL, 'does not answer.'],
			'an older Core'   => ['enforce', ['instance' => 'x'], 'does not answer'],
			'a broken answer' => ['enforce', ['zta' => 'on'], 'does not answer'],
		] as $case => [$mode, $status, $want]) {
			$got = pfb_zta_status($mode, $status === $on ? ['zta' => ['state' => 'on', 'mode' => $mode]] : $status);
			$this->assertStringNotContainsString('safe mode is on', $got, $case);
			$this->assertSame($mode === 'enforce' && str_contains($got, 'does not answer'), str_contains($got, 'The mode Reject rejects no connection'), $case);
			$want === '' ? $this->assertSame('', $got, $case) : $this->assertStringContainsString($want, $got, $case);
		}
	}

	public function testEnforceIsSuspendedOnceCoreCannotRunInSafeModeEither(): void
	{
		$on = static fn(string $mode): array => ['zta' => ['state' => 'on', 'mode' => $mode]];
		file_put_contents($GLOBALS['pfb']['core_crash_file'], '{"exits":[1],"last":"x","safe":1800000000}');
		$this->assertStringContainsString('Active: rejects', pfb_zta_status('enforce', $on('enforce')), 'safe mode alone suspends nothing');
		foreach (['enforce' => 1, 'monitor' => 1, 'tag' => 0] as $mode => $says) {
			$this->assertSame($says, substr_count(pfb_zta_status($mode, $on($mode)), 'While safe mode is on, it logs nothing.'), $mode);
		}

		file_put_contents($GLOBALS['pfb']['core_crash_file'], '{"exits":[1],"last":"x","safe":1800000000,"suspended":1800000900}');
		foreach ([$on('enforce'), NULL] as $status) {
			$this->assertStringContainsString('Suspended since ' . date('Y-m-d H:i:s', 1800000900), pfb_zta_status('enforce', $status));
		}
		$this->assertStringContainsString('Suspended since', pfb_zta_status('off', $on('enforce'), [['enabled' => TRUE, 'ztaMode' => 'enforce']]), 'that of a policy too');
		$this->assertStringContainsString('Active: logs', pfb_zta_status('monitor', $on('monitor')), 'only Enforce is suspended');
	}

	/** The section also reports what a Group Policy sets for its clients, and which of the two it is. */
	public function testTheStatusIsThatOfTheStrongestModeInUse(): void
	{
		$policies = static fn(string ...$modes): array => array_map(static fn(string $m): array => ['enabled' => TRUE, 'ztaMode' => $m], $modes);
		foreach ([
			'no policy'                 => ['off', [], 'off'],
			'policies that set none'    => ['tag', $policies('fallthrough', 'off'), 'tag'],
			'a policy alone'            => ['off', $policies('monitor', 'fallthrough'), 'monitor'],
			'a stronger policy'         => ['monitor', $policies('enforce', 'tag'), 'enforce'],
			'a weaker one'              => ['enforce', $policies('monitor'), 'enforce'],
			'one that is off'           => ['off', [['enabled' => FALSE, 'ztaMode' => 'enforce']], 'off'],
		] as $case => [$mode, $all, $want]) {
			$this->assertSame($want, pfb_zta_strongest_mode($mode, $all), $case);
		}
	}

	/** What Core serves decides what the section says is active: a policy that is stored may wait for its Update, or for its Schedule. */
	public function testTheStatusNamesTheModeThatCoreServes(): void
	{
		$policies = static fn(string ...$modes): array => array_map(static fn(string $m): array => ['enabled' => TRUE, 'ztaMode' => $m], $modes);
		$on = static fn(string $mode): array => ['zta' => ['state' => 'on', 'mode' => $mode]];
		$only = 'Only clients of a Group Policy have this mode.';
		$none = static fn(string $mode): string => "A Group Policy sets {$mode}, which no client has at the moment. A change of a Group Policy applies with the next Update.";
		$ends = 'The stored settings no longer set this mode. It ends with the next Update.';
		foreach ([
			'the mode of the page'       => ['enforce', $on('enforce'), [], 'Active: rejects', ''],
			'a mode of the page that nobody knows' => ['block', $on('monitor'), $policies('monitor'), 'Active: logs', $only],
			'that of a policy'           => ['tag', $on('enforce'), $policies('enforce'), 'Active: rejects', $only],
			'a policy that waits'        => ['tag', $on('tag'), $policies('enforce'), 'Active: tags', $none('Reject')],
			'a second policy that waits' => ['tag', $on('monitor'), $policies('monitor', 'enforce'), 'Active: logs', $only . ' ' . $none('Reject')],
			'one alone that waits'       => ['off', ['zta' => ['state' => 'off']], $policies('monitor'), 'Not active', $none('Log')],
			'one turned off that waits'  => ['off', $on('enforce'), $policies('off'), 'Active: rejects', $ends],
			'one outside its Schedule'   => ['off', $on('off'), $policies('enforce'), 'Active for no client at the moment.', $none('Reject')],
			'one that is off for all'    => ['enforce', $on('off'), $policies('off'), 'Active for no client at the moment.', ''],
			'a weaker mode of the page, which Core does not have yet'   => ['monitor', $on('enforce'), [], 'Active: rejects', $ends],
			'a stronger mode of the page, which Core does not have yet' => ['enforce', $on('monitor'), [], 'Active: logs', ''],
			'no policy is left, and the firewall refuses' => ['off', ['zta' => ['state' => 'refused', 'error' => 'busy']], [], 'refuses the rules: busy', ''],
			'Core is silent'             => ['off', NULL, $policies('enforce'), 'The mode Reject rejects no connection while', ''],
		] as $case => [$mode, $status, $all, $want, $why]) {
			$got = pfb_zta_status($mode, $status, $all);
			$this->assertStringContainsString($want, $got, $case);
			foreach ([$only, $none('Reject'), $none('Log'), $ends] as $says) {
				$this->assertSame(str_contains($why, $says), str_contains($got, $says), "{$case}: {$got}");
			}
		}
		foreach ([NULL, ['zta' => ['state' => 'off']], ['zta' => ['state' => 'pending']]] as $status) {
			$this->assertSame('', pfb_zta_status('off', $status, $policies('off')), 'nothing is on, nor is to be');
		}
	}

	public function testANoticeOfItsOwnSaysThatTheFirewallRefusesTheRules(): void
	{
		$ask = fn (string $op, mixed $text): array => pfb_core_settings_backend(['version' => 1, 'op' => $op, 'text' => $text], "{$this->dir}/node_exporter", static fn (): array => []);
		$filed = static fn (): array => array_column($GLOBALS['pfb_test_file_notices'], 'notice', 'id');
		$this->assertSame(['version' => 1], $ask('dns_notice', 'the fallback'));

		$this->assertSame(['version' => 1], $ask('zta_notice', 'The firewall refuses the rules'));
		$this->assertStringContainsString('refuses the rules', $filed()['pfBlockerNG Zero Trust'] ?? '');

		$this->assertSame(['version' => 1], $ask('zta_notice', ''));
		$this->assertSame(['pfBlockerNG pfB-DNS'], array_keys($filed()), 'it closes its own alone');

		$this->assertSame(['version' => 1], $ask('dnsbl_notice', 'DNSBL: the previous snapshot is served')); // issue #4986
		$this->assertStringContainsString('the previous snapshot', $filed()['pfBlockerNG DNSBL snapshot'] ?? '');
		$this->assertSame(['version' => 1], $ask('dnsbl_notice', ''));
		$this->assertSame(['pfBlockerNG pfB-DNS'], array_keys($filed()), 'it closes its own alone');
		$this->assertSame('invalid_argument', $ask('zta_notice', 5)['error']['code'] ?? NULL);
	}

	/** issue #4986: what Core tells of one thing changes, and the text before is no longer true; the same text again files nothing. */
	public function testAnotherTextOfCoreReplacesTheOneBefore(): void
	{
		$GLOBALS['pfb_test_file_notices'] = [];
		foreach (['the previous snapshot is served', 'clients get SERVFAIL', 'clients get SERVFAIL'] as $text) {
			pfb_core_dns_notice('another notice', 'another id');
			pfb_core_dns_notice($text, PFB_DNSBL_SNAPSHOT_NOTICE);
		}
		$this->assertSame(
			[['another id', 'another notice'], [PFB_DNSBL_SNAPSHOT_NOTICE, 'clients get SERVFAIL']],
			array_values(array_map(static fn(array $row): array => [$row['id'], $row['notice']], $GLOBALS['pfb_test_file_notices']))
		);
	}

	/** Issue #6100: a saved Mode of Baseline waits for an Update, and the status says so instead of naming only what is missing. */
	public function testAModeThatWaitsForAnUpdateIsNamed(): void
	{
		$marker = $GLOBALS['pfb']['pending_marker'] ?? NULL;
		$script = $_SERVER['SCRIPT_NAME'];
		$GLOBALS['pfb']['pending_marker'] = sys_get_temp_dir() . '/pfb_zta_pending_' . bin2hex(random_bytes(6));
		$says = 'The saved <strong>Mode</strong> applies with the next Update.';
		$on = static fn (string $mode): array => ['zta' => ['state' => 'on', 'mode' => $mode]];
		try {
			$this->assertStringNotContainsString($says, pfb_zta_status('enforce', ['zta' => ['state' => 'off']]), 'nothing waits');
			$_SERVER['SCRIPT_NAME'] = '/pfblockerng/pfblockerng_ip.php';
			pfb_mark_pending_changes();
			$this->assertStringNotContainsString($says, pfb_zta_status('enforce', ['zta' => ['state' => 'off']]), 'only a change of another page waits');
			$_SERVER['SCRIPT_NAME'] = '/pfblockerng/pfblockerng_dnsbl.php';
			pfb_mark_pending_changes();
			$this->assertStringContainsString($says, pfb_zta_status('enforce', ['zta' => ['state' => 'off']]));
			$this->assertStringContainsString($says, pfb_zta_status('enforce', $on('monitor')));
			$this->assertStringNotContainsString($says, pfb_zta_status('enforce', $on('enforce')), 'it is in use');
			$this->assertStringNotContainsString($says, pfb_zta_status('off', $on('monitor')), 'its end has a sentence of its own');
		} finally {
			pfb_clear_pending_changes();
			$_SERVER['SCRIPT_NAME'] = $script;
			$GLOBALS['pfb']['pending_marker'] = $marker;
		}
	}
}
