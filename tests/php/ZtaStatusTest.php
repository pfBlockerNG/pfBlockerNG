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
			'off'             => ['off', $on, ''],
			'enforce'         => ['enforce', $on, 'Active: rejects'],
			'monitor'         => ['monitor', $on, 'Active: logs'],
			'tag'             => ['tag', $on, 'Active: tags'],
			'on their way'    => ['enforce', ['zta' => ['state' => 'pending']], 'being set up'],
			'refused'         => ['enforce', ['zta' => ['state' => 'refused', 'error' => 'exit status 1: <b>syntax error']], 'refuses the rules: exit status 1: &lt;b&gt;syntax error'],
			'nothing to do'   => ['enforce', ['zta' => ['state' => 'off']], 'Not active'],
			'Core is silent'  => ['enforce', NULL, 'does not answer. Enforce blocks nothing while the service is stopped, and keeps blocking while it restarts after a crash.'],
			'and Monitor is on' => ['monitor', NULL, 'does not answer.'],
			'an older Core'   => ['enforce', ['instance' => 'x'], 'does not answer'],
			'a broken answer' => ['enforce', ['zta' => 'on'], 'does not answer'],
		] as $case => [$mode, $status, $want]) {
			$got = pfb_zta_status($mode, $status);
			$this->assertStringNotContainsString('safe mode is on', $got, $case);
			$this->assertSame($mode === 'enforce' && str_contains($got, 'does not answer'), str_contains($got, 'Enforce blocks nothing'), $case);
			$want === '' ? $this->assertSame('', $got, $case) : $this->assertStringContainsString($want, $got, $case);
		}
	}

	public function testEnforceIsSuspendedOnceCoreCannotRunInSafeModeEither(): void
	{
		$on = ['zta' => ['state' => 'on']];
		file_put_contents($GLOBALS['pfb']['core_crash_file'], '{"exits":[1],"last":"x","safe":1800000000}');
		$this->assertStringContainsString('Active: rejects', pfb_zta_status('enforce', $on), 'safe mode alone suspends nothing');
		foreach (['enforce' => 1, 'monitor' => 1, 'tag' => 0] as $mode => $says) {
			$this->assertSame($says, substr_count(pfb_zta_status($mode, $on), 'While safe mode is on, it logs nothing.'), $mode);
		}

		file_put_contents($GLOBALS['pfb']['core_crash_file'], '{"exits":[1],"last":"x","safe":1800000000,"suspended":1800000900}');
		foreach ([$on, NULL] as $status) {
			$this->assertStringContainsString('Suspended since ' . date('Y-m-d H:i:s', 1800000900), pfb_zta_status('enforce', $status));
		}
		$this->assertStringContainsString('Active: logs', pfb_zta_status('monitor', $on), 'only Enforce is suspended');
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
		$on = pfb_zta_status('enforce', ['zta' => ['state' => 'on']], TRUE);
		$this->assertStringContainsString('Active: rejects', $on);
		$this->assertStringContainsString('Only a Group Policy sets <strong>Enforce</strong>', $on);
		$this->assertStringContainsString('the next Update', pfb_zta_status('enforce', ['zta' => ['state' => 'off']], TRUE));
		$this->assertStringNotContainsString('Group Policy', pfb_zta_status('enforce', ['zta' => ['state' => 'on']]) . pfb_zta_status('enforce', ['zta' => ['state' => 'off']]));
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
		$this->assertSame('invalid_argument', $ask('zta_notice', 5)['error']['code'] ?? NULL);
	}
}
