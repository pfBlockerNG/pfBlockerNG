<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/ProcessRunner.php';

/**
 * The DNSBL page saves its whole section with one write_config() (issue #5330: no lock, no second read of config.xml): the posted
 * fields are written, each policy field in its stored form.
 *
 * The save runs in a child process (support/DnsblSaveWorker.php: the page's real save code over the doubles), because the
 * page ends with exit().
 */
final class DnsblSettingsSaveTest extends TestCase
{
	private const DNSBL = 'installedpackages/pfblockerngdnsblsettings/config/0';

	/**
	 * @param array<string, mixed> $case the worker's case
	 * @return array{disk:array,inputErrors:list<string>,effects:array}
	 */
	private function runScenario(string $scenario, array $case = []): array
	{
		$dir = sys_get_temp_dir() . '/pfb_dnsbl_save_' . bin2hex(random_bytes(6));
		mkdir($dir, 0700, TRUE);
		$result = "{$dir}/result.json";
		try {
			$process = pfb_test_run_process([PHP_BINARY, __DIR__ . '/support/DnsblSaveWorker.php', $scenario, $result,
				json_encode((object) $case, JSON_THROW_ON_ERROR)], 60.0);
			$this->assertFileExists($result, "the worker reported nothing (exit {$process['exit']}): {$process['stderr']}");
			return json_decode((string) file_get_contents($result), TRUE, 512, JSON_THROW_ON_ERROR);
		} finally {
			@unlink($result);
			@rmdir($dir);
		}
	}

	private static function at(array $config, string $path): mixed
	{
		foreach (explode('/', $path) as $key) {
			if (!is_array($config) || !array_key_exists($key, $config)) {
				return NULL;
			}
			$config = $config[$key];
		}
		return $config;
	}

	public function testASaveWritesThePostedFieldsOnce(): void
	{
		$result = $this->runScenario('plain');
		$this->assertNotSame('7777', self::at($result['before'], self::DNSBL . '/pfb_py_cache_max'), 'before-state: another cap is stored');

		$this->assertSame([], $result['inputErrors']);
		$this->assertSame(['[pfBlockerNG] save DNSBL settings'], $result['writes'], 'one write');
		$this->assertSame('7777', self::at($result['disk'], self::DNSBL . '/pfb_py_cache_max'), 'the posted decision cache cap is saved');
	}

	public function testASaveWritesTheEightPostedPolicyFieldsToDiskInTheirStoredForm(): void
	{
		// Given a save that posts a value different from the seeded one for every DNSBL policy field
		$result = $this->runScenario('plain');

		// Then each is on disk in its stored form (the page's pfb_dnsbl_policy_from_post() mapping)
		$stored = [
			'global_log'             => 'nxdomain',
			'global_log_mode'        => 'override',
			'pfb_regex'              => 'on',
			'pfb_regex_list'         => base64_encode('a.*'),
			'pfb_idn'                => 'confusable',
			'tld_allow'              => 'on',
			'tld_wildcard'           => 'on',
			'tld_wildcard_blacklist' => base64_encode('zip'),
		];
		foreach ($stored as $key => $value) {
			$this->assertSame($value, self::at($result['disk'], self::DNSBL . "/{$key}"), "the saved {$key}");
		}
	}


	private const ZTA = 'installedpackages/pfblockerngdns/config/0/pfb_zta_';

	/** Issue #6100: Baseline's Zero Trust Mode and exempt destinations are saved on this page, with DNSBL off too. */
	public function testBaselinesZeroTrustModeAndExemptDestinationsAreStored(): void
	{
		$aliases = [['name' => 'Cameras', 'type' => 'host'], ['name' => 'Site2', 'type' => 'network'], ['name' => 'Web', 'type' => 'port'], ['name' => 'pfB_Top', 'type' => 'network']];
		$seed = static fn (string $interfaces, string $exempt): array => ['config' => [self::ZTA . 'mode' => 'tag', self::ZTA . 'interfaces' => $interfaces,
			self::ZTA . 'exempt' => $exempt, 'aliases/alias' => $aliases]];
		foreach (['enforce, a host alias' => ['lan', '', 'enforce', 'Cameras'], 'monitor, a network alias' => ['lan', 'Cameras', 'monitor', 'Site2'],
			'off, no alias' => ['lan', 'Cameras', 'off', ''], 'off without an interface' => ['', '', 'off', ''],
			'an alias that is gone now' => ['lan', 'Gone', 'tag', 'Gone']] as $case => [$interfaces, $stored, $mode, $exempt]) {
			$result = $this->runScenario('plain', ['seed' => $seed($interfaces, $stored), 'post' => ['pfb_dnsbl' => '', 'pfb_zta_mode' => $mode, 'pfb_zta_exempt' => $exempt]]);
			$this->assertSame([], $result['inputErrors'], $case);
			$this->assertSame([$mode, $exempt, $interfaces], [self::at($result['disk'], self::ZTA . 'mode'), self::at($result['disk'], self::ZTA . 'exempt'),
				self::at($result['disk'], self::ZTA . 'interfaces')], $case);
			$this->assertTrue($result['pendingMarked'], "{$case}: it waits for an Update");
		}
		foreach (['no such mode' => ['lan', 'block', '', 'select a Mode'], 'a mode that is no text' => ['lan', ['tag'], '', 'select a Mode'],
			'no protected interface' => ['', 'monitor', '', 'select Protected interfaces'],
			'an unknown alias' => ['lan', 'tag', 'Gone', 'select an alias from the list'], 'a port alias' => ['lan', 'tag', 'Web', 'select an alias from the list'],
			'an alias of pfBlockerNG' => ['lan', 'tag', 'pfB_Top', 'select an alias from the list']] as $case => [$interfaces, $mode, $exempt, $error]) {
			$result = $this->runScenario('plain', ['seed' => $seed($interfaces, ''), 'post' => ['pfb_zta_mode' => $mode, 'pfb_zta_exempt' => $exempt]]);
			$this->assertCount(1, $result['inputErrors'], $case);
			$this->assertStringContainsString($error, $result['inputErrors'][0], $case);
			$this->assertSame([], $result['writes'], $case);
		}
	}
}
