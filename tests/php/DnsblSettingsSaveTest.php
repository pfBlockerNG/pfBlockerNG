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
	 * @return array{disk:array,events:list<list<string>>,inputErrors:list<string>,effects:array}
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

}
