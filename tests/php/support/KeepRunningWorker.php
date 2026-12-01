<?php

declare(strict_types=1);

/**
 * Child process for DnsProxyKeepRunningPkgTest: runs one pass of the shipped .inc over the PHPUnit doubles, as a descendant of a
 * process whose command line reads `pkg upgrade` (the test starts it that way), so that pfb_pkg_operation() reports what it reports
 * under a real package operation. Nothing is stubbed: the classification reads the live process table.
 * argv: scenario JSON (the KeepRunningScenario::krApply() keys, plus `op`: ensure | reload | tick), result file.
 */

$scenario = json_decode((string) $argv[1], TRUE, 8, JSON_THROW_ON_ERROR);
$resultFile = (string) $argv[2];

require_once dirname(__DIR__) . '/bootstrap.php';
require_once __DIR__ . '/KeepRunningScenario.php';

final class KeepRunningWorker
{
	use KeepRunningScenario;

	public function run(array $scenario, string $resultFile): void
	{
		$this->krSeed(sys_get_temp_dir() . '/pfb_keep_running_worker_' . getmypid() . '_' . bin2hex(random_bytes(4)));
		// The default dead backend proves a deferred pass needs no upstream confirmation.
		$scenario += ['serving' => FALSE];
		$this->krApply($scenario);
		$operation = pfb_pkg_operation();
		$savedBefore = PfbConfig::read('dns/pfb_dns_saved');
		$resolverBefore = config_get_path('unbound', []);
		$commandsBefore = count($GLOBALS['pfb_test_mwexec'] ?? []);
		$returned = NULL;
		if ($scenario['op'] === 'ensure') {
			$returned = $this->krEnsure();
		} elseif ($scenario['op'] === 'tick') {
			$this->krTick();
		} else {
			pfb_reload_unbound('enabled', TRUE);
		}
		file_put_contents($resultFile, json_encode([
			'operation' => $operation,
			'returned' => $returned,
			'calls' => $this->krProxyCalls(),
			'marker' => $this->krMarker(),
			'log' => $this->krLog(),
			'saved_before' => $savedBefore,
			'saved_after' => PfbConfig::read('dns/pfb_dns_saved'),
			'resolver_before' => $resolverBefore,
			'resolver_after' => config_get_path('unbound', []),
			'running' => pfb_dns_proxy_running(),
			'stopped' => in_array(PFB_DNS_PROXY_RCFILE . ' stop', array_slice($GLOBALS['pfb_test_mwexec'] ?? [], $commandsBefore), TRUE),
		], JSON_THROW_ON_ERROR));
		$this->standInsStop();
		rmdir_recursive($this->krDir);
	}
}

(new KeepRunningWorker())->run($scenario, $resultFile);
