<?php

declare(strict_types=1);

/**
 * Child process for DnsProxyKeepRunningPkgTest: runs one pass of the shipped .inc over the PHPUnit doubles, as a descendant of a
 * process whose command line reads `pkg upgrade` (the test starts it that way), so that pfb_pkg_operation() reports what it reports
 * under a real package operation. Nothing is stubbed: the classification reads the live process table.
 * argv: scenario JSON (the KeepRunningScenario::krApply() keys, plus `op`: ensure | reload | datapath | tick, and `numbers`: the package's and the
 * module's number of the last list change), result file.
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
		// The package rows keep the Unbound backend dead: a deferred pass must need no confirmation to stand
		$scenario += ['serving' => FALSE];
		$this->krApply($scenario);
		$marker = "{$this->krDir}/pfb_py_reload";
		if (isset($scenario['numbers'])) {
			// A module that a data update can reach: wired in, with lists that fit in RAM
			file_put_contents("{$this->krDir}/unbound.conf", "python-script: pfb_unbound.py\n");
			file_put_contents($GLOBALS['pfb']['unbound_py_count'], "10\n");
			file_put_contents($GLOBALS['pfb']['unbound_py_sources'], '{"version":1,"config":{},"feeds":[]}');
			file_put_contents($GLOBALS['pfb']['unbound_py_reject_stats'], '[]');
			$GLOBALS['pfb_test_swap_wait_s'] = 1;
			file_put_contents($marker, "{$scenario['numbers'][0]}\n");
			file_put_contents("{$marker}.applied", "{$scenario['numbers'][1]}\n");
		}
		$operation = pfb_pkg_operation();
		$returned = NULL;
		if ($scenario['op'] === 'ensure') {
			$returned = $this->krEnsure();
		} elseif ($scenario['op'] === 'tick') {
			$this->krTick();
		} else {
			pfb_reload_unbound('enabled', $scenario['op'] === 'reload', $scenario['op'] === 'datapath');
		}
		file_put_contents($resultFile, json_encode([
			'operation' => $operation,
			'returned' => $returned,
			'calls' => $this->krProxyCalls(),
			'marker' => $this->krMarker(),
			'log' => $this->krLog(),
			'numbers' => array_map(static fn (string $path): ?string => file_exists($path) ? trim((string) file_get_contents($path)) : NULL,
				[$marker, "{$marker}.applied"]),
			'open' => count(pfb_sync_status_list_open($this->krDir, 'dnsbl')),
		], JSON_THROW_ON_ERROR));
		rmdir_recursive($this->krDir);
	}
}

(new KeepRunningWorker())->run($scenario, $resultFile);
