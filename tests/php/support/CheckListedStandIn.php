<?php

declare(strict_types=1);

/**
 * Answers Core's CheckListed in the test's process from feed files a test wrote: for $GLOBALS['pfb_test_core_call'].
 * A row is listed while <feed>.txt in one of $dirs holds its entry. Otherwise the first file that holds its address, itself or in a
 * network, is what it is listed under now.
 */
function pfb_test_core_listed(string ...$dirs): Closure
{
	return static function (string $method, array $params) use ($dirs): array {
		PHPUnit\Framework\Assert::assertSame('CheckListed', $method);
		$lists = [];
		foreach ($dirs as $dir) {
			foreach (glob("{$dir}/*.txt") ?: [] as $file) {
				$lists[basename($file, '.txt')] = file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
			}
		}
		$rows = [];
		foreach ($params['rows'] as $row) {
			$now = ['listed' => in_array($row['entry'], $lists[$row['feed']] ?? [], TRUE)];
			if (!$now['listed']) {
				foreach ($lists as $feed => $entries) {
					foreach ($entries as $entry) {
						if ($entry === $row['address'] || pfb_ip_in_cidr($row['address'], $entry)) {
							$now += ['feed' => $feed, 'entry' => $entry];
						}
					}
				}
			}
			$rows[] = $now;
		}
		return ['status' => 200, 'body' => ['rows' => $rows], 'error' => NULL];
	};
}
