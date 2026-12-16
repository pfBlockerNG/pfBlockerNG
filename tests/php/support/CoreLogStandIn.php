<?php

declare(strict_types=1);

/** Answers Core's ReadLog in the test's process from log files a test wrote: for $GLOBALS['pfb_test_core_body']. */
function pfb_test_core_logs(string ...$logs): Closure
{
	return static function (string $method, array $params, callable $start, $to) use ($logs): ?string {
		PHPUnit\Framework\Assert::assertSame(['ReadLog', 'corelogs', 0], [$method, $params['type'], $params['tail']]);
		foreach ($logs as $log) {
			if (basename($log) === $params['name'] && is_file($log)) {
				fwrite($to, (string) file_get_contents($log));
				return NULL;
			}
		}
		return 'not_found';
	};
}
