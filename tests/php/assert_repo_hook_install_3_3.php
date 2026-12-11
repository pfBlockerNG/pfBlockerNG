<?php

declare(strict_types=1);

/*
 * Issue #4586: the package's install step runs the boot hook, so the hook's restore copy
 * (pfblockerng_repo_restore.sh, owned by no package) exists right after install, before
 * an OS upgrade can replace the package with Netgate's build and delete the hook.
 */

$root = dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng';
$source = file_get_contents($root . '/pfblockerng.inc');
$install = file_get_contents($root . '/pfblockerng_install.inc');
if (!is_string($source) || !is_string($install)) {
	throw new RuntimeException('pfblockerng.inc or pfblockerng_install.inc is unreadable');
}

$failures = 0;

function row(string $name, callable $test): void
{
	global $failures;
	try {
		$test();
		echo "PASS {$name}\n";
	} catch (Throwable $error) {
		$failures++;
		echo "FAIL {$name}: {$error->getMessage()}\n";
	}
}

function same(mixed $expected, mixed $actual, string $message): void
{
	if ($expected !== $actual) {
		throw new RuntimeException($message . ' expected=' . var_export($expected, true) . ' actual=' . var_export($actual, true));
	}
}

function function_source(string $source, string $name): string
{
	$start = strpos($source, "function {$name}(");
	if ($start === false) {
		throw new RuntimeException("missing {$name}");
	}
	$end = strpos($source, "\n}\n", $start);
	if ($end === false) {
		throw new RuntimeException("missing end of {$name}");
	}
	return substr($source, $start, $end + 2 - $start);
}

eval(function_source($source, 'pfb_repo_conf_regenerate'));

$dir = sys_get_temp_dir() . '/pfb-repo-hook-' . bin2hex(random_bytes(6));
mkdir($dir, 0o755, true);
$hook = $dir . '/hook';
$log = $dir . '/calls.log';
// The hook double records its verb and exits with PFB_HOOK_STATUS.
file_put_contents($hook, "#!/bin/sh\nprintf '%s\\n' \"\$1\" >> " . escapeshellarg($log) . "\nexit \${PFB_HOOK_STATUS:-0}\n");
chmod($hook, 0o700);
$timeout = '/usr/bin/timeout -s TERM -k 5 120';

row('the hook runs with onestart, the verb that never calls pkg', static function () use ($hook, $log, $timeout): void {
	@unlink($log);
	same(true, pfb_repo_conf_regenerate($hook, $timeout), 'a hook exiting 0 is success');
	same("onestart\n", (string) @file_get_contents($log), 'the verb the hook received');
});

row('a failing hook is reported', static function () use ($hook, $timeout): void {
	putenv('PFB_HOOK_STATUS=3');
	try {
		same(false, pfb_repo_conf_regenerate($hook, $timeout), 'a hook exiting 3 is a failure');
	} finally {
		putenv('PFB_HOOK_STATUS');
	}
});

row('an absent hook is not an install failure and runs nothing', static function () use ($dir, $log, $timeout): void {
	@unlink($log);
	same(false, pfb_repo_conf_regenerate($dir . '/missing', $timeout), 'absent hook');
	same(false, file_exists($log), 'nothing ran');
});

row('the install step runs the hook', static function () use ($install): void {
	same(1, substr_count($install, "\npfb_repo_conf_regenerate();\n"), 'calls in pfblockerng_install.inc');
});

@unlink($log);
@unlink($hook);
@rmdir($dir);

echo $failures === 0 ? "ALL PASS\n" : "{$failures} FAILURE(S)\n";
exit($failures === 0 ? 0 : 1);
