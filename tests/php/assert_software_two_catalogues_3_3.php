<?php

declare(strict_types=1);

/*
 * A channel's conf lists a general catalogue and the architecture's (issue #4836), and only one of
 * them holds the package. The update check must find it in either, through a pkg double that answers
 * one repository per call, as pkg 1.x does.
 */

$failures = 0;
function check(bool $cond, string $label): void
{
	global $failures;
	if ($cond) {
		echo "PASS {$label}\n";
		return;
	}
	$failures++;
	echo "FAIL {$label}\n";
}

function is_subsystem_dirty(string $subsystem): bool
{
	return false;
}

function pkg_version_compare(string $a, string $b): string
{
	return ['<', '=', '>'][version_compare($a, $b) + 1];
}

$tmp = sys_get_temp_dir() . '/pfb-two-catalogues-' . getmypid();
mkdir($tmp, 0755, true);
// <repo>.versions is what a repository offers, <repo>.update the exit status of its refresh.
file_put_contents("{$tmp}/pkg", <<<SH
#!/bin/sh
cd "{$tmp}" || exit 99
echo "\$*" >> calls
case "\$1" in
	query) cat installed_from ;;
	update) [ ! -f "\$4.update" ] || exit "\$(cat "\$4.update")" ;;
	rquery) cat "\$3.versions" 2>/dev/null ;;
esac

SH);
chmod("{$tmp}/pkg", 0755);

// The first definition wins, so the include's own pkg path only raises a warning.
define('PFB_PKG_BIN', "{$tmp}/pkg");
$root_path = dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng';
set_error_handler(static fn (int $no, string $str): bool => str_contains($str, 'PFB_PKG_BIN'));
require_once $root_path . '/pfblockerng_extra.inc';
require_once $root_path . '/pfblockerng_software.inc';
restore_error_handler();

$pkg = 'pfSense-pkg-pfBlockerNG';
$general = 'pfblockerng-stable';
$conf = static fn (string $repo, string $path): string => "{$repo}: {\n  url: \"http://pkg.pfblockerng.com/{$path}\",\n  enabled: yes\n}\n";
$two = $conf($general, 'stable/ce-2.8') . $conf("{$general}-arch", 'stable/ce-2.8/amd64');

/**
 * The version found, and the repositories refreshed for it, in order.
 *
 * @param array<string, string> $files
 */
$latest = static function (array $files) use ($tmp, $pkg, $general): array {
	array_map('unlink', glob("{$tmp}/pfblockerng-*") ?: []);
	@unlink("{$tmp}/calls");
	foreach ($files as $name => $body) {
		file_put_contents("{$tmp}/{$name}", $body);
	}
	$version = pfb_pkg_latest($pkg, $general, $tmp);
	preg_match_all('/^update -f -r (\S+)$/m', (string) file_get_contents("{$tmp}/calls"), $m);
	return [$version, $m[1]];
};

$both = [$general, "{$general}-arch"];
check($latest(["{$general}.conf" => $two, "{$general}.versions" => "3.3.20\n"]) === ['3.3.20', $both], 'found in the general catalogue');
check($latest(["{$general}.conf" => $two, "{$general}-arch.versions" => "3.3.21\n"]) === ['3.3.21', $both], "found in the architecture's catalogue");
check($latest(["{$general}.conf" => $two, "{$general}.versions" => "3.3.21\n", "{$general}-arch.versions" => "3.3.20\n"]) === ['3.3.21', $both], 'the newest of both wins');
check($latest(["{$general}.conf" => $two, "{$general}.versions" => "3.3.20\n", "{$general}-arch.versions" => "3.3.21\n"]) === ['3.3.21', $both], 'the newest wins in either order');
check($latest(["{$general}.conf" => $conf($general, 'stable/ce-2.8'), "{$general}.versions" => "3.3.20\n"]) === ['3.3.20', [$general]], 'a conf with one repository reads one');
check($latest(["{$general}.versions" => "3.3.20\n"]) === ['3.3.20', [$general]], 'no conf reads the named repository');
check($latest(["{$general}.conf" => $two, "{$general}.update" => '1', "{$general}.versions" => "3.3.20\n"]) === ['3.3.20', $both], 'a failed refresh still reads');
check($latest(["{$general}.conf" => $two, "{$general}.update" => '124', "{$general}-arch.versions" => "3.3.21\n"]) === ['', [$general]], 'a refresh that timed out ends the read');
// Half an answer would replace a newer version that the cache already holds. 137: timeout(1) had to send KILL.
check($latest(["{$general}.conf" => $two, "{$general}.versions" => "3.3.20\n", "{$general}-arch.update" => '137']) === ['', $both], "a timed-out architecture's catalogue leaves no answer");

foreach (["{$general}-arch" => $general, $general => $general, 'pfblockerng-testing-arch' => 'pfblockerng-testing',
	'pfblockerng-edge-arch' => 'pfblockerng-edge', 'pfblockerng-nightly-arch' => 'pfblockerng-nightly', 'pfSense' => 'pfSense', 'other-arch' => 'other-arch'] as $recorded => $expected) {
	file_put_contents("{$tmp}/installed_from", "{$recorded}\n");
	check(pfb_pkg_installed_repo($pkg) === $expected, "installed from {$recorded} reads as {$expected}");
}

array_map('unlink', glob("{$tmp}/*") ?: []);
rmdir($tmp);

if ($failures === 0) {
	echo "ALL PASS\n";
	exit(0);
}
exit(1);
