<?php

declare(strict_types=1);

/*
 * issue #4064: a pfSense upgrade defers package install scripts to the next boot, and there runs only those of packages from
 * pfSense's own repository. A package from ours keeps the previous version's service scripts and settings until it is
 * reinstalled. pfSense records a package's version in config.xml when its install step runs, so the package resync, which pfSense
 * runs for every registered package at boot, compares that with the installed version and runs the skipped step.
 *
 * Standalone runner: release/3.3 ships no PHPUnit. It evals the shipped resync command the way pfSense's sync_package() does,
 * against doubles of pfSense's package functions (pkg-utils.inc).
 */

$root = dirname(__DIR__, 2);
$inc = (string) file_get_contents($root . '/src/usr/local/pkg/pfblockerng/pfblockerng.inc');
$xml = simplexml_load_file($root . '/src/usr/local/pkg/pfblockerng.xml');
$failures = 0;

if (preg_match('/^function pfb_install_step_rerun\(.*?^}/ms', $inc, $found) === 1) {
	eval($found[0]);
}

function reset_box(?string $registered, ?string $installed, bool $install_works = true): void
{
	$GLOBALS['packages'] = [0 => ['name' => 'Cron', 'version' => '0.3.8_6', 'configurationfile' => 'cron.xml']];
	if ($registered !== null) {
		$GLOBALS['packages'][3] = ['name' => 'pfBlockerNG', 'version' => $registered, 'configurationfile' => 'pfblockerng.xml',
			'include_file' => '/usr/local/pkg/pfblockerng/pfblockerng.inc'];
	}
	$GLOBALS['installed'] = $installed;
	$GLOBALS['install_works'] = $install_works;
	$GLOBALS['g'] = [];
	$GLOBALS['ran'] = [];
}

function config_get_path(string $path, mixed $default = null): mixed
{
	return $path === 'installedpackages/package' ? $GLOBALS['packages'] : $default;
}

function config_set_path(string $path, mixed $value): void
{
	if ($path !== 'installedpackages/package/3') {
		throw new LogicException("unexpected path {$path}");
	}
	$GLOBALS['packages'][3] = $value;
}

function write_config(string $message, bool $backup = true, bool $config_only = false): void
{
	$GLOBALS['ran'][] = 'write ' . $GLOBALS['packages'][3]['version'] . (isset($GLOBALS['packages'][3]['include_file']) ? '' : ' stripped')
		. ($backup ? ' with a revision' : '') . ($config_only ? '' : ' with an HA sync');
}

function read_package_config(string $name): array|false
{
	return $name === 'pfBlockerNG' && $GLOBALS['installed'] !== null ? ['name' => $name, 'version' => $GLOBALS['installed']] : false;
}

/** pfSense's order: it records info.xml's fields alone, evals the install and resync commands, then adds the others back. */
function install_package_xml(string $name): bool
{
	$GLOBALS['ran'][] = "install {$name}";
	$GLOBALS['packages'][3] = ['name' => $name, 'version' => $GLOBALS['installed'], 'configurationfile' => 'pfblockerng.xml'];
	if (!$GLOBALS['install_works']) {
		$GLOBALS['g']['pfblockerng_install'] = true;
		throw new RuntimeException('unable to save source settings family');
	}
	resync();
	return true;
}

function sync_package_pfblockerng(): void
{
	$GLOBALS['ran'][] = empty($GLOBALS['g']['pfblockerng_install']) ? 'pass' : 'pass skipped';
}

function pfb_logger(string $message, int $type): void
{
}

function resync(): void
{
	eval((string) $GLOBALS['xml']->custom_php_resync_config_command);
}

function row(string $name, array $expected): void
{
	global $failures;
	try {
		resync();
	} catch (Throwable $error) {
		$GLOBALS['ran'][] = $error->getMessage();
	}
	if ($GLOBALS['ran'] === $expected) {
		echo "PASS {$name}\n";
	} else {
		$failures++;
		echo "FAIL {$name}: expected " . json_encode($expected) . ', got ' . json_encode($GLOBALS['ran']) . "\n";
	}
}

reset_box('3.3.19', '3.3.20');
row('a skipped install step runs, with one pass', ['install pfBlockerNG', 'pass']);
$GLOBALS['ran'] = [];
row('the next resync does not run it again', ['pass']);

reset_box('3.3.20', '3.3.20');
row('an install step that ran is not repeated', ['pass']);

reset_box(null, '3.3.20');
row('a package pfSense has not registered is left to pfSense', ['pass']);

reset_box('3.3.20', null);
row('an unreadable package description runs nothing', ['pass']);

reset_box('3.3.19', '3.3.20', false);
row('an install step that throws leaves the pass, and the other packages\' start, alone',
	['install pfBlockerNG', 'write 3.3.19', 'pass']);
$GLOBALS['install_works'] = true;
$GLOBALS['ran'] = [];
row('the next resync tries it again', ['install pfBlockerNG', 'pass']);

if ($failures > 0) {
	exit(1);
}
echo "ALL PASS\n";
