<?php

declare(strict_types=1);

/**
 * Child process for CrowdsecRulesTest: asks the rule hook for one or more rule types the way pfSense's discover_pkg_rules() does
 * during a filter reload, then ends, so the shutdown functions the hook registered run as they do on the appliance. Every Core call
 * is printed as `core <method> <params JSON>` the moment it is made, and `returned` is printed once the hook calls are done: what
 * the shutdown sends comes after it.
 * argv: scenario JSON: `types` (the rule types asked for, in order), `running` (the bouncer should run), and optionally `families`
 * (FALSE: both rule families off) and `fork` (TRUE: once the hook calls are done, a forked child prints `child` and ends first).
 */

$scenario = json_decode((string) $argv[1], TRUE, 4, JSON_THROW_ON_ERROR);

require_once dirname(__DIR__) . '/bootstrap.php';

$GLOBALS['config'] = [];
// pfSense's filter reload never runs pfb_global(): the master enable is only what config.xml stores
unset($GLOBALS['pfb']['enable']);
config_set_path('installedpackages/pfblockerng/config/0/enable_cb', 'on');
$families = ($scenario['families'] ?? TRUE) ? 'on' : '';
config_set_path('installedpackages/pfblockerngcrowdsec/config/0', ['enable' => $scenario['running'] ? 'on' : '', 'api_key' => 'k3y',
	'lapi_url' => 'https://lapi.example.net/', 'rules_all_interfaces' => 'on', 'rule_v4' => $families, 'rule_v6' => $families]);
$GLOBALS['pfb_test_core_call'] = static function (string $method, array $params): array {
	echo "core {$method} " . json_encode($params) . "\n";
	return ['status' => 200, 'body' => [], 'error' => NULL];
};

foreach ($scenario['types'] as $type) {
	echo 'rules ' . $type . ' ' . (pfb_crowdsec_rules($type) === '' ? 'none' : 'some') . "\n";
}
echo "returned\n";
if ($scenario['fork'] ?? FALSE) {
	$child = pcntl_fork();
	if ($child === 0) {
		echo "child\n";
		exit(0);
	}
	pcntl_waitpid($child, $status);
}
