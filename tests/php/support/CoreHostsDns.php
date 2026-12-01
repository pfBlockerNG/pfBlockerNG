<?php

declare(strict_types=1);

/**
 * #4303: Core hosts pfB-DNS, so a test's running pfB-DNS is Core's live pid and its ready file. Core's rc script carries no pfB-DNS
 * flag: Core reads its settings. This writes the script and sets whether Core serves pfB-DNS.
 */
function pfb_test_core_hosts_dns(bool $on): void
{
	file_put_contents(PFB_DNS_PROXY_RCFILE, "#!/bin/sh\n\t/usr/sbin/daemon -t pfb_core \"\${binary}\" --socket 'api.sock' --dns-ready-file 'ready'\n");
	pfb_test_core_serves_dns($on);
}

/**
 * #4303: whether Core's gateway serves, as it says through its ready file (pfb_dns_proxy_running()): the marker names the live pid in
 * the pidfile, or there is no marker.
 */
function pfb_test_core_serves_dns(bool $serving): void
{
	$pidfile = (string) $GLOBALS['pfb']['dns_proxy_pidfile'];
	if (!$serving) {
		@unlink((string) $GLOBALS['pfb']['dns_proxy_ready']);
		return;
	}
	if (!preg_match('/\A[1-9][0-9]*\n?\z/', (string) @file_get_contents($pidfile))) {
		file_put_contents($pidfile, "4242\n");
	}
	file_put_contents((string) $GLOBALS['pfb']['dns_proxy_ready'], (string) file_get_contents($pidfile));
	$GLOBALS['pfb_test_valid_pids'][$pidfile] ??= TRUE;
}

/**
 * #4303: what Core decides when it reads its settings again (pfb_dns_proxy_reconfigure()): Standalone serves while pfBlockerNG and
 * pfB-DNS are on; otherwise a moved Resolver (a valid snapshot) is served until a restore puts it back (the restoring marker). Each SettingsChanged is recorded as the
 * start_service()/restart_service() doubles record a service and handed to pfb_test_service_hook: ['restart', 'pfb_core'] when Core
 * then serves pfB-DNS, ['stop', 'pfb_core'] when it does not; Core's start through its script is ['rc start', 'pfb_core'], after which it
 * serves by the same rule. Every other Core method gets no answer.
 */
function pfb_test_core_serves_by_settings(): bool
{
	return (pfb_dns_wanted() && pfb_dns_standalone()) || (pfb_dns_proxy_saved() !== NULL && !file_exists((string) $GLOBALS['pfb']['dns_proxy_restoring']));
}

function pfb_test_core_restart_as_service_call(): void
{
	$record = static function (string $what): void {
		$GLOBALS['pfb_test_service_calls'][] = [$what, 'pfb_core'];
		if (is_callable($GLOBALS['pfb_test_service_hook'] ?? NULL)) {
			$GLOBALS['pfb_test_service_hook']($what, 'pfb_core');
		}
	};
	$GLOBALS['pfb_test_mwexec_hook'] = static function (string $command) use ($record): int {
		if ($command === PFB_DNS_PROXY_RCFILE . ' start') {
			pfb_test_core_serves_dns(pfb_test_core_serves_by_settings());
			$record('rc start');
		}
		return 0;
	};
	$GLOBALS['pfb_test_core_call'] = static function (string $method, array $params) use ($record): array {
		if ($method !== 'SettingsChanged') {
			return ['status' => 0, 'body' => NULL, 'error' => 'no Core'];
		}
		$serving = pfb_test_core_serves_by_settings();
		$GLOBALS['pfb_test_core_restarts'][] = $serving;
		pfb_test_core_serves_dns($serving);
		$record($serving ? 'restart' : 'stop');
		return ['status' => 200, 'body' => ['revision' => 1], 'error' => NULL];
	};
}

/** The gateway's arguments as the rc script carried them before #4303: each one after a space, a flag as it is and a value shell-quoted. */
function pfb_test_shell_words(array $args): string
{
	return implode('', array_map(static fn (string $arg): string => ' ' . (str_starts_with($arg, '--') ? $arg : escapeshellarg($arg)), $args));
}
