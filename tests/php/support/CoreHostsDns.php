<?php

declare(strict_types=1);

/**
 * #4303: Core hosts pfB-DNS, so a test's running pfB-DNS is Core's live pid AND Core's rc script (PFB_DNS_PROXY_RCFILE) starting it with
 * the gateway's flags. This writes that script (on) or one without the gateway (off).
 */
function pfb_test_core_hosts_dns(bool $on): void
{
	file_put_contents(PFB_DNS_PROXY_RCFILE, "#!/bin/sh\n\t/usr/sbin/daemon -t pfb_core \"\${binary}\" --socket 'api.sock'" .
		($on ? " --listen '127.0.0.1' --port 53 --upstream '127.0.0.1:5353'" : '') . "\n");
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
 * #4303: Core's starts, restarts and stops of pfB-DNS (pfb_dns_proxy_core_restart()) recorded as the start_service()/restart_service()
 * doubles record a service, then handed to pfb_test_service_hook: ['restart', 'pfb_core'] for a RestartDNS with flags, ['stop',
 * 'pfb_core'] for one without, both answered 200, and ['rc start', 'pfb_core'] for Core's start through its script. Every other command
 * succeeds and does nothing; every other Core method gets no answer.
 */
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
			$record('rc start');
		}
		return 0;
	};
	$GLOBALS['pfb_test_core_call'] = static function (string $method, array $params) use ($record): array {
		if ($method !== 'RestartDNS') {
			return ['status' => 0, 'body' => NULL, 'error' => 'no Core'];
		}
		$GLOBALS['pfb_test_core_restarts'][] = $params['args'];
		$record($params['args'] === [] ? 'stop' : 'restart');
		return ['status' => 200, 'body' => [], 'error' => NULL];
	};
}
