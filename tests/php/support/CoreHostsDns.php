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
 * #4303: Core's restart through its rc script (pfb_dns_proxy_core_restart()) recorded as the start_service()/restart_service() doubles
 * record a service: ['rc restart', 'pfb_core'] in pfb_test_service_calls, then handed to pfb_test_service_hook. Every other command
 * succeeds and does nothing.
 */
function pfb_test_core_restart_as_service_call(): void
{
	$GLOBALS['pfb_test_mwexec_hook'] = static function (string $command): int {
		if ($command === PFB_DNS_PROXY_RCFILE . ' restart') {
			$GLOBALS['pfb_test_service_calls'][] = ['rc restart', 'pfb_core'];
			if (is_callable($GLOBALS['pfb_test_service_hook'] ?? NULL)) {
				$GLOBALS['pfb_test_service_hook']('rc restart', 'pfb_core');
			}
		}
		return 0;
	};
}
