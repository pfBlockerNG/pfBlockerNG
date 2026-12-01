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

/** #4303: what Core's GetDNS answers (the bootstrap's stand-in): its gateway serving (the script's flags) or serving nothing. */
function pfb_test_core_serves_dns(bool $serving): void
{
	pfb_test_core_dns_stand_in();
	if ($serving) {
		file_put_contents(PFB_TEST_CORE_DNS_REPLY, json_encode(['serving' => TRUE, 'args' => ['--listen', '127.0.0.1']], JSON_THROW_ON_ERROR));
	} else {
		@unlink(PFB_TEST_CORE_DNS_REPLY);
	}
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

/**
 * #4303: the run's Core stand-in for GetDNS (support/CoreDnsStandIn.php) on PFB_TEST_CORE_DNS_SOCKET, started again when it or its
 * socket is gone (a test that cleans the temp folder takes the socket with it).
 */
function pfb_test_core_dns_stand_in(): void
{
	$running = isset($GLOBALS['pfb_test_core_dns']) && proc_get_status($GLOBALS['pfb_test_core_dns'][0])['running'];
	if ($running && file_exists(PFB_TEST_CORE_DNS_SOCKET)) {
		return;
	}
	if ($running) {
		proc_terminate($GLOBALS['pfb_test_core_dns'][0]);
	} else {
		// once per run: ended before PHP's shutdown closes it, as proc_close() waits for the stand-in, which waits for this process
		register_shutdown_function(static function (): void {
			proc_terminate($GLOBALS['pfb_test_core_dns'][0]);
		});
	}
	@mkdir(dirname(PFB_TEST_CORE_DNS_SOCKET), 0700, TRUE);
	@unlink(PFB_TEST_CORE_DNS_SOCKET);
	$GLOBALS['pfb_test_core_dns'] = pfb_test_start_process([PHP_BINARY, __DIR__ . '/CoreDnsStandIn.php', PFB_TEST_CORE_DNS_SOCKET,
		PFB_TEST_CORE_DNS_REPLY]);
	for ($deadline = hrtime(TRUE) + 10_000_000_000; !file_exists(PFB_TEST_CORE_DNS_SOCKET); usleep(1000)) {
		if (hrtime(TRUE) > $deadline) {
			throw new RuntimeException('STUCK/ENVIRONMENT: the Core GetDNS stand-in never listened');
		}
	}
}
