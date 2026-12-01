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
