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
}
