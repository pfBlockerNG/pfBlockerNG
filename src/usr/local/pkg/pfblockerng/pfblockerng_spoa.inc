<?php
/*
 * pfblockerng_spoa.inc
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2015-2026 Rubicon Communications, LLC (Netgate)
 * All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// HAProxy SPOP (SPOA) helpers: listen-address validation, AppSec duration validation, and HAProxy snippet generation (#4309).

const PFB_CORE_SPOA_DEFAULT_LISTEN = '127.0.0.1:10090';
const PFB_CROWDSEC_APPSEC_DEFAULT_TIMEOUT = '500ms';
const PFB_CROWDSEC_APPSEC_FAILURE_ACTIONS = ['passthrough', 'deny'];

/**
 * Validate a SPOA listen address: loopback TCP (127.0.0.1:<port> or [::1]:<port>, port 1..65535)
 * or a clean absolute Unix domain socket path (unix:/abs/path, no whitespace, control chars, or '..' segments).
 */
function pfb_spoa_listen_valid(string $listen): bool {
	if ($listen === '' || strlen($listen) > 256 || preg_match('/[\x00-\x20\x7f]/', $listen)) {
		return FALSE;
	}
	if (str_starts_with($listen, 'unix:')) {
		$path = substr($listen, 5);
		if ($path === '' || $path[0] !== '/' || str_contains($path, '//') || str_ends_with($path, '/')) {
			return FALSE;
		}
		foreach (explode('/', ltrim($path, '/')) as $seg) {
			if ($seg === '' || $seg === '.' || $seg === '..') {
				return FALSE;
			}
		}
		return TRUE;
	}
	if (preg_match('/^(127\.0\.0\.1|\[::1\]):([0-9]{1,5})$/D', $listen, $m)) {
		$port = (int) $m[2];
		return $port >= 1 && $port <= 65535;
	}
	return FALSE;
}

/**
 * Validate an optional comma-separated list of IP alias/feed names exposed via pfb-core SPOA.
 */
function pfb_spoa_aliases_valid(string $csv): bool {
	if ($csv === '') {
		return TRUE;
	}
	if (strlen($csv) > 4096) {
		return FALSE;
	}
	foreach (explode(',', $csv) as $part) {
		$name = trim($part);
		if ($name === '' || !preg_match('/^[A-Za-z0-9_-]{1,64}$/D', $name)) {
			return FALSE;
		}
	}
	return TRUE;
}

/**
 * Parse a validated Go duration string (50ms..30s) into milliseconds, or 500 on fallback.
 */
function pfb_spoa_timeout_ms(string $dur): int {
	if (!preg_match('/^([0-9]+)(ms|s)$/D', $dur, $m)) {
		return 500;
	}
	$ms = $m[2] === 's' ? ((int) $m[1]) * 1000 : (int) $m[1];
	return ($ms >= 50 && $ms <= 30000) ? $ms : 500;
}

/**
 * Validate a Go duration string for AppSec timeout (50ms to 30s).
 */
function pfb_spoa_timeout_valid(string $dur): bool {
	if (!preg_match('/^([0-9]+)(ms|s)$/D', $dur, $m)) {
		return FALSE;
	}
	$ms = $m[2] === 's' ? ((int) $m[1]) * 1000 : (int) $m[1];
	return $ms >= 50 && $ms <= 30000;
}

/**
 * Format an HAProxy backend server address from a validated SPOA listen address.
 */
function pfb_spoa_haproxy_server_addr(string $listen): string {
	if (str_starts_with($listen, 'unix:')) {
		return 'unix@' . substr($listen, 5);
	}
	return $listen;
}

/**
 * Does Core run its one SPOA listener (#4303): while pfBlockerNG's SPOA (ip/spoa_enable) or CrowdSec's (crowdsec/enable and
 * crowdsec/spoa_enable) is on.
 */
function pfb_spoa_listener_wanted(): bool {
	return PfbConfig::read('ip/spoa_enable') === PfbToggle::On
	    || (PfbConfig::read('crowdsec/enable') === PfbToggle::On && PfbConfig::read('crowdsec/spoa_enable') === PfbToggle::On);
}

/**
 * Restart Core through $restart when its rc script ($rc) and the settings disagree on whether its one SPOA listener runs: whatever
 * changed the settings (a save, an XMLRPC receive, the wizard), Core runs the listener with the flags they ask for.
 */
function pfb_spoa_listener_sync(callable $restart, string $rc = PFB_CORE_RCFILE): void {
	$running = is_file($rc) && str_contains((string) file_get_contents($rc), ' --spoa-listen ');
	if (pfb_spoa_listener_wanted() !== $running) {
		$restart();
	}
}

/**
 * Build copyable HAProxy configuration snippets for Core's one SPOA listener (#4303): one agent (var-prefix pfb) and one message
 * answer pfBlockerNG's IP lists (txn.pfb.*) and CrowdSec (txn.pfb.crowdsec.*); pfBlockerNG's deny comes first.
 *
 * @return array{spoe: string, haproxy_backend: string, haproxy_frontend: string}
 */
function pfb_spoa_haproxy_snippets(
	string $listen = PFB_CORE_SPOA_DEFAULT_LISTEN,
	bool $appsecEnabled = FALSE,
	string $appsecTimeout = PFB_CROWDSEC_APPSEC_DEFAULT_TIMEOUT,
	string $appsecFailureAction = 'passthrough'
): array {
	$addr = pfb_spoa_haproxy_server_addr($listen);
	$processing = $appsecEnabled ? (max(500, pfb_spoa_timeout_ms($appsecTimeout) + 250) . 'ms') : '100ms';
	$args = 'args src-ip=src' . ($appsecEnabled ? ' method=method host=req.hdr(Host) uri=url version=req.ver user-agent=req.hdr(User-Agent)' : '');

	$spoe = <<<EOF
[pfb]
spoe-agent pfb-agent
    messages pfb-check
    option var-prefix pfb
    option set-on-error error
    timeout hello      100ms
    timeout idle       30s
    timeout processing {$processing}
    use-backend be_pfb_spoa
    log global

spoe-group pfb-check
    messages pfb-check

spoe-message pfb-check
    {$args}
EOF;

	$backend = <<<EOF
backend be_pfb_spoa
    mode tcp
    timeout connect 1s
    timeout server  30s
    server pfb-core {$addr} check
EOF;

	$failClosedLine = ($appsecEnabled && $appsecFailureAction === 'deny')
		? "\nhttp-request deny deny_status 403 if { var(txn.pfb.error) -m found }"
		: '';

	$frontend = <<<EOF
# Attach the SPOE engine in your frontend:
filter spoe engine pfb config /var/etc/haproxy/spoe-pfb.conf

# One exchange answers pfBlockerNG's IP lists and CrowdSec; pfBlockerNG's deny comes first:
http-request set-src req.hdr_ip(CF-Connecting-IP) if from_cloudflare
http-request send-spoe-group pfb pfb-check if !from_trusted_subnets
http-request deny deny_status 403 if { var(txn.pfb.blocked) -m bool }
http-request deny deny_status 403 if { var(txn.pfb.crowdsec.remediation) -m str ban }{$failClosedLine}
EOF;

	return [
		'spoe'             => $spoe,
		'haproxy_backend'  => $backend,
		'haproxy_frontend' => $frontend,
	];
}
