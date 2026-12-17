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
// Not under /var/etc/haproxy: pfSense's HAProxy package deletes that directory each time it writes its configuration (#4387).
const PFB_SPOA_HAPROXY_SPOE_FILE = '/usr/local/etc/spoe-pfb.conf';
// #4767: the ban and captcha pages the package ships, the largest body HAProxy sends with the request, and Core's limit on a
// captcha provider's answer (go/pfb_core/crowdsec/captcha.go)
const PFB_SPOA_HAPROXY_PAGES = '/usr/local/pkg/pfblockerng/haproxy/';
const PFB_SPOA_HAPROXY_BODY_MAX = 51200;
const PFB_SPOA_CAPTCHA_VERIFY_MS = 3000;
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
 * Core's read-only `spoa` projection (#4454): whether its SPOA listener answers from pfBlockerNG's IP lists, and from which aliases,
 * each name stripped of the whitespace around it. An alias filter the IP page would refuse reads as none, so that config.xml never
 * holds Core's settings hostage.
 * tests/core/fixtures/settings_spoa_parity.json.
 *
 * @return array{enabled: bool, aliases: string}
 */
function pfb_core_spoa_settings(): array {
	$aliases = (string) PfbConfig::read('ip/spoa_aliases');
	return [
		'enabled' => PfbConfig::read('ip/spoa_enable') === PfbToggle::On,
		'aliases' => pfb_spoa_aliases_valid($aliases) && $aliases !== '' ? implode(',', array_map('trim', explode(',', $aliases))) : '',
	];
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
 * The address the Outpost binds Core's one SPOA listener on (#4303): ip/spoa_listen (the default when it is not valid) while
 * ip/spoa_enable is on, else '' for none. CrowdSec answers it too while it is enabled (#4749).
 */
function pfb_spoa_listen_address(): string {
	if (PfbConfig::read('ip/spoa_enable') !== PfbToggle::On) {
		return '';
	}
	$listen = (string) PfbConfig::read('ip/spoa_listen');
	return pfb_spoa_listen_valid($listen) ? $listen : PFB_CORE_SPOA_DEFAULT_LISTEN;
}

/**
 * Build copyable HAProxy configuration snippets for Core's one SPOA listener (#4303): one agent (var-prefix pfb) answers pfBlockerNG's
 * IP lists and CrowdSec with one remediation, txn.pfb.remediation (#4767), which the frontend serves as CrowdSec's own HAProxy bouncer
 * does: the ban page, the captcha page with its cookie and redirect, or a plain answer to a client that does not ask for HTML. AppSec
 * and the captcha need the request: its method, URL, version, headers and TLS flag, and its body up to PFB_SPOA_HAPROXY_BODY_MAX.
 *
 * @return array{spoe: string, haproxy_backend: string, haproxy_frontend: string}
 */
function pfb_spoa_haproxy_snippets(
	string $listen = PFB_CORE_SPOA_DEFAULT_LISTEN,
	bool $appsecEnabled = FALSE,
	string $appsecTimeout = PFB_CROWDSEC_APPSEC_DEFAULT_TIMEOUT,
	string $appsecFailureAction = 'passthrough',
	bool $captchaEnabled = FALSE
): array {
	$addr = pfb_spoa_haproxy_server_addr($listen);
	$request = $appsecEnabled || $captchaEnabled;
	$processingMs = 100;
	if ($appsecEnabled) {
		$processingMs = max(500, pfb_spoa_timeout_ms($appsecTimeout) + 250);
	}
	if ($captchaEnabled) {
		$processingMs = max($processingMs, 250) + PFB_SPOA_CAPTCHA_VERIFY_MS;	// after AppSec's answer, Core waits up to 3 s for the provider's
	}
	$args = 'args src-ip=src' . ($request ? ' method=method url=url version=req.ver headers=req.hdrs ssl=ssl_fc' : '');
	$groups = $request ? 'pfb-check pfb-check-body' : 'pfb-check';
	$bodyMessage = $request ? "\nspoe-group pfb-check-body\n    messages pfb-check-body\n\nspoe-message pfb-check-body\n    {$args} body=req.body\n" : '';

	$spoe = <<<EOF
[pfb]
spoe-agent pfb-agent
    groups {$groups}
    option var-prefix pfb
    option set-on-error error
    timeout hello      100ms
    timeout idle       30s
    timeout processing {$processingMs}ms
    use-backend be_pfb_spoa
    log global
    option dontlog-normal

spoe-group pfb-check
    messages pfb-check

spoe-message pfb-check
    {$args}
{$bodyMessage}
EOF;	// the empty line ends the text with a newline: HAProxy refuses an SPOE file without one

	// An SPOE frame carries the headers and the body: HAProxy's default buffer is too small for them
	$backend = ($request ? "tune.bufsize 65536\n\n" : '') . <<<EOF
backend be_pfb_spoa
    mode tcp
    option spop-check
    timeout connect 1s
    timeout server  35s
    server pfb-core {$addr} check
EOF;

	// pfSense's HAProxy package writes the GUI's ACLs after "Advanced pass thru": this text may name only ACLs it declares
	$spoeFile = PFB_SPOA_HAPROXY_SPOE_FILE;
	$pages = PFB_SPOA_HAPROXY_PAGES;
	$bodyMax = PFB_SPOA_HAPROXY_BODY_MAX;
	$html = '{ req.hdr(Accept) -m sub text/html }';
	$noCache = 'hdr Cache-Control "no-cache, no-store"';
	$lines = [
		'# Behind Cloudflare, check the client and not the proxy: put Cloudflare\'s ranges in the acl and uncomment both lines.',
		'# Every later rule of this frontend then sees the client as the source too.',
		'#acl pfb_cloudflare src 192.0.2.0/24 2001:db8::/32',
		'#http-request set-src req.hdr_ip(CF-Connecting-IP) if pfb_cloudflare',
		'',
		'# One exchange answers pfBlockerNG\'s IP lists and CrowdSec; txn.pfb.remediation is ' . ($captchaEnabled ? 'ban, captcha or allow:' : 'ban or allow:'),
		"filter spoe engine pfb config {$spoeFile}",
	];
	if ($request) {
		$lines[] = 'option http-buffer-request';
		$lines[] = "http-request send-spoe-group pfb pfb-check-body if { req.body_size -m int le {$bodyMax} } || !{ req.body_size -m found }";
		$lines[] = "http-request send-spoe-group pfb pfb-check if { req.body_size -m int gt {$bodyMax} }";
	} else {
		$lines[] = 'http-request send-spoe-group pfb pfb-check';
	}
	if ($appsecEnabled && $appsecFailureAction === 'deny') {
		$lines[] = 'http-request deny deny_status 403 if { var(txn.pfb.error) -m found }';
	}
	if ($captchaEnabled) {
		$lines[] = 'http-request redirect code 302 location %[var(txn.pfb.redirect)] if { var(txn.pfb.redirect) -m found }';
	}
	$lines[] = "http-request return status 403 content-type \"text/html; charset=utf-8\" {$noCache} lf-file {$pages}ban.html if { var(txn.pfb.remediation) -m str ban } {$html}";
	$lines[] = "http-request return status 403 content-type text/plain {$noCache} string \"Forbidden\\n\" if { var(txn.pfb.remediation) -m str ban }";
	if ($captchaEnabled) {
		$lines[] = "http-request return status 200 content-type \"text/html; charset=utf-8\" {$noCache} lf-file {$pages}captcha.html if { var(txn.pfb.remediation) -m str captcha } {$html}";
		$lines[] = "http-request return status 200 content-type text/plain {$noCache} string \"Captcha required\\n\" if { var(txn.pfb.remediation) -m str captcha }";
		$lines[] = 'http-after-response add-header Set-Cookie %[var(txn.pfb.captcha_cookie)] if { var(txn.pfb.captcha_cookie) -m found }';
	}
	// A frontend copied before the captcha provider was set has no captcha lines while Core answers captcha and redirect: refuse them
	$lines[] = 'http-request deny deny_status 403 if { var(txn.pfb.remediation) -m found } !{ var(txn.pfb.remediation) -m str allow } '
	    . '|| { var(txn.pfb.redirect) -m found }';

	return [
		'spoe'             => $spoe,
		'haproxy_backend'  => $backend,
		'haproxy_frontend' => implode("\n", $lines),
	];
}

/**
 * The snippets as read-only fields, one per place its text goes: Ctrl+A in one selects its text alone. The textareas have no name,
 * so Save does not submit them.
 *
 * @param array{spoe: string, haproxy_backend: string, haproxy_frontend: string} $snippets
 * @return array<string, string> field title => HTML
 */
function pfb_spoa_haproxy_snippet_fields(array $snippets): array {
	$fields = [];
	foreach ([
		'spoe'             => [gettext('HAProxy SPOE file'), sprintf(gettext('Do this first: save as %s with <strong>Diagnostics &gt; Edit File</strong>, '
		    . 'on each firewall of an HA pair, and again after restoring a configuration backup. Select the text with Ctrl+A (Command+A on macOS) in the field: '
		    . 'it keeps the empty last line, which HAProxy needs.'),
		    '<code>' . PFB_SPOA_HAPROXY_SPOE_FILE . '</code>')],
		'haproxy_backend'  => [gettext('HAProxy backend'), gettext('Add at the end of <strong>Services &gt; HAProxy &gt; Settings &gt; '
		    . 'Global Advanced pass thru &gt; Custom options</strong>, in place of any earlier be_pfb_spoa backend and its tune.bufsize line.')],
		'haproxy_frontend' => [gettext('HAProxy frontend'), gettext('Add to <strong>Services &gt; HAProxy &gt; Frontend &gt; Edit &gt; '
		    . 'Advanced pass thru</strong> of each HTTP frontend to protect. For a shared frontend, add it to the primary frontend.')],
	] as $key => [$title, $where]) {
		$fields[$title] = '<p>' . $where . '</p>'
		    . '<textarea class="form-control pfb-spoa-snippet" style="font-family:monospace;" wrap="off" readonly rows="'
		    . (substr_count($snippets[$key], "\n") + 2) . '" aria-label="' . htmlspecialchars($title, ENT_QUOTES, 'UTF-8') . '">'
		    . htmlspecialchars($snippets[$key], ENT_QUOTES, 'UTF-8') . '</textarea>';
	}
	return $fields;
}
