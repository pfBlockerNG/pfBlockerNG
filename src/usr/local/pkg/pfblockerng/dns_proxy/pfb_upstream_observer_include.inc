<?php
/*
 * pfb_upstream_observer_include.inc
 * pfBlockerNG - pfB-DNS: start the DNS proxy whenever pfSense (re)starts Unbound
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2015-2026 Rubicon Communications, LLC (Netgate)
 * Copyright (c) 2015-2024 BBcan177@gmail.com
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

/*
 * pfSense's services_unbound_configure() require_once's /var/unbound/<python_script>_include.inc right after it stopped
 * Unbound and before it starts it again, whenever Unbound has a python script: at boot (rc.bootup, once the interfaces
 * have their addresses) and at every Resolver restart. pfB-DNS keeps Unbound's python_script naming the upstream observer
 * (pfb_upstream_observer) in every mode, for exactly this file.
 *
 * With pfB-DNS on, Unbound has left the client-facing port, so nothing answers on it until the proxy does, and the
 * package's own service start (rc.start_packages) only runs after rc.bootup returns: the firewall's own lookups would
 * fail for the rest of boot. Start Core, which hosts the proxy (issue #4303), here, in the background, and only when it is not already running
 * (a Resolver restart from the GUI must not bounce it) and not stopped on purpose: a gateway stopped because another process holds Unbound's
 * loopback backend port and none could be moved (issue #3848) leaves a marker, and neither this hook nor the rc script it runs serves the
 * proxy onto that process while it stands; the tick or Update that finds the port free clears it. The rc script serves pfB-DNS only with a
 * moved-Resolver snapshot.
 *
 * The rc script serializes its starts (lockf), so this background start and an apply's start cannot both launch Core. This hook never waits for readiness (it must not hold up rc.bootup or a Resolver restart). A second background command confirms
 * the start as an apply does, told the gateway log's size from before the start: a start with problems, or one that does not become ready,
 * gets the pfB-DNS startup notice and the Resolver stays moved (pfb_dns_proxy_confirm_ready()). The ready marker says the front end can answer
 * queries; it is no proof that recursion works, which needs the Unbound this hook runs before.
 *
 * That command is bounded by timeout(1), 360 s: an outer salvage deadline, not a proved bound on normal completion. Its parts are the 60 s
 * readiness budget and the bounded status probes of the startup check. The check starts no daemon, so timeout(1) runs in its default reaper
 * mode: a check that overruns is reaped as a whole tree (docs/misc/external-process-waits.md, "Choosing the mode").
 *
 * Core functions only: on the non-verbose boot path none of pfBlockerNG's own includes are loaded. This file runs inside
 * pfSense's function, so it must leave no variable behind.
 */
$pfb_dns_rc = defined('PFB_DNS_PROXY_RCFILE') ? PFB_DNS_PROXY_RCFILE : '/usr/local/etc/rc.d/pfb_core.sh';
$pfb_dns_blocked = defined('PFB_DNS_PROXY_BACKEND_BLOCKED') ? PFB_DNS_PROXY_BACKEND_BLOCKED : '/var/run/pfb_dns_proxy_backend_blocked';
if (is_executable($pfb_dns_rc) && !file_exists($pfb_dns_blocked) && !isvalidpid('/var/run/pfb_core.pid') && !isvalidpid('/var/run/pfb_core_daemon.pid')) {
	// The gateway log's size from before the start, handed to the check so that it judges only the lines this start writes: taken
	// after the start was backgrounded, it could already include them
	$pfb_dns_since = (int) @filesize(defined('PFB_DNS_PROXY_LOG') ? PFB_DNS_PROXY_LOG : '/var/log/pfblockerng/core.log');
	mwexec_bg($pfb_dns_rc . ' start');
	mwexec_bg('/usr/bin/timeout -s TERM -k 5 360 /usr/local/bin/php -f /usr/local/pkg/pfblockerng/pfblockerng.inc dns_check ' . $pfb_dns_since);
}
unset($pfb_dns_rc, $pfb_dns_since);
