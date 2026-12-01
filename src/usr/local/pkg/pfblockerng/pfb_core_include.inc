<?php
/*
 * pfb_core_include.inc
 * pfBlockerNG - start Core, which hosts pfB-DNS, whenever pfSense (re)starts Unbound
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
 * pfSense's services_unbound_configure() require_once's /var/unbound/<python_script>_include.inc before it starts Unbound, whether or
 * not Unbound's python is on: at boot (rc.bootup, long before the package stage, rc.start_packages) and at every Resolver restart.
 * While pfB-DNS owns the Resolver the apply names this hook there (python_script pfb_core, python off), as Unbound has left the
 * client-facing port and nothing answers on it until Core's gateway does (#4303). Core's rc script decides what it serves and
 * serializes its starts, so the package stage's start keeps the Core this one started; the boot check beside it confirms the start.
 * A supervised Core (a Resolver restart from the GUI) is left alone. Core functions only: none of pfBlockerNG's includes are loaded, and this file runs inside pfSense's function.
 */
$pfb_core_rc = defined('PFB_DNS_PROXY_RCFILE') ? PFB_DNS_PROXY_RCFILE : '/usr/local/etc/rc.d/pfb_core.sh';
if (is_executable($pfb_core_rc) && !isvalidpid('/var/run/pfb_core_daemon.pid')) {
	// The gateway log's size from before the start, handed to the boot check (`dns_check`) so that it judges only the lines this start
	// writes and files the startup notice for a gateway that never gets ready: taken after the start was backgrounded, it could include them
	clearstatcache();
	$pfb_core_since = (int) @filesize(defined('PFB_DNS_PROXY_LOG') ? PFB_DNS_PROXY_LOG : '/var/log/pfblockerng/core.log');
	mwexec_bg($pfb_core_rc . ' start');
	mwexec_bg('/usr/bin/timeout --foreground -s TERM -k 5 360 /usr/local/bin/php -f /usr/local/pkg/pfblockerng/pfblockerng.inc dns_check ' . $pfb_core_since);
}
unset($pfb_core_rc, $pfb_core_since);
