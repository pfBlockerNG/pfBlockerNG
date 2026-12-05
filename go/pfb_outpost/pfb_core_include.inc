<?php
/*
 * pfb_core_include.inc
 * pfBlockerNG Outpost - keep the DNS Resolver moved aside while pfB-DNS holds its port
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
 * The Outpost's Resolver hook (issue #4303): it stages this file as /var/unbound/pfb_core_include.inc, naming its takeover record where
 * '@TAKEN@' stands, and the apply names it as the Resolver's python_script (python off). pfSense's services_unbound_configure()
 * require_once's it before every regeneration of unbound.conf. While the Outpost holds the record's lock file locked (the kernel drops
 * the lock when the Outpost exits or the box reboots) and the record holds the clause it moved Unbound with (the Outpost replaces the
 * record whole, by rename), pfSense generates from the moved Resolver, as
 * pfb_dns_proxy_moved_resolver() moves it: loopback only, no DoT of its own, the clause last. The local the move's restore sits in
 * ends with services_unbound_configure(), so a write_config() after it stores the Resolver as config.xml has it.
 */
$pfb_outpost_lock = @fopen('@TAKEN@' . '.lock', 'r');
if ($pfb_outpost_lock !== FALSE) {
	$pfb_outpost_live = !flock($pfb_outpost_lock, LOCK_SH | LOCK_NB);
	fclose($pfb_outpost_lock);
	$pfb_outpost_block = $pfb_outpost_live ? ((json_decode((string) @file_get_contents('@TAKEN@'), TRUE) ?: [])['block'] ?? '') : '';
	$pfb_outpost_unbound = config_get_path('unbound', []);
	$pfb_outpost_custom = str_replace("\r\n", "\n", (string) base64_decode((string) ($pfb_outpost_unbound['custom_options'] ?? '')));
	if (is_string($pfb_outpost_block) && $pfb_outpost_block !== '' && !str_contains($pfb_outpost_custom, '# pfBlockerNG DNS proxy')) {
		$pfb_outpost_moved = $pfb_outpost_unbound;
		$pfb_outpost_moved['active_interface'] = 'lo0';
		unset($pfb_outpost_moved['enablessl']);
		$pfb_outpost_moved['custom_options'] = base64_encode(($pfb_outpost_custom === '' || str_ends_with($pfb_outpost_custom, "\n")) ?
		    $pfb_outpost_custom . $pfb_outpost_block : "{$pfb_outpost_custom}\n{$pfb_outpost_block}");
		config_set_path('unbound', $pfb_outpost_moved);
		$pfb_outpost_restore = new class ($pfb_outpost_unbound) {
			public function __construct(private array $unbound) {}

			public function __destruct() {
				config_set_path('unbound', $this->unbound);
			}
		};
	}
	unset($pfb_outpost_live, $pfb_outpost_block, $pfb_outpost_unbound, $pfb_outpost_custom, $pfb_outpost_moved);
}
unset($pfb_outpost_lock);
