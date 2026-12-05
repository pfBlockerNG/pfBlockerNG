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
 * require_once's it before it regenerates unbound.conf, so it runs at the first regeneration of each PHP process only; the Outpost moves
 * a later one again (listeners.recheck). While the Outpost holds the record's lock file locked (the kernel drops the lock when the
 * Outpost exits or the box reboots) and the record names Unbound's backend port, pfSense generates from the moved Resolver: loopback
 * only, no DoT of its own (pfB-DNS terminates it), and a marked clause after the admin's Custom Options (each of their lines keeps the
 * clause stock pfSense puts it in: its forward-zone block and the domain overrides come before Custom Options) that has Unbound leave
 * the Listen Port to pfB-DNS (`port: P+1`), take pfB-DNS's PROXYv2 stream on loopback port P and include the grants pfSense writes, at
 * this regeneration, for the interfaces pfB-DNS serves (the record's; loopback when it names none): unbound_acls_config() under them, in
 * /var/unbound/pfb. The admin's own access-control* rows follow that include again, verbatim and in their order, so they still win as
 * they win over pfSense's own grants unmoved (Unbound applies the last row for a netblock). Repeating them in the clause's `server:`
 * changes nothing a working Resolver relies on: Unbound rejects an access-control* row outside `server:`, so stock pfSense never runs
 * one there; an include: in Custom Options, which could hide rows from this, refuses the move (pfb_dns_proxy_move_refusal()). The
 * automatic EDNS size is pfSense's for those interfaces too, not the loopback MTU's.
 * The restore, made before anything is changed, sits in a local that ends with services_unbound_configure() (or the exception that
 * leaves it), so a write_config() after it stores the Resolver as config.xml has it.
 */
$pfb_outpost_lock = @fopen('@TAKEN@' . '.lock', 'r');
if ($pfb_outpost_lock !== FALSE) {
	$pfb_outpost_live = !flock($pfb_outpost_lock, LOCK_SH | LOCK_NB);
	fclose($pfb_outpost_lock);
	$pfb_outpost_record = $pfb_outpost_live ? json_decode((string) @file_get_contents('@TAKEN@'), TRUE) : NULL;
	$pfb_outpost_unbound = config_get_path('unbound', []);
	$pfb_outpost_custom = str_replace("\r\n", "\n", (string) base64_decode((string) ($pfb_outpost_unbound['custom_options'] ?? '')));
	$pfb_outpost_port = (int) ($pfb_outpost_record['port'] ?? 0);
	if ($pfb_outpost_port > 0 && !str_contains($pfb_outpost_custom, '# pfBlockerNG DNS proxy')) {
		$pfb_outpost_restore = new class ($pfb_outpost_unbound) {
			public function __construct(private array $unbound) {}

			public function __destruct() {
				config_set_path('unbound', $this->unbound);
			}
		};
		$pfb_outpost_moved = $pfb_outpost_unbound;
		$pfb_outpost_moved['active_interface'] = implode(',', (array) ($pfb_outpost_record['interfaces'] ?? [])) ?: 'lo0';
		config_set_path('unbound', $pfb_outpost_moved);
		unbound_acls_config('/pfb');
		if (empty($pfb_outpost_unbound['edns_buffer_size']) || $pfb_outpost_unbound['edns_buffer_size'] === 'auto') {
			$pfb_outpost_moved['edns_buffer_size'] = (string) unbound_auto_ednsbufsize();
		}
		$pfb_outpost_root = $GLOBALS['g']['unbound_chroot_path'] ?? '/var/unbound';
		$pfb_outpost_rows = preg_grep('/^\s*access-control(-tag|-tag-action|-tag-data|-view)?\s*:/', explode("\n", $pfb_outpost_custom));
		$pfb_outpost_block = implode("\n", array_merge(['server:', '# pfBlockerNG DNS proxy', 'port: ' . ($pfb_outpost_port + 1)],
		    ($pfb_outpost_record['loopback'] ?? '') === '127.0.0.1' ? ["interface: 127.0.0.1@{$pfb_outpost_port}"] : [],
		    ["interface: ::1@{$pfb_outpost_port}", "proxy-protocol-port: {$pfb_outpost_port}", "include: {$pfb_outpost_root}/pfb/access_lists.conf"],
		    $pfb_outpost_rows, ['# end pfBlockerNG DNS proxy']));
		$pfb_outpost_moved['active_interface'] = 'lo0';
		unset($pfb_outpost_moved['enablessl']);
		$pfb_outpost_moved['custom_options'] = base64_encode(($pfb_outpost_custom === '' || str_ends_with($pfb_outpost_custom, "\n")) ?
		    $pfb_outpost_custom . $pfb_outpost_block : "{$pfb_outpost_custom}\n{$pfb_outpost_block}");
		config_set_path('unbound', $pfb_outpost_moved);
	}
	unset($pfb_outpost_live, $pfb_outpost_record, $pfb_outpost_unbound, $pfb_outpost_custom, $pfb_outpost_port, $pfb_outpost_moved, $pfb_outpost_root,
	    $pfb_outpost_rows, $pfb_outpost_block);
}
unset($pfb_outpost_lock);
