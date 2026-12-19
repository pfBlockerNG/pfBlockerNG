<?php
/*
 * pfb_core_include.inc
 * pfBlockerNG - keep the DNS Resolver off port 53 while pfB-DNS is on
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
 * The Resolver hook (issues #4303, #4672): the package stages this file as /var/unbound/pfb_core_include.inc and names it as the Resolver's
 * python_script (python off). pfSense's services_unbound_configure() require_once's it before it regenerates unbound.conf, from rc.bootup
 * on, so it runs at the first regeneration of each PHP process only; the Outpost has a later one made again (listeners.recheck).
 * It asks the package, in a process of its own and for a bounded time, whether pfB-DNS is on and what it takes over: a fault of
 * pfBlockerNG's must never end rc.bootup (#468). No answer keeps Unbound off port 53 with the Resolver's own interfaces: an unfiltered
 * answer is worse than none. With the package gone, nothing is moved. At boot it then starts Core, once Unbound runs.
 *
 * While the package names a takeover, pfSense generates from the moved Resolver: loopback only, no DoT of its own (pfB-DNS terminates it),
 * and a marked clause after the admin's Custom Options (each of their lines keeps the clause stock pfSense puts it in: its forward-zone
 * block and the domain overrides come before Custom Options) that has Unbound leave the Listen Port to pfB-DNS (`port: P+1`), take
 * pfB-DNS's PROXYv2 stream on loopback port P and include the grants pfSense writes, at this regeneration, for the interfaces pfB-DNS
 * serves (loopback when it names none): unbound_acls_config() under them, in /var/unbound/pfb. The admin's own access-control* rows follow
 * that include again, verbatim and in their order, so they still win as they win over pfSense's own grants unmoved (Unbound applies the
 * last row for a netblock). Repeating them in the clause's `server:` changes nothing a working Resolver relies on: Unbound rejects an
 * access-control* row outside `server:`, so stock pfSense never runs one there; an include: in Custom Options, which could hide rows from
 * this, refuses the move (pfb_dns_proxy_move_refusal()). The automatic EDNS size is pfSense's for those interfaces too, not the loopback
 * MTU's. The `# takeover` line says what the clause was made from (pfb_core_unbound()).
 * The restore, made before anything is changed, sits in a local that ends with services_unbound_configure() (or the exception that
 * leaves it), so a write_config() after it stores the Resolver as config.xml has it.
 */
$pfb_hook_package = '/usr/local/pkg/pfblockerng/pfblockerng.inc';
$pfb_hook_unbound = config_get_path('unbound', []);
$pfb_hook_custom = str_replace("\r\n", "\n", (string) base64_decode((string) ($pfb_hook_unbound['custom_options'] ?? '')));
if (is_file($pfb_hook_package) && !str_contains($pfb_hook_custom, '# pfBlockerNG DNS proxy')) {
	$pfb_hook_answer = json_decode((string) shell_exec("/usr/bin/timeout -s TERM -k 5 30 /usr/local/bin/php -f {$pfb_hook_package} resolver_takeover </dev/null 2>/dev/null"), TRUE);
	if (!is_array($pfb_hook_answer)) {
		$pfb_hook_answer = ['wanted' => TRUE, 'takeover' => ['interfaces' => explode(',', ($pfb_hook_unbound['active_interface'] ?? '') ?: 'all'),
		    'port' => '5353', 'loopback' => '127.0.0.1']];
	}
	$pfb_hook_takeover = $pfb_hook_answer['takeover'] ?? NULL;
	// Not from a regeneration Core's own start or settings job asked for, which is the package's script
	$pfb_hook_start = !empty($pfb_hook_answer['wanted']) && is_platform_booting() && basename($_SERVER['SCRIPT_NAME'] ?? '') !== 'pfblockerng.inc';
	$pfb_hook_restore = new class ($pfb_hook_unbound, $pfb_hook_start) {
		public function __construct(private array $unbound, private bool $start) {}

		public function __destruct() {
			config_set_path('unbound', $this->unbound);
			if ($this->start) {
				mwexec_bg('/usr/local/etc/rc.d/pfb_core.sh start');
			}
		}
	};
	if (is_array($pfb_hook_takeover)) {
		$pfb_hook_port = (int) $pfb_hook_takeover['port'];
		$pfb_hook_moved = $pfb_hook_unbound;
		$pfb_hook_moved['active_interface'] = implode(',', $pfb_hook_takeover['interfaces']) ?: 'lo0';
		config_set_path('unbound', $pfb_hook_moved);
		unbound_acls_config('/pfb');
		if (empty($pfb_hook_unbound['edns_buffer_size']) || $pfb_hook_unbound['edns_buffer_size'] === 'auto') {
			$pfb_hook_moved['edns_buffer_size'] = (string) unbound_auto_ednsbufsize();
		}
		$pfb_hook_root = $GLOBALS['g']['unbound_chroot_path'] ?? '/var/unbound';
		$pfb_hook_rows = preg_grep('/^\s*access-control(-tag|-tag-action|-tag-data|-view)?\s*:/', explode("\n", $pfb_hook_custom));
		$pfb_hook_block = implode("\n", array_merge(['server:', '# pfBlockerNG DNS proxy', '# takeover ' . json_encode($pfb_hook_takeover),
		    'port: ' . ($pfb_hook_port + 1)],
		    $pfb_hook_takeover['loopback'] === '127.0.0.1' ? ["interface: 127.0.0.1@{$pfb_hook_port}"] : [],
		    ["interface: ::1@{$pfb_hook_port}", "proxy-protocol-port: {$pfb_hook_port}", "include: {$pfb_hook_root}/pfb/access_lists.conf"],
		    $pfb_hook_rows, ['# end pfBlockerNG DNS proxy']));
		$pfb_hook_moved['active_interface'] = 'lo0';
		unset($pfb_hook_moved['enablessl']);
		$pfb_hook_moved['custom_options'] = base64_encode(($pfb_hook_custom === '' || str_ends_with($pfb_hook_custom, "\n")) ?
		    $pfb_hook_custom . $pfb_hook_block : "{$pfb_hook_custom}\n{$pfb_hook_block}");
		config_set_path('unbound', $pfb_hook_moved);
	}
	unset($pfb_hook_answer, $pfb_hook_takeover, $pfb_hook_start, $pfb_hook_port, $pfb_hook_moved, $pfb_hook_root, $pfb_hook_rows, $pfb_hook_block);
}
unset($pfb_hook_package, $pfb_hook_unbound, $pfb_hook_custom);
