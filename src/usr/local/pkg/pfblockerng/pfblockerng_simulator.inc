<?php
/*
 * pfblockerng_simulator.inc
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
// The traffic simulator of the Diagnostics page (issue #4301): why a client does or does not reach a target. Core answers for DNS and the
// IP lists (SimulateTraffic), the Outpost for pf's rules (SimulateFirewall; docs/misc/core-api-protocol.md). Nothing is decided here: the
// codes become words, once, for both the page and the report.

/** At most this many addresses of a name are put to the firewall. */
const PFB_SIMULATOR_ADDRESSES = 8;

/** The statuses of a step, in words, with the label class each is shown in. */
const PFB_SIMULATOR_STATUS = ['pass' => ['Passed', 'success'], 'alert' => ['Attention', 'warning'], 'blocked' => ['Blocked', 'danger'],
	'skipped' => ['Skipped', 'default'], 'unknown' => ['Not known', 'warning'], 'error' => ['Failed', 'danger']];

const PFB_SIMULATOR_QTYPES = ['A', 'AAAA'];
const PFB_SIMULATOR_PROTOCOLS = ['tcp' => 'TCP', 'udp' => 'UDP', 'icmp' => 'ICMP (ping)'];
const PFB_SIMULATOR_DIRECTIONS = ['out' => 'Outgoing', 'in' => 'Incoming'];

/** The query types that a client asks to connect to the name; '' is that of an old row. */
const PFB_SIMULATOR_CONNECTS = ['', 'A', 'AAAA', 'ANY', 'CNAME', 'HTTPS', 'SVCB'];

/** The fields that a link of Reports fills in; pfb_simulator_prefill() takes no other. */
const PFB_SIMULATOR_LINKED = ['target', 'client', 'direction', 'qtype', 'proto', 'port', 'interface'];

/**
 * The icon of a row of Reports that opens the simulator with the row's values, or '' for traffic that it does not simulate: what opens no
 * connection, a packet whose port is not known, or a name that the form would read as another target.
 *
 * @param array{qtype?: string, direction?: string, proto?: string, port?: string, interface?: string, detail?: string} $row as logged: the query
 *   type, or the direction, the protocol, the target's port and the device of a connection, and what the firewall says of an ICMP message
 */
function pfb_simulator_link(string $target, string $client, array $row = []): string {
	$fields = ['target' => $target, 'client' => $client];
	if (!in_array($row['qtype'] ?? '', PFB_SIMULATOR_CONNECTS, TRUE)) {
		return '';
	}
	if (in_array($row['qtype'] ?? '', PFB_SIMULATOR_QTYPES, TRUE)) {
		$fields['qtype'] = $row['qtype'];
	}
	// A client can ask for any bytes as a name, also `allowed.example/x.blocked.example`, and the form takes a URL
	if (!isset($row['proto']) && (preg_match('/^[a-z0-9_.-]+$/iD', $target) !== 1 || filter_var($target, FILTER_VALIDATE_IP) !== FALSE)) {
		return '';
	}
	if (isset($row['proto'])) {
		// Only a SYN opens a connection. The rows of IPv6 have no flags, and so all get the icon.
		if (preg_match('/^(TCP(?=-(?:S[^AR]*)?$)|UDP|ICMP)(?:-.*|V6)?$/D', $row['proto'], $proto) !== 1
		    || ($proto[1] === 'ICMP' ? !in_array($row['detail'] ?? '', ['', 'request'], TRUE) : preg_match('/^[1-9][0-9]*$/D', $row['port']) !== 1)) {
			return '';
		}
		$fields += ['direction' => $row['direction'], 'proto' => strtolower($proto[1])];
		if ($proto[1] !== 'ICMP') {
			$fields['port'] = $row['port'];
		}
		$fields['interface'] = $row['interface'] ?? '';
	}
	$query = http_build_query(array_combine(array_map(static fn (string $name): string => "sim_{$name}", array_keys($fields)), $fields));
	return '<a class="fa-solid fa-route icon-pointer" title="' . gettext('Click to simulate this traffic as it would go now.') . '" target="_blank" rel="noopener noreferrer"'
	    . ' href="/pfblockerng/pfblockerng_diagnostics.php?' . htmlspecialchars($query, ENT_QUOTES) . '"></a>';
}

/**
 * The form's fields as a link of Reports fills them in. The form is only shown: nothing is asked before the administrator sends it.
 *
 * @param array<string, mixed> $query the page's query
 * @param callable(string): (string|false) $behind the device that an address is behind
 * @param array<string, string> $interfaces those the form offers, by pfSense's key
 * @return array<string, string>
 */
function pfb_simulator_prefill(array $query, callable $behind, array $interfaces): array {
	$fields = [];
	foreach (PFB_SIMULATOR_LINKED as $name) {
		if (is_string($query["sim_{$name}"] ?? NULL)) {
			$fields["sim_{$name}"] = $query["sim_{$name}"];
		}
	}
	$device = $fields['sim_interface'] ?? '';
	unset($fields['sim_interface']); // Automatic, unless the row's device is the way in: a rule can also be where the connection leaves
	$target = $fields['sim_target'] ?? '';
	if ($device === '' || filter_var($target, FILTER_VALIDATE_IP) === FALSE || $behind($target) === $device) {
		return $fields;
	}
	foreach (array_keys($interfaces) as $key) {
		if ((string) get_real_interface($key, is_ipaddrv6($target) ? 'inet6' : 'all') === $device) {
			$fields['sim_interface'] = $key;
		}
	}
	return $fields;
}

/**
 * What the form asks for: SimulateTraffic's parameters, what the firewall needs besides, and what is wrong with the values.
 *
 * @param array<string, mixed> $form the posted fields
 * @param callable(string): (string|false) $behind the interface that a client's address is behind, 'self' for the firewall's own
 * @param array<string, string> $interfaces those the form offers, by pfSense's key
 * @return array{array<string, string|int>, array{proto: string, port: int, interface: string, from: string}, list<string>} the interface is the
 *   system's name, 'self' for the firewall itself, or '' when it is not known
 */
function pfb_simulator_input(array $form, callable $behind, array $interfaces): array {
	$field = static fn (string $name, string $default = ''): string => is_string($form["sim_{$name}"] ?? NULL)
	    ? (string) pfb_sanitize_text($form["sim_{$name}"]) : $default;
	$errors = [];
	$params = ['target' => $field('target'), 'qtype' => $field('qtype', 'A')];
	if ($params['target'] === '') {
		$errors[] = gettext('Target: enter a URL, a domain or an IP address.');
	}
	if (!in_array($params['qtype'], PFB_SIMULATOR_QTYPES, TRUE)) {
		$errors[] = gettext('Query Type: choose one of the list.');
	}
	$client = $field('client');
	// Not is_ipaddr(): it takes any text after the `%` of a link-local address, and pfSense's route_get() puts that into a shell command
	if ($client !== '' && filter_var($client, FILTER_VALIDATE_IP) === FALSE) {
		$errors[] = gettext('Client: enter an IPv4 or IPv6 address.');
	} elseif ($client !== '') {
		$params['client'] = $client = pfb_ipv4_from_mapped($client) ?? (string) inet_ntop((string) inet_pton($client));
	}
	$direction = $field('direction', 'out');
	if (!isset(PFB_SIMULATOR_DIRECTIONS[$direction])) {
		$errors[] = gettext('Direction: choose one of the list.');
	} elseif ($direction === 'in') {
		$params['direction'] = 'ingress';
	}
	$device = static fn (string $if): string => (string) get_real_interface($if, is_ipaddrv6($client) ? 'inet6' : 'all'); // 6rd has another for IPv6
	if (($time = $field('time')) !== '') {
		$at = DateTimeImmutable::createFromFormat('!Y-m-d\TH:i', $time);
		if ($at === FALSE || $at->format('Y-m-d\TH:i') !== $time) {
			$errors[] = gettext('Time: enter a date and a time.');
		} else {
			$params['time'] = $at->getTimestamp();
		}
	}
	$proto = $field('proto', 'tcp');
	if (!isset(PFB_SIMULATOR_PROTOCOLS[$proto])) {
		$errors[] = gettext('Protocol: choose one of the list.');
	}
	if (($port = $field('port')) === '') {
		// Core takes the host of a URL alone. A bare IPv6 address has more than one colon, and no port.
		preg_match('~^(?:([a-z][a-z0-9+.-]*)://)?(?:[^/?#\\\\]*@)?(?:\[[^\]]*\]|[^/?#\\\\:]*)(?::([0-9]+))?(?:[/?#\\\\]|$)~i', $params['target'], $url);
		$port = ($url[2] ?? '') !== '' ? $url[2] : (strtolower($url[1] ?? '') === 'http' ? '80' : '443');
	}
	if ($proto !== 'icmp' && !(ctype_digit($port) && is_port($port))) { // is_port() takes the name of a service too
		$errors[] = gettext('Port: enter a number from 1 to 65535.');
	}
	$interface = $field('interface');
	if ($interface === '') {
		$interface = isset($params['client']) ? (string) $behind($client) : '';
		if ($interface === 'lo0') { // the firewall's loopback, or a blackhole route
			$interface = preg_match('/^(127[.]|::1$)/', $client) === 1 ? 'self' : '';
		}
	} elseif (isset($interfaces[$interface])) {
		$interface = $device($interface);
	} else {
		$errors[] = gettext('Interface: choose one of the list.');
	}
	$from = match ($interface) {
		'' => '',
		'self' => gettext('from this firewall'),
		default => sprintf(gettext('in on %s'), $interfaces[array_search($interface, array_map($device, array_combine(array_keys($interfaces), array_keys($interfaces))), TRUE)] ?? $interface),
	};
	return [$params, ['proto' => $proto, 'port' => (int) $port, 'interface' => $interface, 'from' => $from], $errors];
}

/** The device that a client's connections come in on, 'self' for an address of the firewall, or '' when it is not known. */
function pfb_simulator_behind(string $client): string {
	if (where_is_ipaddr_configured($client)) {
		return 'self';
	}
	$device = (string) guess_interface_from_ip($client);
	if (where_is_ipaddr_configured($client, '', FALSE, TRUE)) {
		return $device; // on a network of the firewall
	}
	// An IPsec policy is no route, so the route is the default one or a workaround. A policy for every address, as a routed tunnel has, says nothing of this client.
	foreach (ipsec_dump_spd() as $policy) {
		$from = $policy['srcid'] . (str_contains($policy['srcid'], '/') ? '' : (is_ipaddrv6($policy['srcid']) ? '/128' : '/32'));
		if (($policy['dir'] ?? '') === 'in' && !str_ends_with($from, '/0') && ip_in_subnet($client, $from)) {
			return 'enc0';
		}
	}
	return $device;
}

/**
 * The simulation, in words: its steps, what it comes to, and what to change; or only why there is none.
 *
 * @param array<string, string|int> $params SimulateTraffic's
 * @param array{proto: string, port: int, interface: string, from: string} $traffic
 * @param callable(string, array, ?string, int): array{status: int, body: ?array, error: ?string} $call pfb_core_call()
 * @param callable(): array<int|string, string> $rules the descriptions of pf's rules, by number (pfb_simulator_rules())
 * @return array{error: string}|array{input: list<string>, status: string, verdict: string, findings: list<string>,
 *   steps: list<array{title: string, status: string, text: string, details: list<string>}>,
 *   solutions: list<array{text: string, url: string, page: string, guardrails: list<string>}>}
 */
function pfb_simulate(array $params, array $traffic, callable $call, callable $rules): array {
	$reply = $call('SimulateTraffic', $params, NULL, 30);
	if (($failure = pfb_update_core_failure($reply)) !== NULL) {
		$wrong = $reply['body']['error']['fieldErrors'][0] ?? [];
		$name = ['target' => gettext('Target'), 'client' => gettext('Client')][$wrong['field'] ?? ''] ?? '';
		return ['error' => $name === '' ? $failure : "{$name} {$wrong['message']}."];
	}
	$answer = $reply['body'];
	$steps = [];
	$lists = ['code' => 'not_resolved'];
	foreach ($answer['segments'] as $segment) {
		if ($segment['id'] === 'firewall') {
			continue; // Core's place for the steps below
		}
		if ($segment['id'] === 'ip_lists') {
			$lists = $segment;
		}
		$steps[] = pfb_simulator_step($segment);
	}
	$incoming = ($params['direction'] ?? '') === 'ingress';
	if ($incoming) { // the lists looked at the client
		$lists['details'] = [['address' => $answer['input']['target']]];
	}
	$firewall = pfb_simulator_firewall($lists, $params['client'] ?? '', $traffic, $call, $rules);
	[$status, $verdict] = pfb_simulator_verdict($answer['diagnosis'], array_column($firewall, 'status'), $params['qtype'],
	    (array_column($answer['segments'], 'details', 'id')['answer']['rcode'] ?? '') !== 'NXDOMAIN');

	$findings = array_map('pfb_simulator_finding', $answer['diagnosis']);
	if ($unstopped = $status === 'pass' && array_intersect(array_column($answer['diagnosis'], 'code'), ['blocked', 'some_blocked']) !== []) {
		$findings[] = gettext('No firewall rule stops this connection because of a list.');
	}

	$input = $answer['input'];
	$asked = [gettext('Target') . ": {$input['target']}",
		gettext('Client') . ': ' . ($input['client'] ?? gettext('none, so the DNS answer is that of Baseline alone')),
		...($incoming ? [gettext('Direction') . ': ' . PFB_SIMULATOR_DIRECTIONS['in']] : []),
		gettext('Time') . ': ' . date('Y-m-d H:i T', $input['time']),
		gettext('Query Type') . ": {$input['qtype']}",
		gettext('Connection') . ': ' . PFB_SIMULATOR_PROTOCOLS[$traffic['proto']] . ($traffic['proto'] === 'icmp' ? '' : " {$traffic['port']}")
		    . ($traffic['from'] === '' ? '' : ", {$traffic['from']}")];
	return ['input' => $asked, 'status' => $status, 'verdict' => $verdict, 'findings' => $findings,
		'steps' => [...$steps, ...$firewall], 'solutions' => $unstopped ? [] : array_map('pfb_simulator_solution', $answer['solutions'])];
}

/** What a policy is called: its name, Baseline, or its ID when it is gone. */
function pfb_simulator_policy(string $id): string {
	return in_array($id, ['', 'group-policy.dnsbl.baseline'], TRUE) ? gettext('Baseline') : pfb_policy_names()[$id] ?? $id;
}

/** $texts[$code] with its `{name}`s from $params, and `{policy}` as the policy is called. A code that is not there is shown itself. */
function pfb_simulator_text(array $texts, string $code, array $params = []): string {
	$params += ['policy' => '', 'rule' => '', 'name' => '', 'rcode' => '', 'because' => ''];
	$params['policy'] = pfb_simulator_policy($params['policy']);
	$params['because'] = implode(', ', array_map('pfb_simulator_title', explode(',', $params['because'])));
	return pfb_text_fill($texts[$code] ?? sprintf(gettext('An answer that this page does not know (%s).'), $code), $params);
}

/** What the page calls a step. */
function pfb_simulator_title(string $id): string {
	return ['access' => gettext('Resolver Access Lists'), 'own_answer' => gettext('Own answers of pfB-DNS'), 'clients' => gettext('Client'),
		'layers' => gettext('DNSBL and Group Policies'), 'resolution' => gettext('Name resolution'), 'cname' => gettext('CNAME targets'),
		'answer' => gettext('DNS answer'), 'ip_lists' => gettext('IP lists')][$id] ?? $id;
}

/** One of Core's segments as a step of the page. */
function pfb_simulator_step(array $segment): array {
	$verdicts = [
		'no_match'         => gettext('No list has something to say of the name.'),
		'listed'           => gettext('A list of {policy} has the name ({rule}), but something allows it.'),
		'idn_alert'        => gettext('The name looks like another one. This only raises an alert.'),
		'block'            => gettext('{policy} blocks the name: {rule}'),
		'noaaaa'           => gettext('No AAAA of {policy} hides the IPv6 addresses.'),
		'permit'           => gettext('{policy} permits the name: {rule}'),
		'safesearch'       => gettext('SafeSearch of {policy} redirects the name.'),
		'bypass'           => gettext('Bypass All of {policy}: no list applies.'),
		'bypassed'         => gettext('The client is bypassed: no list applies.'),
		'blocking_off'     => gettext('Blocking is switched off now.'),
		'dnsbl_off'        => gettext('DNSBL is off.'),
		'no_snapshot'      => gettext('The DNSBL has no lists yet, or they could not be read.'),
		'control_command'  => gettext('The name is a DNSBL Control command, which is not run here.'),
	];
	$texts = [
		'access' => [
			'allowed'     => gettext('The client may ask pfB-DNS.'),
			'denied'      => gettext('The Resolver\'s access lists deny the client: it gets no reply.'),
			'refused'     => gettext('The Resolver\'s access lists refuse the client.'),
			'no_client'   => gettext('No client was given, so the access lists were not asked.'),
			'not_serving' => gettext('pfB-DNS does not serve now, so nothing is known of the DNS answer.'),
		],
		'own_answer' => [
			'none'            => gettext('pfB-DNS has no answer of its own.'),
			'answered'        => gettext('pfB-DNS answers this itself, from the firewall\'s own names.'),
			'listener_needed' => gettext('The answer depends on the address that the client asks.'),
		],
		'clients' => [
			'policies'     => gettext('These policies apply to the client.'),
			'bypassed'     => $verdicts['bypassed'],
			'blocking_off' => $verdicts['blocking_off'],
			'no_client'    => gettext('No client was given, so Baseline alone applies.'),
			'dnsbl_off'    => $verdicts['dnsbl_off'],
			'mac_unknown'  => gettext('A User has a MAC address and that of this client is not known, so the client may be that User.'),
			'no_snapshot'  => $verdicts['no_snapshot'],
		],
		'layers' => $verdicts,
		'resolution' => [
			'answered'    => gettext('The name was resolved.'),
			'not_needed'  => gettext('The name need not be resolved.'),
			'resolve_off' => gettext('The name was not resolved.'),
			'no_answer'   => gettext('No server answered.'),
			'timeout'     => gettext('The servers took too long.'),
			'rcode'       => gettext('The servers answered with the error {rcode}.'),
		],
		'cname' => array_replace($verdicts, [
			'not_resolved'   => gettext('The name was not resolved, so its CNAME targets are not known.'),
			'no_cname'       => gettext('The name has no CNAME target.'),
			'decided_before' => gettext('An earlier step decided.'),
			'validation_off' => gettext('CNAME Validation is off.'),
			'not_judged'     => gettext('pfB-DNS judges no CNAME target of this answer.'),
			'loop'           => gettext('The CNAME targets go in a circle.'),
			'too_long'       => gettext('The name has too many CNAME targets to follow.'),
		]),
		'answer' => [
			'answered'   => gettext('The client gets the answer.'),
			'nodata'     => gettext('The name has no address of this type.'),
			'nxdomain'   => gettext('The name does not exist.'),
			'redirected' => gettext('The client is redirected.'),
			'blocked'    => gettext('The client does not get the addresses.'),
			'refused'    => gettext('The client is refused.'),
			'no_reply'   => gettext('The client gets no reply.'),
			'rcode'      => gettext('The client gets the error {rcode}.'),
			'unknown'    => gettext('The answer is not known, because of: {because}'),
		],
		'ip_lists' => [
			'blocked'          => gettext('A list that pfBlockerNG blocks holds the address.'),
			'some_blocked'     => gettext('A list that pfBlockerNG blocks holds some of the addresses.'),
			'firewall_decides' => gettext('Lists hold the address, and the order of the firewall rules decides.'),
			'unknown'          => gettext('Whether a list holds the address is not known.'),
			'listed'           => gettext('Lists have the address, but none blocks this connection.'),
			'no_match'         => gettext('No list holds the address.'),
			'no_address'       => gettext('There is no address to look for.'),
			'not_resolved'     => gettext('The addresses are not known.'),
		],
	];
	$details = $segment['details'] ?? [];
	$params = ($segment['params'] ?? []) + ['rcode' => is_string($details['rcode'] ?? NULL) ? $details['rcode'] : ''];
	return ['title' => pfb_simulator_title($segment['id']), 'status' => $segment['status'],
		'text' => pfb_simulator_text($texts[$segment['id']] ?? [], $segment['code'], $params),
		'details' => match ($segment['id']) {
			'clients' => pfb_simulator_client($details),
			'layers', 'cname' => array_map('pfb_simulator_layer', $details),
			'resolution' => pfb_simulator_resolution($details),
			'answer' => array_map(static fn (array $r): string => "{$r['name']} {$r['type']} " . ($r['data'] ?? ''), $details['records'] ?? []),
			'ip_lists' => array_merge(...array_map('pfb_simulator_address', $details)),
			default => [],
		}];
}

/** Who the client is, the policies that apply, in order, and why the others do not. @return list<string> */
function pfb_simulator_client(array $client): array {
	$why = ['disabled' => gettext('it is off'), 'missing' => gettext('something it refers to is missing'), 'not-in-group' => gettext('the client is in none of its groups'),
		'outside-schedule' => gettext('outside its Schedule')];
	$lines = [];
	if (($client['user'] ?? '') !== '') {
		$lines[] = gettext('User') . ": {$client['user']}";
	}
	if (!empty($client['groups'])) {
		$groups = array_column(pfb_core_policy_clients_settings()['userGroups'], 'name', 'id');
		$lines[] = gettext('User Groups') . ': ' . implode(', ', array_map(static fn (string $id): string => $groups[$id] ?? $id, $client['groups']));
	}
	if (!empty($client['policies'])) {
		$lines[] = gettext('Policies, in order') . ': ' . implode(', ', array_map('pfb_simulator_policy', $client['policies']));
	}
	foreach ($client['skipped'] ?? [] as $policy) {
		$missing = implode(', ', array_column($policy['missing'] ?? [], 'name'));
		$lines[] = gettext('Does not apply') . ': ' . pfb_simulator_policy($policy['policy']) . ' (' . ($why[$policy['why']] ?? $policy['why'])
		    . ($missing === '' ? '' : ": {$missing}") . ')';
	}
	return $lines;
}

/** What one policy, or Baseline, did with the name asked or with a CNAME target. */
function pfb_simulator_layer(array $layer): string {
	$did = ['block' => gettext('blocked'), 'noaaaa' => gettext('its IPv6 addresses are hidden'), 'safesearch' => gettext('redirected by SafeSearch'),
		'permit' => gettext('permitted'), 'bypass' => gettext('bypassed')];
	$action = $layer['action'] ?? '';
	$entry = static fn (array $m): string => "{$m['entry']} (" . implode(', ', array_unique([$m['group'], $m['feed']])) . ')';
	$parts = [];
	if ($action !== '') {
		$parts[] = $did[$action] ?? $action;
	} elseif (isset($layer['name'])) {
		$parts[] = sprintf(empty($layer['blocked']) ? gettext('does not block %s') : gettext('blocks %s'), $layer['name']);	// another rule can decide
	} else {
		$parts[] = match (TRUE) {
			!empty($layer['blocked']) => gettext('blocks the name, but a stronger or an earlier rule decides'),
			isset($layer['match']) || isset($layer['permit']) => gettext('did not decide'),
			isset($layer['alert']) => sprintf(gettext('looks like another name: %s'), $entry($layer['alert'])),
			default => gettext('nothing matched'),
		};
	}
	if (isset($layer['match'])) {
		$parts[] = sprintf(gettext('list entry %s'), $entry($layer['match']));
	}
	if (($layer['permit'] ?? '') !== '') {
		$parts[] = sprintf(gettext('allowed by %s'), $layer['permit']);
	}
	if (($layer['temporary'] ?? '') !== '') {
		$parts[] = $layer['temporary'] === 'lock' ? rtrim(gettext('temporarily locked') . ': ' . ($layer['lock'] ?? ''), ': ') : gettext('temporarily unlocked');
	}
	if (($layer['redirect'] ?? '') !== '') {
		$parts[] = sprintf(gettext('to %s'), $layer['redirect']);
	}
	foreach ($layer['off'] ?? [] as $off) {
		$parts[] = sprintf(gettext('%1$s is turned off by %2$s'), PFB_POLICY_LABELS[$off['feature']] ?? $off['feature'], pfb_simulator_policy($off['policy']));
	}
	return pfb_simulator_policy($layer['policy'] ?? '') . ': ' . implode('; ', $parts);
}

/** Each query that was sent, the servers asked and what came back. @return list<string> */
function pfb_simulator_resolution(array $resolution): array {
	$lines = [];
	foreach ($resolution['exchanges'] ?? [] as $exchange) {
		$servers = array_map(static fn (array $s): string => $s['server'] . ' ' . ($s['error'] ?? $s['rcode'] ?? ''), $exchange['servers'] ?? []);
		$lines[] = "{$exchange['name']}: " . (empty($exchange['cached']) ? $exchange['route'] : gettext('from the reply cache'))
		    . ($servers === [] ? '' : ' (' . implode(', ', array_map('trim', $servers)) . ')') . (isset($exchange['rcode']) ? ", {$exchange['rcode']}" : '');
	}
	if (!empty($resolution['chain'])) {
		$lines[] = 'CNAME: ' . implode(' → ', $resolution['chain']);
	}
	return $lines;
}

/** What the sets say of one address. @return list<string> */
function pfb_simulator_address(array $address): array {
	$codes = ['blocked' => gettext('a list that pfBlockerNG blocks holds it'), 'firewall_decides' => gettext('the order of the firewall rules decides'),
		'unknown' => gettext('not known'), 'listed' => gettext('no list blocks this connection'), 'no_match' => gettext('no list holds it')];
	$reasons = ['not_applied' => gettext('the firewall has not been given the list yet'), 'unreadable' => gettext('the list cannot be read'),
		'not_loaded' => gettext('CrowdSec has not loaded its decisions')];
	$lines = [$address['address'] . (($address['country'] ?? '') === '' ? '' : " ({$address['country']})") . ': ' . pfb_simulator_text($codes, $address['code'])
	    . ($address['code'] === 'unknown' && in_array('sets', $address['unknown'], TRUE) ? gettext(', as the lists cannot all be read, or no Update has made them yet') : '')];
	foreach ($address['sets'] as $set) {
		$line = "{$set['table']} (" . ($set['action'] ?? $set['class']) . '): ' . match ($set['state']) {
			'held' => sprintf(gettext('holds %s'), $set['entry'] ?? ''),
			'unlocked' => sprintf(gettext('temporarily unlocked until %s'), date('Y-m-d H:i T', $set['expires'] ?? 0)),
			'suppressed' => gettext('kept out by Suppression'),
			default => sprintf(gettext('not known, as %s'), $reasons[$set['reason'] ?? ''] ?? ($set['reason'] ?? '')),
		};
		if (!empty($set['feeds'])) {
			$line .= '; ' . sprintf(gettext('from %s'), implode(', ', array_map(static fn (array $f): string => "{$f['feed']} ({$f['entry']})", $set['feeds'])));
		}
		if (isset($set['reputation'])) {
			$line .= '; ' . sprintf(gettext('blocked as a whole by Reputation: %s'), $set['reputation']['network']);
		}
		if (($set['scenario'] ?? '') !== '') {
			$line .= "; {$set['scenario']}";
		}
		$lines[] = $line . (empty($set['pending']) ? '' : '; ' . gettext('a newer list waits to be applied'));
	}
	return $lines;
}

/**
 * The firewall's steps: one for each address, as the Outpost simulates pf's loaded rules.
 *
 * @param array<string, mixed> $lists Core's ip_lists segment, with the addresses to connect to
 * @return list<array{title: string, status: string, text: string, details: list<string>}>
 */
function pfb_simulator_firewall(array $lists, string $client, array $traffic, callable $call, callable $rules): array {
	$step = static fn (string $address, string $status, string $text, array $details = []): array => ['title' => gettext('Firewall') . ($address === '' ? '' : ": {$address}"),
		'status' => $status, 'text' => $text, 'details' => $details];
	$addresses = array_column($lists['details'] ?? [], 'address');
	if ($addresses === []) {
		return [$lists['code'] === 'no_address' ? $step('', 'skipped', gettext('There is no address to connect to.'))
		    : $step('', 'unknown', gettext('The addresses are not known, so the rules were not asked.'))];
	}
	if ($client === '') {
		return [$step('', 'unknown', gettext('Enter the client\'s address to simulate the firewall rules.'))];
	}
	if ($traffic['interface'] === '') {
		return [$step('', 'unknown', gettext('The interface of the client was not found. Choose one to simulate the firewall rules.'))];
	}
	$steps = [];
	$down = NULL;
	foreach (array_slice($addresses, 0, PFB_SIMULATOR_ADDRESSES) as $address) {
		if (is_ipaddrv4($address) !== is_ipaddrv4($client)) {
			$steps[] = $step($address, 'unknown', is_ipaddrv4($address)
			    ? gettext('The client connects from its IPv4 address. Enter that one to simulate this connection.')
			    : gettext('The client connects from its IPv6 address. Enter that one to simulate this connection.'));
			continue;
		}
		$v4 = is_ipaddrv4($address);
		$ports = $traffic['proto'] === 'icmp' ? [] : ['Port' => ['First' => $traffic['port'], 'Last' => $traffic['port']]];
		$packet = ($traffic['interface'] === 'self' ? ['FromFirewall' => TRUE] : ['In' => $traffic['interface']])
		    + ['Proto' => ['tcp' => 6, 'udp' => 17, 'icmp' => $v4 ? 1 : 58][$traffic['proto']], 'Src' => ['Addr' => $client], 'Dst' => ['Addr' => $address] + $ports]
		    + ($ports === [] ? ['ICMPType' => $v4 ? 8 : 128] : []);
		$failure = $down;
		if ($failure === NULL) {
			$reply = $call('SimulateFirewall', $packet, NULL, 10);
			$failure = pfb_update_core_failure($reply);
			if ($failure === NULL) {
				$steps[] = $step($address, ...pfb_simulator_path($reply['body'], $rules(), $packet));
				continue;
			}
			$down = $reply['status'] === 0 ? $failure : NULL; // the others would wait as long
		}
		$steps[] = $step($address, 'unknown', sprintf(gettext('The firewall rules could not be simulated: %s'), $failure));
	}
	if (($more = count($addresses) - PFB_SIMULATOR_ADDRESSES) > 0) {
		$steps[] = $step(sprintf(gettext('more addresses (%d)'), $more), 'unknown', sprintf(gettext('Only the first %d addresses are simulated.'), PFB_SIMULATOR_ADDRESSES));
	}
	return $steps;
}

/**
 * An fwsim.Result (go/fwsim/model.go) in words. Its kinds are numbers, in the order that model.go declares them.
 *
 * @param array<int|string, string> $names the descriptions of pf's rules, by number
 * @param array<string, mixed> $packet what was asked
 * @return array{string, string, list<string>} the status, the sentence and the details
 */
function pfb_simulator_path(array $result, array $names, array $packet): array {
	$whys = [
		'source_port'     => gettext('a rule asks for the source port, which is not known'),
		'port'            => gettext('the port after the translation is not known'),
		'address'         => gettext('the address after the translation is not known'),
		'set'             => gettext('a table could not be read'),
		'table'           => gettext('a table could not be read'),
		'translation'     => gettext('the translation does not fit the connection'),
		'may_not_change'  => gettext('whether the translation changes the connection is not known'),
		'route'           => gettext('the route is not known'),
		'one_of_routes'   => gettext('the firewall picks one of several routes'),
		'order'           => gettext('two translations match, and the pf version decides between them'),
		'to_itself'       => gettext('it is a connection of the firewall to itself'),
		'passed_twice'    => gettext('what pf keeps of the first pass can drop the connection in the tunnel'),
		'tag'             => gettext('a rule asks for a mark that Captive Portal or another service sets'),
		'proxy'           => gettext('a service on the firewall takes the connection over'),
		'anchor'          => gettext('the rules of another service have a condition that cannot be followed'),
		'anchor_table'    => gettext('the rules of another service ask a table of their own'),
		'route_socket'    => gettext('the routing table could not be read'),
		'route_interface' => gettext('the interface of the route is not known'),
		'ipsec'           => gettext('what IPsec does with it cannot be told'),
		'ipsec_no_sa'     => gettext('the IPsec tunnel is not up'),
		'ipsec_maybe'     => gettext('an IPsec tunnel may take it'),
		'ipsec_unread'    => gettext('the IPsec policies could not be read'),
	] + array_fill_keys(['synproxy', 'tcp_flags', 'action', 'pool', 'icmp_code', 'af_to', 'map_e', 'set_name', 'pf_field', 'iface'],
		gettext('a rule has an option that the simulator cannot follow'));
	$why = static fn (string $code): string => rtrim(pfb_simulator_text($whys, (string) preg_replace('/^(pf_field|iface)_.+/', '$1', $code)), '.');
	$assumes = ['pf_limit' => gettext('a limit of the rule, such as the number of connections, is not reached'),
		'once' => gettext('the rule, which works one time only, has not been used yet'),
		'endpoint_independent' => gettext('the client\'s port has no older UDP translation'),
		'source_address' => gettext('the connection leaves from the usual address of the interface')];
	$provided = static fn (array $codes): string => $codes === [] ? '' : ' ' . sprintf(gettext('provided that %s'),
	    implode(gettext(' and '), array_map(static fn (string $c): string => $assumes[$c] ?? $c, array_unique($codes))));
	$by = static fn (string $id): string => $id === '' ? '' : ' ' . sprintf(gettext('by %s'),
	    preg_match('~^filter/([0-9]+)$~D', $id, $m) === 1 && isset($names[$m[1]]) ? "\"{$names[$m[1]]}\"" : $id);
	$at = static function (array $end): string {
		$port = ($end['Port']['First'] ?? 0) !== 0 && $end['Port']['First'] === $end['Port']['Last'] ? ":{$end['Port']['First']}" : '';
		return match (TRUE) {
			$end['Addr'] !== '' => $port !== '' && is_ipaddrv6($end['Addr']) ? "[{$end['Addr']}]" : $end['Addr'],
			!empty($end['Among']) => sprintf(gettext('one of %s'), implode(', ', $end['Among'])),
			default => gettext('an address of the firewall'),
		} . $port;
	};
	$ends = static fn (array $of): array => array_map(static fn (array $end): array => [$end['Addr'], $end['Among'] ?? [], $end['Port'] ?? ['First' => 0, 'Last' => 0]],
	    [$of['Src'], $of['Dst']]);
	$routes = static fn (array $step): string => implode(', ', array_map(static fn (array $r): string => match ($r['Kind']) {
		1 => gettext('no route'),
		2 => gettext('the firewall itself'),
		default => sprintf(gettext('out on %s'), $r['Out']) . ($r['NextHop'] === '' ? '' : ' ' . sprintf(gettext('by %s'), $r['NextHop'])),
	}, $step['Routes'] ?? []));
	$actions = [gettext('no decision'), gettext('passed'), gettext('blocked'), gettext('rejected')];
	$last = $lines = $given = [];
	$before = $ends($packet);
	foreach ($result['Steps'] ?? [] as $step) {
		if ($step['Kind'] === 1 && $step['Why'] === '' && $step['Rule'] === '') {
			continue; // no translation rule matched
		}
		$where = [gettext('In') . ($step['After']['In'] === '' ? '' : ' ' . sprintf(gettext('on %s'), $step['After']['In'])), gettext('Routing'), gettext('To the firewall'),
			gettext('Through'), gettext('From the firewall'), gettext('Out')][$step['Point']] ?? '?';
		if ($step['Why'] !== '') {
			$what = sprintf(gettext('not known%1$s: %2$s'), $by($step['Rule']), $why($step['Why']));
		} elseif ($step['Kind'] === 2) {
			$what = $routes($step);
		} elseif ($step['Kind'] === 1) {
			$what = $ends($step['After']) === $before ? sprintf(gettext('not translated,%s'), $by($step['Rule']))
			    : sprintf(gettext('translated%1$s, to %2$s'), $by($step['Rule']), $at($step['After']['Src']) . ' → ' . $at($step['After']['Dst']));
		} else {
			$what = ($actions[$step['Action']] ?? '?') . $by($step['Rule']) . (empty($step['Routes']) ? '' : ", {$routes($step)}"); // a rule with a gateway
		}
		$before = $ends($step['After']);
		foreach ($step['Sets'] ?? [] as $set) {
			if ($set['Is'] === 2) {
				$what .= '; ' . sprintf(gettext('%1$s holds %2$s'), $set['Set'], ($set['Entry'] ?? '') === '' ? $set['Addr'] : $set['Entry']);
			}
		}
		$assumed = $step['Assumes'] ?? [];
		$given = [...$given, ...$assumed];
		$lines[] = "{$where}: {$what}" . ($assumed === [] ? '' : ";{$provided($assumed)}");
		$last = $step;
	}
	$decided = $by($last['Rule'] ?? '');
	[$status, $text] = match ($result['Verdict']) {
		1 => ['pass', gettext('The firewall rules let the connection pass') . ($given === [] ? '' : ",{$provided($given)}") . '.'],
		2 => ['blocked', sprintf(gettext('Blocked%s.'), $decided)],
		3 => ['blocked', sprintf(gettext('Rejected%s.'), $decided)],
		4 => ['blocked', gettext('There is no route to the address.')],
		default => ['unknown', sprintf(gettext('What the firewall does is not known: %s.'), $why($last['Why'] ?? ''))],
	};
	return [$status, $text, $lines];
}

/**
 * The descriptions of pf's loaded filter rules, by their number in the ruleset.
 *
 * shortcut: read after the simulation, so rules that are loaded between the two can get another's description; to be sent by SimulateFirewall if that happens.
 *
 * @param list<string> $lines what `pfctl -vvsr` prints
 * @return array<int, string>
 */
function pfb_simulator_rules(array $lines): array {
	$names = [];
	foreach ($lines as $line) {
		// The scrub rules have numbers of their own. pfSense labels a rule `USER_RULE: x`, or `descr=x` beside its other facts.
		if (preg_match('/^@([0-9]+)(?:\([0-9]+\))? (?!scrub\b)/', $line, $m) !== 1 || preg_match_all('/ label "([^"]*)"/', $line, $labels) < 1) {
			continue;
		}
		$plain = array_values(preg_grep('/^(?:(?:id|s|gw|tags)[:=]|USER_RULE$)/', $labels[1], PREG_GREP_INVERT));
		$name = array_values(preg_grep('/^descr=/', $plain))[0] ?? $plain[0] ?? NULL;
		if ($name !== NULL) {
			$names[(int) $m[1]] = (string) preg_replace('/^(?:USER_RULE: |descr=)/', '', $name);
		}
	}
	return $names;
}

/**
 * What the simulation comes to.
 *
 * @param list<array{layer: string, code: string}> $diagnosis Core's
 * @param list<string> $firewall the status of each of the firewall's steps
 * @param bool $exists whether the client gets an answer for the name; without one it has no address of the other type either
 * @return array{string, string} the status and the sentence
 */
function pfb_simulator_verdict(array $diagnosis, array $firewall, string $qtype, bool $exists): array {
	$dns = array_column(array_filter($diagnosis, static fn (array $f): bool => $f['layer'] === 'dns'), 'code');
	if ($exists && $dns !== [] && array_diff($dns, $qtype === 'AAAA' ? ['no_record', 'no_aaaa', 'safesearch'] : ['no_record']) === []) {
		return ['alert', $qtype === 'AAAA' ? gettext('DNS gives the client no IPv6 address of the target. Simulate again with Query Type A for IPv4.')
		    : gettext('DNS gives the client no IPv4 address of the target. Simulate again with Query Type AAAA for IPv6.')];
	}
	if (array_diff($dns, ['unknown']) !== []) {
		return ['blocked', gettext('The client does not reach the target: DNS gives it no address.')];
	}
	if ($dns !== [] || array_diff($firewall, ['pass', 'blocked']) !== []) {
		return ['unknown', gettext('Whether the client reaches the target is not known. The steps say why.')];
	}
	return match (array_values(array_unique($firewall))) {
		['pass'] => ['pass', gettext('The connection reaches the target, as far as this firewall decides it.')],
		['blocked'] => ['blocked', gettext('The client does not reach the target: the firewall stops the connection.')],
		default => ['alert', gettext('The client reaches only some of the addresses: the firewall stops the others.')],
	};
}

/** One of Core's findings. */
function pfb_simulator_finding(array $finding): string {
	$texts = [
		'' => ['none' => gettext('Neither DNS nor an IP list stops the traffic.')],
		'dns' => [
			'blocked'           => gettext('{policy} blocks the domain: {rule}'),
			'cname_blocked'     => gettext('{policy} blocks {name}, a CNAME target of the domain: {rule}'),
			'no_aaaa'           => gettext('No AAAA of {policy} hides the IPv6 addresses.'),
			'safesearch'        => gettext('SafeSearch of {policy} hides the addresses.'),
			'refused'           => gettext('The Resolver\'s access lists refuse the client.'),
			'no_reply'          => gettext('The Resolver\'s access lists deny the client.'),
			'resolution_failed' => gettext('The name could not be resolved. {rcode}'),
			'no_record'         => gettext('The name has no address of this type.'),
			'unknown'           => gettext('The DNS answer is not known, because of: {because}'),
		],
		'ip' => [
			'blocked'          => gettext('A list that pfBlockerNG blocks holds the address.'),
			'some_blocked'     => gettext('A list that pfBlockerNG blocks holds some of the addresses.'),
			'firewall_decides' => gettext('Lists hold the address, and the order of the firewall rules decides.'),
			'unknown'          => gettext('Whether a list holds the address is not known.'),
			'not_resolved'     => gettext('The addresses are not known, so the IP lists were not asked.'),
		],
	];
	return trim(pfb_simulator_text($texts[$finding['layer']] ?? [], $finding['code'], $finding['params'] ?? []));
}

/** One of Core's solutions, with the page that makes the change. */
function pfb_simulator_solution(array $solution): array {
	$params = $solution['params'] ?? [];
	$texts = [
		'allow_domain'          => gettext('Permit {domain} in {policy}. It applies with the next Update.'),
		'remove_deny'           => gettext('Take {entry} out of the denied domains of {policy}. It applies with the next Update.'),
		'end_lock'              => gettext('End the temporary lock of {domain}.'),
		'turn_off'              => gettext('Turn off {feature} in {policy}.'),
		'allow_client'          => gettext('Allow {client} in the Resolver\'s access lists.'),
		'suppress_address'      => gettext('Add {address} to Suppression. It applies with the next Update.'),
		'remove_custom_entry'   => gettext('Take {entry} out of the Custom List of {table}. It applies with the next Update.'),
		'permit_address'        => gettext('Add {address} to a group that permits. It applies with the next Update.'),
		'end_crowdsec_decision' => gettext('Delete CrowdSec\'s decision for {entry}.'),
	];
	$warnings = [
		'ip_block_stays'           => gettext('An IP list still blocks its address.'),
		'dns_block_stays'          => gettext('DNS still blocks the domain.'),
		'later_permit_no_effect'   => gettext('A Permit in these policies does nothing against this, as they come later: {policies}'),
		'other_policies_no_effect' => gettext('A change to these policies does nothing, as they do not apply to this client now: {policies}'),
		'lock_stays'               => gettext('A temporary lock covers the domain too, and beats the Permit until it ends.'),
		'rule_order'               => gettext('The Permit rule counts only when it comes before the Deny rules.'),
	];
	$feature = $params['feature'] ?? '';
	$policy = in_array($params['policy'] ?? '', ['', 'group-policy.dnsbl.baseline'], TRUE) ? '' : $params['policy'];
	$family = 'type=' . (is_ipaddrv6($params['address'] ?? '') ? 'ipv6' : 'ipv4');
	[$url, $page] = match (TRUE) {
		$solution['code'] === 'end_lock' => ['/pfblockerng/pfblockerng_alerts.php', gettext('Reports')],
		$solution['code'] === 'allow_client' => ['/services_unbound_acls.php', gettext('DNS Resolver Access Lists')],
		$solution['code'] === 'suppress_address' => ['/pfblockerng/pfblockerng_ip.php', gettext('IP')],
		$solution['code'] === 'end_crowdsec_decision' => ['/pfblockerng/pfblockerng_crowdsec_status.php?lookup=' . rawurlencode($params['address'] ?? ''), gettext('CrowdSec Status')],
		$solution['layer'] === 'ip' => ["/pfblockerng/pfblockerng_category.php?{$family}", $family === 'type=ipv6' ? gettext('IPv6 Groups') : gettext('IPv4 Groups')],
		$policy !== '' => [PFB_GROUP_POLICIES_PAGE . '?act=policy&id=' . rawurlencode($policy), gettext('Group Policy')],
		in_array($feature, ['safeSearch', 'safeSearchYoutube'], TRUE) => ['/pfblockerng/pfblockerng_safesearch.php', gettext('DNSBL SafeSearch')],
		default => ['/pfblockerng/pfblockerng_dnsbl.php', gettext('DNSBL')],
	};
	return ['text' => pfb_simulator_text($texts, $solution['code'], ['feature' => PFB_POLICY_LABELS[$feature] ?? $feature] + $params), 'url' => $url, 'page' => $page,
		'guardrails' => array_map(static fn (array $g): string => pfb_simulator_text($warnings, $g['code'],
		    ['policies' => implode(', ', array_map('pfb_simulator_policy', $g['policies'] ?? []))]), $solution['guardrails'])];
}

/** The simulation as plain text, to copy. */
function pfb_simulator_report(array $sim): string {
	$lines = [gettext('pfBlockerNG traffic simulation'), ...$sim['input'], '', $sim['verdict'], ...array_map(static fn (string $f): string => "- {$f}", $sim['findings']), ''];
	foreach ($sim['steps'] as $i => $step) {
		$lines[] = ($i + 1) . ". {$step['title']} [" . (PFB_SIMULATOR_STATUS[$step['status']][0] ?? $step['status']) . "]: {$step['text']}";
		foreach ($step['details'] as $detail) {
			$lines[] = "   - {$detail}";
		}
	}
	if ($sim['solutions'] !== []) {
		array_push($lines, '', gettext('What to change:'));
		foreach ($sim['solutions'] as $solution) {
			$lines[] = "- {$solution['text']}";
			foreach ($solution['guardrails'] as $guardrail) {
				$lines[] = "  ! {$guardrail}";
			}
		}
	}
	return implode("\n", $lines) . "\n";
}

/** The simulation as the page shows it. */
function pfb_simulator_html(array $sim): string {
	$h = static fn (string $text): string => htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
	$list = static fn (array $items): string => '<ul>' . implode('', array_map(static fn (string $i): string => '<li>' . $h($i) . '</li>', $items)) . '</ul>';
	$steps = $solutions = '';
	foreach ($sim['steps'] as $step) {
		[$word, $class] = PFB_SIMULATOR_STATUS[$step['status']] ?? [$step['status'], 'default'];
		$steps .= '<li class="pfb-sim-step"><strong>' . $h($step['title']) . "</strong> <span class=\"label label-{$class}\">" . $h($word) . '</span> ' . $h($step['text'])
		    . ($step['details'] === [] ? '' : '<details><summary style="display: list-item; cursor: pointer;">' . gettext('Details') . '</summary>' . $list($step['details']) . '</details>') . "</li>\n";
	}
	foreach ($sim['solutions'] as $solution) {
		$solutions .= '<li>' . $h($solution['text']) . ' <a href="' . $h($solution['url']) . '">' . $h($solution['page']) . '</a>'
		    . ($solution['guardrails'] === [] ? '' : $list($solution['guardrails'])) . "</li>\n";
	}
	$class = ['pass' => 'success', 'blocked' => 'danger'][$sim['status']] ?? 'warning';
	return '<div class="panel panel-default" id="pfb-sim-result"><div class="panel-heading"><h2 class="panel-title">' . gettext('Simulation Result') . "</h2></div>\n"
	    . "<div class=\"panel-body\" style=\"padding: 10px;\"><p>" . $h(implode(' · ', $sim['input'])) . "</p>\n"
	    . "<div class=\"alert alert-{$class}\" id=\"pfb-sim-verdict\"><strong>" . $h($sim['verdict']) . '</strong>' . $list($sim['findings']) . "</div>\n"
	    . ($solutions === '' ? '' : '<h3>' . gettext('What to change') . "</h3><ul id=\"pfb-sim-solutions\">{$solutions}</ul>\n")
	    . '<h3>' . gettext('Steps') . "</h3><ol id=\"pfb-sim-steps\">{$steps}</ol>\n"
	    . '<label for="pfb-sim-report">' . gettext('Report') . '</label><textarea id="pfb-sim-report" class="form-control" rows="6" readonly="readonly">' . $h(pfb_simulator_report($sim)) . "</textarea>\n"
	    . '<button type="button" id="pfb-sim-copy" class="btn btn-info btn-sm"><i class="fa-regular fa-copy icon-embed-btn" aria-hidden="true"></i>' . gettext('Copy report') . '</button>'
	    . " <span id=\"pfb-sim-copied\" role=\"status\"></span></div></div>\n";
}
