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
// The traffic simulator of the Diagnostics page (issues #4301, #6136): why a client does or does not reach a target. Core answers for DNS
// and the IP lists (SimulateTraffic), the Outpost for pf's rules (SimulateFirewall; docs/misc/core-api-protocol.md). Nothing is decided here:
// the codes become words via pfb_text(), once, for both the page and the report.

/** At most this many addresses of a name are put to the firewall. */
const PFB_SIMULATOR_ADDRESSES = 8;

/** Label classes for step statuses. */
const PFB_SIMULATOR_STATUS_CLASS = ['pass' => 'success', 'alert' => 'warning', 'blocked' => 'danger',
	'skipped' => 'default', 'unknown' => 'warning', 'error' => 'danger'];

const PFB_SIMULATOR_QTYPES = ['A', 'AAAA'];

/** The query types that a client asks to connect to the name; '' is that of an old row. */
const PFB_SIMULATOR_CONNECTS = ['', 'A', 'AAAA', 'ANY', 'CNAME', 'HTTPS', 'SVCB'];

/** The fields that a link of Reports fills in; pfb_simulator_prefill() takes no other. */
const PFB_SIMULATOR_LINKED = ['target', 'client', 'direction', 'qtype', 'proto', 'port', 'interface', 'time'];

/** Localized protocol choices for the Traffic Simulator form and summaries. @return array<string, string> */
function pfb_simulator_protocols(): array {
	return [
		'tcp'  => pfb_text('diagnostics.simulator.proto.tcp'),
		'udp'  => pfb_text('diagnostics.simulator.proto.udp'),
		'icmp' => pfb_text('diagnostics.simulator.proto.icmp'),
	];
}

/** Localized direction choices for the Traffic Simulator form and summaries. @return array<string, string> */
function pfb_simulator_directions(): array {
	return [
		'out' => pfb_text('diagnostics.simulator.direction.out'),
		'in'  => pfb_text('diagnostics.simulator.direction.in'),
	];
}

/** Localized status word and Bootstrap label class for a step status. @return array{string, string} */
function pfb_simulator_status_label(string $status): array {
	$word = match ($status) {
		'pass'    => pfb_text('diagnostics.simulator.status.pass'),
		'alert'   => pfb_text('diagnostics.simulator.status.alert'),
		'blocked' => pfb_text('diagnostics.simulator.status.blocked'),
		'skipped' => pfb_text('diagnostics.simulator.status.skipped'),
		'unknown' => pfb_text('diagnostics.simulator.status.unknown'),
		'error'   => pfb_text('diagnostics.simulator.status.error'),
		default   => $status,
	};
	return [$word, PFB_SIMULATOR_STATUS_CLASS[$status] ?? 'default'];
}

/**
 * The icon of a row of Reports that opens the simulator with the row's values, or '' for traffic that it does not simulate: what opens no
 * connection, a packet whose port is not known, or a name that the form would read as another target.
 *
 * @param array{time?: string, qtype?: string, direction?: string, proto?: string, port?: string, interface?: string, detail?: string} $row as logged:
 *   the time, and the query type, or the direction, the protocol, the target's port and the device of a connection, and what the firewall says of an
 *   ICMP message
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
	if (preg_match('/^(\d{4}-\d\d-\d\d) (\d\d:\d\d):\d\d$/D', $row['time'] ?? '', $at) === 1) {
		$fields['time'] = "{$at[1]}T{$at[2]}"; // the form takes minutes
	}
	$query = http_build_query(array_combine(array_map(static fn (string $name): string => "sim_{$name}", array_keys($fields)), $fields));
	return '<a class="fa-solid fa-route icon-pointer" title="' . htmlspecialchars(pfb_text('diagnostics.simulator.report_link.title'), ENT_QUOTES) . '" target="_blank" rel="noopener noreferrer"'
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
 * @return array{array<string, string|int>, array{proto: string, port: int, interface: string, key: string, name: string, from: string}, list<string>} the interface is
 *   the system's name, 'self' for the firewall itself, or '' when it is not known; key and name are pfSense's for it, '' for one that the form does not offer
 */
function pfb_simulator_input(array $form, callable $behind, array $interfaces): array {
	$field = static fn (string $name, string $default = ''): string => is_string($form["sim_{$name}"] ?? NULL)
	    ? (string) pfb_sanitize_text($form["sim_{$name}"]) : $default;
	$errors = [];
	$params = ['target' => $field('target'), 'qtype' => $field('qtype', 'A')];
	if ($params['target'] === '') {
		$errors[] = pfb_text('diagnostics.simulator.error.target');
	}
	if (!in_array($params['qtype'], PFB_SIMULATOR_QTYPES, TRUE)) {
		$errors[] = pfb_text('diagnostics.simulator.error.qtype');
	}
	$client = $field('client');
	// Not is_ipaddr(): it takes any text after the `%` of a link-local address, and pfSense's route_get() puts that into a shell command
	if ($client !== '' && filter_var($client, FILTER_VALIDATE_IP) === FALSE) {
		$errors[] = pfb_text('diagnostics.simulator.error.client');
	} elseif ($client !== '') {
		$params['client'] = $client = pfb_ipv4_from_mapped($client) ?? (string) inet_ntop((string) inet_pton($client));
	}
	$direction = $field('direction', 'out');
	$directions = pfb_simulator_directions();
	if (!isset($directions[$direction])) {
		$errors[] = pfb_text('diagnostics.simulator.error.direction');
	} elseif ($direction === 'in') {
		$params['direction'] = 'ingress';
	}
	$device = static fn (string $if): string => (string) get_real_interface($if, is_ipaddrv6($client) ? 'inet6' : 'all'); // 6rd has another for IPv6
	if (($time = $field('time')) !== '') {
		$at = DateTimeImmutable::createFromFormat('!Y-m-d\TH:i', $time);
		if ($at === FALSE || $at->format('Y-m-d\TH:i') !== $time) {
			$errors[] = pfb_text('diagnostics.simulator.error.time');
		} else {
			$params['time'] = $at->getTimestamp();
		}
	}
	$proto = $field('proto', 'tcp');
	$protocols = pfb_simulator_protocols();
	if (!isset($protocols[$proto])) {
		$errors[] = pfb_text('diagnostics.simulator.error.proto');
	}
	if (($port = $field('port')) === '') {
		// Core takes the host of a URL alone. A bare IPv6 address has more than one colon, and no port.
		preg_match('~^(?:([a-z][a-z0-9+.-]*)://)?(?:[^/?#\\\\]*@)?(?:\[[^\]]*\]|[^/?#\\\\:]*)(?::([0-9]+))?(?:[/?#\\\\]|$)~i', $params['target'], $url);
		$port = ($url[2] ?? '') !== '' ? $url[2] : (strtolower($url[1] ?? '') === 'http' ? '80' : '443');
	}
	if ($proto !== 'icmp' && !(ctype_digit($port) && is_port($port))) { // is_port() takes the name of a service too
		$errors[] = pfb_text('diagnostics.simulator.error.port');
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
		$errors[] = pfb_text('diagnostics.simulator.error.interface');
	}
	$key = $interface === '' ? '' : (string) array_search($interface, array_map($device, array_combine(array_keys($interfaces), array_keys($interfaces))), TRUE);
	$from = match ($interface) {
		'' => '',
		'self' => pfb_text('diagnostics.simulator.origin.self'),
		default => pfb_text('diagnostics.simulator.origin.interface', ['interface' => $interfaces[$key] ?? $interface]),
	};
	return [$params, ['proto' => $proto, 'port' => (int) $port, 'interface' => $interface, 'key' => $key, 'name' => $interfaces[$key] ?? '', 'from' => $from], $errors];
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
 * The simulation, in words: its steps and what it comes to; or only why there is none.
 *
 * @param array<string, string|int> $params SimulateTraffic's
 * @param array{proto: string, port: int, interface: string, key: string, name: string, from: string} $traffic
 * @param callable(string, array, ?string, int): array{status: int, body: ?array, error: ?string} $call pfb_core_call()
 * @param callable(): array<int|string, string> $rules the descriptions of pf's rules, by number (pfb_simulator_rules())
 * @param callable(): array<int|string, string> $trackers their trackers, by number (pfb_simulator_trackers())
 * @return array{error: string}|array{input: list<string>, fields: list<array{label: string, value: string}>,
 *   status: string, verdict: string, findings: list<string>, omit_findings: bool, changes: string,
 *   steps: list<array{phase: string, id: string, title: string, status: string, text: string, tables: list<list<array<string, string>>>}>}
 */
function pfb_simulate(array $params, array $traffic, callable $call, callable $rules, callable $trackers): array {
	$reply = $call('SimulateTraffic', $params, NULL, 30);
	if (($failure = pfb_core_failure_text($reply)) !== NULL) {
		$wrong = $reply['body']['error']['fieldErrors'][0] ?? [];
		$name = match ($wrong['field'] ?? '') {
			'target' => pfb_text('diagnostics.simulator.field.target'),
			'client' => pfb_text('diagnostics.simulator.field.client'),
			default => '',
		};
		return ['error' => $name === '' ? $failure : "{$name} {$wrong['message']}."];
	}
	$answer = $reply['body'];
	$steps = [];
	$lists = ['code' => 'not_resolved'];
	$given = array_column($answer['segments'], NULL, 'id')['answer'] ?? [];
	foreach ($answer['segments'] as $segment) {
		if ($segment['id'] === 'firewall') {
			continue; // Core's place for the steps below
		}
		if ($segment['id'] === 'ip_lists') {
			$lists = $segment;
		}
		$steps[] = pfb_simulator_step($segment, (string) $answer['input']['target'], $given);
	}
	$incoming = ($params['direction'] ?? '') === 'ingress';
	if ($incoming) { // the lists looked at the client
		$lists['details'] = [['address' => $answer['input']['target']]];
	}
	[$firewall, $finalTuple] = pfb_simulator_firewall($lists, (string) $answer['input']['target'], $params['client'] ?? '', $traffic, $call, $rules);
	[$status, $verdict] = pfb_simulator_verdict($answer['diagnosis'], array_column($firewall, 'status'), $params['qtype'],
	    ($given['details']['rcode'] ?? '') !== 'NXDOMAIN');

	$findings = array_map('pfb_simulator_finding', $answer['diagnosis']);
	if ($unstopped = $status === 'pass' && array_intersect(array_column($answer['diagnosis'], 'code'), ['blocked', 'some_blocked']) !== []) {
		$findings[] = pfb_text('diagnostics.simulator.finding.unstopped');
	}
	$onlyNone = count($answer['diagnosis']) === 1 && ($answer['diagnosis'][0]['layer'] ?? '') === '' && ($answer['diagnosis'][0]['code'] ?? '') === 'none';

	$input = $answer['input'];
	$protocols = pfb_simulator_protocols();
	$directions = pfb_simulator_directions();
	$isAddress = ($input['kind'] ?? 'domain') === 'address';
	$protoText = $protocols[$traffic['proto']] . ($traffic['proto'] === 'icmp' ? '' : " {$traffic['port']}");
	$connValue = $protoText . ($traffic['from'] === '' ? '' : ", {$traffic['from']}");

	$items = [
		['label' => pfb_text('diagnostics.simulator.field.target'), 'value' => (string) $input['target']],
		['label' => pfb_text('diagnostics.simulator.field.client'), 'value' => $input['client'] ?? pfb_text('diagnostics.simulator.input.no_client')],
	];
	if ($incoming) {
		$items[] = ['label' => pfb_text('diagnostics.simulator.field.direction'), 'value' => $directions['in']];
	}
	$items[] = ['label' => pfb_text('diagnostics.simulator.input.time'), 'value' => date('Y-m-d H:i T', $input['time'])];
	if (!$isAddress) {
		$items[] = ['label' => pfb_text('diagnostics.simulator.field.qtype'), 'value' => (string) $input['qtype']];
	}
	$items[] = ['label' => pfb_text('diagnostics.simulator.field.connection'), 'value' => $connValue];

	$asked = array_map(static fn (array $item): string => "{$item['label']}: {$item['value']}", $items);
	if ($finalTuple !== '') {	// not in the report, whose firewall step has it
		$items[] = ['label' => pfb_text('diagnostics.simulator.result.translated'), 'value' => $finalTuple];
	}

	return [
		'input' => $asked,
		'fields' => $items,
		'status' => $status,
		'verdict' => $verdict,
		'findings' => $findings,
		'omit_findings' => $status === 'pass' && $onlyNone && !$unstopped,
		'changes' => pfb_simulator_changes_html($answer, $status, $firewall, $traffic, $call, $rules, $trackers),
		'steps' => [...$steps, ...$firewall],
	];
}

/** What a policy is called: its name, Baseline (DNSBL while there are no layers), or its ID when it is gone. */
function pfb_simulator_policy(string $id): string {
	if (!in_array($id, ['', 'group-policy.dnsbl.baseline'], TRUE)) {
		return pfb_policy_names()[$id] ?? $id;
	}
	return pfb_policy_layers() ? pfb_text('policy.baseline.name') : pfb_text('diagnostics.simulator.policy.no_layers');
}

/** What the page calls a step. */
function pfb_simulator_title(string $id): string {
	return match ($id) {
		'access'     => pfb_text('diagnostics.simulator.step.access.title'),
		'own_answer' => pfb_text('diagnostics.simulator.step.own_answer.title'),
		'clients'    => pfb_text('diagnostics.simulator.step.clients.title'),
		'layers'     => pfb_text('diagnostics.simulator.step.layers.title'),
		'resolution' => pfb_text('diagnostics.simulator.step.resolution.title'),
		'cname'      => pfb_text('diagnostics.simulator.step.cname.title'),
		'answer'     => pfb_text('diagnostics.simulator.step.answer.title'),
		'ip_lists'   => pfb_text('diagnostics.simulator.step.ip_lists.title'),
		default      => $id,
	};
}

/** Localized verdict text shared by the `layers` and `cname` segments, whose rows have the policy and the entry. */
function pfb_simulator_verdict_code(string $code, string $policy): ?string {
	return match ($code) {
		'no_match'        => pfb_text('diagnostics.simulator.step.layers.no_match'),
		'listed'          => pfb_text('diagnostics.simulator.step.layers.listed'),
		'idn_alert'       => pfb_text('diagnostics.simulator.step.layers.idn_alert'),
		'block'           => '',
		'noaaaa'          => pfb_text('diagnostics.simulator.step.layers.noaaaa'),
		'permit'          => pfb_text('diagnostics.simulator.step.layers.permit'),
		'safesearch'      => pfb_text('diagnostics.simulator.step.layers.safesearch'),
		'bypass'          => pfb_text('diagnostics.simulator.step.layers.bypass', ['policy' => $policy]),
		'bypassed'        => pfb_text('diagnostics.simulator.step.layers.bypassed'),
		'blocking_off'    => pfb_text('diagnostics.simulator.step.layers.blocking_off'),
		'dnsbl_off'       => pfb_text('diagnostics.simulator.step.layers.dnsbl_off'),
		'no_snapshot'     => pfb_text('diagnostics.simulator.step.layers.no_snapshot'),
		'control_command' => pfb_text('diagnostics.simulator.step.layers.control_command'),
		default           => NULL,
	};
}

/**
 * The rows of a table of facts, by the label of each column. A column that says nothing, or in every row only what the page says already
 * ($known), is left out, and so is a row without anything.
 *
 * @param list<array<string, string>> $rows each with the same columns
 * @return list<array<string, string>>
 */
function pfb_simulator_rows(array $rows, string ...$known): array {
	$says = [];
	foreach ($rows as $row) {
		$says += array_filter($row, static fn (string $cell): bool => !in_array($cell, ['', ...$known], TRUE));
	}
	$rows = array_map(static fn (array $row): array => array_intersect_key($row, $says), $rows);
	return array_values(array_filter($rows, static fn (array $row): bool => implode('', $row) !== ''));
}

/** One of Core's segments as a step of the page, $given being that of the DNS answer. Its text is '' where the title, the status and the rows say it all. */
function pfb_simulator_step(array $segment, string $target, array $given): array {
	$id = (string) ($segment['id'] ?? '');
	$code = (string) ($segment['code'] ?? '');
	$details = $segment['details'] ?? [];
	$params = $segment['params'] ?? [];
	$policy = pfb_simulator_policy((string) ($params['policy'] ?? ''));
	$rcode = is_string($details['rcode'] ?? NULL) ? $details['rcode'] : (string) ($params['rcode'] ?? '');
	$because = implode(', ', array_map('pfb_simulator_title', array_filter(explode(',', (string) ($params['because'] ?? '')), static fn (string $s): bool => $s !== '')));

	$text = match ($id) {
		'access' => match ($code) {
			'allowed'     => '',
			'denied'      => pfb_text('diagnostics.simulator.step.access.denied'),
			'refused'     => pfb_text('diagnostics.simulator.step.access.refused'),
			'no_client'   => pfb_text('diagnostics.simulator.step.access.no_client'),
			'not_serving' => pfb_text('diagnostics.simulator.step.access.not_serving'),
			'listener_needed' => pfb_text('diagnostics.simulator.step.own_answer.listener_needed'),
			default       => pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
		},
		'own_answer' => match ($code) {
			'none'            => pfb_text('diagnostics.simulator.step.own_answer.none'),
			'answered'        => pfb_text('diagnostics.simulator.step.own_answer.answered'),
			'listener_needed' => pfb_text('diagnostics.simulator.step.own_answer.listener_needed'),
			default           => pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
		},
		'clients' => match ($code) {
			'policies'     => !empty($details['policies'])
				? implode(' → ', array_map('pfb_simulator_policy', $details['policies']))
				: pfb_text('diagnostics.simulator.step.clients.policies'),
			'bypassed'     => pfb_text('diagnostics.simulator.step.layers.bypassed'),
			'blocking_off' => pfb_text('diagnostics.simulator.step.layers.blocking_off'),
			'no_client'    => pfb_text('diagnostics.simulator.step.clients.no_client'),
			'dnsbl_off'    => pfb_text('diagnostics.simulator.step.layers.dnsbl_off'),
			'mac_unknown'  => pfb_text('diagnostics.simulator.step.clients.mac_unknown'),
			'no_snapshot'  => pfb_text('diagnostics.simulator.step.layers.no_snapshot'),
			default        => pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
		},
		'layers' => pfb_simulator_verdict_code($code, $policy) ?? pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
		'resolution' => match ($code) {
			'answered'    => '',
			'local'       => pfb_text('diagnostics.simulator.step.resolution.local'),
			'not_needed'  => pfb_text('diagnostics.simulator.step.resolution.not_needed'),
			'resolve_off' => pfb_text('diagnostics.simulator.step.resolution.resolve_off'),
			'no_answer'   => pfb_text('diagnostics.simulator.step.resolution.no_answer'),
			'timeout'     => pfb_text('diagnostics.simulator.step.resolution.timeout'),
			'rcode'       => pfb_text('diagnostics.simulator.step.resolution.rcode', ['rcode' => $rcode]),
			default       => pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
		},
		'cname' => pfb_simulator_verdict_code($code, $policy) ?? match ($code) {
			'not_resolved'   => pfb_text('diagnostics.simulator.step.cname.not_resolved'),
			'no_cname'       => pfb_text('diagnostics.simulator.step.cname.no_cname'),
			'decided_before' => pfb_text('diagnostics.simulator.step.cname.decided_before'),
			'validation_off' => pfb_text('diagnostics.simulator.step.cname.validation_off'),
			'not_judged'     => pfb_text('diagnostics.simulator.step.cname.not_judged'),
			'loop'           => pfb_text('diagnostics.simulator.step.cname.loop'),
			'too_long'       => pfb_text('diagnostics.simulator.step.cname.too_long'),
			default          => pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
		},
		'answer' => match ($code) {
			'answered'   => '',
			'nodata'     => pfb_text('diagnostics.simulator.step.answer.nodata'),
			'nxdomain'   => pfb_text('diagnostics.simulator.step.answer.nxdomain'),
			'redirected' => pfb_text('diagnostics.simulator.step.answer.redirected'),
			'blocked'    => '',
			'refused'    => pfb_text('diagnostics.simulator.step.answer.refused'),
			'no_reply'   => pfb_text('diagnostics.simulator.step.answer.no_reply'),
			'rcode'      => pfb_text('diagnostics.simulator.step.answer.rcode', ['rcode' => $rcode]),
			'unknown'    => pfb_text('diagnostics.simulator.step.answer.unknown', ['because' => $because]),
			default      => pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
		},
		'ip_lists' => match ($code) {
			'blocked', 'some_blocked', 'firewall_decides', 'unknown' => '', // the verdict's finding says it
			'listed'           => pfb_text('diagnostics.simulator.step.ip_lists.listed'),
			'no_match'         => pfb_text('diagnostics.simulator.step.ip_lists.no_match'),
			'no_address'       => pfb_text('diagnostics.simulator.step.ip_lists.no_address'),
			'not_resolved'     => pfb_text('diagnostics.simulator.step.ip_lists.not_resolved'),
			default            => pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
		},
		default => pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
	};
	// The null address of a block is an address too, also where the answer's status is unknown
	if ($id === 'ip_lists' && $details !== [] && $given !== [] && (($given['details']['action'] ?? '') === 'block' || empty($given['details']['addresses']))) {
		$text = ltrim("{$text} " . pfb_text('diagnostics.simulator.step.ip_lists.hidden'));
	}

	return [
		'phase' => $id === 'ip_lists' ? 'ip' : 'dns',
		'id' => $id,
		'title' => pfb_simulator_title($id),
		'status' => (string) $segment['status'],
		'text' => $text,
		'tables' => array_values(array_filter(match ($id) {
			'clients'         => pfb_simulator_client($details, $code !== 'policies'),
			'layers', 'cname' => [pfb_simulator_layers($details, $target, $code)],
			'resolution'      => pfb_simulator_resolution($details, $target, $code === 'answered' ? 'NOERROR' : ($code === 'rcode' ? $rcode : $code)),
			'answer'          => [pfb_simulator_rows(array_map(static fn (array $r): array => [
				pfb_text('diagnostics.simulator.col.name') => (string) $r['name'],
				pfb_text('diagnostics.simulator.col.type') => (string) $r['type'],
				pfb_text('diagnostics.simulator.col.answer') => (string) ($r['data'] ?? ''),
			], $details['records'] ?? []), $target)],
			'ip_lists'        => [pfb_simulator_addresses($details, $target, $given['details']['addresses'] ?? [])],
			default           => [],
		})),
	];
}

/**
 * Who the client is, and why skipped policies do not apply. $includePolicies is for a step whose line does not have the policies
 * (bypassed, mac_unknown).
 *
 * @return list<list<array<string, string>>>
 */
function pfb_simulator_client(array $client, bool $includePolicies = FALSE): array {
	$groups = empty($client['groups']) ? [] : array_column(pfb_core_policy_clients_settings()['userGroups'], 'name', 'id');
	$who = [
		pfb_text('diagnostics.simulator.col.user') => (string) ($client['user'] ?? ''),
		pfb_text('diagnostics.simulator.col.user_groups') => implode(', ', array_map(static fn (string $id): string => $groups[$id] ?? $id, $client['groups'] ?? [])),
		pfb_text('diagnostics.simulator.col.policies') => $includePolicies ? implode(' → ', array_map('pfb_simulator_policy', $client['policies'] ?? [])) : '',
	];
	$skipped = array_map(static fn (array $policy): array => [
		pfb_text('diagnostics.simulator.col.skipped_policy') => pfb_simulator_policy($policy['policy']),
		pfb_text('diagnostics.simulator.col.reason') => match ($policy['why'] ?? '') {
			'disabled'         => pfb_text('diagnostics.simulator.client.skip.disabled'),
			'missing'          => pfb_text('diagnostics.simulator.client.skip.missing', ['names' => implode(', ', array_column($policy['missing'] ?? [], 'name'))]),
			'not-in-group'     => pfb_text('diagnostics.simulator.client.skip.not_in_group'),
			'outside-schedule' => pfb_text('diagnostics.simulator.client.skip.outside_schedule'),
			default            => (string) ($policy['why'] ?? ''),
		},
	], $client['skipped'] ?? []);
	return [pfb_simulator_rows([$who]), pfb_simulator_rows($skipped)];
}

/**
 * What each policy, and Baseline, did with the name asked, or with a CNAME target. A single row needs no outcome: the step has it.
 *
 * @return list<array<string, string>>
 */
function pfb_simulator_layers(array $layers, string $target, string $code): array {
	$rows = [];
	foreach ($layers as $layer) {
		$action = $layer['action'] ?? '';
		$listed = $layer['match'] ?? $layer['alert'] ?? [];
		$entry = (string) ($layer['match']['entry'] ?? ($action === 'noaaaa' ? $layer['rule'] ?? '' : ''));
		$notes = match ($layer['temporary'] ?? '') {
			''      => [],
			'lock'  => [($layer['lock'] ?? '') === '' ? pfb_text('diagnostics.simulator.layer.temp_lock') : pfb_text('diagnostics.simulator.layer.temp_lock_domain', ['domain' => (string) $layer['lock']])],
			default => [pfb_text('diagnostics.simulator.layer.temp_unlock')],
		};
		foreach ($layer['off'] ?? [] as $off) {
			$notes[] = pfb_text('diagnostics.simulator.layer.feature_off', [
				'feature' => pfb_policy_labels()[$off['feature']] ?? $off['feature'],
				'policy' => pfb_simulator_policy($off['policy']),
			]);
		}
		$rows[] = [
			pfb_text('diagnostics.simulator.col.cname_target') => (string) ($layer['name'] ?? ''),
			pfb_text('diagnostics.simulator.col.policy') => pfb_simulator_policy($layer['policy'] ?? ''),
			pfb_text('diagnostics.simulator.col.outcome') => count($layers) === 1 ? '' : match (TRUE) {
				$action === 'block'      => pfb_text('diagnostics.simulator.layer.action.block'),
				$action === 'noaaaa'     => pfb_text('diagnostics.simulator.layer.action.noaaaa'),
				$action === 'safesearch' => pfb_text('diagnostics.simulator.layer.action.safesearch'),
				$action === 'permit'     => pfb_text('diagnostics.simulator.layer.action.permit'),
				$action === 'bypass'     => pfb_text('diagnostics.simulator.layer.action.bypass'),
				$action !== ''           => $action,
				isset($layer['name'])    => empty($layer['blocked']) ? pfb_text('diagnostics.simulator.layer.not_blocked') : pfb_text('diagnostics.simulator.layer.action.block'),
				!empty($layer['blocked']) => pfb_text('diagnostics.simulator.layer.overridden'),
				isset($layer['match']) || isset($layer['permit']) => pfb_text('diagnostics.simulator.layer.did_not_decide'),
				isset($layer['alert'])   => pfb_text('diagnostics.simulator.status.alert'),
				default                  => pfb_text('diagnostics.simulator.layer.no_match'),
			},
			pfb_text('diagnostics.simulator.col.group') => (string) ($listed['group'] ?? ''),
			pfb_text('diagnostics.simulator.col.feed') => ($listed['feed'] ?? '') === ($listed['group'] ?? '') ? '' : (string) $listed['feed'],
			pfb_text('diagnostics.simulator.col.entry') => $entry === ($layer['name'] ?? NULL) ? '' : $entry,
			pfb_text('diagnostics.simulator.col.looks_like') => (string) ($layer['alert']['entry'] ?? ''),
			pfb_text('diagnostics.simulator.col.permitted_by') => (string) ($layer['permit'] ?? ''),
			pfb_text('diagnostics.simulator.col.kind') => ($layer['permit'] ?? '') === '' ? '' : match ($layer['strengthName'] ?? '') {
				'user'    => pfb_text('diagnostics.simulator.layer.kind.user'),
				'setting' => pfb_text('diagnostics.simulator.layer.kind.setting'),
				'feed'    => pfb_text('diagnostics.simulator.layer.kind.feed'),
				default   => (string) ($layer['strengthName'] ?? ''),
			},
			pfb_text('diagnostics.simulator.col.redirect') => (string) ($layer['redirect'] ?? ''),
			pfb_text('diagnostics.simulator.col.note') => implode('; ', $notes),
		];
	}
	$rows = pfb_simulator_rows($rows, $target);
	// The step's line says that none matched, or whose Bypass All it is; the policies are in the step Client
	$said = [pfb_text('diagnostics.simulator.col.policy') => '', pfb_text('diagnostics.simulator.col.outcome') => ''];
	return in_array($code, ['no_match', 'bypass'], TRUE) && array_diff_key($rows[0] ?? [], $said) === [] ? [] : $rows;
}

/**
 * Each server that was asked, what came back if that is not $said by the step already, and the chain of CNAME targets.
 *
 * @return list<list<array<string, string>>>
 */
function pfb_simulator_resolution(array $resolution, string $target, string $said = 'NOERROR'): array {
	$rows = [];
	foreach ($resolution['exchanges'] ?? [] as $exchange) {
		foreach (($exchange['servers'] ?? []) ?: [['server' => '', 'rcode' => $exchange['rcode'] ?? '']] as $server) {
			$rows[] = [
				pfb_text('diagnostics.simulator.col.name') => (string) $exchange['name'],
				pfb_text('diagnostics.simulator.col.route') => empty($exchange['cached']) ? (string) $exchange['route'] : pfb_text('diagnostics.simulator.resolution.cached'),
				pfb_text('diagnostics.simulator.col.server') => $server['server'] === $exchange['route'] ? '' : (string) $server['server'],
				pfb_text('diagnostics.simulator.col.result') => (string) ($server['error'] ?? $server['rcode'] ?? ''),
			];
		}
	}
	$chain = [pfb_text('diagnostics.simulator.step.cname.title') => implode(' → ', $resolution['chain'] ?? [])];
	return [pfb_simulator_rows($rows, $target, $said), pfb_simulator_rows([$chain])];
}

/**
 * Which sets hold each address, by which entry of which feed. With one address the step has its outcome, and the DNS answer names it if the
 * client gets it.
 *
 * @param list<string> $answered the addresses of the DNS answer
 * @return list<array<string, string>>
 */
function pfb_simulator_addresses(array $addresses, string $target, array $answered): array {
	$rows = [];
	foreach ($addresses as $address) {
		$code = (string) ($address['code'] ?? '');
		$where = [
			pfb_text('diagnostics.simulator.col.address') => $answered === [$address['address']] ? '' : (string) $address['address'],
			pfb_text('diagnostics.simulator.col.country') => (string) ($address['country'] ?? ''),
			pfb_text('diagnostics.simulator.col.outcome') => count($addresses) === 1 && in_array($code, ['blocked', 'listed', 'no_match'], TRUE) ? '' : match ($code) {
				'blocked'          => pfb_text('diagnostics.simulator.address.blocked'),
				'firewall_decides' => pfb_text('diagnostics.simulator.address.firewall_decides'),
				'unknown'          => in_array('sets', $address['unknown'], TRUE) ? pfb_text('diagnostics.simulator.address.unknown_sets_unreadable') : pfb_text('diagnostics.simulator.address.unknown'),
				'listed'           => pfb_text('diagnostics.simulator.address.listed'),
				'no_match'         => pfb_text('diagnostics.simulator.address.no_match'),
				default            => pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
			},
		];
		foreach ($address['sets'] ?: [[]] as $set) {
			$state = (string) ($set['state'] ?? '');
			$entry = $state === 'held' ? (string) ($set['entry'] ?? '') : '';
			$notes = [match ($state) {
				'', 'held' => '',
				'unlocked' => pfb_text('diagnostics.simulator.set.unlocked', ['until' => date('Y-m-d H:i T', $set['expires'] ?? 0)]),
				'exempt'   => pfb_text('diagnostics.simulator.set.exempt'),
				default    => pfb_text('diagnostics.simulator.set.unknown', [
					'reason' => match ($set['reason'] ?? '') {
						'not_applied' => pfb_text('diagnostics.simulator.set.reason.not_applied'),
						'unreadable'  => pfb_text('diagnostics.simulator.set.reason.unreadable'),
						'not_loaded'  => pfb_text('diagnostics.simulator.set.reason.not_loaded'),
						default       => (string) ($set['reason'] ?? ''),
					},
				]),
			}];
			if (isset($set['reputation'])) {
				$notes[] = pfb_text('diagnostics.simulator.set.reputation', ['network' => (string) $set['reputation']['network']]);
			}
			$notes[] = (string) ($set['scenario'] ?? '');
			$notes[] = empty($set['pending']) ? '' : pfb_text('diagnostics.simulator.set.pending');
			$both = count($set['direction'] ?? []) > 1 ? 'Both' : (($set['direction'] ?? []) === ['ingress'] ? 'Inbound' : 'Outbound');
			$action = (string) ($set['action'] ?? '');
			foreach (($set['feeds'] ?? []) ?: [[]] as $feed) {
				$rows[] = $where + [
					pfb_text('diagnostics.simulator.col.list') => (string) ($set['table'] ?? ''),
					pfb_text('diagnostics.simulator.col.action') => pfb_rule_action_choices()[ucfirst($action) . "_{$both}"] ?? $action,
					pfb_text('diagnostics.simulator.col.entry') => $entry,
					pfb_text('diagnostics.simulator.col.feed') => (string) ($feed['feed'] ?? ''),
					pfb_text('diagnostics.simulator.col.feed_entry') => ($feed['entry'] ?? '') === $entry ? '' : (string) ($feed['entry'] ?? ''),
					pfb_text('diagnostics.simulator.col.note') => implode('; ', array_filter($notes, static fn (string $n): bool => $n !== '')),
				];
			}
		}
	}
	return pfb_simulator_rows($rows, $target);
}

/**
 * The firewall's steps: one for each address, as the Outpost simulates pf's loaded rules, plus the translated final tuple when a single
 * address was translated.
 *
 * @param array<string, mixed> $lists Core's ip_lists segment, with the addresses to connect to
 * @param string $target what the header shows, so that no step names it again
 * @return array{list<array{phase: string, id: string, title: string, status: string, text: string, tables: list<list<array<string, string>>>}>, string}
 */
function pfb_simulator_firewall(array $lists, string $target, string $client, array $traffic, callable $call, callable $rules): array {
	$step = static fn (string $address, string $status, string $text, array $rows = []): array => [
		'phase' => 'firewall',
		'id' => 'firewall',
		'title' => pfb_text('diagnostics.simulator.firewall.title') . (in_array($address, ['', $target], TRUE) ? '' : ": {$address}"),
		'status' => $status,
		'text' => $text,
		'tables' => $rows === [] ? [] : [$rows],
	];
	$addresses = array_column($lists['details'] ?? [], 'address');
	if ($addresses === []) {
		return [[$lists['code'] === 'no_address'
			? $step('', 'skipped', pfb_text('diagnostics.simulator.firewall.no_address'))
			: $step('', 'unknown', pfb_text('diagnostics.simulator.firewall.addresses_unknown'))], ''];
	}
	if ($client === '') {
		return [[$step('', 'unknown', pfb_text('diagnostics.simulator.firewall.need_client'))], ''];
	}
	if ($traffic['interface'] === '') {
		return [[$step('', 'unknown', pfb_text('diagnostics.simulator.firewall.need_interface'))], ''];
	}
	$steps = [];
	$down = NULL;
	$finalTuple = '';
	$tested = array_slice($addresses, 0, PFB_SIMULATOR_ADDRESSES);
	foreach ($tested as $address) {
		if (is_ipaddrv4($address) !== is_ipaddrv4($client)) {
			$steps[] = $step($address, 'unknown', is_ipaddrv4($address)
			    ? pfb_text('diagnostics.simulator.firewall.need_ipv4')
			    : pfb_text('diagnostics.simulator.firewall.need_ipv6'));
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
			$failure = pfb_core_failure_text($reply);
			if ($failure === NULL) {
				[$fwStatus, $fwText, $fwRows, $translated] = pfb_simulator_path($reply['body'], $rules(), $packet);
				$steps[] = $step($address, $fwStatus, $fwText, $fwRows) + ['rule' => pfb_simulator_decider($reply['body'], $address), 'packet' => $packet];
				if (count($tested) === 1 && $translated !== '') {
					$finalTuple = $translated;
				}
				continue;
			}
			$down = $reply['status'] === 0 ? $failure : NULL; // the others would wait as long
		}
		$steps[] = $step($address, 'unknown', pfb_text('diagnostics.simulator.firewall.failed', ['reason' => $failure]));
	}
	if (($more = count($addresses) - PFB_SIMULATOR_ADDRESSES) > 0) {
		$steps[] = $step(
			pfb_text('diagnostics.simulator.firewall.more_title', ['count' => (string) $more]),
			'unknown',
			pfb_text('diagnostics.simulator.firewall.more_text', ['limit' => (string) PFB_SIMULATOR_ADDRESSES])
		);
	}
	return [$steps, $finalTuple];
}

/** Localized reason why fwsim could not determine a step. */
function pfb_simulator_fw_why(string $code): string {
	$normalized = (string) preg_replace('/^(pf_field|iface)_.+/', '$1', $code);
	return match ($normalized) {
		'source_port'     => pfb_text('diagnostics.simulator.fw.why.source_port'),
		'port'            => pfb_text('diagnostics.simulator.fw.why.port'),
		'address'         => pfb_text('diagnostics.simulator.fw.why.address'),
		'set', 'table'    => pfb_text('diagnostics.simulator.fw.why.table'),
		'translation'     => pfb_text('diagnostics.simulator.fw.why.translation'),
		'may_not_change'  => pfb_text('diagnostics.simulator.fw.why.may_not_change'),
		'route'           => pfb_text('diagnostics.simulator.fw.why.route'),
		'one_of_routes'   => pfb_text('diagnostics.simulator.fw.why.one_of_routes'),
		'order'           => pfb_text('diagnostics.simulator.fw.why.order'),
		'to_itself'       => pfb_text('diagnostics.simulator.fw.why.to_itself'),
		'passed_twice'    => pfb_text('diagnostics.simulator.fw.why.passed_twice'),
		'tag'             => pfb_text('diagnostics.simulator.fw.why.tag'),
		'proxy'           => pfb_text('diagnostics.simulator.fw.why.proxy'),
		'anchor'          => pfb_text('diagnostics.simulator.fw.why.anchor'),
		'anchor_table'    => pfb_text('diagnostics.simulator.fw.why.anchor_table'),
		'route_socket'    => pfb_text('diagnostics.simulator.fw.why.route_socket'),
		'route_interface' => pfb_text('diagnostics.simulator.fw.why.route_interface'),
		'ipsec'           => pfb_text('diagnostics.simulator.fw.why.ipsec'),
		'ipsec_no_sa'     => pfb_text('diagnostics.simulator.fw.why.ipsec_no_sa'),
		'ipsec_maybe'     => pfb_text('diagnostics.simulator.fw.why.ipsec_maybe'),
		'ipsec_unread'    => pfb_text('diagnostics.simulator.fw.why.ipsec_unread'),
		'synproxy', 'tcp_flags', 'action', 'pool', 'icmp_code', 'af_to', 'map_e', 'set_name', 'pf_field', 'iface'
			=> pfb_text('diagnostics.simulator.fw.why.option'),
		default => rtrim(pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]), '.'),
	};
}

/**
 * An fwsim.Result (go/fwsim/model.go) in words. Its kinds are numbers, in the order that model.go declares them.
 *
 * @param array<int|string, string> $names the descriptions of pf's rules, by number
 * @param array<string, mixed> $packet what was asked
 * @return array{string, string, list<array<string, string>>, string} the status, the sentence, a row for each step, and the translated final tuple ('' if unchanged)
 */
function pfb_simulator_path(array $result, array $names, array $packet): array {
	$assume = static fn (string $code): string => match ($code) {
		'pf_limit'             => pfb_text('diagnostics.simulator.fw.assume.pf_limit'),
		'once'                 => pfb_text('diagnostics.simulator.fw.assume.once'),
		'endpoint_independent' => pfb_text('diagnostics.simulator.fw.assume.endpoint_independent'),
		'source_address'       => pfb_text('diagnostics.simulator.fw.assume.source_address'),
		default                => $code,
	};
	$ruleName = static fn (string $id): string => $id === '' ? ''
	    : (preg_match('~^filter/([0-9]+)$~D', $id, $m) === 1 && isset($names[$m[1]]) ? $names[$m[1]] : $id);
	$joinAssumes = static fn (array $codes): string => implode(', ', array_map($assume, array_unique($codes)));
	$at = static function (array $end): string {
		$port = ($end['Port']['First'] ?? 0) !== 0 && $end['Port']['First'] === $end['Port']['Last'] ? ":{$end['Port']['First']}" : '';
		return match (TRUE) {
			$end['Addr'] !== '' => $port !== '' && is_ipaddrv6($end['Addr']) ? "[{$end['Addr']}]" : $end['Addr'],
			!empty($end['Among']) => pfb_text('diagnostics.simulator.fw.one_of', ['addrs' => implode(', ', $end['Among'])]),
			default => pfb_text('diagnostics.simulator.fw.firewall_addr'),
		} . $port;
	};
	$ends = static fn (array $of): array => array_map(static fn (array $end): array => [$end['Addr'], $end['Among'] ?? [], $end['Port'] ?? ['First' => 0, 'Last' => 0]],
	    [$of['Src'], $of['Dst']]);
	$routes = static fn (array $step): string => implode(', ', array_map(static fn (array $r): string => match ($r['Kind']) {
		1 => pfb_text('diagnostics.simulator.fw.route.none'),
		2 => pfb_text('diagnostics.simulator.fw.route.local'),
		default => $r['NextHop'] === ''
			? pfb_text('diagnostics.simulator.fw.route.out', ['interface' => (string) $r['Out']])
			: pfb_text('diagnostics.simulator.fw.route.out_via', ['interface' => (string) $r['Out'], 'nexthop' => (string) $r['NextHop']]),
	}, $step['Routes'] ?? []));
	$actions = [
		pfb_text('diagnostics.simulator.fw.action.none'),
		pfb_text('diagnostics.simulator.fw.action.pass'),
		pfb_text('diagnostics.simulator.fw.action.block'),
		pfb_text('diagnostics.simulator.fw.action.reject'),
	];
	$last = $rows = $given = [];
	$routed = '';
	$before = $ends($packet);
	foreach ($result['Steps'] ?? [] as $step) {
		if ($step['Kind'] === 1 && $step['Why'] === '' && $step['Rule'] === '') {
			continue; // no translation rule matched
		}
		$where = match ($step['Point'] ?? -1) {
			0 => ($step['After']['In'] ?? '') === ''
				? pfb_text('diagnostics.simulator.fw.point.in')
				: pfb_text('diagnostics.simulator.fw.point.in_on', ['interface' => (string) $step['After']['In']]),
			1 => pfb_text('diagnostics.simulator.fw.point.routing'),
			2 => pfb_text('diagnostics.simulator.fw.point.local'),
			3 => pfb_text('diagnostics.simulator.fw.point.forward'),
			4 => pfb_text('diagnostics.simulator.fw.point.output'),
			5 => pfb_text('diagnostics.simulator.fw.point.out'),
			default => '?',
		};
		$moved = $step['Kind'] === 1 && $step['Why'] === '' && $ends($step['After']) !== $before;
		$held = array_filter($step['Sets'] ?? [], static fn (array $set): bool => $set['Is'] === 2);
		$assumed = $step['Assumes'] ?? [];
		$route = $step['Why'] === '' ? $routes($step) : '';
		$rows[] = [
			pfb_text('diagnostics.simulator.col.where') => $where,
			pfb_text('diagnostics.simulator.col.result') => match (TRUE) {
				$step['Why'] !== ''  => pfb_text('diagnostics.simulator.fw.step.unknown', ['why' => pfb_simulator_fw_why($step['Why'])]),
				$step['Kind'] === 2  => $route,
				$step['Kind'] === 1  => $moved ? pfb_text('diagnostics.simulator.fw.step.translated') : pfb_text('diagnostics.simulator.fw.step.not_translated'),
				default              => $actions[$step['Action']] ?? '?',
			},
			pfb_text('diagnostics.simulator.col.rule') => $step['Kind'] === 2 ? '' : $ruleName($step['Rule']),
			pfb_text('diagnostics.simulator.col.list') => implode(', ', array_map(static fn (array $set): string => trim($set['Set'], '<>'), $held)),
			pfb_text('diagnostics.simulator.col.entry') => implode(', ', array_map(static fn (array $set): string => (string) (($set['Entry'] ?? '') === '' ? $set['Addr'] : $set['Entry']), $held)),
			pfb_text('diagnostics.simulator.col.translated_to') => $moved ? $at($step['After']['Src']) . ' → ' . $at($step['After']['Dst']) : '',
			pfb_text('diagnostics.simulator.col.route') => $step['Kind'] === 2 || $route === $routed ? '' : $route, // of a rule with a gateway
			pfb_text('diagnostics.simulator.col.provided') => $result['Verdict'] === 1 ? '' : $joinAssumes($assumed), // the sentence of a pass has them
		];
		$routed = $step['Kind'] === 2 ? $route : $routed;
		$before = $ends($step['After']);
		$given = [...$given, ...$assumed];
		$last = $step;
	}
	[$status, $text] = match ($result['Verdict']) {
		1 => ['pass', $given === [] ? '' : pfb_text('diagnostics.simulator.fw.verdict.pass_provided', ['conditions' => $joinAssumes($given)])],
		2, 3, 4 => ['blocked', ''],
		default => ['unknown', $rows === [] ? pfb_text('diagnostics.simulator.fw.verdict.unknown', ['why' => pfb_simulator_fw_why($last['Why'] ?? '')]) : ''],
	};
	$translated = '';
	if (isset($result['After']['Src'], $result['After']['Dst'])) {
		$beforeAt = $at($packet['Src']) . ' → ' . $at($packet['Dst']);
		$afterAt = $at($result['After']['Src']) . ' → ' . $at($result['After']['Dst']);
		if ($afterAt !== $beforeAt) {
			$translated = $afterAt;
		}
	}
	return [$status, $text, pfb_simulator_rows($rows, (string) $packet['Dst']['Addr']), $translated];
}

/** The number of the rule that lets the connection in or stops it there; '' when another one or the route decides, or when a port forward sends it to another address first. */
function pfb_simulator_decider(array $result, string $address): string {
	$filters = array_values(array_filter($result['Steps'] ?? [], static fn (array $step): bool => $step['Kind'] === 0));
	$step = ($result['Verdict'] === 1 ? reset($filters) : end($filters)) ?: [];
	return in_array($result['Verdict'], [1, 2, 3], TRUE) && ($step['Point'] ?? -1) === 0 && $step['Why'] === '' && $step['After']['Dst']['Addr'] === $address
	    && preg_match('~^filter/([0-9]+)$~D', $step['Rule'], $m) === 1 ? $m[1] : '';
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

/** The trackers of the same rules, by which the configuration knows them. @param list<string> $lines @return array<int, string> */
function pfb_simulator_trackers(array $lines): array {
	$trackers = [];
	foreach ($lines as $line) {
		if (preg_match('/^@([0-9]+)(?:\([0-9]+\))? (?!scrub\b).* ridentifier ([0-9]+)/', $line, $m) === 1) {
			$trackers[(int) $m[1]] = $m[2];
		}
	}
	return $trackers;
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
		return ['alert', $qtype === 'AAAA'
			? pfb_text('diagnostics.simulator.verdict.no_ipv6')
			: pfb_text('diagnostics.simulator.verdict.no_ipv4')];
	}
	if (array_diff($dns, ['unknown']) !== []) {
		return ['blocked', pfb_text('diagnostics.simulator.verdict.dns_blocked')];
	}
	if ($dns !== [] || array_diff($firewall, ['pass', 'blocked']) !== []) {
		return ['unknown', pfb_text('diagnostics.simulator.verdict.unknown')];
	}
	return match (array_values(array_unique($firewall))) {
		['pass'] => ['pass', pfb_text('diagnostics.simulator.verdict.pass')],
		['blocked'] => ['blocked', pfb_text('diagnostics.simulator.verdict.firewall_blocked')],
		default => ['alert', pfb_text('diagnostics.simulator.verdict.partial')],
	};
}

/** One of Core's findings. */
function pfb_simulator_finding(array $finding): string {
	$layer = (string) ($finding['layer'] ?? '');
	$code = (string) ($finding['code'] ?? '');
	$params = $finding['params'] ?? [];
	$policy = pfb_simulator_policy((string) ($params['policy'] ?? ''));
	$name = (string) ($params['name'] ?? '');
	$rcode = (string) ($params['rcode'] ?? '');
	$because = implode(', ', array_map('pfb_simulator_title', array_filter(explode(',', (string) ($params['because'] ?? '')), static fn (string $s): bool => $s !== '')));

	return trim(match ($layer) {
		'' => match ($code) {
			'none'  => pfb_text('diagnostics.simulator.finding.none'),
			default => pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
		},
		'dns' => match ($code) {
			'blocked'           => pfb_text('diagnostics.simulator.finding.dns.blocked', ['policy' => $policy]),
			'cname_blocked'     => pfb_text('diagnostics.simulator.finding.dns.cname_blocked', ['policy' => $policy, 'name' => $name]),
			'no_aaaa'           => pfb_text('diagnostics.simulator.finding.dns.no_aaaa', ['policy' => $policy]),
			'safesearch'        => pfb_text('diagnostics.simulator.finding.dns.safesearch', ['policy' => $policy]),
			'refused'           => pfb_text('diagnostics.simulator.finding.dns.refused'),
			'no_reply'          => pfb_text('diagnostics.simulator.finding.dns.no_reply'),
			'resolution_failed' => $rcode !== ''
				? pfb_text('diagnostics.simulator.finding.dns.resolution_failed_rcode', ['rcode' => $rcode])
				: pfb_text('diagnostics.simulator.finding.dns.resolution_failed'),
			'no_record'         => pfb_text('diagnostics.simulator.finding.dns.no_record'),
			'unknown'           => pfb_text('diagnostics.simulator.finding.dns.unknown', ['because' => $because]),
			default             => pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
		},
		'ip' => match ($code) {
			'blocked'          => pfb_text('diagnostics.simulator.finding.ip.blocked'),
			'some_blocked'     => pfb_text('diagnostics.simulator.finding.ip.some_blocked'),
			'firewall_decides' => pfb_text('diagnostics.simulator.finding.ip.firewall_decides'),
			'unknown'          => pfb_text('diagnostics.simulator.finding.ip.unknown'),
			'not_resolved'     => pfb_text('diagnostics.simulator.finding.ip.not_resolved'),
			default            => pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
		},
		default => pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
	});
}

/**
 * The box that says how to turn the result around (issue #6739), with the link that opens it; '' where no change is certain to do that.
 *
 * Core names the changes of lists and settings, this page those of the firewall's own rules. What blocks the target twice needs a change for each.
 *
 * @param array<string, mixed> $answer Core's
 * @param list<array<string, mixed>> $firewall pfb_simulator_firewall()'s steps
 * @param callable(string, array, ?string, int): array{status: int, body: ?array, error: ?string} $call pfb_core_call()
 * @param callable(): array<int|string, string> $rules
 * @param callable(): array<int|string, string> $trackers
 */
function pfb_simulator_changes_html(array $answer, string $status, array $firewall, array $traffic, callable $call, callable $rules, callable $trackers): string {
	$allow = $status === 'blocked';
	if ((!$allow && $status !== 'pass') || ($answer['input']['direction'] ?? '') === 'ingress') {
		return '';
	}
	$client = (string) ($answer['input']['client'] ?? '');
	$sets = array_column($answer['segments'], NULL, 'id')['ip_lists']['details'][0]['sets'] ?? [];
	if (!$allow && $answer['input']['kind'] === 'address' && in_array('unlocked', array_column($sets, 'state'), TRUE)) { // a temporary unlock ends by itself
		return '';
	}
	$some = static fn (string $line): bool => $line !== '';
	$changes = static fn (string $layer): array => array_filter($answer['changes'] ?? [], static fn (array $c): bool => $c['layer'] === $layer && (($c['action'] ?? '') === 'deny') !== $allow);
	$core = static fn (string $layer): array => array_filter(array_map('pfb_simulator_change_html', $changes($layer)), $some);
	// Only pf's rules say what becomes of the connection when the tables of the lists change: another rule can stop it too, or theirs is not for it
	$listed = static function () use ($allow, $sets, $firewall, $client, $changes, $core, $call): array {
		if ($changes('ip') === [] || $client === '') {
			return $core('ip');
		}
		$tables = $allow ? array_column(array_filter($sets, static fn (array $set): bool => $set['effect'] === 'blocks'), 'table')
			: array_map(static fn (array $c): string => "pfB_{$c['group']}_" . (str_contains($c['entry'], ':') ? 'v6' : 'v4'), $changes('ip'));
		$reply = isset($firewall[0]['packet']) ? $call('SimulateFirewall', $firewall[0]['packet'] + ['Tables' => (object) array_fill_keys($tables, !$allow)], NULL, 10) : [];
		return in_array($reply['body']['Verdict'] ?? 0, $allow ? [1] : [2, 3], TRUE) ? $core('ip') : [];
	};
	$stopped = array_column($answer['diagnosis'], 'layer');
	$states = array_unique(array_column($firewall, 'status'));
	$decided = array_unique(array_column($firewall, 'rule'));
	$rule = count($decided) === 1 ? $decided[0] : '';
	$ruled = array_filter([$rule === '' ? '' : pfb_simulator_rule_html($allow, $rules()[$rule] ?? '', $trackers()[$rule] ?? '', $client, $traffic)], $some);

	if (!$allow) {
		$parts = [$answer['input']['kind'] === 'address' ? [...$ruled, ...$listed()] : $core('dns')];
	} else {
		$parts = in_array('dns', $stopped, TRUE) ? [$core('dns')] : [];
		if (in_array('blocked', $states, TRUE)) {
			$parts[] = $states !== ['blocked'] ? [] : ($ruled ?: $listed());
		} elseif (in_array('ip', $stopped, TRUE) && $states !== ['pass']) {
			$parts[] = $listed();
		}
	}
	if ($parts === [] || in_array([], $parts, TRUE)) {
		return '';
	}
	return pfb_simulator_change_box($allow, (string) $answer['input']['target'], $parts, array_merge(...$parts) !== $ruled);
}

/** The link and its box. @param list<array<int, string>> $parts the lines of each change that is needed; $update is whether one waits for the next Update */
function pfb_simulator_change_box(bool $allow, string $target, array $parts, bool $update): string {
	$title = $allow ? pfb_text_html('diagnostics.simulator.change.allow', ['target' => $target]) : pfb_text_html('diagnostics.simulator.change.block', ['target' => $target]);
	$both = count($parts) > 1 ? '<p>' . pfb_text_html('diagnostics.simulator.change.both') . '</p>' : '';
	$lists = implode('', array_map(static fn (array $lines): string => '<ul><li>' . implode('</li><li>', $lines) . '</li></ul>', $parts));
	$applies = $update ? '<p class="small">' . pfb_text_html('diagnostics.simulator.change.applies') . '</p>' : '';
	return '<button type="button" class="pfb-sim-how" popovertarget="pfb-sim-change">' . pfb_text_html('diagnostics.simulator.change.link') . '</button>'
	    . "<div popover id=\"pfb-sim-change\" class=\"alert alert-info pfb-sim-change\"><strong>{$title}</strong>{$both}{$lists}{$applies}</div>";
}

/** One of Core's changes: whom it affects and what to do, with the link; '' when what it names is no longer there. */
function pfb_simulator_change_html(array $change): string {
	$link = static fn (string $url, string $name): string => '<a href="' . htmlspecialchars($url) . '">' . htmlspecialchars($name) . '</a>';
	$names = array_map(static fn (string $id): string => pfb_policy_names()[$id] ?? $id, $change['policies'] ?? []);
	$who = match (count($names)) {
		0 => pfb_text_html('diagnostics.simulator.change.everyone'),
		1 => pfb_text_html('diagnostics.simulator.change.policy', ['policy' => $names[0]]),
		default => pfb_text_html('diagnostics.simulator.change.policies', ['policies' => implode(', ', $names)]),
	};
	$entry = (string) ($change['entry'] ?? '');
	$gtype = $change['layer'] === 'dns' ? 'dnsbl' : (str_contains($entry, ':') ? 'ipv6' : 'ipv4');
	if ($change['code'] === 'turn_off') {
		$policy = (string) ($change['policy'] ?? '');
		return "{$who} " . pfb_text_html('diagnostics.simulator.change.turn_off', [], ['link' => match (TRUE) {
			$policy !== ''                         => $link(PFB_GROUP_POLICIES_PAGE . '?act=policy&id=' . rawurlencode($policy), pfb_policy_names()[$policy] ?? $policy),
			$change['feature'] === 'safeSearchDoh' => $link('/pfblockerng/pfblockerng_dnsbl.php', pfb_text('tab.dnsbl')),
			default                                => $link('/pfblockerng/pfblockerng_safesearch.php', pfb_text('tab.dnsbl_safesearch')),
		}]);
	}
	if (($change['list'] ?? '') !== '') {
		$name = array_column(pfb_shared_feeds_stored("feeds/{$gtype}", 0), 'name', 'id')[$change['list']] ?? NULL;
		if ($name === NULL) {
			return '';
		}
		$to = $link(pfb_feed_url($gtype, $change['list']), $name);
		return "{$who} " . match (TRUE) {
			$change['code'] === 'remove_entry' => pfb_text_html('diagnostics.simulator.change.remove', ['entry' => $entry], ['link' => $to]),
			$gtype === 'dnsbl' => pfb_text_html('diagnostics.simulator.change.list', [], ['link' => $to]),
			default => pfb_text_html('diagnostics.simulator.change.list_address', ['address' => $entry], ['link' => $to]),
		};
	}
	$groups = pfb_shared_feeds_stored("feeds/{$gtype}", 1);
	if (($change['group'] ?? '') === '') { // no group is on Exempt
		return "{$who} " . pfb_text_html('diagnostics.simulator.change.new_exempt', ['address' => $entry],
		    ['link' => $link(pfb_group_url($gtype, count($groups)), pfb_text('diagnostics.simulator.change.new_group'))]);
	}
	$row = array_search($change['group'], array_map(static fn (mixed $g): string => is_array($g) ? (string) ($g['aliasname'] ?? '') : '', $groups), TRUE);
	if ($row === FALSE) {
		return '';
	}
	$to = $link(pfb_group_url($gtype, (int) $row), $change['group']);
	return "{$who} " . match (TRUE) {
		$gtype !== 'dnsbl'             => pfb_text_html('diagnostics.simulator.change.group_address', ['address' => $entry], ['link' => $to]),
		$change['action'] === 'permit' => pfb_text_html('diagnostics.simulator.change.group_permit', [], ['link' => $to]),
		default                        => pfb_text_html('diagnostics.simulator.change.group_deny', [], ['link' => $to]),
	};
}

/**
 * The rule that turns around what a rule of the user's, or pfSense's default for want of one, decides.
 *
 * @param string $descr what pf calls the rule that decides
 * @return string the line, '' where there is none
 */
function pfb_simulator_rule_html(bool $allow, string $descr, string $tracker, string $client, array $traffic): string {
	$rules = config_get_path('filter/rule', []);
	$who = pfb_text_html('diagnostics.simulator.change.client') . ' ';
	$link = static fn (string $query, string $name): string => '<a href="/firewall_rules_edit.php?' . htmlspecialchars($query) . '">' . htmlspecialchars($name) . '</a>';
	$before = -1; // the user's rules of an interface are read from the top, and `after` is the place of the one above
	foreach ($rules as $at => $rule) {
		if (!is_array($rule) || isset($rule['floating']) || ($rule['interface'] ?? '') !== $traffic['key']) {
			continue;
		}
		if ($tracker === '' || (string) ($rule['tracker'] ?? '') !== $tracker) {
			$before = $at;
			continue;
		}
		if (pfb_rule_is_pfb_owned($rule)) {
			return '';
		}
		// The next Update can move it below the rule that decides (pfb_dot_rule_placed() for the DoT/DoQ rule)
		[$floats, $order] = [PfbConfig::read('ip/enable_float') === PfbToggle::On, PfbConfig::read('ip/pass_order')];
		$moves = str_starts_with($rule['descr'] ?? '', PFB_DOT_BLOCK_DESCR_PFX) ? $floats || !in_array($order, ['order_1', 'order_2'], TRUE)
			: !$floats && in_array($order, $allow ? ['order_4'] : ['order_1', 'order_2', 'order_3'], TRUE);
		$to = $link(http_build_query(['if' => $traffic['key'], 'after' => $before]), ($rule['descr'] ?? '') ?: $descr ?: pfb_text('diagnostics.simulator.change.unnamed_rule'));
		return $moves ? '' : $who . ($allow ? pfb_text_html('diagnostics.simulator.change.pass_above', ['client' => $client], ['link' => $to])
			: pfb_text_html('diagnostics.simulator.change.block_above', ['client' => $client], ['link' => $to]));
	}
	return $allow && $traffic['key'] !== '' && preg_match('/^Default deny rule IPv[46]$/D', $descr) === 1
		? $who . pfb_text_html('diagnostics.simulator.change.pass_on', ['client' => $client], ['link' => $link(http_build_query(['if' => $traffic['key']]), $traffic['name'])]) : '';
}

/** The simulation as plain text, to copy. */
function pfb_simulator_report(array $sim): string {
	$findings = !empty($sim['omit_findings']) ? [] : array_map(static fn (string $f): string => "- {$f}", $sim['findings']);
	$lines = [pfb_text('diagnostics.simulator.report.header'), ...$sim['input'], '', $sim['verdict'], ...$findings, ''];
	foreach ($sim['steps'] as $i => $step) {
		[$word] = pfb_simulator_status_label($step['status']);
		$lines[] = ($i + 1) . ". {$step['title']} [{$word}]" . ($step['text'] === '' ? '' : ": {$step['text']}");
		foreach (array_merge(...$step['tables']) as $row) {
			$cells = array_filter($row, static fn (string $cell): bool => $cell !== '');
			$lines[] = '   - ' . implode('; ', array_map(static fn (string $label, string $cell): string => "{$label}: {$cell}", array_keys($cells), $cells));
		}
	}
	return implode("\n", $lines) . "\n";
}

/** The simulation as the page shows it. */
function pfb_simulator_html(array $sim): string {
	$h = static fn (string $text): string => htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
	$table = static fn (array $rows): string => '<table class="table table-condensed pfb-sim-table"><thead><tr>'
		. implode('', array_map(static fn (string $label): string => '<th>' . $h($label) . '</th>', array_keys($rows[0]))) . '</tr></thead><tbody>'
		. implode('', array_map(static fn (array $row): string => '<tr>' . implode('', array_map(
			static fn (string $label, string $cell): string => '<td data-label="' . $h($label) . '">' . $h($cell) . '</td>', array_keys($row), $row)) . '</tr>', $rows))
		. '</tbody></table>';

	$phaseTitles = [
		'dns'      => pfb_text('diagnostics.simulator.phase.dns'),
		'ip'       => pfb_text('diagnostics.simulator.phase.ip'),
		'firewall' => pfb_text('diagnostics.simulator.phase.firewall'),
	];
	$byPhase = ['dns' => [], 'ip' => [], 'firewall' => []];
	foreach ($sim['steps'] as $step) {
		$phase = $step['phase'] ?? 'dns';
		$byPhase[$phase][] = $step;
	}

	$phasesHtml = '';
	$stepNumber = 1;
	foreach ($byPhase as $phaseKey => $phaseSteps) {
		if ($phaseSteps === []) {
			continue;
		}
		$itemsHtml = '';
		foreach ($phaseSteps as $step) {
			[$word, $class] = pfb_simulator_status_label($step['status']);
			$autoOpen = in_array($step['status'], ['blocked', 'alert', 'error', 'unknown'], TRUE);
			$detailHtml = implode('', array_map($table, $step['tables']));
			$detailsBlock = $detailHtml === '' ? '' : '<details' . ($autoOpen ? ' open' : '') . '><summary>' . $h(pfb_text('diagnostics.simulator.result.details')) . '</summary>' . $detailHtml . '</details>';
			$itemsHtml .= '<li class="pfb-sim-step pfb-sim-step--' . $h($step['status']) . '" value="' . $stepNumber . '">'
			    . '<div class="pfb-sim-step-head"><strong>' . $h($step['title']) . '</strong> '
			    . '<span class="label label-' . $class . '">' . $h($word) . '</span> '
			    . '<span class="pfb-sim-step-text">' . $h($step['text']) . '</span></div>'
			    . $detailsBlock . "</li>\n";
			$stepNumber++;
		}
		$phasesHtml .= '<section class="pfb-sim-phase" data-phase="' . $h($phaseKey) . '"><h4>' . $h($phaseTitles[$phaseKey] ?? $phaseKey) . '</h4>'
		    . '<ol class="pfb-sim-steps">' . $itemsHtml . "</ol></section>\n";
	}

	$metaItems = '';
	foreach ($sim['fields'] as $item) {
		$metaItems .= '<div class="pfb-sim-meta-item"><dt>' . $h($item['label']) . '</dt><dd>' . $h($item['value']) . '</dd></div>';
	}

	$class = ['pass' => 'success', 'blocked' => 'danger'][$sim['status']] ?? 'warning';
	$findingsHtml = !empty($sim['omit_findings']) || $sim['findings'] === [] ? ''
	    : '<ul>' . implode('', array_map(static fn (string $finding): string => '<li>' . $h($finding) . '</li>', $sim['findings'])) . '</ul>';
	return '<div class="panel panel-default" id="pfb-sim-result"><div class="panel-heading"><h2 class="panel-title">' . $h(pfb_text('diagnostics.simulator.result.title')) . "</h2></div>\n"
	    . "<div class=\"panel-body\" style=\"padding: 12px;\">\n"
	    . "<dl class=\"pfb-sim-meta\">{$metaItems}</dl>\n"
	    . "<div class=\"alert alert-{$class}\" id=\"pfb-sim-verdict\"><strong>" . $h($sim['verdict']) . "</strong>{$findingsHtml}" . ($sim['changes'] ?? '') . "</div>\n"
	    . '<h3>' . $h(pfb_text('diagnostics.simulator.result.steps')) . "</h3><div id=\"pfb-sim-steps\">{$phasesHtml}</div>\n"
	    . '<label for="pfb-sim-report">' . $h(pfb_text('diagnostics.simulator.result.report')) . '</label>'
	    . '<textarea id="pfb-sim-report" class="form-control" rows="5" readonly="readonly">' . $h(pfb_simulator_report($sim)) . "</textarea>\n"
	    . '<button type="button" id="pfb-sim-copy" class="btn btn-info btn-sm"><i class="fa-regular fa-copy icon-embed-btn" aria-hidden="true"></i>' . $h(pfb_text('diagnostics.simulator.result.copy')) . '</button>'
	    . " <span id=\"pfb-sim-copied\" role=\"status\"></span></div></div>\n";
}
