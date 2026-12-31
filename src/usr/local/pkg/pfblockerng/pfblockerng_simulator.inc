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
 * @return array{array<string, string|int>, array{proto: string, port: int, interface: string, from: string}, list<string>} the interface is the
 *   system's name, 'self' for the firewall itself, or '' when it is not known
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
	$from = match ($interface) {
		'' => '',
		'self' => pfb_text('diagnostics.simulator.origin.self'),
		default => pfb_text('diagnostics.simulator.origin.interface', [
			'interface' => $interfaces[array_search($interface, array_map($device, array_combine(array_keys($interfaces), array_keys($interfaces))), TRUE)] ?? $interface,
		]),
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
 * @return array{error: string}|array{input: list<string>, meta: array{tuple: string, final_tuple: string, items: list<array{label: string, value: string}>},
 *   status: string, verdict: string, findings: list<string>, omit_findings: bool,
 *   steps: list<array{phase: string, id: string, title: string, status: string, text: string, details: list<string>,
 *     groups?: list<array{heading: string, items: list<string>}>, ordered?: bool, mono?: bool}>,
 *   solutions: list<array{text: string, url: string, page: string, guardrails: list<string>}>}
 */
function pfb_simulate(array $params, array $traffic, callable $call, callable $rules): array {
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
	[$firewall, $finalTuple] = pfb_simulator_firewall($lists, $params['client'] ?? '', $traffic, $call, $rules);
	[$status, $verdict] = pfb_simulator_verdict($answer['diagnosis'], array_column($firewall, 'status'), $params['qtype'],
	    (array_column($answer['segments'], 'details', 'id')['answer']['rcode'] ?? '') !== 'NXDOMAIN');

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
	$src = isset($input['client']) && $input['client'] !== '' ? (string) $input['client'] : '';
	$dst = (string) $input['target'];
	if ($traffic['proto'] !== 'icmp') {
		$dst = (is_ipaddrv6($dst) ? "[{$dst}]" : $dst) . ":{$traffic['port']}";
	}
	$tuple = strtoupper($traffic['proto']) . ' ' . ($src !== '' ? "{$src} → {$dst}" : $dst);

	return [
		'input' => $asked,
		'meta' => ['tuple' => $tuple, 'final_tuple' => $finalTuple, 'items' => $items],
		'status' => $status,
		'verdict' => $verdict,
		'findings' => $findings,
		'omit_findings' => $status === 'pass' && $onlyNone && !$unstopped,
		'steps' => [...$steps, ...$firewall],
		'solutions' => $unstopped ? [] : array_map('pfb_simulator_solution', $answer['solutions']),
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

/** Localized verdict text shared by the `layers` and `cname` segments. */
function pfb_simulator_verdict_code(string $code, string $policy, string $rule): ?string {
	return match ($code) {
		'no_match'        => pfb_text('diagnostics.simulator.step.layers.no_match'),
		'listed'          => $rule !== ''
			? pfb_text('diagnostics.simulator.step.layers.listed', ['policy' => $policy, 'rule' => $rule])
			: pfb_text('diagnostics.simulator.step.layers.listed_other', ['policy' => $policy]),
		'idn_alert'       => pfb_text('diagnostics.simulator.step.layers.idn_alert'),
		'block'           => pfb_text('diagnostics.simulator.step.layers.block', ['policy' => $policy, 'rule' => $rule]),
		'noaaaa'          => pfb_text('diagnostics.simulator.step.layers.noaaaa', ['policy' => $policy]),
		'permit'          => pfb_text('diagnostics.simulator.step.layers.permit', ['policy' => $policy, 'rule' => $rule]),
		'safesearch'      => pfb_text('diagnostics.simulator.step.layers.safesearch', ['policy' => $policy]),
		'bypass'          => pfb_text('diagnostics.simulator.step.layers.bypass', ['policy' => $policy]),
		'bypassed'        => pfb_text('diagnostics.simulator.step.layers.bypassed'),
		'blocking_off'    => pfb_text('diagnostics.simulator.step.layers.blocking_off'),
		'dnsbl_off'       => pfb_text('diagnostics.simulator.step.layers.dnsbl_off'),
		'no_snapshot'     => pfb_text('diagnostics.simulator.step.layers.no_snapshot'),
		'control_command' => pfb_text('diagnostics.simulator.step.layers.control_command'),
		default           => NULL,
	};
}

/** One of Core's segments as a step of the page. */
function pfb_simulator_step(array $segment): array {
	$id = (string) ($segment['id'] ?? '');
	$code = (string) ($segment['code'] ?? '');
	$details = $segment['details'] ?? [];
	$params = $segment['params'] ?? [];
	$policy = pfb_simulator_policy((string) ($params['policy'] ?? ''));
	$rule = (string) ($params['rule'] ?? '');
	$rcode = is_string($details['rcode'] ?? NULL) ? $details['rcode'] : (string) ($params['rcode'] ?? '');
	$because = implode(', ', array_map('pfb_simulator_title', array_filter(explode(',', (string) ($params['because'] ?? '')), static fn (string $s): bool => $s !== '')));

	$text = match ($id) {
		'access' => match ($code) {
			'allowed'     => pfb_text('diagnostics.simulator.step.access.allowed'),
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
		'layers' => pfb_simulator_verdict_code($code, $policy, $rule) ?? pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
		'resolution' => match ($code) {
			'answered'    => pfb_text('diagnostics.simulator.step.resolution.answered'),
			'local'       => pfb_text('diagnostics.simulator.step.resolution.local'),
			'not_needed'  => pfb_text('diagnostics.simulator.step.resolution.not_needed'),
			'resolve_off' => pfb_text('diagnostics.simulator.step.resolution.resolve_off'),
			'no_answer'   => pfb_text('diagnostics.simulator.step.resolution.no_answer'),
			'timeout'     => pfb_text('diagnostics.simulator.step.resolution.timeout'),
			'rcode'       => pfb_text('diagnostics.simulator.step.resolution.rcode', ['rcode' => $rcode]),
			default       => pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
		},
		'cname' => pfb_simulator_verdict_code($code, $policy, $rule) ?? match ($code) {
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
			'answered'   => pfb_text('diagnostics.simulator.step.answer.answered'),
			'nodata'     => pfb_text('diagnostics.simulator.step.answer.nodata'),
			'nxdomain'   => pfb_text('diagnostics.simulator.step.answer.nxdomain'),
			'redirected' => pfb_text('diagnostics.simulator.step.answer.redirected'),
			'blocked'    => pfb_text('diagnostics.simulator.step.answer.blocked'),
			'refused'    => pfb_text('diagnostics.simulator.step.answer.refused'),
			'no_reply'   => pfb_text('diagnostics.simulator.step.answer.no_reply'),
			'rcode'      => pfb_text('diagnostics.simulator.step.answer.rcode', ['rcode' => $rcode]),
			'unknown'    => pfb_text('diagnostics.simulator.step.answer.unknown', ['because' => $because]),
			default      => pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
		},
		'ip_lists' => match ($code) {
			'blocked'          => pfb_text('diagnostics.simulator.step.ip_lists.blocked'),
			'some_blocked'     => pfb_text('diagnostics.simulator.step.ip_lists.some_blocked'),
			'firewall_decides' => pfb_text('diagnostics.simulator.step.ip_lists.firewall_decides'),
			'unknown'          => pfb_text('diagnostics.simulator.step.ip_lists.unknown'),
			'listed'           => pfb_text('diagnostics.simulator.step.ip_lists.listed'),
			'no_match'         => pfb_text('diagnostics.simulator.step.ip_lists.no_match'),
			'no_address'       => pfb_text('diagnostics.simulator.step.ip_lists.no_address'),
			'not_resolved'     => pfb_text('diagnostics.simulator.step.ip_lists.not_resolved'),
			default            => pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
		},
		default => pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
	};

	$step = [
		'phase' => $id === 'ip_lists' ? 'ip' : 'dns',
		'id' => $id,
		'title' => pfb_simulator_title($id),
		'status' => (string) $segment['status'],
		'text' => $text,
		'details' => [],
	];
	if ($id === 'clients') {
		$step['details'] = pfb_simulator_client($details, $code !== 'policies');
	} elseif ($id === 'layers' || $id === 'cname') {
		$step['details'] = array_map('pfb_simulator_layer', $details);
		$step['ordered'] = TRUE;
	} elseif ($id === 'resolution') {
		$step['details'] = pfb_simulator_resolution($details);
	} elseif ($id === 'answer') {
		$step['details'] = array_map(static fn (array $r): string => "{$r['name']} {$r['type']} " . ($r['data'] ?? ''), $details['records'] ?? []);
		$step['mono'] = TRUE;
	} elseif ($id === 'ip_lists') {
		$groups = array_map('pfb_simulator_address_group', $details);
		$step['groups'] = $groups;
		$flat = [];
		foreach ($groups as $g) {
			$flat[] = $g['heading'];
			array_push($flat, ...$g['items']);
		}
		$step['details'] = $flat;
	}
	return $step;
}

/**
 * Who the client is and why skipped policies do not apply. When $includePolicies is true (e.g. bypassed/mac_unknown),
 * also includes the policy list since it is not shown inline in the step summary.
 *
 * @return list<string>
 */
function pfb_simulator_client(array $client, bool $includePolicies = FALSE): array {
	$lines = [];
	if (($client['user'] ?? '') !== '') {
		$lines[] = pfb_text('diagnostics.simulator.client.user', ['user' => (string) $client['user']]);
	}
	if (!empty($client['groups'])) {
		$groups = array_column(pfb_core_policy_clients_settings()['userGroups'], 'name', 'id');
		$lines[] = pfb_text('diagnostics.simulator.client.groups', [
			'groups' => implode(', ', array_map(static fn (string $id): string => $groups[$id] ?? $id, $client['groups'])),
		]);
	}
	if ($includePolicies && !empty($client['policies'])) {
		$lines[] = pfb_text('diagnostics.simulator.client.policies', [
			'policies' => implode(' → ', array_map('pfb_simulator_policy', $client['policies'])),
		]);
	}
	foreach ($client['skipped'] ?? [] as $policy) {
		$name = pfb_simulator_policy($policy['policy']);
		$lines[] = match ($policy['why'] ?? '') {
			'disabled'         => pfb_text('diagnostics.simulator.client.skip.disabled', ['policy' => $name]),
			'missing'          => pfb_text('diagnostics.simulator.client.skip.missing', ['policy' => $name, 'names' => implode(', ', array_column($policy['missing'] ?? [], 'name'))]),
			'not-in-group'     => pfb_text('diagnostics.simulator.client.skip.not_in_group', ['policy' => $name]),
			'outside-schedule' => pfb_text('diagnostics.simulator.client.skip.outside_schedule', ['policy' => $name]),
			default            => pfb_text('diagnostics.simulator.client.skip.other', ['policy' => $name, 'reason' => (string) ($policy['why'] ?? '')]),
		};
	}
	return $lines;
}

/** What one policy, or Baseline, did with the name asked or with a CNAME target. */
function pfb_simulator_layer(array $layer): string {
	$action = $layer['action'] ?? '';
	$entry = static fn (array $m): string => "{$m['entry']} (" . implode(', ', array_unique([$m['group'], $m['feed']])) . ')';
	$parts = [];
	if ($action !== '') {
		$parts[] = match ($action) {
			'block'      => pfb_text('diagnostics.simulator.layer.action.block'),
			'noaaaa'     => pfb_text('diagnostics.simulator.layer.action.noaaaa'),
			'safesearch' => pfb_text('diagnostics.simulator.layer.action.safesearch'),
			'permit'     => pfb_text('diagnostics.simulator.layer.action.permit'),
			'bypass'     => pfb_text('diagnostics.simulator.layer.action.bypass'),
			default      => $action,
		};
	} elseif (isset($layer['name'])) {
		$parts[] = empty($layer['blocked'])
			? pfb_text('diagnostics.simulator.layer.cname.allows', ['name' => (string) $layer['name']])
			: pfb_text('diagnostics.simulator.layer.cname.blocks', ['name' => (string) $layer['name']]);
	} else {
		$parts[] = match (TRUE) {
			!empty($layer['blocked']) => pfb_text('diagnostics.simulator.layer.overridden'),
			isset($layer['match']) || isset($layer['permit']) => pfb_text('diagnostics.simulator.layer.did_not_decide'),
			isset($layer['alert']) => pfb_text('diagnostics.simulator.layer.idn_alert', ['entry' => $entry($layer['alert'])]),
			default => pfb_text('diagnostics.simulator.layer.no_match'),
		};
	}
	if (isset($layer['match'])) {
		$parts[] = pfb_text('diagnostics.simulator.layer.match', ['entry' => $entry($layer['match'])]);
	}
	if (($layer['permit'] ?? '') !== '') {
		$parts[] = pfb_text('diagnostics.simulator.layer.permit', ['permit' => (string) $layer['permit']]);
	}
	if (($layer['temporary'] ?? '') !== '') {
		if ($layer['temporary'] === 'lock') {
			$lock = (string) ($layer['lock'] ?? '');
			$parts[] = $lock !== ''
				? pfb_text('diagnostics.simulator.layer.temp_lock_domain', ['domain' => $lock])
				: pfb_text('diagnostics.simulator.layer.temp_lock');
		} else {
			$parts[] = pfb_text('diagnostics.simulator.layer.temp_unlock');
		}
	}
	if (($layer['redirect'] ?? '') !== '') {
		$parts[] = pfb_text('diagnostics.simulator.layer.redirect', ['target' => (string) $layer['redirect']]);
	}
	foreach ($layer['off'] ?? [] as $off) {
		$parts[] = pfb_text('diagnostics.simulator.layer.feature_off', [
			'feature' => pfb_policy_labels()[$off['feature']] ?? $off['feature'],
			'policy' => pfb_simulator_policy($off['policy']),
		]);
	}
	return pfb_simulator_policy($layer['policy'] ?? '') . ': ' . implode('; ', $parts);
}

/** Each query that was sent, the servers asked and what came back. @return list<string> */
function pfb_simulator_resolution(array $resolution): array {
	$lines = [];
	foreach ($resolution['exchanges'] ?? [] as $exchange) {
		$servers = array_map(static fn (array $s): string => $s['server'] . ' ' . ($s['error'] ?? $s['rcode'] ?? ''), $exchange['servers'] ?? []);
		$lines[] = "{$exchange['name']}: " . (empty($exchange['cached']) ? $exchange['route'] : pfb_text('diagnostics.simulator.resolution.cached'))
		    . ($servers === [] ? '' : ' (' . implode(', ', array_map('trim', $servers)) . ')') . (isset($exchange['rcode']) ? ", {$exchange['rcode']}" : '');
	}
	if (!empty($resolution['chain'])) {
		$lines[] = 'CNAME: ' . implode(' → ', $resolution['chain']);
	}
	return $lines;
}

/** What the sets say of one address, grouped as a heading and its nested set items. @return array{heading: string, items: list<string>} */
function pfb_simulator_address_group(array $address): array {
	$code = (string) ($address['code'] ?? '');
	$codeText = match ($code) {
		'blocked'          => pfb_text('diagnostics.simulator.address.blocked'),
		'firewall_decides' => pfb_text('diagnostics.simulator.address.firewall_decides'),
		'unknown'          => pfb_text('diagnostics.simulator.address.unknown'),
		'listed'           => pfb_text('diagnostics.simulator.address.listed'),
		'no_match'         => pfb_text('diagnostics.simulator.address.no_match'),
		default            => pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
	};
	$heading = $address['address'] . (($address['country'] ?? '') === '' ? '' : " ({$address['country']})") . ': '
	    . ($code === 'unknown' && in_array('sets', $address['unknown'], TRUE)
	        ? pfb_text('diagnostics.simulator.address.unknown_sets_unreadable')
	        : $codeText);
	$items = [];
	foreach ($address['sets'] as $set) {
		$state = (string) ($set['state'] ?? '');
		$stateText = match ($state) {
			'held'       => pfb_text('diagnostics.simulator.set.held', ['entry' => (string) ($set['entry'] ?? '')]),
			'unlocked'   => pfb_text('diagnostics.simulator.set.unlocked', ['until' => date('Y-m-d H:i T', $set['expires'] ?? 0)]),
			'exempt'     => pfb_text('diagnostics.simulator.set.exempt'),
			default      => pfb_text('diagnostics.simulator.set.unknown', [
				'reason' => match ($set['reason'] ?? '') {
					'not_applied' => pfb_text('diagnostics.simulator.set.reason.not_applied'),
					'unreadable'  => pfb_text('diagnostics.simulator.set.reason.unreadable'),
					'not_loaded'  => pfb_text('diagnostics.simulator.set.reason.not_loaded'),
					default       => (string) ($set['reason'] ?? ''),
				},
			]),
		};
		$line = "{$set['table']} (" . ($set['action'] ?? $set['class']) . "): {$stateText}";
		if (!empty($set['feeds'])) {
			$line .= '; ' . pfb_text('diagnostics.simulator.set.feeds', [
				'feeds' => implode(', ', array_map(static fn (array $f): string => "{$f['feed']} ({$f['entry']})", $set['feeds'])),
			]);
		}
		if (isset($set['reputation'])) {
			$line .= '; ' . pfb_text('diagnostics.simulator.set.reputation', ['network' => (string) $set['reputation']['network']]);
		}
		if (($set['scenario'] ?? '') !== '') {
			$line .= "; {$set['scenario']}";
		}
		$items[] = $line . (empty($set['pending']) ? '' : '; ' . pfb_text('diagnostics.simulator.set.pending'));
	}
	return ['heading' => $heading, 'items' => $items];
}

/**
 * The firewall's steps: one for each address, as the Outpost simulates pf's loaded rules, plus the translated final tuple when a single
 * address was translated.
 *
 * @param array<string, mixed> $lists Core's ip_lists segment, with the addresses to connect to
 * @return array{list<array{phase: string, id: string, title: string, status: string, text: string, details: list<string>, ordered?: bool}>, string}
 */
function pfb_simulator_firewall(array $lists, string $client, array $traffic, callable $call, callable $rules): array {
	$step = static fn (string $address, string $status, string $text, array $details = []): array => [
		'phase' => 'firewall',
		'id' => 'firewall',
		'title' => pfb_text('diagnostics.simulator.firewall.title') . ($address === '' ? '' : ": {$address}"),
		'status' => $status,
		'text' => $text,
		'details' => $details,
		'ordered' => TRUE,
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
				[$fwStatus, $fwText, $fwDetails, $translated] = pfb_simulator_path($reply['body'], $rules(), $packet);
				$steps[] = $step($address, $fwStatus, $fwText, $fwDetails);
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
 * @return array{string, string, list<string>, string} the status, the sentence, the details, and the translated final tuple ('' if unchanged)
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
	    : (preg_match('~^filter/([0-9]+)$~D', $id, $m) === 1 && isset($names[$m[1]]) ? "\"{$names[$m[1]]}\"" : $id);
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
	$last = $lines = $given = [];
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
		$rule = $ruleName($step['Rule']);
		if ($step['Why'] !== '') {
			$whyText = pfb_simulator_fw_why($step['Why']);
			$what = $rule === ''
				? pfb_text('diagnostics.simulator.fw.step.unknown', ['why' => $whyText])
				: pfb_text('diagnostics.simulator.fw.step.unknown_by', ['rule' => $rule, 'why' => $whyText]);
		} elseif ($step['Kind'] === 2) {
			$what = $routes($step);
		} elseif ($step['Kind'] === 1) {
			if ($ends($step['After']) === $before) {
				$what = $rule === ''
					? pfb_text('diagnostics.simulator.fw.step.not_translated')
					: pfb_text('diagnostics.simulator.fw.step.not_translated_by', ['rule' => $rule]);
			} else {
				$tuple = $at($step['After']['Src']) . ' → ' . $at($step['After']['Dst']);
				$what = $rule === ''
					? pfb_text('diagnostics.simulator.fw.step.translated', ['tuple' => $tuple])
					: pfb_text('diagnostics.simulator.fw.step.translated_by', ['rule' => $rule, 'tuple' => $tuple]);
			}
		} else {
			$act = $actions[$step['Action']] ?? '?';
			$what = ($rule === '' ? $act : pfb_text('diagnostics.simulator.fw.step.action_by', ['action' => $act, 'rule' => $rule]))
			    . (empty($step['Routes']) ? '' : ", {$routes($step)}"); // a rule with a gateway
		}
		$before = $ends($step['After']);
		foreach ($step['Sets'] ?? [] as $set) {
			if ($set['Is'] === 2) {
				$what .= '; ' . pfb_text('diagnostics.simulator.fw.step.set_holds', [
					'set' => (string) $set['Set'],
					'entry' => ($set['Entry'] ?? '') === '' ? (string) $set['Addr'] : (string) $set['Entry'],
				]);
			}
		}
		$assumed = $step['Assumes'] ?? [];
		$given = [...$given, ...$assumed];
		$lines[] = $assumed === []
			? "{$where}: {$what}"
			: pfb_text('diagnostics.simulator.fw.step.provided', ['step' => "{$where}: {$what}", 'conditions' => $joinAssumes($assumed)]);
		$last = $step;
	}
	$decidedRule = $ruleName($last['Rule'] ?? '');
	[$status, $text] = match ($result['Verdict']) {
		1 => ['pass', $given === []
			? pfb_text('diagnostics.simulator.fw.verdict.pass')
			: pfb_text('diagnostics.simulator.fw.verdict.pass_provided', ['conditions' => $joinAssumes($given)])],
		2 => ['blocked', $decidedRule === ''
			? pfb_text('diagnostics.simulator.fw.verdict.blocked')
			: pfb_text('diagnostics.simulator.fw.verdict.blocked_by', ['rule' => $decidedRule])],
		3 => ['blocked', $decidedRule === ''
			? pfb_text('diagnostics.simulator.fw.verdict.rejected')
			: pfb_text('diagnostics.simulator.fw.verdict.rejected_by', ['rule' => $decidedRule])],
		4 => ['blocked', pfb_text('diagnostics.simulator.fw.verdict.no_route')],
		default => ['unknown', pfb_text('diagnostics.simulator.fw.verdict.unknown', ['why' => pfb_simulator_fw_why($last['Why'] ?? '')])],
	};
	$translated = '';
	if (isset($result['After']['Src'], $result['After']['Dst'])) {
		$beforeAt = $at($packet['Src']) . ' → ' . $at($packet['Dst']);
		$afterAt = $at($result['After']['Src']) . ' → ' . $at($result['After']['Dst']);
		if ($afterAt !== $beforeAt) {
			$translated = $afterAt;
		}
	}
	return [$status, $text, $lines, $translated];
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
	$rule = (string) ($params['rule'] ?? '');
	$name = (string) ($params['name'] ?? '');
	$rcode = (string) ($params['rcode'] ?? '');
	$because = implode(', ', array_map('pfb_simulator_title', array_filter(explode(',', (string) ($params['because'] ?? '')), static fn (string $s): bool => $s !== '')));

	return trim(match ($layer) {
		'' => match ($code) {
			'none'  => pfb_text('diagnostics.simulator.finding.none'),
			default => pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
		},
		'dns' => match ($code) {
			'blocked'           => pfb_text('diagnostics.simulator.finding.dns.blocked', ['policy' => $policy, 'rule' => $rule]),
			'cname_blocked'     => pfb_text('diagnostics.simulator.finding.dns.cname_blocked', ['policy' => $policy, 'name' => $name, 'rule' => $rule]),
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

/** One of Core's solutions, with the page that makes the change. */
function pfb_simulator_solution(array $solution): array {
	$params = $solution['params'] ?? [];
	$feature = (string) ($params['feature'] ?? '');
	$featureLabel = pfb_policy_labels()[$feature] ?? $feature;
	$policyId = (string) ($params['policy'] ?? '');
	$policy = in_array($policyId, ['', 'group-policy.dnsbl.baseline'], TRUE) ? '' : $policyId;
	$policyName = pfb_simulator_policy($policyId);
	$domain = (string) ($params['domain'] ?? '');
	$entry = (string) ($params['entry'] ?? '');
	$client = (string) ($params['client'] ?? '');
	$address = (string) ($params['address'] ?? '');
	$table = (string) ($params['table'] ?? '');
	$code = (string) ($solution['code'] ?? '');

	$text = match ($code) {
		'allow_domain'          => match (TRUE) {
			!pfb_policy_layers() => pfb_text('diagnostics.simulator.solution.allow_domain.no_layers', ['domain' => $domain]),	// also for a policy that is deleted: the Update that applies this ends it
			$policy === ''       => pfb_text('diagnostics.simulator.solution.allow_domain.baseline', ['domain' => $domain]),
			default              => pfb_text('diagnostics.simulator.solution.allow_domain', ['domain' => $domain, 'policy' => $policyName]),
		},
		'end_lock'              => pfb_text('diagnostics.simulator.solution.end_lock', ['domain' => $domain]),
		'turn_off'              => pfb_text('diagnostics.simulator.solution.turn_off', ['feature' => $featureLabel, 'policy' => $policyName]),
		'allow_client'          => pfb_text('diagnostics.simulator.solution.allow_client', ['client' => $client]),
		'exempt_address'        => pfb_text('diagnostics.simulator.solution.exempt_address', ['address' => $address]),
		'remove_custom_entry'   => pfb_text('diagnostics.simulator.solution.remove_custom_entry', ['entry' => $entry, 'table' => $table]),
		'remove_no_aaaa_entry'  => pfb_text('diagnostics.simulator.solution.remove_no_aaaa_entry', ['entry' => $entry]),
		'permit_address'        => pfb_text('diagnostics.simulator.solution.permit_address', ['address' => $address]),
		'end_crowdsec_decision' => pfb_text('diagnostics.simulator.solution.end_crowdsec_decision', ['entry' => $entry]),
		default                 => pfb_text('diagnostics.simulator.unknown_code', ['code' => $code]),
	};

	$family = 'type=' . (is_ipaddrv6($address) ? 'ipv6' : 'ipv4');
	[$url, $page] = match (TRUE) {
		$code === 'end_lock' => ['/pfblockerng/pfblockerng_alerts.php', pfb_text('diagnostics.simulator.page.reports')],
		$code === 'allow_client' => ['/services_unbound_acls.php', pfb_text('diagnostics.simulator.page.unbound_acls')],
		$code === 'end_crowdsec_decision' => ['/pfblockerng/pfblockerng_crowdsec_status.php?lookup=' . rawurlencode($address), pfb_text('diagnostics.simulator.page.crowdsec_status')],
		$solution['layer'] === 'ip' => ["/pfblockerng/pfblockerng_category.php?{$family}", $family === 'type=ipv6'
			? pfb_text('diagnostics.simulator.page.ipv6_groups')
			: pfb_text('diagnostics.simulator.page.ipv4_groups')],
		in_array($code, ['allow_domain', 'remove_no_aaaa_entry'], TRUE) => ['/pfblockerng/pfblockerng_category.php?type=dnsbl', pfb_text('diagnostics.simulator.page.dnsbl_groups')],
		$policy !== '' => [PFB_GROUP_POLICIES_PAGE . '?act=policy&id=' . rawurlencode($policy), pfb_text('diagnostics.simulator.page.group_policy')],
		in_array($feature, ['safeSearch', 'safeSearchYoutube'], TRUE) => ['/pfblockerng/pfblockerng_safesearch.php', pfb_text('diagnostics.simulator.page.safesearch')],
		default => ['/pfblockerng/pfblockerng_dnsbl.php', pfb_text('diagnostics.simulator.page.dnsbl')],
	};

	$guardrails = array_map(static function (array $g): string {
		$gCode = (string) ($g['code'] ?? '');
		$policies = implode(', ', array_map('pfb_simulator_policy', $g['policies'] ?? []));
		return match ($gCode) {
			'ip_block_stays'           => pfb_text('diagnostics.simulator.guardrail.ip_block_stays'),
			'dns_block_stays'          => pfb_text('diagnostics.simulator.guardrail.dns_block_stays'),
			'later_permit_no_effect'   => pfb_text('diagnostics.simulator.guardrail.later_permit_no_effect', ['policies' => $policies]),
			'other_policies_no_effect' => pfb_text('diagnostics.simulator.guardrail.other_policies_no_effect', ['policies' => $policies]),
			'lock_stays'               => pfb_text('diagnostics.simulator.guardrail.lock_stays'),
			'rule_order'               => pfb_text('diagnostics.simulator.guardrail.rule_order'),
			default                    => pfb_text('diagnostics.simulator.unknown_code', ['code' => $gCode]),
		};
	}, $solution['guardrails']);

	return ['text' => $text, 'url' => $url, 'page' => $page, 'guardrails' => $guardrails];
}

/** The simulation as plain text, to copy. */
function pfb_simulator_report(array $sim): string {
	$findings = !empty($sim['omit_findings']) ? [] : array_map(static fn (string $f): string => "- {$f}", $sim['findings']);
	$lines = [pfb_text('diagnostics.simulator.report.header'), ...$sim['input'], '', $sim['verdict'], ...$findings, ''];
	foreach ($sim['steps'] as $i => $step) {
		[$word] = pfb_simulator_status_label($step['status']);
		$lines[] = ($i + 1) . ". {$step['title']} [{$word}]: {$step['text']}";
		foreach ($step['details'] as $detail) {
			$lines[] = "   - {$detail}";
		}
	}
	if ($sim['solutions'] !== []) {
		array_push($lines, '', pfb_text('diagnostics.simulator.report.solutions'));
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
	$list = static fn (array $items, bool $ordered = FALSE, string $class = '', bool $mono = FALSE): string =>
		($ordered ? '<ol' : '<ul') . ($class === '' ? '' : " class=\"{$class}\"") . '>'
		. implode('', array_map(static fn (string $i): string => '<li>' . ($mono ? '<code>' . $h($i) . '</code>' : $h($i)) . '</li>', $items))
		. ($ordered ? '</ol>' : '</ul>');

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
			$detailHtml = '';
			if (!empty($step['groups'])) {
				$groupItems = '';
				foreach ($step['groups'] as $group) {
					$groupItems .= '<li>' . $h($group['heading']) . ($group['items'] === [] ? '' : $list($group['items'])) . '</li>';
				}
				$detailHtml = '<ul>' . $groupItems . '</ul>';
			} elseif ($step['details'] !== []) {
				$ordered = !empty($step['ordered']);
				$listClass = ($step['id'] ?? '') === 'layers' || ($step['id'] ?? '') === 'cname' ? 'pfb-sim-layers' : '';
				$detailHtml = $list($step['details'], $ordered, $listClass, !empty($step['mono']));
			}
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

	$solutions = '';
	foreach ($sim['solutions'] as $solution) {
		$solutions .= '<li>' . $h($solution['text']) . ' ' . pfb_text_html('diagnostics.simulator.solution.open', [], ['link' => '<a href="' . $h($solution['url']) . '">' . $h($solution['page']) . '</a>'])
		    . ($solution['guardrails'] === [] ? '' : $list($solution['guardrails'])) . "</li>\n";
	}

	$meta = $sim['meta'];
	$metaItems = '';
	foreach ($meta['items'] as $item) {
		$metaItems .= '<div class="pfb-sim-meta-item"><dt>' . $h($item['label']) . '</dt><dd>' . $h($item['value']) . '</dd></div>';
	}
	$tupleHtml = '<div class="pfb-sim-tuples"><code class="pfb-sim-tuple">' . $h($meta['tuple']) . '</code>'
	    . ($meta['final_tuple'] === '' ? '' : ' <span class="pfb-sim-translated">' . $h(pfb_text('diagnostics.simulator.result.translated')) . ' <code>' . $h($meta['final_tuple']) . '</code></span>')
	    . '</div>';

	$class = ['pass' => 'success', 'blocked' => 'danger'][$sim['status']] ?? 'warning';
	$findingsHtml = !empty($sim['omit_findings']) || $sim['findings'] === [] ? '' : $list($sim['findings']);
	return '<div class="panel panel-default" id="pfb-sim-result"><div class="panel-heading"><h2 class="panel-title">' . $h(pfb_text('diagnostics.simulator.result.title')) . "</h2></div>\n"
	    . "<div class=\"panel-body\" style=\"padding: 12px;\">{$tupleHtml}\n"
	    . "<dl class=\"pfb-sim-meta\">{$metaItems}</dl>\n"
	    . "<div class=\"alert alert-{$class}\" id=\"pfb-sim-verdict\"><strong>" . $h($sim['verdict']) . "</strong>{$findingsHtml}</div>\n"
	    . ($solutions === '' ? '' : '<h3>' . $h(pfb_text('diagnostics.simulator.result.solutions')) . "</h3><ul id=\"pfb-sim-solutions\">{$solutions}</ul>\n")
	    . '<h3>' . $h(pfb_text('diagnostics.simulator.result.steps')) . "</h3><div id=\"pfb-sim-steps\">{$phasesHtml}</div>\n"
	    . '<label for="pfb-sim-report">' . $h(pfb_text('diagnostics.simulator.result.report')) . '</label>'
	    . '<textarea id="pfb-sim-report" class="form-control" rows="5" readonly="readonly">' . $h(pfb_simulator_report($sim)) . "</textarea>\n"
	    . '<button type="button" id="pfb-sim-copy" class="btn btn-info btn-sm"><i class="fa-regular fa-copy icon-embed-btn" aria-hidden="true"></i>' . $h(pfb_text('diagnostics.simulator.result.copy')) . '</button>'
	    . " <span id=\"pfb-sim-copied\" role=\"status\"></span></div></div>\n";
}
