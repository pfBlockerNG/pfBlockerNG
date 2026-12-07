<?php

declare(strict_types=1);

/**
 * #4303: Core hosts pfB-DNS. Core's rc script carries no pfB-DNS flag: Core reads its settings. This writes the script and sets whether
 * Core serves pfB-DNS.
 */
function pfb_test_core_hosts_dns(bool $on): void
{
	file_put_contents(PFB_DNS_PROXY_RCFILE, "#!/bin/sh\n\t/usr/sbin/daemon -t pfb_core \"\${binary}\" --socket 'api.sock'\n");
	pfb_test_core_serves_dns($on);
}

/**
 * #4459: whether Core's gateway serves, as Core reports it (GetDNSStatus, pfb_dns_proxy_running()): serving with Core's live pid in its
 * pidfile, or stopped.
 */
function pfb_test_core_serves_dns(bool $serving): void
{
	if ($serving) {
		$pidfile = (string) $GLOBALS['pfb']['dns_proxy_pidfile'];
		if (!preg_match('/\A[1-9][0-9]*\n?\z/', (string) @file_get_contents($pidfile))) {
			file_put_contents($pidfile, "4242\n");
		}
		$GLOBALS['pfb_test_valid_pids'][$pidfile] ??= TRUE;
	}
	pfb_test_dns_set(['state' => $serving ? 'serving' : 'stopped']);
}

/** The applied status a serving gateway reports by default (GetDNSStatus's status); tests override fields. */
function pfb_test_dns_applied(array $overrides = []): array
{
	return array_replace([
		'version' => 1, 'pid' => 4242, 'ready' => TRUE, 'upstream' => '127.0.0.1:5353', 'no_module' => FALSE, 'reply_log' => FALSE,
		'dns_name' => '', 'listeners' => [], 'name_answers' => [], 'ddr' => FALSE, 'advertisements' => [], 'degraded' => [],
	], $overrides);
}

/**
 * #4459: pfB-DNS as the fake Core reports it, $GLOBALS['pfb_test_dns']: `state` (starting, serving, stopped, failed; down: Core does not
 * answer), `generation` (applied) and `outcome` (the outcome's generation; default `generation`), `error`, `instance`, `status` (the applied
 * status a serving gateway reports, before `listening`, `refused` and `answers` are laid over it as the gateway would: listeners sorted,
 * one advertisement per local address), `raw` (the status sent as it is), `dnsbl`. Changes are merged in; the first one installs
 * pfb_test_core_default_call() as Core unless a test answers Core itself.
 */
function pfb_test_dns_set(array $changes): void
{
	$GLOBALS['pfb_test_dns'] = array_replace($GLOBALS['pfb_test_dns'] ?? [], $changes);
	$GLOBALS['pfb_test_core_call'] ??= 'pfb_test_core_default_call';
}

/** Forget the fake Core's pfB-DNS: GetDNSStatus says it serves nothing. */
function pfb_test_dns_reset(): void
{
	unset($GLOBALS['pfb_test_dns']);
}

/** The fake Core answers GetDNSStatus (pfb_test_core_dns_reply()); every other method goes to Core's socket as without the seam. */
function pfb_test_core_default_call(string $method, array $params): array
{
	$reply = pfb_test_core_dns_reply($method);
	if ($reply !== NULL) {
		return $reply;
	}
	$seam = $GLOBALS['pfb_test_core_call'];
	unset($GLOBALS['pfb_test_core_call']);
	try {
		return pfb_core_call($method, $params);
	} finally {
		$GLOBALS['pfb_test_core_call'] = $seam;
	}
}

/** The fake Core's GetDNSStatus reply (see pfb_test_dns_set()); NULL for any other method, which the caller answers. */
function pfb_test_core_dns_reply(string $method): ?array
{
	if ($method !== 'GetDNSStatus') {
		return NULL;
	}
	$dns = ($GLOBALS['pfb_test_dns'] ?? []) + ['state' => 'stopped', 'generation' => 0, 'instance' => str_repeat('a', 32), 'status' => NULL,
	    'listening' => [], 'refused' => [], 'answers' => NULL, 'dnsbl' => NULL];
	if ($dns['state'] === 'down') {
		return ['status' => 0, 'body' => NULL, 'error' => 'the Core API did not answer'];
	}
	$status = NULL;
	if (array_key_exists('raw', $dns)) {
		// sent as given, and decoded as pfb_core_call() decodes it
		$status = json_decode((string) json_encode($dns['raw'], JSON_PRESERVE_ZERO_FRACTION), TRUE);
	} elseif ($dns['state'] === 'serving') {
		$status = pfb_test_dns_applied((array) ($dns['status'] ?? []));
		$status['listeners'] = [];
		foreach ($dns['listening'] as $key) {
			[$kind, $address] = explode(' ', $key, 2);
			$status['listeners'][] = ['kind' => $kind, 'address' => $address, 'state' => 'listening', 'reason' => ''];
		}
		foreach ($dns['refused'] as $key => $reason) {
			[$kind, $address] = explode(' ', $key, 2);
			$status['listeners'][] = ['kind' => $kind, 'address' => $address, 'state' => 'refused', 'reason' => $reason];
		}
		usort($status['listeners'], static fn (array $a, array $b): int => [$a['kind'], $a['address']] <=> [$b['kind'], $b['address']]);
		if ($dns['answers'] !== NULL) {
			$status['name_answers'] = $dns['answers'];
		}
		$status['name_answers'] = (array) $status['name_answers'];
		$locals = array_keys($status['name_answers']);
		foreach ($status['listeners'] as $listener) {
			if ($listener['state'] === 'listening') {
				$locals[] = trim(substr($listener['address'], 0, (int) strrpos($listener['address'], ':')), '[]');
			}
		}
		$advertisements = array_intersect_key((array) $status['advertisements'], array_flip($locals));
		foreach (array_unique($locals) as $local) {
			$advertisements[$local] ??= ['records' => [], 'additional' => []];
		}
		$status['advertisements'] = $advertisements;
		// pfb_core_call() decodes the reply as arrays: what the fake sends is what JSON would bring back
		$status = json_decode((string) json_encode($status), TRUE);
	}
	$outcome = ['state' => $dns['state'], 'generation' => $dns['outcome'] ?? $dns['generation']];
	if (isset($dns['error'])) {
		$outcome['error'] = $dns['error'];
	}
	return ['status' => 200, 'error' => NULL, 'body' => ['instance' => $dns['instance'], 'generation' => $dns['generation'],
	    'outcome' => $outcome, 'status' => $status, 'dnsbl' => $dns['dnsbl']]];
}

/**
 * #4303: what Core decides when it reads its settings again (pfb_dns_proxy_reconfigure()): pfB-DNS serves while pfBlockerNG and
 * pfB-DNS are on, in Unbound mode with the Resolver enabled. Each SettingsChanged is recorded as the
 * start_service()/restart_service() doubles record a service and handed to pfb_test_service_hook: ['restart', 'pfb_core'] when Core
 * then serves pfB-DNS, ['stop', 'pfb_core'] when it does not; Core's start through its script is ['rc start', 'pfb_core'], after which it
 * serves by the same rule. Every other Core method gets no answer.
 */
function pfb_test_core_serves_by_settings(): bool
{
	return pfb_dns_proxy_standalone_serves() || pfb_dns_proxy_unbound_serves();
}

function pfb_test_core_restart_as_service_call(): void
{
	$record = static function (string $what): void {
		$GLOBALS['pfb_test_service_calls'][] = [$what, 'pfb_core'];
		if (is_callable($GLOBALS['pfb_test_service_hook'] ?? NULL)) {
			$GLOBALS['pfb_test_service_hook']($what, 'pfb_core');
		}
	};
	$GLOBALS['pfb_test_mwexec_hook'] = static function (string $command) use ($record): int {
		if ($command === PFB_DNS_PROXY_RCFILE . ' start') {
			pfb_test_core_serves_dns(pfb_test_core_serves_by_settings());
			$record('rc start');
		}
		return 0;
	};
	$GLOBALS['pfb_test_core_call'] = static function (string $method, array $params) use ($record): array {
		if ($method !== 'SettingsChanged') {
			return pfb_test_core_default_call($method, $params);
		}
		$serving = pfb_test_core_serves_by_settings();
		$GLOBALS['pfb_test_core_restarts'][] = $serving;
		pfb_test_core_serves_dns($serving);
		$record($serving ? 'restart' : 'stop');
		return ['status' => 200, 'body' => ['revision' => 1], 'error' => NULL];
	};
}

/** The gateway's arguments as the rc script carried them before #4303: each one after a space, a flag as it is and a value shell-quoted. */
function pfb_test_shell_words(array $args): string
{
	return implode('', array_map(static fn (string $arg): string => ' ' . (str_starts_with($arg, '--') ? $arg : escapeshellarg($arg)), $args));
}
