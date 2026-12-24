<?php
/*
 * pfblockerng.inc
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

require_once('config.lib.inc');
require_once('util.inc');
require_once('functions.inc');
require_once('pkg-utils.inc');
require_once('pfsense-utils.inc');
require_once('globals.inc');
require_once('services.inc');
require_once('service-utils.inc');
if (file_exists('/usr/local/pkg/pfblockerng/pfblockerng_extra.inc')) {
	require_once('/usr/local/pkg/pfblockerng/pfblockerng_extra.inc');	// 'include functions' not yet merged into pfSense
}
define('LOG_PREFIX_PKG_PFBLOCKERNG', 'pfBlockerNG');

global $g, $pfb;
if (!is_array($pfb)) {
	$pfb = array();
}

/**
 * Capture the installed settings family, then restore the package snapshot for the current
 * version. Install callers run migrations separately so the legacy VIP migration retains its
 * historical position between restore and migration. The installed family is recorded here,
 * before any migration, so a retry after an interrupted install still sees the target family.
 */
function pfb_install_settings_family_capture_restore(
	?callable $current = NULL,
	?callable $save = NULL,
	?callable $version = NULL,
	?callable $from_version = NULL,
	?callable $replace = NULL,
	?callable $record = NULL
): string {
	$current ??= 'pfb_settings_family_current';
	$save ??= 'pfb_settings_family_save';
	$version ??= 'pfb_pkg_ver';
	$from_version ??= 'pfb_settings_family_from_version';
	$replace ??= 'pfb_settings_family_replace';
	$record ??= 'pfb_settings_family_record';
	$source_family = $current();
	$installed_family = $from_version((string) $version());
	$owned_sections = pfb_settings_family_owned_sections();
	if ($source_family === NULL || !$save($source_family)) {
		throw new RuntimeException('pfBlockerNG: unable to save source settings family');
	}
	// issue #3296: an unparseable version predates this 3.3+ settings-family system, so
	// it is always devel/nightly code with nothing owned to restore -- record the
	// nightly ceiling, but still fail closed if the source family's snapshot won't restore.
	if ($installed_family === NULL && $owned_sections === []) {
		if (!$replace($source_family)) {
			throw new RuntimeException('pfBlockerNG: unable to restore settings family');
		}
		$family = PFB_NIGHTLY_SETTINGS_FAMILY;
	} else {
		if ($installed_family === NULL || !$replace($installed_family)) {
			$replace($source_family);
			throw new RuntimeException('pfBlockerNG: unable to restore settings family');
		}
		$family = $installed_family;
	}
	if (!$record($family)) {
		throw new RuntimeException('pfBlockerNG: unable to record settings family');
	}
	return $family;
}

function pfb_install_registry_writeback(
	array $sections,
	?array $modes = NULL,
	?callable $pass = NULL,
	?callable $write_section = NULL,
	?callable $flush = NULL
): void {
	$pass ??= 'pfb_registry_pass';
	$write_section ??= 'PfbConfig::writeSectionSystem';
	$flush ??= 'write_config';
	foreach ($pass($sections, NULL, $modes) as $path => $blob) {
		$write_section($path, $blob);
	}
	$flush('[pfBlockerNG] Save installation settings');
}

/**
 * issue #2371: apply the fresh-install feed-at-suffix PSL policy seed. $fresh is
 * pfb_psl_feed_policy_is_fresh_install()'s PRE-migration read, captured by the
 * installer before pfb_run_migrations()/pfb_registry_pass() run; this seam itself
 * must be called by the installer AFTER pfb_install_registry_writeback() -- see
 * pfb_psl_feed_policy_is_fresh_install()'s docblock for why (folding the seed into
 * pfb_migration_registry() would flip pfb_registry_pass()'s NEWCFG/OLDCFG mode for
 * every OTHER registered dnsbl/* field once the seeded keys make the section
 * non-empty). A no-op (no write, no flush) when $fresh is FALSE -- an existing
 * install's absent keys stay absent and read Honor via the registry default.
 *
 * DI seam (mirrors pfb_install_registry_writeback() above) so tests exercise this
 * EXACT function rather than a hand-copied reimplementation: a mutation to this body
 * is caught by both the installer's real call site (source-scan, see
 * InstallPrePassWriteOrderTest.php's pattern) and a direct DI-based unit test.
 */
function pfb_install_psl_feed_policy_seed(
	bool $fresh,
	?callable $write = NULL,
	?callable $flush = NULL
): void {
	if (!$fresh) {
		return;
	}
	$write ??= 'PfbConfig::writeSystem';
	$flush ??= 'write_config';
	$write('dnsbl/pfb_psl_feed_private_policy', 'apex');
	$write('dnsbl/pfb_psl_feed_icann_policy', 'apex');
	$flush('pfBlockerNG: seeded feed-at-suffix PSL policy defaults for fresh install (issue #2371)');
}

/**
 * issue #3413: seed the fresh-install global Suppression CIDR Limit (IPv4 8, IPv6 32) after the registry pass, the
 * way pfb_install_psl_feed_policy_seed() seeds its PSL policy. $modes is the installer's pre-migration section modes
 * (already corrected to OLDCFG for a General-tab upgrade): only a NEWCFG IP section is fresh, and any other install
 * keeps both keys at the registry default Disabled, so an upgrade changes no alias.
 *
 * @param array<string,string> $modes
 */
function pfb_install_suppression_cidr_seed(
	array $modes,
	?callable $write = NULL,
	?callable $flush = NULL
): void {
	if (($modes[PFB_SECTIONS['ip']] ?? 'OLDCFG') !== 'NEWCFG') {
		return;
	}
	$write ??= 'PfbConfig::writeSystem';
	$flush ??= 'write_config';
	$write('ip/suppression_cidr', '8');
	$write('ip/suppression_cidr_v6', '32');
	$flush('pfBlockerNG: seeded the global Suppression CIDR Limit defaults for fresh install (issue #3413)');
}

/**
 * issue #5136: a fresh install requires converter scripts. Seeded after the registry pass, as pfb_install_suppression_cidr_seed()
 * is: the registry default is off, so that a configuration without the key (an upgrade, a restore, a sync) reads as off.
 *
 * @param array<string,string> $modes
 */
function pfb_install_converter_scripts_seed(array $modes): void {
	if (($modes[PFB_SECTIONS['gen']] ?? 'OLDCFG') !== 'NEWCFG') {
		return;
	}
	PfbConfig::writeSystem('gen/pfb_require_converter_scripts', PfbToggle::On);
	write_config('pfBlockerNG: Require Converter Scripts is on for a fresh install (issue #5136)');
}

function pfb_lint_response(array $server, array $post, callable $allowed, callable $diagnostics): array {
	$reply = static function (int $status, array $payload): array {
		return [
			'status'  => $status,
			'headers' => ['Content-Type: application/json; charset=utf-8'],
			'body'    => (string) json_encode($payload, JSON_INVALID_UTF8_SUBSTITUTE),
		];
	};
	if (($server['REQUEST_METHOD'] ?? '') !== 'POST') {
		return $reply(405, ['error' => 'POST only']);
	}
	$lang = $post['lang'] ?? NULL;
	if (!is_string($lang) || !in_array($lang, ['regex', 'sh', 'py'], TRUE)) {
		return $reply(400, ['error' => 'lang must be one of regex, sh, py']);
	}
	$privilege = $lang === 'regex' ? 'pfblockerng/pfblockerng_dnsbl.php' : 'diag_command.php';
	if (!$allowed($privilege)) {
		return $reply(403, ['error' => 'insufficient privilege']);
	}
	$content = $post['content'] ?? '';
	if (!is_string($content)) {
		return $reply(400, ['error' => 'content must be a string']);
	}
	if (strlen($content) > 1048576) {
		return $reply(413, ['error' => 'content too large']);
	}
	$cap = ($post['cap'] ?? '') === '1';
	return $reply(200, ['diagnostics' => $diagnostics($lang, $content, $cap)]);
}

/**
 * Why a call to Core gave no usable answer, as one line: the transport's error, else Core's own `code: message`; NULL when it
 * answered 200 with a reply object. For the Update page (issue #3941), which relays Core's answers to a person, and the maintenance.
 * Whether Core was reached at all is `status === 0` (no HTTP reply came): a Core that answered with an error is up.
 *
 * @param array{status: int, body: ?array, error: ?string} $answer pfb_core_call()'s answer
 */
function pfb_update_core_failure(array $answer): ?string {
	if ($answer['status'] === 200 && $answer['body'] !== NULL) {
		return NULL;
	}
	if ($answer['error'] !== NULL) {
		return $answer['error'];
	}
	$error = (array) ($answer['body']['error'] ?? []);
	$code = is_scalar($error['code'] ?? NULL) ? (string) $error['code'] : '';
	$message = is_scalar($error['message'] ?? NULL) ? (string) $error['message'] : '';
	return $code === '' && $message === '' ? "the pfBlockerNG service answered {$answer['status']}" : trim("{$code}: {$message}", ': ');
}

/**
 * "Clear Failed Downloads" (issue #4257, owner 2026-11-26): ask Core to reset the Core Updater's retry count of every feed
 * (ResetFeedFailures), so the next Update that comes to a cleared feed fetches it instead of skipping it. NULL once Core reset it; otherwise why not, as
 * one line for the log: the rest of the clear never depends on Core. The call is bounded by PFB_CORE_PAGE_TIMEOUT.
 *
 * @param callable(string, array, ?string, int): array{status: int, body: ?array, error: ?string} $call pfb_core_call()
 */
function pfb_reset_feed_failures(callable $call): ?string {
	return pfb_update_core_failure($call('ResetFeedFailures', ['requestId' => bin2hex(random_bytes(16))], NULL, PFB_CORE_PAGE_TIMEOUT));
}

/**
 * Whether Core reports an Update running (issue #3941): the Update page's status line. A Core that does not answer, or answers with
 * an error, is not running one. The call is bounded by PFB_CORE_PAGE_TIMEOUT, like every call of the page.
 *
 * @param callable(string, array, ?string, int): array{status: int, body: ?array, error: ?string} $call pfb_core_call()
 */
function pfb_update_running(callable $call): bool {
	$answer = $call('GetUpdate', [], NULL, PFB_CORE_PAGE_TIMEOUT);
	return pfb_update_core_failure($answer) === NULL && ($answer['body']['running'] ?? FALSE) === TRUE;
}

/**
 * The Update page's `?ajax=update` poll (issue #3941): one GetUpdate relayed as the poller's JSON, `{running, done, log, next,
 * update}` with `done` the negation of `running`. `after` is Core's opaque cursor, the `next` of an earlier reply: only a string
 * of decimal digits that fits 63 bits goes to Core, as that string (a number would be refused); anything else is dropped and the
 * view reads from the start. Core not answering is `{error, running: false, done: true}`, so the poller stops. The call is bounded
 * by PFB_CORE_PAGE_TIMEOUT.
 *
 * @param array<string, mixed> $query $_GET
 * @param callable(string, array, ?string, int): array{status: int, body: ?array, error: ?string} $call pfb_core_call()
 * @return array{headers: list<string>, body: string}
 */
function pfb_update_view_response(array $query, callable $call): array {
	$after = $query['after'] ?? NULL;
	$params = [];
	if (is_string($after) && ctype_digit($after) && (strlen($after) < 19 || (strlen($after) === 19 && strcmp($after, '9223372036854775807') <= 0))) {
		$params['after'] = $after;
	}
	$answer = $call('GetUpdate', $params, NULL, PFB_CORE_PAGE_TIMEOUT);
	$failure = pfb_update_core_failure($answer);
	if ($failure !== NULL) {
		$payload = ['error' => $failure, 'running' => FALSE, 'done' => TRUE, 'log' => '', 'next' => '0', 'update' => NULL];
	} else {
		$body = $answer['body'];
		$running = ($body['running'] ?? FALSE) === TRUE;
		$payload = [
			'running' => $running,
			'done'    => !$running,
			'log'     => is_string($body['log'] ?? NULL) ? $body['log'] : '',
			'next'    => is_string($body['next'] ?? NULL) ? $body['next'] : '0',
			'update'  => is_array($body['update'] ?? NULL) ? $body['update'] : NULL,
		];
	}
	return [
		'headers' => ['Content-Type: application/json', 'Cache-Control: no-cache, no-store, must-revalidate'],
		'body'    => (string) json_encode($payload, JSON_INVALID_UTF8_SUBSTITUTE),
	];
}

/**
 * Run Now, Force and the Wizard reload (issue #3941): ask Core for a `manual` Update of $scope with $force, and say what came of
 * it. An Update already running is Core's `conflict`; the page then views the one that runs. $scope and $force are allow-listed
 * here, before the call: an unknown value falls back to `both` / `none`, so what the page was sent never reaches Core. The call is
 * bounded by PFB_CORE_PAGE_TIMEOUT.
 *
 * @param callable(string, array, ?string, int): array{status: int, body: ?array, error: ?string} $call pfb_core_call()
 */
function pfb_update_start(string $scope, string $force, callable $call): string {
	$scope = in_array($scope, ['ip', 'dnsbl', 'both'], TRUE) ? $scope : 'both';
	$force = in_array($force, ['none', 'parse', 'download', 'both'], TRUE) ? $force : 'none';
	$answer = $call('StartUpdate', ['requestId' => bin2hex(random_bytes(16)), 'trigger' => 'manual', 'scope' => $scope, 'force' => $force], NULL, PFB_CORE_PAGE_TIMEOUT);
	$failure = pfb_update_core_failure($answer);
	if ($failure === NULL) {
		return sprintf(gettext('Running: scope=%s force=%s'), $scope, $force);
	}
	if (($answer['body']['error']['code'] ?? NULL) === 'conflict') {
		return gettext('An Update is running.');
	}
	return gettext('The Update was not started: ') . $failure;
}

/**
 * A page save that changes what the Outpost applies (#3977, owner 2026-11-27: General, CrowdSec; #4798: DNS > General): ask Core
 * for an `apply` Update. The change is marked pending first: the Update reads the mark's token after its admission and its apply settles it,
 * so an Update that never reaches the apply leaves the change for the next one.
 * NULL once Core started it; otherwise the line to show the person says that the next Update applies it. The call is bounded
 * by PFB_CORE_PAGE_TIMEOUT.
 *
 * @param callable(string, array, ?string, int): array{status: int, body: ?array, error: ?string} $call pfb_core_call()
 */
function pfb_apply_update_start(callable $call): ?string {
	pfb_mark_pending_changes();
	$answer = $call('StartUpdate', ['requestId' => bin2hex(random_bytes(16)), 'trigger' => 'apply'], NULL, PFB_CORE_PAGE_TIMEOUT);
	$failure = pfb_update_core_failure($answer);
	if ($failure === NULL) {
		return NULL;
	}
	if (($answer['body']['error']['code'] ?? NULL) === 'conflict') {
		return gettext('The change is saved. An Update is already running; the next one applies the change.');
	}
	return gettext('The change is saved, but the Update that applies it did not start: ') . $failure .
	    gettext('. The next Update applies it.');
}

// The stored scope the apply's own HA sync sends under (pfblockerng_sync_on_changes()); NULL unless the sync mode is manual.
function pfb_sync_manual_scope(): ?string {
	return config_get_path('installedpackages/pfblockerngsync/config/0/varsynconchanges') === 'manual' ? pfb_sync_stored_scope() : NULL;
}

/**
 * The General settings the Update's Outpost apply reads (issue #4800): the master enable, Keep Settings (with pfBlockerNG off, the
 * apply's Resolver step keeps or deletes the DNSBL lists) and the metrics export (the apply sets it up or tears it down). Every other
 * General setting takes effect without an Update, so only a save that changes one of these starts it (pfb_apply_update_start()).
 * The policy-synced settings count too while the apply sends them to the HA peers (owner, 2026-12-17): manual mode, scope policy or all.
 * In auto mode pfSense's own HA sync sends them after write_config(), and scope lists leaves them out.
 *
 * @param callable(string): mixed|null $read the config reader (NULL: PfbConfig::read())
 * @return array<string, string> each setting's stored value, by key
 */
function pfb_general_apply_settings(?callable $read = NULL): array {
	$read ??= PfbConfig::read(...);
	$keys = ['gen/enable_cb', 'gen/pfb_keep', 'gen/pfb_metrics_export'];
	if (in_array(pfb_sync_manual_scope(), ['policy', 'all'], TRUE)) {
		foreach (pfb_cfg_registry() as $key => $entry) {
			if (str_starts_with($key, 'gen/') && $entry['sync'] === 'policy') {
				$keys[] = $key;
			}
		}
	}
	$values = [];
	foreach ($keys as $key) {
		$values[$key] = serialize($read($key));
	}
	return $values;
}

/**
 * The DNS > General settings something only the Update builds reads (issue #4798): the pfB-DNS switch (DNSBL is active only with it,
 * pfb_dnsbl_active() and Core's DNSBLSet, and the apply's Unbound integration, DNS-redirect NAT rules and DoT/DoQ block rules follow
 * that, pfb_apply_dns()), and what the redirect rules' IPv6 target is chosen from (pfb_dns_redirect_target6(): the mode, the plain DNS
 * interfaces and the Resolver VIPs, IPv6 and VIP-only). Core's pfB-DNS serves every other one at the settings notice, so the save
 * that changes one of these starts the apply Update (pfb_apply_update_start()), as the General page's does.
 * The page's synced settings count too while the apply sends them to the HA peers (owner, 2026-12-17), as on the General page: in manual
 * mode the Resolver VIP ones with scope policy or all, and the shared DoT, DoH, DoQ and DDR ones with scope all.
 *
 * @return array<string, string> each setting's stored value, by key
 */
function pfb_dns_update_settings(): array {
	// as the Update reads it (seeded), as a set: the seed keeps the Resolver's order, the form posts in option order
	$interfaces = pfb_dns_proxy_tokens((string) pfb_dns_proxy_setting('pfb_dns_interface'));
	sort($interfaces);
	$values = ['dns/pfb_dns_interface' => serialize($interfaces)];
	$sent = match (pfb_sync_manual_scope()) {
		'policy' => PFB_DNS_POLICY_FIELDS,
		'all'    => [...PFB_DNS_POLICY_FIELDS, ...PFB_DNS_SHARED_FIELDS],
		default  => [],
	};
	foreach (['dns/pfb_dns', 'dns/pfb_dns_mode', 'gen/pfb_dns_listen_vip', 'gen/pfb_dns_listen_vip6', 'gen/pfb_dns_listen_vip_only',
	    ...array_map('pfb_dns_config_key', $sent)] as $key) {
		$values[$key] = serialize(PfbConfig::read($key));
	}
	return $values;
}

/**
 * The package's pfb-core in $coreDir (`bin/pfb-core`: each package is built for one architecture, #4322), or NULL when it is
 * not installed.
 */
function pfb_core_binary(string $coreDir): ?string {
	$binary = "{$coreDir}/bin/pfb-core";
	return is_executable($binary) ? $binary : NULL;
}

/**
 * Run the $when ('pre' or 'post') hooks outside an Update (#3977, spec section 5: the `runhooks` verb, the uninstall disable pass)
 * through `pfb-core --run-hooks`: $context is its stdin (docs/misc/core-api-protocol.md, "Hooks outside an Update"), its stdout
 * reaches ours (the package operation's console) and its stderr the main log. The one-shot's exit status is returned; without
 * an installed pfb-core that is logged once, no hook runs, and 1 is returned. No PHP runner is left.
 */
function pfb_core_run_hooks(string $when, array $context, string $coreDir = PFB_CORE_DIR): int {
	global $pfb;

	$binary = pfb_core_binary($coreDir);
	if ($binary === NULL) {
		pfb_logger("\n[ hooks ] no pfb-core installed: the {$when} hooks did not run\n", 1);
		return 1;
	}
	$process = proc_open([$binary, '--run-hooks', $when, '--hook-dir', PFB_HOOK_SCRIPT_DIR, '--hook-user', PFB_CORE_USER, '--settings-backend-cmd', PFB_CORE_SETTINGS_CMD],
	    [0 => ['pipe', 'r'], 1 => ['file', 'php://stdout', 'w'], 2 => ['file', $pfb['log'], 'a']], $pipes);
	if (!is_resource($process)) {
		pfb_logger("\n[ hooks ] pfb-core could not be started: the {$when} hooks did not run\n", 1);
		return 1;
	}
	fwrite($pipes[0], json_encode((object) $context, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) . "\n");
	fclose($pipes[0]);
	return proc_close($process);
}

/**
 * The hooks of the uninstall disable pass (#3977): fired through `pfb-core --run-hooks` with the uninstall lifecycle and the
 * package operation (spec section 5).
 */
function pfb_pass_hooks(string $when, array $ctx): void {
	pfb_core_run_hooks($when, pfb_hook_oneshot_context($ctx, pfb_pkg_operation()));
}

/**
 * The pass's hook context ($ctx, PFB_* names without the prefix) as the one-shot's stdin for an uninstall: the trigger, the
 * lifecycle, the package operation and, for post, the change flags and lists. PFB_STATUS is the one-shot's own reserved `ok`.
 *
 * @return array<string, string|bool>
 */
function pfb_hook_oneshot_context(array $ctx, string $pkgOp): array {
	$out = ['trigger' => (string) ($ctx['TRIGGER'] ?? ''), 'lifecycle' => 'uninstall', 'pkgOp' => $pkgOp];
	foreach (['IP_CHANGED' => 'ipChanged', 'DNSBL_CHANGED' => 'dnsblChanged'] as $name => $member) {
		if (isset($ctx[$name])) {
			$out[$member] = $ctx[$name] === '1';
		}
	}
	foreach (['CHANGED_IP_ALIASES' => 'changedIpAliases', 'CHANGED_DNSBL_GROUPS' => 'changedDnsblGroups'] as $name => $member) {
		if (isset($ctx[$name])) {
			$out[$member] = (string) $ctx[$name];
		}
	}
	return $out;
}

// #3977: how many times the package resync asks a Core that has not taken it yet (the installer has just restarted it), one
// PFB_RESYNC_START_TICK_US apart: about 5 s, the rc script's own wait for its supervisor
const PFB_RESYNC_START_TRIES = 50;
const PFB_RESYNC_START_TICK_US = 100000;

/**
 * The package resync (#3977, spec section 5): start one `manual` Update through Core (an `apply` while the package is off, issue
 * #4563), which the resync does not wait for. After an install or upgrade $lifecycle is `install` and $pkgOp the package operation
 * (pfb_pkg_operation(); '' for none), so the hooks fire once in that Update with PFB_POST_INSTALL=1 (the apply of a switched-off
 * package builds nothing and fires none, #4587). A Core that is not answering
 * yet, answers `unavailable` (starting) or `conflict` (its own due Update runs) is asked again, $sleep apart, up to
 * PFB_RESYNC_START_TRIES times: never minutes, `pkg` waits on it. With $sleep NULL (no install, issue #5051) it is asked once.
 * The change is marked pending first, so an admitted Update that dies before its apply leaves it for the next one. NULL once Core started the Update; otherwise why not, as one line, and the
 * lifecycle, when there is one, is recorded for Core's next apply (pfb_resync_lifecycle_record()). No PHP pass applies the
 * change.
 *
 * @param callable(string, array, ?string, int): array{status: int, body: ?array, error: ?string} $call pfb_core_call()
 */
function pfb_resync_update_start(callable $call, ?callable $sleep, ?string $lifecycle, string $pkgOp): ?string {
	// issue #4563: Core runs only an `apply` for a switched-off package; that apply settles the change marked pending here
	$on = PfbConfig::read('gen/enable_cb') === PfbToggle::On;
	$params = $on ? ['trigger' => 'manual', 'scope' => 'both', 'force' => 'none'] : ['trigger' => 'apply'];
	if ($lifecycle !== NULL) {
		$params['lifecycle'] = $lifecycle;
	}
	if ($pkgOp !== '') {
		$params['pkgOp'] = $pkgOp;
	}
	pfb_mark_pending_changes();
	$earlier = $lifecycle !== NULL ? @file_get_contents(pfb_resync_lifecycle_file()) : FALSE;
	for ($try = 1; ; $try++) {
		$answer = $call('StartUpdate', ['requestId' => bin2hex(random_bytes(16))] + $params, NULL, PFB_CORE_PAGE_TIMEOUT);
		$failure = pfb_update_core_failure($answer);
		if ($failure === NULL) {
			if ($earlier !== FALSE) {
				pfb_resync_lifecycle_drop($earlier);	// this Update fires the hooks once: an earlier record would fire them again
			}
			return NULL;
		}
		// a Core that does not answer, is still starting or runs its own due Update first may take it on a later try
		$transient = $answer['status'] === 0 || in_array($answer['body']['error']['code'] ?? NULL, ['conflict', 'unavailable'], TRUE);
		if ($sleep === NULL || !$transient || $try >= PFB_RESYNC_START_TRIES) {
			if ($lifecycle !== NULL) {
				pfb_resync_lifecycle_record(array_intersect_key($params, ['lifecycle' => TRUE, 'pkgOp' => TRUE]));
			}
			return $failure;
		}
		$sleep();
	}
}

/**
 * Whether pfSense's boot script, /etc/rc, still runs (issue #5060): it waits for the package start, before which pfSense has already
 * cleared platform_booting(). init starts it as `/bin/sh -o verify /etc/rc autoboot`. Core does not tell a boot: with pfB-DNS on,
 * the Resolver hook starts it before the packages.
 */
function pfb_resync_at_boot(): bool {
	global $pfb;
	$script = $pfb['boot_script'] ?? '/etc/rc';	// TEST SEAM: a unit test names a script of its own
	exec('/bin/pgrep -f ' . escapeshellarg("^(/bin/)?sh( -o verify)? {$script}( |\$)") . ' 2>/dev/null', $pids, $status);
	return $status === 0;
}

/** #3977: the install lifecycle a package resync could not hand Core, for Core's next apply (issue #4599). */
function pfb_resync_lifecycle_file(): string {
	global $pfb;
	return "{$pfb['outpostdir']}/pfb_resync_lifecycle.json";
}

/**
 * Record $lifecycle (`lifecycle`, optional `pkgOp`) through a temporary file and a rename: a reader sees all of it or none. The
 * record waits for an Update that carries it: Core reads it through the settings adapter and starts an `apply` while it exists
 * (issue #4599), and only the apply that carried it (pfb_resync_lifecycle_carried()), or a later resync's admission, removes it.
 */
function pfb_resync_lifecycle_record(array $lifecycle): void {
	$file = pfb_resync_lifecycle_file();
	$tmp = "{$file}." . bin2hex(random_bytes(4));
	$json = json_encode($lifecycle);
	if ($json === FALSE || @file_put_contents($tmp, $json) === FALSE || !@rename($tmp, $file)) {
		@unlink($tmp);
		pfb_logger("\nPackage resync: the install lifecycle could not be recorded [ {$file} ]: the hooks will not see it\n", 1);
	}
}

/**
 * The install lifecycle a record's $bytes hold, as StartUpdate parameters; NULL for a record that cannot be read or that Core
 * would refuse (it would keep every apply from starting).
 *
 * @return ?array{lifecycle: string, pkgOp?: string}
 */
function pfb_resync_lifecycle_read(string $bytes): ?array {
	$record = json_decode($bytes, TRUE);
	if (!is_array($record) || ($record['lifecycle'] ?? NULL) !== 'install' || !in_array($record['pkgOp'] ?? 'install', ['install', 'upgrade', 'reinstall', 'delete'], TRUE)) {
		return NULL;
	}
	return array_intersect_key($record, ['lifecycle' => TRUE, 'pkgOp' => TRUE]);
}

/**
 * Remove the lifecycle record if it still holds $bytes. It is renamed aside first, so a record written after that keeps the
 * name; one written before, between the read and the rename, goes back: linked, or renamed when it cannot be, unless an even
 * newer one took the name. A record no Update carried is never removed.
 */
function pfb_resync_lifecycle_drop(string $bytes): void {
	$file = pfb_resync_lifecycle_file();
	$claim = "{$file}." . bin2hex(random_bytes(4));
	if (!@rename($file, $claim)) {
		return;
	}
	if (@file_get_contents($claim) === $bytes || @link($claim, $file) || file_exists($file)) {
		@unlink($claim);
	} elseif (!@rename($claim, $file)) {
		pfb_logger("\nPackage resync: the install lifecycle could not be put back [ {$claim} ]: the hooks will not see it\n", 1);
	}
}

/**
 * The Update that carries $lifecycle to its hooks has applied (issue #4599): the record holding that lifecycle is
 * removed (pfb_resync_lifecycle_drop()), and a record holding another, written by a later resync, is kept for the next apply.
 *
 * @param array{lifecycle: string, pkgOp?: string} $lifecycle
 */
function pfb_resync_lifecycle_carried(array $lifecycle): void {
	$recorded = @file_get_contents(pfb_resync_lifecycle_file());
	if ($recorded !== FALSE && pfb_resync_lifecycle_read($recorded) === $lifecycle) {
		pfb_resync_lifecycle_drop($recorded);
	}
}

// issue #4260: how long a CLI update verb follows its Update, in polls of GetUpdate one second apart (each call bounded by
// PFB_CORE_PAGE_TIMEOUT); the Update itself goes on when the wait ends, and the Update page still shows it
const PFB_CLI_UPDATE_POLLS = 14400;
// issue #4260: Core's `unavailable` answers in a row a CLI verb takes for a result not recorded yet; past them it is a fault
const PFB_CLI_UNAVAILABLE_POLLS = 60;

/**
 * The Update a pfblockerng.php update verb asks Core for (issue #4260, #3977's coverage matrix): StartUpdate's parameters
 * without the requestId, or NULL for a verb that runs no Update. A scope falls back as it did when the verb ran its pass
 * in-process: the last `scope=` given, `both` when it is unknown. Every one is a `manual` Update, as the owner decided for these
 * entries ("manual or apply, as fits"): `cron`, verb or pfb_trigger trigger, too, since Core's `retry` runs the due Extras
 * first, which the verb never did. A forced pfb_trigger is a reload (force `parse`), as `updateip` and `updatednsbl` are;
 * `forcecheck` downloads again, and with `hashes=true` drops the digests too.
 *
 * @param list<string> $argv
 * @return ?array{trigger: string, scope: string, force: string}
 */
function pfb_cli_update_request(array $argv): ?array {
	$args = array_slice($argv, 2);
	$scope = 'both';
	foreach ($args as $arg) {
		if (str_starts_with($arg, 'scope=')) {
			$scope = substr($arg, 6);
		}
	}
	$scope = in_array($scope, ['ip', 'dnsbl', 'both'], TRUE) ? $scope : 'both';
	$manual = static fn (string $scope, string $force): array => ['trigger' => 'manual', 'scope' => $scope, 'force' => $force];
	return match ($argv[1] ?? '') {
		'cron', 'update' => $manual('both', 'none'),
		'updateip' => $manual('ip', 'parse'),
		'updatednsbl' => $manual('dnsbl', 'parse'),
		'pfb_trigger' => $manual($scope, in_array('force=true', $args, TRUE) ? 'parse' : 'none'),
		'forcecheck' => $manual($scope, in_array('hashes=true', $args, TRUE) ? 'both' : 'download'),
		default => NULL,
	};
}

/**
 * The warning a deprecated CLI update verb prints, or ''. `cron` is deprecated as a verb (the matrix keeps it); it is named here,
 * not in pfb_verb_deprecation_warning(), which keeps ADR-43's three verbs.
 */
function pfb_cli_deprecation_warning(string $verb): string {
	if ($verb === 'cron') {
		return "DEPRECATED: pfblockerng verb 'cron' — use explicit request (scope=both force=false trigger=manual); removal scheduled";
	}
	return pfb_verb_deprecation_warning($verb);
}

/**
 * The stderr line of a pfblockerng.php verb the cutover retired (#3977): the Extra and GeoIP verbs, whose work Core runs as
 * stage 5 of the Update that needs it, and (issue #4599) the tick's verbs and the SafeSearch refresh; '' for any other verb.
 * The page exits 1 after it.
 */
function pfb_cli_retired_verb(string $verb): string {
	return match (TRUE) {
		in_array($verb, ['dc', 'dcc', 'bu', 'uc', 'gc', 'ugc', 'al', 'asn', 'asn_shell', 'bl', 'bls'], TRUE)
			=> "pfblockerng.php {$verb}: retired: Core runs Extras and GeoIP conversion\n",
		in_array($verb, ['tick', 'cron-tick', 'ss_refresh'], TRUE)
			=> "pfblockerng.php {$verb}: retired: Core schedules every Update and runs the quarter-hour maintenance\n",
		default => '',
	};
}

/**
 * Say a deprecated CLI update verb's warning on $err and in the main log, as the pass the verb ran in-process logged it: a crontab
 * that discards the CLI's output still leaves the line in pfblockerng.log.
 *
 * @param callable(string): void $err
 */
function pfb_cli_deprecate(string $verb, callable $err): void {
	$warning = pfb_cli_deprecation_warning($verb);
	if ($warning !== '') {
		$err("{$warning}\n");
		pfb_logger("\n{$warning}\n", 1);
	}
}

/**
 * A CLI update verb (issue #4260): start $request through StartUpdate and follow the Update to its end, its log going to $out as
 * Core holds it ($out NULL: nowhere, as the pass in-process mirrored itself only to a terminal; the Update program writes the main
 * log itself). The exit status is the Update's result: 0 for success, PFB_EXIT_LOCKED for an Update skipped (the pass was
 * deferred, or pfBlockerNG is disabled: issue #4563) or refused because one runs (`conflict`: reported, nothing queued), 1
 * otherwise. A Core that is down or refuses the caller (not root) is a message on $err and 1, never a pass run in-process. Each
 * call is bounded by PFB_CORE_PAGE_TIMEOUT, and $sleep (one second) parts the polls, at most $polls of them. Ours is the Update of
 * the trigger, scope and force asked for that started no earlier than the request ($now, Unix seconds, read before StartUpdate on
 * the host Core runs on): GetUpdate can still report the one before right after StartUpdate, and the verb waits for its own.
 * `unavailable` is a result not recorded yet, asked again up to PFB_CLI_UNAVAILABLE_POLLS times in a row.
 *
 * @param callable(string, array, ?string, int): array{status: int, body: ?array, error: ?string} $call pfb_core_call()
 * @param ?callable(string): void $out
 * @param callable(string): void $err
 * @param callable(): void $sleep
 * @param ?callable(): int $now time()
 */
function pfb_cli_update_run(array $request, callable $call, ?callable $out, callable $err, callable $sleep, int $polls = PFB_CLI_UPDATE_POLLS,
    ?callable $now = NULL): int {
	$asked = ($now ?? 'time')();
	$failure = pfb_update_core_failure($call('StartUpdate', ['requestId' => bin2hex(random_bytes(16))] + $request, NULL, PFB_CORE_PAGE_TIMEOUT));
	if ($failure !== NULL) {
		$err("pfBlockerNG Core did not start the Update: {$failure}\n");
		return str_starts_with($failure, 'conflict:') ? PFB_EXIT_LOCKED : 1;
	}
	$params = [];
	$started = NULL;
	$repinned = FALSE;
	$unavailable = 0;
	for ($poll = 0; $poll < $polls; $poll++) {
		if ($poll > 0) {
			$sleep();
		}
		$answer = $call('GetUpdate', $params, NULL, PFB_CORE_PAGE_TIMEOUT);
		$failure = pfb_update_core_failure($answer);
		if (($answer['body']['error']['code'] ?? NULL) === 'unavailable' && ++$unavailable < PFB_CLI_UNAVAILABLE_POLLS) {
			continue;	// the result of an Update that just ended waits to be recorded: Core reports it once it is
		}
		$unavailable = 0;
		if ($failure !== NULL) {
			$err("pfBlockerNG Core did not report the Update: {$failure}\n");
			return 1;
		}
		$body = $answer['body'];
		$update = is_array($body['update'] ?? NULL) ? $body['update'] : [];
		$at = is_int($update['startedAt'] ?? NULL) ? $update['startedAt'] : NULL;
		if ($at === NULL) {
			$err("pfBlockerNG Core reports no start of this Update\n");
			return 1;
		}
		$asked_for = ($update['trigger'] ?? NULL) === ($request['trigger'] ?? NULL)
			&& ($update['scope'] ?? NULL) === ($request['scope'] ?? NULL) && ($update['force'] ?? NULL) === ($request['force'] ?? NULL);
		if ($started === NULL) {
			if ($at < $asked || (!$asked_for && $at === $asked)) {
				continue;	// the Update before ours
			}
			$started = $asked_for ? $at : NULL;
		} elseif ($asked_for && !$repinned && $at === $started + 1) {
			// Core stamps the start when it admits the Update and again in the worker's status: a second can fall between
			$started = $at;
			$repinned = TRUE;
		}
		if ($at !== $started) {
			$err("pfBlockerNG Core reports no result of this Update: another Update started in its place\n");
			return 1;
		}
		$next = is_string($body['next'] ?? NULL) ? $body['next'] : NULL;
		$advanced = $next === NULL || $next !== ($params['after'] ?? NULL);
		if ($out !== NULL && $advanced) {
			$out((string) ($body['log'] ?? ''));
		}
		if ($next !== NULL) {
			$params = ['after' => $next];
		}
		if (empty($body['running']) && $out !== NULL && $next !== NULL && $advanced && ($body['log'] ?? '') !== '') {
			continue;	// Core gives at most 64 KiB of the log per call, also once the Update has ended: read on while it advances
		}
		if (empty($body['running'])) {
			$result = $update['result'] ?? '';
			if ($result === 'skipped') {
				$err("pfBlockerNG feed pass deferred: Core skipped the Update; Core's Update log says why\n");
				return PFB_EXIT_LOCKED;
			}
			return $result === 'success' ? 0 : 1;
		}
	}
	$err("pfBlockerNG Core's Update still runs after the wait; the Update page shows it\n");
	return 1;
}

/**
 * The Update page's Schedule section (issue #3941): Core's GetSchedule as the section's rows take it. `feeds`, `dcc` and `bl` are
 * `['last_run' => int, 'next_due' => int]` (no `last_run` when the job never ran) or NULL when Core schedules none; `error` is why
 * Core did not give the schedule, else NULL, and `unreachable` says whether no HTTP reply came at all (Core down) or Core answered
 * with an error (up: its message is the reason). The call is bounded by PFB_CORE_PAGE_TIMEOUT.
 *
 * @param callable(string, array, ?string, int): array{status: int, body: ?array, error: ?string} $call pfb_core_call()
 * @return array{error: ?string, unreachable: bool, feeds: ?array<string, int>, dcc: ?array<string, int>, bl: ?array<string, int>}
 */
function pfb_update_schedule_view(callable $call): array {
	$answer = $call('GetSchedule', [], NULL, PFB_CORE_PAGE_TIMEOUT);
	$view = ['error' => pfb_update_core_failure($answer), 'unreachable' => $answer['status'] === 0, 'feeds' => NULL, 'dcc' => NULL, 'bl' => NULL];
	if ($view['error'] !== NULL) {
		return $view;
	}
	$entry = static function (mixed $time): ?array {
		if (!is_array($time) || !is_int($time['nextDue'] ?? NULL)) {
			return NULL;
		}
		return (is_int($time['lastRun'] ?? NULL) && $time['lastRun'] > 0 ? ['last_run' => $time['lastRun']] : []) + ['next_due' => $time['nextDue']];
	};
	$body = $answer['body'];
	$extras = is_array($body['extras'] ?? NULL) ? $body['extras'] : [];
	$view['feeds'] = $entry($body['feeds'] ?? NULL);
	$view['dcc'] = $entry($extras['extra:dcc'] ?? NULL);
	$view['bl'] = $entry($extras['extra:bl'] ?? NULL);
	return $view;
}

function pfb_widget_table_call(array $table, string $mode = '', ?callable $render = NULL): mixed {
	$render ??= 'pfBlockerNG_get_table';
	return $render($table, $mode);
}

function pfb_widget_post_guard(array $post, array $server, string $field): bool {
	$present = $field === 'pfb_submit' ? isset($post[$field]) : !empty($post[$field]);
	return $present && pfb_widget_post_allowed($server);
}

function pfb_geoip_doc_link(): string {
	return '<a target="_blank" rel="noopener noreferrer" href="https://dev.maxmind.com/geoip/whats-new-in-geoip2/">'
		. '<span class="text-danger"><strong>What\'s new in GeoIP2</strong></span></a>';
}

// Folders
// issue #4450 (owner, issuecomment-7585929159): root's folder, which the released packages restore their settings snapshots from,
// and Core's database folder, its subfolder (--db-dir; Core moves there at start what 4.0 kept at the top, --db-from)
$pfb['pkgdbdir']	= "{$g['vardb_path']}/pfblockerng";
$pfb['dbdir']		= "{$pfb['pkgdbdir']}/core";
$pfb['ip_unlock_tmp']	= '/tmp/ip_unlock';	// an earlier release's IP unlock store (pfb_ip_unlock_upgrade_retire())
$pfb['aliasdir']	= "{$g['vardb_path']}/aliastables";
$pfb['logdir']		= "{$g['varlog_path']}/pfblockerng";
// issue #4450: Core's logs, in a folder of its own: root writes none of them, and Core none of the driver's
$pfb['corelogdir']	= "{$pfb['logdir']}/core";
// issue #4450: the driver's own files (ledgers, cursors, locks, markers, caches), never in a folder of Core's
$pfb['outpostdir']	= "{$g['vardb_path']}/pfb_outpost";
$pfb['etdir']		= "{$pfb['dbdir']}/ET";
$pfb['nativedir']	= "{$pfb['dbdir']}/native";
$pfb['denydir']		= "{$pfb['dbdir']}/deny";
$pfb['matchdir']	= "{$pfb['dbdir']}/match";
// issue #1250: machine-generated match artifacts, kept out of matchdir so a
// user-chosen Match-list header can never collide with them.
$pfb['matchgendir']	= "{$pfb['matchdir']}/generated";
$pfb['permitdir']	= "{$pfb['dbdir']}/permit";
$pfb['origdir']		= "{$pfb['dbdir']}/original";
$pfb['snapdir']		= "{$pfb['dbdir']}/snapshot";	// issue #1084: pristine post-preprocessing feed snapshots (recompute memberlist inputs)
$pfb['dnsdir']		= "{$pfb['dbdir']}/dnsbl";
$pfb['dnsorigdir']	= "{$pfb['dbdir']}/dnsblorig";
$pfb['coreshare']	= '/usr/local/share/pfb_core';	// issue #4450: Core's share (its GeoIP and ASN table)
$pfb['geoipshare']	= "{$pfb['coreshare']}/geoip";
$pfb['ccdir']		= '/usr/local/share/pfb_core/geoip/cc';
$pfb['ccdir_tmp']	= '/tmp/geoip_cc';
$pfb['dnsbl_tmp']	= '/tmp/dnsbl_tmp';
$pfb['dnsbl_tmpdir']	= '/tmp/DNSBL_TMP';

// Application Paths
$pfb['grep']	= '/usr/bin/grep';
$pfb['awk']	= '/usr/bin/awk';
$pfb['cut']	= '/usr/bin/cut';
$pfb['sed']	= '/usr/bin/sed';
$pfb['cat']	= '/bin/cat';
$pfb['ls']	= '/bin/ls';
$pfb['php']	= '/usr/local/bin/php';
$pfb['pfctl']	= '/sbin/pfctl';
$pfb['wc']	= '/usr/bin/wc';

// The driver's folders, which pfb_global() makes (issue #4450, #4229: the Outpost makes Core's own before each Core start)
$pfb['folder_array'] = array("{$pfb['logdir']}", "{$pfb['aliasdir']}", "{$pfb['outpostdir']}");

// Files
$pfb['log']		= "{$pfb['logdir']}/pfblockerng.log";
// Per-run log for the live Update viewer (AJAX tail). Mirrors the main-log lines of the CURRENT
// run only; truncated at each run start and NOT registered with pfb_log_mgmt(), so byte offsets
// stay stable for the tail even when pfb_log_mgmt() trims the cumulative log mid-schedule.
$pfb['runlog']		= "{$pfb['logdir']}/pfblockerng_run.log";
$pfb['dnslog']		= "{$pfb['corelogdir']}/dnsbl.log";
$pfb['dnsreplylog']	= "{$pfb['corelogdir']}/dns_reply.log";
$pfb['ip_blocklog']	= "{$pfb['corelogdir']}/ip_block.log";
$pfb['ip_permitlog']	= "{$pfb['corelogdir']}/ip_permit.log";
$pfb['ip_matchlog']	= "{$pfb['corelogdir']}/ip_match.log";
$pfb['unilog']		= "{$pfb['corelogdir']}/unified.log";
$pfb['errlog']		= "{$pfb['logdir']}/error.log";
$pfb['pyerrlog']	= "{$pfb['corelogdir']}/py_error.log";
$pfb['extraslog']	= "{$pfb['logdir']}/extras.log";
$pfb['debuglog']	= "{$pfb['logdir']}/debug.log";
$pfb['dnsbl_parse_err']	= "{$pfb['corelogdir']}/dnsbl_parsed_error.log";
$pfb['ip_parse_err']	= "{$pfb['corelogdir']}/ip_parsed_error.log";

$pfb['master']		= "{$pfb['dbdir']}/masterfile";
// Legacy reports-cache path retained for exact upgrade cleanup only.
$pfb['dnsbl_cache']	= '/var/unbound/pfb_py_cache.sqlite';

$pfb['script']		= '/usr/local/pkg/pfblockerng/pfblockerng.sh';
$pfb['feeds']		= '/usr/local/www/pfblockerng/pfblockerng_feeds.json';
// #468: extension-less BASES. pfb_archive_{compress,extract} (pfblockerng.sh) append
// .zst; extract also reads the .old a failed save leaves and an older version's .bz2, and teardown removes all.
$pfb['aliasarchive']	= '/usr/local/etc/aliastables.tar';
// #468: the DNSBL archive an earlier version wrote for a RAM-disk /var; 'pfblockerng.sh dnsbl_cache restore' and the removal delete it.
$pfb['dnsblarchive']	= '/usr/local/etc/pfb_dnsbl_cache.tar';
// "Pending changes" marker (deferred DNSBL/IP/Feeds settings await the next Update). Kept in
// /usr/local/etc, NOT $pfb['dbdir'] (/var/db): use_mfs_tmpvar RAM-disks only /var + /tmp, so a
// marker here survives a reboot (the change really is still unapplied) until a real Update clears
// it. See pfb_pending_changes_marker().
$pfb['pending_marker']	= '/usr/local/etc/pfb_pending_changes';
// #3522: metrics export state, also in /usr/local/etc and not $pfb['dbdir'] (RAM-disked /var): Core schedules the
// export from the enabled sentinel, so it and the pass times must survive a reboot.
$pfb['metrics_enabled']		= '/usr/local/etc/pfb_metrics_enabled';
$pfb['metrics_lock']		= '/usr/local/etc/pfb_metrics.lock';
$pfb['metrics_dir_missing']	= '/usr/local/etc/pfb_metrics_dir_missing';
$pfb['metrics_sentinel_missing']= '/usr/local/etc/pfb_metrics_sentinel_missing';
$pfb['pass_status']		= '/usr/local/etc/pfb_pass_status.json';

$pfb['dnsbl_conf']	= '/var/unbound/pfb_dnsbl_lighty.conf';	// issue #4053: retired, removed by pfb_dnsbl_webserver_retire()
$pfb['dnsbl_cert']	= '/var/unbound/dnsbl_cert.pem';		// issue #4053: retired, removed by pfb_dnsbl_webserver_retire()
$pfb['unbound_py_hsts']	= '/var/unbound/pfb_py_hsts.txt';	// issue #4053: retired HSTS preload list, removed by pfb_dnsbl_webserver_retire()
$pfb['dnsbl_snapshot']	= '/usr/local/etc/pfb_core/dnsbl.snapshot';	// the DNSBL snapshot the Update worker writes and Core's pfB-DNS serves (issue #4303)
$pfb['unbound_py_vip']	= '/var/unbound/pfb_py_vip';		// issue #4053: retired VIP-generation marker, removed by pfb_dnsbl_webserver_retire()
$pfb['unbound_py_top1m']= '/var/unbound/pfb_py_top1m.txt';	// issue #1542: retired TOP1M sidecar (#4449), removed with the raw set
$pfb['unbound_py_rawdir']= '/var/unbound/pfb_py_raw';		// #1357: basename for immutable per-feed raw generations

// tmp files
$pfb['geoip_tmp']		= '/tmp/pfb_continent';

$pfb['dnsbl_tld_remove']	= '/tmp/dnsbl_tld_remove';
$pfb['dnsbl_add']		= '/tmp/dnsbl_add';
$pfb['dnsbl_add_zone']		= '/tmp/dnsbl_add_zone';
$pfb['dnsbl_add_data']		= '/tmp/dnsbl_add_data';
$pfb['dnsbl_remove']		= '/tmp/dnsbl_remove';
$pfb['dnsbl_remove_zone']	= '/tmp/dnsbl_remove_zone';
$pfb['dnsbl_remove_data']	= '/tmp/dnsbl_remove_data';

// Unbound files and folders
$pfb['dnsbl_file']	= '/var/unbound/pfb_dnsbl';	// Filename Extension not referenced
$pfb['dnsbldir']	= '/var/unbound';

// Array definitions
$pfb['continents'] = array (	'Top Spammers'		=> 'pfB_Top',
				'Africa'		=> 'pfB_Africa',
				'Antarctica'		=> 'pfB_Antarctica',
				'Asia'			=> 'pfB_Asia',
				'Europe'		=> 'pfB_Europe',
				'North America'		=> 'pfB_NAmerica',
				'Oceania'		=> 'pfB_Oceania',
				'South America'		=> 'pfB_SAmerica',
				'Proxy and Satellite'	=> 'pfB_PS'
				);

// Base rule array
$pfb['base_rule_reg'] = array('ipprotocol' => 'inet');

// Floating rules, base rule array
$pfb['base_rule_float'] = array('quick' => 'yes', 'floating' => 'yes', 'ipprotocol' => 'inet');

// Define Arrays for managing the IP mastefile
foreach (array('existing', 'actual') as $pftype) {
	$pfb[$pftype]['match']	= array();
	$pfb[$pftype]['permit']	= array();
	$pfb[$pftype]['deny']	= array();
	$pfb[$pftype]['native']	= array();
	$pfb[$pftype]['dnsbl']	= array();
}

// Canonical action types supported by aggregate aliases; Native intentionally has no firewall rule.
const PFB_AGGREGATE_TYPES = array('Deny', 'Permit', 'Match', 'Native');

/**
 * How long a temporary Unlock lasts, seconds => label (issue #1508, owner 2026-12-14): these presets alone, 5 minutes by
 * default, 24 hours at most.
 */
const PFB_UNLOCK_DURATIONS = [60 => '1 minute', 300 => '5 minutes', 900 => '15 minutes', 3600 => '60 minutes', 86400 => '24 hours'];
const PFB_UNLOCK_DURATION_DEFAULT = 300;

// issue #2658: ceilings on how much one feed may pull down and how much it may
// expand to. Real feeds are tens to low hundreds of MB, so both sit far above
// anything legitimate -- they exist to stop a pathological body or an expansion
// bomb, never to tune ingest.
define('PFB_DOWNLOAD_MAX_BYTES', 2147483648);

// Default cURL options
$pfb['curl_defaults'] = array(  CURLOPT_USERAGENT	=> 'pfSense/pfBlockerNG cURL download agent-' . system_get_uniqueid(),
				CURLOPT_SSL_CIPHER_LIST	=> 'TLSv1.3, TLSv1.2',
				CURLOPT_FOLLOWLOCATION	=> TRUE,
				CURLOPT_SSL_VERIFYPEER	=> TRUE,
				CURLOPT_SSL_VERIFYHOST	=> TRUE,
				CURLOPT_FRESH_CONNECT	=> TRUE,
				CURLOPT_FILETIME	=> TRUE,
				CURLOPT_TCP_NODELAY	=> TRUE,
				CURLOPT_CONNECTTIMEOUT	=> 15,
				CURLOPT_AUTOREFERER	=> TRUE,
				CURLOPT_MAXREDIRS	=> 10,
				CURLOPT_HTTP_VERSION	=> CURL_HTTP_VERSION_NONE,
				CURLOPT_FORBID_REUSE	=> TRUE,
				CURLOPT_SSL_ENABLE_ALPN	=> TRUE,
				CURLOPT_SSL_ENABLE_NPN	=> TRUE,
				// issue #2634: no Accept-Encoding is offered -- a decoded body breaks both the
				// ADR-42 raw-byte digest and MIME dispatch (architecture-notes, "Transfer
				// encoding").
				// Constrain libcurl to the schemes pfBlockerNG fetches feeds over (http/https/ftp;
				// rsync uses exec separately) — an independent backstop to Core's feed-URL scheme
				// allowlist, since PHP parse_url and libcurl can disagree on crafted input.
				CURLOPT_PROTOCOLS	=> CURLPROTO_HTTP | CURLPROTO_HTTPS | CURLPROTO_FTP,
				// issue #2658: refuse an over-large body at the transport instead of writing
				// it to disk in full. The _LARGE variant keeps the cap free of the 2 GiB
				// ceiling a plain long imposes. Enforcement depends on the appliance's
				// libcurl (a declared Content-Length is refused before any body arrives;
				// mid-transfer enforcement is version-dependent), so the extraction
				// ceiling below is the backstop that depends on nothing.
				CURLOPT_MAXFILESIZE_LARGE => PFB_DOWNLOAD_MAX_BYTES,
				);

// RFC7231 HTTP response codes
$pfb['rfc7231'] = array(
			1 => 'Unsupported Protocol',		2 => 'Early Initilization failed',		3 => 'Malformed URL',
			4 => 'Requested feature not found',	5 => 'Could not Resolve Proxy',			6 => 'Could not Resolve Host',
			7 => 'Failed to connect',		8 => 'Failed to parse data',			9 => 'Denied access',
			10 => 'FTP failed',			11 => 'FTP password failure',			12 => 'FTP Accept timeout',
			13 => 'FTP PASV failure',		14 => 'FTP 227 Format failure',			15 => 'FTP Host lookup failure',
			16 => 'HTTP2 framing layer failure',	17 => 'FTP Could not set transfer mode',	18 => 'File Transfer failure',
			19 => 'FTP weird reply',		20 => 'Obsolete error',				21 => 'FTP quote command error',
			22 => 'HTTP Returned Error code',	23 => 'Write Error',				24 => 'Obsolete error',
			25 => 'FTP failted starting upload',	26 => 'Read Error',				27 => 'Memory allocation request error',
			28 => 'Operation timed out',		29 => 'Obsolete error',				30 => 'FTP Port command failure',
			31 => 'FTP REST failure',		32 => 'Obsolete error',				33 => 'Range Request failure',
			34 => 'HTTP Post error',		35 => 'SSL Connect error',			37 => 'Could not read file',
			38 => 'LDAP Cannot bind',		39 => 'LDAP Search failed',			40 => 'Obsolete error',
			41 => 'Function not found',		42 => 'Aborted by callback',			43 => 'Bad parameter',
			44 => 'Obsolete error',			45 => 'Interface failure',			46 => 'Obsolete error',
			47 => 'Too many redirects',		48 => 'Unknown option',				49 => 'Setopt Syntax error',
			50 => 'Obsolete error',			51 => 'Obsolete error',				52 => 'Curl got nothing',
			53 => 'SSL Engine not found',		54 => 'SSL Engine failure',			55 => 'Failed sending data',
			56 => 'Failure receving data',		57 => 'Obsolete error',				58 => 'Local client certificate error',
			59 => 'Cipher error',			60 => 'SSL certificate error',			61 => 'Transfer encoding error',
			62 => 'Obsolete error',			63 => 'Maximum file size exceeded',		64 => 'FTP SSL level failure',
			65 => 'Rewinding operation failed',	66 => 'SSL Engine failure',			67 => 'Login Denied',
			68 => 'TFTP server not found',		69 => 'TFTP permission error',			70 => 'Out of disk space on server',
			71 => 'Illegal TFTP operation',		72 => 'Unknown TFTP transfer ID',		73 => 'File already exists',
			74 => 'TFTP no such user',		75 => 'Obsolete error',				76 => 'Obsolete error',
			77 => 'SSL CA certificate error',	78 => 'Remote file not found',			79 => 'SSH connection failure',
			80 => 'SSH connection failure',		81 => 'Socket is not ready',			82 => 'CRL Bad File error',
			83 => 'SSL Issurer failure',		84 => 'FTP PRET failure',			85 => 'RTSP CSeq number error',
			86 => 'RTSP Session mismatch',		87 => 'FTP Bad file list',			88 => 'Chunk callback error',
			89 => 'No connection available',	90 => 'Pin Key match failure',			91 => 'Invalid Certificate status',
			92 => 'HTTP/2 framing error',		93 => 'Recursive API call error',		94 => 'Authentication function error',
			95 => 'HTTP/3 layer error',
			96 => 'QUIC connect error',		97 => 'Proxy handshake error',			98 => 'SSL Client certificate required',
			99 => 'Unrecoveranle Poll error',

			100 => '100 Continue',			101 => '101 Switching Protocols',		102 => '102 Processing',

			200 => '200 OK',			201 => '201 Created',				202 => '202 Accepted',
			203 => '203 Non-Authoritative Info',	204 => '204 No Content',			205 => '205 Reset Content',
			206 => '206 Partial Content',		207 => '207 Multi-Status',			208 => '208 Already Reported',
			226 => '226 IM Used',

			300 => '300 Multiple Choices',		301 => '301 Moved Permanently',			302 => '302 Found',
			303 => '303 See Other',			304 => '304 Not Modified',			305 => '305 Use Proxy',
			306 => '306 Switch Proxy',		307 => '307 Temporary Redirect',		308 => '308 Permanent Redirect',

			400 => '400 Bad Request',		401 => '401 Unauthorized',			402 => '402 Payment Required',
			403 => '403 Forbidden',			404 => '404 Not Found',				405 => '405 Method Not Allowed',
			406 => '406 Not Acceptable',		407 => '407 Proxy Authentication Required',	408 => '408 Request Timeout',
			409 => '409 Conflict',			410 => '410 Gone',				411 => '411 Length Required',
			412 => '412 Precondition Failed',	413 => '413 Request Entity Too Large',		414 => '414 Request-URI Too Long',
			415 => '415 Unsupported Media Type',	416 => '416 Requested Range Not Satisfiable',	417 => '417 Expectation Failed',
			418 => '418 Im a teapot',		419 => '419 Authentication Timeout',		420 => '420 Method Failure',
			421 => '421 Misdirected Request',	422 => '422 Unprocessable Entity',		423 => '423 Locked',
			424 => '424 Failed Dependency',		426 => '426 Upgrade Required',			428 => '428 Precondition Required',
			429 => '429 Too Many Requests',		431 => '431 Request Header Fields Large',	440 => '440 Login Timeout',
			444 => '444 No Response',		449 => '449 Retry With',			450 => '450 Blocked Windows Parental Controls',
			451 => '451 Unavailable Legal Reasons',	494 => '494 Request Header too Large',		495 => '495 Cert Error',
			496 => '496 No Cert',			497 => '497 HTTP to HTTPS',			498 => '498 Token expired/invalid',
			499 => '499 Client Closed Request',

			500 => '500 Internal Server Error',	501 => '501 Not Implemented',			502 => '502 Bad Gateway',
			503 => '503 Service Unavailable',	504 => '504 Gateway Timeout',			505 => '505 HTTP Version Not Supported',
			506 => '506 Variant Also Negotiates',	507 => '507 Insufficient Storage',		508 => '508 Loop Detected',
			509 => '509 Bandwidth Limit Exceeded',	510 => '510 Not Extended',			511 => '511 Network Authentication Required',
			521 => '521 Web Server is down',	598 => '598 Network read timeout error',	599 => '599 Network connect timeout error',

			520 => 'CF 520 Unknown Error',		522 => 'CF 522 Connection Timed Out',
			523 => 'CF 523 Origin is Unreachable',	524 => 'CF 524 A Timeout Occured',		525 => 'CF 525 SSL Handshake Failed',
			526 => 'CF 526 Invalid SSL Certificate',527 => 'CF 527 Railgun Error'
			);

// File download Mime-Types
$pfb['mime_types'] = array_flip(array(	'inode/x-empty',
					'text/x-file',
					'text/plain',
					'text/html',
					'text/xml',
					'text/csv',
					'application/csv',
					'application/json',
					'application/x-ndjson',
					'application/gzip',
					'application/x-gzip',
					'application/x-bzip2',
					'application/zip',
					'application/x-tar'));

// pfb_filter constants
define('PFB_FILTER_HTML', 1);
define('PFB_FILTER_WORD', 3);
define('PFB_FILTER_WORD_DOT', 4);
define('PFB_FILTER_TLD', 5);
define('PFB_FILTER_DOMAIN', 6);
define('PFB_FILTER_HOSTNAME', 7);
define('PFB_FILTER_IPV4', 8);
define('PFB_FILTER_IP', 9);
define('PFB_FILTER_ALNUM', 11);
define('PFB_FILTER_NUM', 12);
define('PFB_FILTER_CSV', 13);
define('PFB_FILTER_CSV_WHOIS', 14);
define('PFB_FILTER_CSV_CRON', 15);
define('PFB_FILTER_FILE_MIME_COMPARE', 16);
define('PFB_FILTER_FILE_MIME', 17);
define('PFB_FILTER_FILE_MIME_COMPRESSED', 18);
define('PFB_FILTER_ATYPE', 19);
define('PFB_FILTER_HEX_COLOR', 20);
define('PFB_FILTER_ON_OFF', 21);
define('PFB_FILTER_TOKEN', 22);


// issue #3975: where a file:// feed may sit (directly in one of these) and the rsync a rsync feed is transferred with: pfb_filter() and
// pfb_rsync_transfer_cmd() read them, and the pfb-core rc script (pfb_core_service()) tells the same values by flag: the local feed
// folders to the Outpost (issue #4454), rsync to Core.
const PFB_FEED_LOCAL_DIRS = [
	'/var/db/pfblockerng/', '/var/db/pfblockerng/core/', '/var/db/pfblockerng/core/deny/', '/var/db/pfblockerng/core/permit/',
	'/var/db/pfblockerng/core/match/', '/var/db/pfblockerng/core/match/generated/', '/var/db/pfblockerng/core/native/', '/var/db/pfblockerng/core/original/', '/var/db/pfblockerng/core/dnsbl/',
	'/var/db/pfblockerng/core/dnsblorig/', '/var/db/pfblockerng/core/ET/', '/var/db/pfblockerng/core/ut1/', '/var/db/pfblockerng/core/shallalist/',
	'/usr/local/www/', '/usr/local/share/pfb_core/geoip/', '/usr/local/share/pfb_core/geoip/cc/',
];
// issue #4454: Core keeps the list scripts; these are the folders 4.0 kept the admin's in, which pfb_list_scripts_import() empties
// into Core, the first winning a name both hold.
const PFB_LIST_SCRIPT_IMPORT_DIRS = ['/usr/local/pkg/pfblockerng/list_scripts', '/usr/local/pkg/pfblockerng'];
// Issue #4365: the AWS region shell pre-scripts 3.3 and 4.0 shipped, replaced by ip_pre_pfB_AWS_<region>.star (issue #5137). Frozen:
// issue #5173, only these names are ours; any other ip_pre_AWS_* name is the administrator's.
const PFB_LIST_SCRIPTS_RETIRED_AWS = ['AF', 'ALL_REGIONS', 'AP', 'AP_EAST', 'AP_NORTHEAST', 'AP_SOUTH', 'AP_SOUTHEAST', 'CA', 'CN',
	'CN_NORTH', 'CN_NORTHWEST', 'EU', 'EU_CENTRAL', 'EU_NORTH', 'EU_SOUTH', 'EU_WEST', 'IL', 'ME', 'ME_CENTRAL', 'ME_SOUTH', 'SA', 'US',
	'US_EAST', 'US_GOV', 'US_WEST'];
const PFB_RSYNC_BIN = '/usr/local/bin/rsync';

// Machine-detectable markers (the VIP 'descr') stamped on DNSBL sinkhole VIPs that
// pfBlockerNG auto-creates and therefore owns (ADR-13). ONLY VIPs carrying one of
// these markers are ever managed/deleted by the package; a manually-created VIP is
// never touched. Single source of truth for the ownership marker.
define('PFB_AUTO_VIP_DESCR_V4', 'pfB_AUTO_VIP_v4');
define('PFB_AUTO_VIP_DESCR_V6', 'pfB_AUTO_VIP_v6');

// Firewall-object ownership/marker constants.
// Filter-rule prefix: any rule descr that starts with this prefix is owned by pfBlockerNG.
define('PFB_MANAGED_FILTER_PFX', 'pfB_');
// Full NAT rule description written by pfBlockerNG for DNSBL. A NAT rule is owned only when its
// descr is EXACTLY this string: user rules that merely contain it are never touched.
define('PFB_MANAGED_NAT_DESCR', 'pfB DNSBL - DO NOT EDIT');

// NAT rdr rule descr prefix for inet (IPv4) DNS-redirect rules.
// Pattern: pfB_DNS_Redirect_<iface>_v4
define('PFB_DNS_REDIR_DESCR_V4_PFX', 'pfB_DNS_Redirect_');
// Suffix for inet (IPv4) DNS-redirect descr markers.
define('PFB_DNS_REDIR_DESCR_V4_SFX', '_v4');
// Suffix for inet6 (IPv6) DNS-redirect descr markers.
define('PFB_DNS_REDIR_DESCR_V6_SFX', '_v6');
// Descr prefix for DoT/DoQ block filter rules. Pattern: pfB_DoT_Block_<iface>
define('PFB_DOT_BLOCK_DESCR_PFX', 'pfB_DoT_Block_');
// Descr marker for the single floating DoT/DoQ block rule (floating mode). Carries the
// shared prefix so the disable/uninstall sweep removes it like the per-interface rules.
// 'Floating' is never a real (WAN-excluded) interface key, so it cannot collide with a
// per-interface marker.
define('PFB_DOT_BLOCK_FLOATING_DESCR', PFB_DOT_BLOCK_DESCR_PFX . 'Floating');

// Returns TRUE iff $descr indicates pfBlockerNG ownership.
// Recognised patterns (UNION — any one match → owned):
//   • str_starts_with($descr, 'pfB_')  — prefix (covers PFB_AUTO_VIP_DESCR_V4/V6)
//   • $descr === PFB_MANAGED_NAT_DESCR — the exact DNSBL NAT descr
function pfb_is_managed_obj(string $descr): bool {
	if ($descr === '') {
		return FALSE;
	}
	if (str_starts_with($descr, PFB_MANAGED_FILTER_PFX)) {
		return TRUE;
	}
	return $descr === PFB_MANAGED_NAT_DESCR;
}

// TRUE iff $row's 'descr' satisfies pfb_is_managed_obj() AND starts with $marker
// (a pfB_ prefix such as PFB_AUTO_VIP_DESCR_V4, or PFB_MANAGED_NAT_DESCR for the exact NAT descr).
function pfb_managed_obj_match(mixed $row, string $marker): bool {
	$descr = $row['descr'] ?? '';
	return pfb_is_managed_obj($descr) && str_starts_with($descr, $marker);
}

// Reads config_get_path($section, []) and returns the FIRST row that satisfies
// pfb_managed_obj_match($row, $marker).
// If $guard is provided it is called with the candidate row and must return TRUE to accept.
// Returns the matching row array, or FALSE if no row matches.
function pfb_find_managed_obj(string $section, string $marker, ?callable $guard = NULL): array|false {
	foreach (config_get_path($section, []) as $row) {
		if (pfb_managed_obj_match($row, $marker) && ($guard === NULL || $guard($row))) {
			return $row;
		}
	}
	return FALSE;
}

// Reads config_get_path($section, []), filters OUT every owned row matching $marker.
// Any row that fails the ownership check is NEVER removed — user-safety invariant.
// When at least one row was removed the filtered array is written back via config_set_path().
// Returns TRUE if at least one row was removed, FALSE if nothing matched.
function pfb_remove_managed_obj(string $section, string $marker, ?callable $guard = NULL): bool {
	$filtered = [];
	$removed  = FALSE;
	foreach (config_get_path($section, []) as $row) {
		if (pfb_managed_obj_match($row, $marker) && ($guard === NULL || $guard($row))) {
			$removed = TRUE;
		} else {
			$filtered[] = $row;
		}
	}
	if ($removed) {
		config_set_path($section, $filtered);
	}
	return $removed;
}

// The rows pfb_remove_managed_obj($section, $marker) would remove, read before it does so a writer can still compare them.
function pfb_managed_obj_rows(string $section, string $marker): array {
	return array_values(array_filter(config_get_path($section, []), static fn ($row): bool => pfb_managed_obj_match($row, $marker)));
}

// Shared interface-allowlist + exception-alias validation for the DNSBL settings POST
// forms — DNS Redirect and DoT/DoQ Block apply identical rules, differing only in the
// $label prefix on each error message.
// Returns an array of validation error messages (empty = all inputs valid).
function pfb_validate_redirect_exclude_alias(
	string $label,
	array $posted_ifaces,
	array $valid_iface_list,
	string $posted_alias
): array {
	$errors = [];
	foreach ($posted_ifaces as $iface) {
		if (!in_array($iface, $valid_iface_list, TRUE)) {
			$errors[] = "{$label}: Invalid interface selection: " .
				htmlspecialchars((string) $iface, ENT_QUOTES);
		}
	}
	if ($posted_alias !== '') {
		if (!is_validaliasname($posted_alias)) {
			$errors[] = "{$label}: Invalid exception alias name: " .
				htmlspecialchars($posted_alias, ENT_QUOTES);
		} elseif (str_starts_with($posted_alias, PFB_MANAGED_FILTER_PFX)) {
			$errors[] = "{$label}: Exception alias must not be a pfBlockerNG-managed (" .
				PFB_MANAGED_FILTER_PFX . '*) alias: ' . htmlspecialchars($posted_alias, ENT_QUOTES);
		} elseif (pfb_alias_type($posted_alias) === NULL) {
			$errors[] = "{$label}: Exception alias does not exist: " .
				htmlspecialchars($posted_alias, ENT_QUOTES) .
				' (create it under Firewall > Aliases first)';
		} elseif (!pfb_exclude_alias_exists($posted_alias)) {
			$errors[] = "{$label}: Exception alias must be an address alias usable in " .
				'firewall rules (port aliases are not allowed): ' . htmlspecialchars($posted_alias, ENT_QUOTES);
		}
	}
	return $errors;
}

// Validate the DNS-redirect fields submitted via the DNSBL settings POST form.
// Each interface name is checked against the allow-list; the exception alias is
// validated by is_validaliasname() when non-empty.
// Returns an array of validation error messages (empty = all inputs valid).
function pfb_validate_dns_redirect_post(
	array $posted_ifaces,
	array $valid_iface_list,
	string $posted_alias
): array {
	return pfb_validate_redirect_exclude_alias('DNS Redirect', $posted_ifaces, $valid_iface_list, $posted_alias);
}

// The two valid dispositions for a DoT/DoQ block rule. 'reject' is the default
// (an outbound LAN->WAN block, so Reject fast-fails the client to plain DNS rather
// than letting the encrypted-DNS connection hang); 'block' silently drops. Mirrors
// the inbound/outbound Rule Action selector on the IP settings page.
define('PFB_DOT_BLOCK_ACTION_DEFAULT', 'reject');

// Normalise a stored/posted DoT/DoQ-block action to one of the two valid
// dispositions. Any unknown/empty value falls back to the default ('reject').
function pfb_dot_block_action(string $action): string {
	return ($action === 'block') ? 'block' : PFB_DOT_BLOCK_ACTION_DEFAULT;
}

// Validate the DoT/DoQ-block fields submitted via the DNSBL settings POST form.
// Each interface name is checked against the allow-list; the exception alias is
// validated by is_validaliasname() when non-empty; the rule action must be one of
// the two known dispositions ('block' | 'reject').
// Returns an array of validation error messages (empty = all inputs valid).
function pfb_validate_dot_block_post(
	array $posted_ifaces,
	array $valid_iface_list,
	string $posted_alias,
	string $posted_action = PFB_DOT_BLOCK_ACTION_DEFAULT
): array {
	$errors = pfb_validate_redirect_exclude_alias('DoT/DoQ Block', $posted_ifaces, $valid_iface_list, $posted_alias);
	if (!in_array($posted_action, ['block', 'reject'], TRUE)) {
		$errors[] = 'DoT/DoQ Block: Invalid rule action: ' .
			htmlspecialchars($posted_action, ENT_QUOTES);
	}
	return $errors;
}

// Alias types usable as a firewall-rule SOURCE (an address-bearing alias) — and therefore
// valid as a DNS-redirect/DoT exception. Covers the four address types: 'host', 'network',
// 'url' (URL of IPs/hosts) and 'urltable' (URL Table of IPs). Port aliases ('port',
// 'url_ports', 'urltable_ports') are excluded: a port alias cannot be a rule source. Single
// source of truth for the save-time validators, the rule builder, and the Exception-Alias
// autocomplete (pfblockerng_dnsbl.php).
function pfb_exclude_alias_types(): array {
	return ['host', 'network', 'url', 'urltable'];
}

// Port-bearing firewall alias types, valid for the Adv. In/Outbound Custom Port field --
// the port-side counterpart to pfb_exclude_alias_types(): a 'port' alias plus the two
// port-list types.
function pfb_port_alias_types(): array {
	return ['port', 'url_ports', 'urltable_ports'];
}

// Alias-name maps for the Adv. In/Outbound autocomplete + save-time option validation on the
// IP/DNSBL/Feed pages. NAME-KEYED so a save-time array_key_exists($posted, $options) works.
// Ports: pfb_port_alias_types(). Addresses: pfb_exclude_alias_types() (host/network/url/
// urltable, so a single-IP Host alias autocompletes/saves too). pfB_-managed aliases are
// skipped from both — forbidden by field help and not valid user rule sources.
//
// @param array $aliases The config_get_path('aliases/alias', []) list.
// @return array{ports: array<string,string>, networks: array<string,string>}
function pfb_alias_autocomplete_lists(array $aliases): array {
	$ports    = [];
	$networks = [];
	foreach ($aliases as $alias) {
		$name = (string) ($alias['name'] ?? '');
		// Skip empty names and pfB_-managed aliases (forbidden in both fields).
		if ($name === '' || str_starts_with($name, PFB_MANAGED_FILTER_PFX)) {
			continue;
		}
		$type = (string) ($alias['type'] ?? '');
		if (in_array($type, pfb_port_alias_types(), TRUE)) {
			$ports[$name] = $name;
		} elseif (in_array($type, pfb_exclude_alias_types(), TRUE)) {
			$networks[$name] = $name;
		}
	}
	return ['ports' => $ports, 'networks' => $networks];
}

// Return the configured type of the firewall alias named $alias ('host'|'network'|'urltable'|
// 'port'|…), or NULL when no alias by that name exists. Reads the configuration directly,
// which is correct in EVERY context — unlike is_alias(), which consults the in-memory
// $aliastable cache that alias_make_table() only populates during filter generation, so in a
// cron/service-restart sync (e.g. the DNSBL reload) that cache is empty and is_alias() reports
// every user-defined alias as missing (#664). Config is the authoritative source the cache is
// derived from, and the same source the Exception-Alias autocomplete and the rest of the
// package use.
function pfb_alias_type(string $alias): ?string {
	if ($alias === '') {
		return NULL;
	}
	foreach (config_get_path('aliases/alias', []) as $pfb_cfg_alias) {
		if (($pfb_cfg_alias['name'] ?? '') === $alias) {
			return (string) ($pfb_cfg_alias['type'] ?? '');
		}
	}
	return NULL;
}

// TRUE iff $alias is a configured alias usable as a DNS-redirect/DoT exception source: it
// exists, is an address-bearing type (not a port alias), and is NOT a pfBlockerNG-managed
// (pfB_*) alias. Enforced here — not only in the save-time validators — so a stale or
// hand-edited config that references a port/managed alias still falls back safely at
// rule-build time rather than emitting a bad rule.
function pfb_exclude_alias_exists(string $alias): bool {
	if (str_starts_with($alias, PFB_MANAGED_FILTER_PFX)) {
		return FALSE;
	}
	$type = pfb_alias_type($alias);
	return $type !== NULL && in_array($type, pfb_exclude_alias_types(), TRUE);
}

// Build the NAT/filter SOURCE array for a DNS-redirect/DoT-block exception alias. Empty alias
// -> source 'any'. Non-empty alias -> negated source ONLY when it resolves to a usable,
// non-pfB_ address alias; otherwise falls back to 'any' (logged) — a non-resolving alias must
// never reach a sourceless "from ! ..." rule, which pf rejects and fails the WHOLE ruleset load.
// Shared by pfb_dot_block_rule(), pfb_dot_block_floating_rule(), and the DNS-redirect NAT
// builder. $context names the rule so the log identifies WHICH rule dropped its exception (#664).
function pfb_redirect_exclude_source(string $alias, string $context = ''): array {
	if ($alias === '') {
		return ['any' => ''];
	}
	if (!pfb_exclude_alias_exists($alias)) {
		$where = ($context !== '') ? " [ {$context} ]" : '';
		pfb_logger("\nDNS redirect/DoT block{$where}: exception alias [ " .
			substr(htmlspecialchars($alias), 0, 100) . " ] not usable — ignoring (no exception applied)", 2);
		return ['any' => ''];
	}
	return ['address' => $alias, 'not' => ''];
}

// Build a single DoT/DoQ block filter/rule array for $iface. $action is the rule
// disposition ('block' | 'reject'); any other value falls back to the default
// (Reject) via pfb_dot_block_action(). When $exclude_alias is non-empty it becomes a
// negated source so listed hosts bypass the block; empty -> source 'any'. The
// destination is always the firewall itself ('(self)') on port 853, negated so the
// box's own resolver is exempt. The caller assigns the 'tracker' (last key) after
// build, preserving the stored key order so the sync change-detection compare stays
// stable when nothing changed.
function pfb_dot_block_rule(string $iface, string $exclude_alias, string $action): array {
	$source = pfb_redirect_exclude_source($exclude_alias, "DoT/DoQ Block on {$iface}");

	return [
		'type'        => pfb_dot_block_action($action),
		'interface'   => $iface,
		'ipprotocol'  => 'inet46',
		'protocol'    => 'tcp/udp',
		'source'      => $source,
		'destination' => ['network' => '(self)', 'not' => '', 'port' => '853'],
		'statetype'   => 'keep state',
		'descr'       => PFB_DOT_BLOCK_DESCR_PFX . $iface,
	];
}

// Build the SINGLE floating DoT/DoQ block filter/rule covering all selected $ifaces in
// one rule (floating mode), instead of one rule per interface. $action is the disposition
// ('block' | 'reject', default Reject via pfb_dot_block_action()). The rule is floating +
// quick with direction 'in' (matches client egress entering the firewall on the selected
// interfaces — the direction ADR-37 mandates for a floating variant) and carries the same
// negated-(self):853 destination + optional exception-alias source as the per-interface
// rule. The caller appends the 'tracker' (last key) after build.
function pfb_dot_block_floating_rule(array $ifaces, string $exclude_alias, string $action): array {
	$source = pfb_redirect_exclude_source($exclude_alias, 'DoT/DoQ Block (floating)');

	return [
		'type'        => pfb_dot_block_action($action),
		'interface'   => implode(',', $ifaces),
		'floating'    => 'yes',
		'quick'       => 'yes',
		'direction'   => 'in',
		'ipprotocol'  => 'inet46',
		'protocol'    => 'tcp/udp',
		'source'      => $source,
		'destination' => ['network' => '(self)', 'not' => '', 'port' => '853'],
		'statetype'   => 'keep state',
		'descr'       => PFB_DOT_BLOCK_FLOATING_DESCR,
	];
}

/**
 * The IPv6 target of an ADR-36 redirect row on $iface: an address the DNS service answering port 53 listens on. pfB-DNS serves its plain
 * DNS list while it serves in Unbound mode; otherwise the Resolver serves its own interfaces. FreeBSD drops `::1` redirected from a
 * non-loopback interface (#3400) and delivers one to an address on lo0, so the target is `<iface>ip` (pfSense resolves it to the
 * interface's current IPv6 address on every filter reload; assigned interfaces only) when that address is served, else the active
 * IPv6 Resolver VIP, else what it was before: `<iface>ip` on an assigned interface, `::1` elsewhere (#3694).
 */
function pfb_dns_redirect_target6(string $iface): string {
	$assigned = preg_match('/^(wan|lan|opt\d+)$/', $iface) === 1;
	$own      = $assigned ? get_interface_ipv6($iface) : NULL;
	$packed   = is_string($own) ? @inet_pton($own) : FALSE;
	if ($packed !== FALSE) {
		$active = pfb_dns_proxy_tokens((string) config_get_path('unbound/active_interface', ''));
		$served = pfb_dns_proxy_unbound_serves() ? pfb_dns_proxy_listen() : pfb_dns_proxy_interface_addresses($active === [] ? ['all'] : $active, []);
		foreach ($served as $address) {
			if (@inet_pton($address) === $packed) {
				return "{$iface}ip";
			}
		}
	}
	foreach (array_keys(pfb_dns_listen_vips()) as $vip) {
		if (str_contains((string) $vip, ':')) {
			return (string) $vip;
		}
	}
	return $assigned ? "{$iface}ip" : '::1';
}

// Build one ADR-36 DNS-redirect NAT rdr row for $iface and $family ('inet' | 'inet6'); IPv4 always targets loopback.
// The key order is the stored order used by sync change detection.
function pfb_dns_redirect_rule(string $iface, string $family, string $exclude_alias): array {
	$v4 = ($family === 'inet');
	$target = $v4 ? '127.0.0.1' : pfb_dns_redirect_target6($iface);

	return [
		'source'             => pfb_redirect_exclude_source($exclude_alias, "DNS Redirect on {$iface} " . ($v4 ? 'IPv4' : 'IPv6')),
		'destination'        => ['network' => '(self)', 'not' => '', 'port' => '53'],
		'ipprotocol'         => $family,
		'protocol'           => 'tcp/udp',
		'target'             => $target,
		'local-port'         => '53',
		'interface'          => $iface,
		'descr'              => PFB_DNS_REDIR_DESCR_V4_PFX . $iface . ($v4 ? PFB_DNS_REDIR_DESCR_V4_SFX : PFB_DNS_REDIR_DESCR_V6_SFX),
		'associated-rule-id' => 'pass',
		'natreflection'      => 'disable',
	];
}

/** Validate the General-page quarter-hour schedule and optional apply window. */
function pfb_general_schedule_validate(array $post): array
{
	$errors = [];
	$values = [];
	$scalar_set = static function (string $key, array $allowed, string $label) use (&$errors, &$values, $post): void {
		$value = $post[$key] ?? NULL;
		if ($value === NULL) {
			$errors[] = "{$label} is required.";
			return;
		}
		if (!is_string($value) || !in_array($value, $allowed, TRUE)) {
			$errors[] = "{$label} is invalid.";
			return;
		}
		$values[$key] = $value;
	};

	$scheduled = $post['pfb_scheduled_feed_updates'] ?? '';
	if (is_array($scheduled) || !in_array($scheduled, ['', 'on'], TRUE)) {
		$errors[] = 'Scheduled Feed Updates is invalid.';
	} else {
		$values['pfb_scheduled_feed_updates'] = $scheduled;
	}
	$scalar_set('pfb_schedule_weekday', ['1', '2', '3', '4', '5', '6', '7'], 'Schedule weekday');
	$scalar_set('pfb_schedule_hour', array_map('strval', range(0, 23)), 'Schedule hour');
	$scalar_set('pfb_schedule_minute', ['0', '15', '30', '45'], 'Schedule minute');

	$window_enabled = $post['pfb_quiet_hours_enabled'] ?? '';
	if (is_array($window_enabled) || !in_array($window_enabled, ['', 'on'], TRUE)) {
		$errors[] = 'Automatic Apply Window is invalid.';
		$window_enabled = '';
	}
	if ($window_enabled === 'on') {
		$start = $post['pfb_quiet_hours_start'] ?? NULL;
		$end = $post['pfb_quiet_hours_end'] ?? NULL;
		$time_valid = static function (mixed $value): bool {
			return is_string($value) && preg_match('/^(?:[01][0-9]|2[0-3]):(?:00|15|30|45)$/D', $value) === 1;
		};
		if (!$time_valid($start) || !$time_valid($end)) {
			$errors[] = 'Automatic Apply Window endpoints must be quarter-hour times.';
		} elseif ($start === $end) {
			$errors[] = 'Automatic Apply Window endpoints must differ.';
		} else {
			$values['pfb_quiet_hours'] = $start . '-' . $end;
		}
	} else {
		$values['pfb_quiet_hours'] = '';
	}

	return ['errors' => $errors, 'values' => $errors === [] ? $values : []];
}

/** Validate and canonicalize a feed-group schedule override before config save. */
function pfb_category_schedule_validate(
	array $post,
	array $stored,
	array $general,
	string $cadence,
	string $action,
	bool $has_active_rows
): array {
	$errors = [];
	$values = [];
	$token = static function (mixed $value, int $min, int $max): ?string {
		if (!is_string($value) || !preg_match('/^(?:0|[1-9][0-9]*)$/D', $value)) {
			return NULL;
		}
		$number = (int) $value;
		return $number >= $min && $number <= $max ? $value : NULL;
	};
	$minute = static function (mixed $value) use ($token): ?string {
		$value = $token($value, 0, 45);
		return $value !== NULL && in_array($value, ['0', '15', '30', '45'], TRUE) ? $value : NULL;
	};
	$general_weekday = $token($general['pfb_schedule_weekday'] ?? NULL, 1, 7) ?? '7';
	$general_hour = $token($general['pfb_schedule_hour'] ?? NULL, 0, 23) ?? '0';
	$general_minute = $minute($general['pfb_schedule_minute'] ?? NULL) ?? '0';
	$stored_weekday = $token($stored['schedule_weekday'] ?? NULL, 1, 7) ?? $general_weekday;
	$stored_hour = $token($stored['schedule_hour'] ?? NULL, 0, 23) ?? $general_hour;
	$stored_minute = $minute($stored['schedule_minute'] ?? NULL) ?? $general_minute;
	$override = $post['schedule_override'] ?? '';
	if (!is_string($override)) {
		$errors[] = 'Override Default Schedule is invalid.';
		$override = '';
	} elseif (!in_array($override, ['', 'on'], TRUE)) {
		$errors[] = 'Override Default Schedule is invalid.';
		$override = '';
	}
	$strict_inputs = !is_string($post['schedule_override'] ?? NULL)
		|| !in_array($post['schedule_override'] ?? NULL, ['', 'on'], TRUE)
		|| $override === 'on';
	$active = $has_active_rows && $action !== 'Disabled' && $cadence !== 'Never';
	foreach (['schedule_weekday', 'schedule_hour', 'schedule_minute'] as $key) {
		if (array_key_exists($key, $post) && is_array($post[$key])) {
			$errors[] = ucfirst(str_replace('_', ' ', $key)) . ' is invalid.';
		} elseif ($strict_inputs && array_key_exists($key, $post)) {
			$valid = $key === 'schedule_weekday'
				? $token($post[$key], 1, 7)
				: ($key === 'schedule_hour' ? $token($post[$key], 0, 23) : $minute($post[$key]));
			if ($valid === NULL) {
				$errors[] = ucfirst(str_replace('_', ' ', $key)) . ' is invalid.';
			}
		}
	}
	$values = [
		'schedule_override' => $override,
		'schedule_weekday' => $stored_weekday,
		'schedule_hour' => $stored_hour,
		'schedule_minute' => $stored_minute,
	];
	if ($override === '') {
		return ['errors' => $errors, 'values' => $errors === [] ? $values : []];
	}
	$weekday = $token($post['schedule_weekday'] ?? NULL, 1, 7);
	$hour = $token($post['schedule_hour'] ?? NULL, 0, 23);
	$minute_value = $minute($post['schedule_minute'] ?? NULL);
	if ($cadence === 'Weekly' && ($weekday === NULL || $hour === NULL || $minute_value === NULL)) {
		$errors[] = 'Weekly schedule requires a valid weekday, hour, and minute.';
	} elseif ($active && $cadence === '01hour' && $minute_value === NULL) {
		$errors[] = 'Hourly schedule requires a valid minute.';
	} elseif ($active && $cadence !== 'Weekly' && $cadence !== '01hour'
		&& ($hour === NULL || $minute_value === NULL)) {
		$errors[] = 'Schedule requires a valid hour and minute.';
	} elseif (!$active) {
		$weekday ??= $stored_weekday;
		$hour ??= $stored_hour;
		$minute_value ??= $stored_minute;
	}
	if ($errors !== []) {
		return ['errors' => $errors, 'values' => []];
	}
	$values['schedule_hour'] = $hour ?? $stored_hour;
	$values['schedule_minute'] = $minute_value ?? $stored_minute;
	$values['schedule_weekday'] = $weekday ?? $stored_weekday;
	if ($cadence === '01hour') {
		$values['schedule_hour'] = $stored_hour;
	}
	return ['errors' => [], 'values' => $values];
}

// DNSBL-IP is an IP group even though its setting lives on the DNSBL page.
// Invalid persisted/HA values fail closed before any autorule, path, or alias use.
function pfb_dnsblip_action_value(mixed $action): string {
	return pfb_group_action_valid($action, 'ipv4') ? (string) $action : 'Disabled';
}

// Reformat a stored timestamp string to ISO 8601 'YYYY-MM-DD HH:MM:SS' for display.
// Accepts any date string parseable by strtotime() (e.g. the DNSBL SQLite timestamp
// written as 'M j H:i:s' — 'Nov 31 14:30:45'). An already-ISO value round-trips
// unchanged. An unparseable or empty value is returned as-is so callers never see
// a garbled '1970-01-01 00:00:00' placeholder.
function pfb_iso_timestamp(string $raw): string {
	if ($raw === '') {
		return $raw;
	}
	$epoch = strtotime($raw);
	if ($epoch === FALSE) {
		return $raw;
	}
	return date('Y-m-d H:i:s', $epoch);
}

// Collect the auto-rule suffix already in use by an existing pfB_ firewall rule (issue #713).
// Scans $rules for the FIRST rule whose descr matches 'pfB_<Type><suffix>'; when found, reports
// existence ('found') and extracts 'suffix' so the caller preserves it instead of re-applying
// the configured suffix over already-deployed rules. PURE — no I/O, no globals, no side effects.
//
// @param array<int, array<string, mixed>> $rules  config 'filter/rule' entries.
// @return array{found: bool, suffix: string}
function pfb_collect_autorule_suffix(array $rules): array {
	$found  = FALSE;
	$suffix = '';

	foreach ($rules as $rule) {
		if (empty($suffix) && preg_match('/^pfB_\w+(\s.*)/', $rule['descr'] ?? '', $match)) {
			$found  = TRUE;
			$suffix = $match[1];
		}
	}

	return ['found' => $found, 'suffix' => $suffix];
}

// Validate/normalise the Reports-tab whitelist composite 'atype' param ('Whitelist|<ip>|
// <description>'). IP validated via PFB_FILTER_IP; an invalid IP yields an empty slot that the
// addgroup block surfaces as a user error. Description: control chars/newlines collapsed to a
// space (blocks line injection into the base64-stored custom list); NOT HTML-encoded here —
// each display sink escapes on output. Split limit 3 preserves '|' inside the description; a
// non-'Whitelist' first token is rejected (returns '').
function pfb_filter_whitelist_atype(string $raw): string {
	$parts = explode('|', $raw, 3);
	if (($parts[0] ?? '') !== 'Whitelist') {
		return '';
	}
	$ip    = isset($parts[1]) ? pfb_filter($parts[1], PFB_FILTER_IP, 'Category_edit') : '';
	$descr = isset($parts[2]) ? trim(preg_replace('/[\x00-\x1f\x7f]+/', ' ', (string) $parts[2])) : '';
	return "Whitelist|{$ip}|{$descr}";
}

// Normalise an XMLRPC sync password for storage. The password is a secret
// credential sent to the replication peer for authentication; it is never
// rendered as raw HTML (the Sync form's Form_Input escapes the value attribute
// for display via Form_Element). It is therefore stored VERBATIM — HTML-encoding
// it on save corrupted any password containing & " ' < > (the escaped form was
// sent to the peer, so authentication failed and repeated attempts tripped
// sshguard). Storage is frozen as the literal secret; escaping is an output concern.
function pfb_sync_filter_password(string $value): string {
	return $value;
}

// Pure allow-list membership test for a MIME-type string. Encapsulates the
// isset($pfb['mime_types'][...]) lookup used by the PFB_FILTER_FILE_MIME (17) and
// PFB_FILTER_FILE_MIME_COMPRESSED (18) branches as a single insertion point.
function pfb_mime_in_allowlist(string $mime, array $allowlist): bool {
	return isset($allowlist[$mime]);
}

// ADR-44: canonicalise known archive MIME variant strings before the allow-list
// gate. Pure: string in -> string out. The stripos('zip') catch-all rewrites any
// non-gzip/bzip string containing "zip" (e.g. application/epub+zip) to
// application/zip; it does not promote unrelated types like application/octet-stream.
function pfb_mime_normalise(string $raw): string {
	// Exact-match canonicalisations first (so x-gzip maps to gzip, NOT zip).
	switch ($raw) {
		case 'application/x-zip-compressed':
		case 'application/x-zip':
			return 'application/zip';
		case 'application/x-gzip':
			return 'application/gzip';
	}
	// Generic catch-all for other ZIP-creator variant strings — but the literal
	// substring "zip" also lives inside "gzip"/"bzip2", which are distinct valid
	// archive types that MUST pass through unchanged. Exclude them explicitly.
	if (stripos($raw, 'zip') !== FALSE
	    && stripos($raw, 'gzip') === FALSE
	    && stripos($raw, 'bzip') === FALSE) {
		return 'application/zip';
	}
	return $raw;
}

// ADR-45: pure mapping — canonical archive MIME → base integrity-test argv.
// Returns the binary + flags array (file NOT included; pfb_validate_archive() appends
// it at call time so this helper stays pure and trivially oracle-testable).
// Returns NULL for non-archive types — nothing to probe.
//
// issue #3068: application/zip probes with `unzip -t`, not `tar -tf`. Both binaries
// live at the same absolute path on both platforms (FreeBSD's /usr/bin/unzip is
// bsdunzip, Debian's is Info-ZIP), so this depends on no new package -- while
// `tar -tf` only read a ZIP at all because the appliance's /usr/bin/tar happens to be
// bsdtar. Two things came with that accident: the probe could not run on a GNU-tar
// dev host, and -- worse -- libarchive reads gzip and tar too, so "is this a valid
// application/zip?" answered TRUE for a plain .tar.gz. pfb_octet_recover_type() asks
// exactly that, zip FIRST, so an octet-stream-typed tarball was recovered as
// application/zip. `unzip -t` is also the real analogue of the gunzip/bzip2 arms: it
// inflates and CRC-checks the members instead of walking the central directory, so a
// body-corrupt ZIP is now refused at the structural gate rather than at extraction.
function pfb_archive_probe(string $canonical_type): ?array {
	switch ($canonical_type) {
		case 'application/zip':
			return array('/usr/bin/unzip', '-t');
		case 'application/gzip':
		case 'application/x-gzip':
			return array('/usr/bin/gunzip', '-t');
		case 'application/x-bzip2':
			return array('/usr/bin/bzip2', '-t');
		case 'application/x-tar':
			global $pfb;
			return array($pfb['tar'] ?? '/usr/bin/tar', '-tf');
		default:
			return NULL;
	}
}

// ADR-45: run the structural integrity probe for $file.
// Returns TRUE for non-archive types (nothing to test), TRUE if the probe exits 0
// (archive is intact), FALSE if the probe exits non-zero (corrupt/truncated archive).
// The $runner callable(array $argv): int is injectable for unit tests — default runner
// escapeshellarg()s every element, execs to /dev/null, and returns the exit code.
// Mirror of the ?callable $guard seam in pfb_find_managed_obj().
function pfb_validate_archive(string $file, string $canonical_type, ?callable $runner = NULL): bool {
	$argv = pfb_archive_probe($canonical_type);
	if ($argv === NULL) {
		return TRUE;    // non-archive: nothing to test
	}
	$argv[] = $file;    // file appended here, escaped in the runner
	if ($runner === NULL) {
		$runner = function (array $a): int {
			$cmd = implode(' ', array_map('escapeshellarg', $a));
			exec($cmd . ' >/dev/null 2>&1', $out, $rv);
			return (int) $rv;
		};
	}
	return $runner($argv) === 0;
}

// ADR-45: seamed recovery helper for application/octet-stream (or empty) MIME.
// Loops $supported_types in order; returns the first $type for which $validator($file, $type)
// is TRUE (positive structural identification), or NULL when no probe matches.
// $validator shape: callable(string $file, string $type): bool — production value is
// 'pfb_validate_archive'; tests inject a fake closure to exercise the loop without shell.
function pfb_octet_recover_type(string $file, array $supported_types, callable $validator): ?string {
	foreach ($supported_types as $type) {
		if ($validator($file, $type)) {
			return $type;
		}
	}
	return NULL;
}

// ADR-48: pure formatter for the canonical download-validation reject line — a single
// greppable line naming feed/stage/reason + raw detected detail. $stage is one of
// mime|structural|inner|member|plaintext|entries|size|fetch (caller-owned vocabulary, unvalidated here).
// Shape: "\npfb_validate: REJECT feed=<feed> stage=<stage> reason=<reason> detected=<detail>"
// (leading "\n" per pfb_logger() convention). Each value has control bytes -> space (blocks
// forging/splitting the line via attacker-influenced detail) — HTML-escaping is NOT applied
// here: the sole renderer of this line (the Logs tab's #fileContent textarea) never parses
// HTML, so escaping here only mangled the operator's view of the real bytes. Pure: string in,
// string out, no I/O, no globals.
function pfb_validate_log_line(string $feed, string $stage, string $reason, string $detail = ''): string {
	[$feed, $stage, $reason, $detail] = array_map(
		static function (string $value): string {
			return preg_replace('/[\x00-\x1F\x7F]/', ' ', $value) ?? '';
		},
		[$feed, $stage, $reason, $detail]
	);
	return "\npfb_validate: REJECT feed={$feed} stage={$stage} reason={$reason} detected={$detail}";
}

// ADR-48: thin emit wrapper -- builds the canonical reject line via
// pfb_validate_log_line() and emits it through pfb_logger() at the reject level
// (default 2 = pfB log + error log). One call site per rejection.
function pfb_validate_log(string $feed, string $stage, string $reason, string $detail = '', int $level = 2): void {
	pfb_logger(pfb_validate_log_line($feed, $stage, $reason, $detail), $level);
}

// ADR-48 (issue #789): takes the decider's per-entry reject tally (GetDNSStatus's
// dnsbl.rejects, issue #4459 -- the snapshot's domain-shape and #753 wire-cap rejects,
// bucketed shape/wire_cap, per feed/group; issue #2371 adds suffix_drop/suffix_demote)
// and emits ONE canonical stage=entries line per (feed, nonzero bucket) via
// pfb_validate_log(). A malformed row is skipped. This is the sole place the line is
// EMITTED (sinks stay PHP-only, ADR §2 item 2).
function pfb_emit_entry_reject_stats(array $stats): void {
	foreach ($stats as $entry) {
		if (!is_array($entry) || !isset($entry['feed']) || !is_scalar($entry['feed'])) {
			continue;
		}
		$feed = (string) $entry['feed'];
		foreach (array('shape', 'wire_cap', 'suffix_drop', 'suffix_demote') as $bucket) {
			$count = (isset($entry[$bucket]) && is_scalar($entry[$bucket])) ? (int) $entry[$bucket] : 0;
			if ($count > 0) {
				pfb_validate_log($feed, 'entries', $bucket, (string) $count);
			}
		}
	}
}


// Punycode-convert a domain, preserving a leading '.' wildcard marker; returns '' when the
// conversion fails. idn_to_ascii() rejects a leading dot, so strip exactly ONE and re-prefix
// it (issue #1730/#1740: ltrim() would promote an invalid '..host' row to the wildcard form).
function pfb_idn_to_ascii_wildcard(string $host): string {

	$wildcard = str_starts_with($host, '.');
	$host = $wildcard ? substr($host, 1) : $host;
	// No label left to convert: idn_to_ascii() raises on an empty domain. The value is
	// converted UNTRIMMED -- trimming it here would launder a padded domain past
	// pfb_filter()'s charset check, which is fail-closed on purpose.
	if (pfb_is_blank($host)) {
		return '';
	}
	$ascii = idn_to_ascii($host);
	if (empty($ascii)) {
		return '';
	}
	return $wildcard ? ".{$ascii}" : $ascii;
}


/**
 * The folders a file:// feed may sit directly in (issue #3975): the fixed ones, then the real path of the database folder when it
 * resolves. pfb_core_service() tells the Outpost these folders by flag, and its localfeed job holds a local feed's real path to
 * them (issue #4454).
 *
 * @return list<string> each with a trailing slash
 */
function pfb_feed_local_dirs(): array {
	global $pfb;
	$dirs = PFB_FEED_LOCAL_DIRS;
	$dbdir = !empty($pfb['dbdir']) && is_string($pfb['dbdir']) ? realpath($pfb['dbdir']) : FALSE;
	if ($dbdir !== FALSE) {
		$dirs[] = rtrim($dbdir, '/') . '/';
	}
	return $dirs;
}

/**
 * Whether PFB_FILTER_HOSTNAME passes $input, for a caller that asks without a log line.
 */
function pfb_is_hostname(string $input): bool {
	// Validate hostname. issue #1731: same punycode-candidate approach as
	// PFB_FILTER_TLD -- a non-ASCII (IDN) hostname converts to its
	// punycode candidate before is_hostname(); on success the ORIGINAL
	// input is returned (the read path IDN-converts separately).
	// issue #1807: run nontransitional UTS46 with CONTEXTJ checks so a
	// joiner placement IDNA2008 forbids is rejected. IDNA_CHECK_CONTEXTJ
	// alone is a no-op here: default (transitional) processing DELETES
	// ZWJ/ZWNJ before the check runs, silently accepting the forbidden
	// placement and returning the joiner-bearing original.
	$candidate = $input;
	if (preg_match('/[^\x00-\x7F]/', $input)) {
		$candidate = idn_to_ascii($input, IDNA_CHECK_CONTEXTJ | IDNA_NONTRANSITIONAL_TO_ASCII);
	}
	return !empty($candidate) && is_hostname($candidate);
}

// Function to filter/sanitize user input.
//
// ADR-48: $reject_detail is an optional by-ref out-param for the PFB_FILTER_FILE_MIME /
// PFB_FILTER_FILE_MIME_COMPRESSED reject paths only. A caller that pre-sets it to an array()
// opts in: on rejection this fills it with the raw detail and SUPPRESSES the legacy message so
// the caller can emit the canonical pfb_validate_log() line instead. A caller that leaves it
// NULL (default) gets the legacy in-filter message unchanged -- no rejection loses its log.
function pfb_filter($input, $type, $reference='Unknown', $default='', $escape=FALSE, &$reject_detail=NULL) {
	global $pfb;

	$header = "\n PFB_FILTER - {$type} | {$reference}";

	$return_type = $default;
	if (in_array($type, array(PFB_FILTER_FILE_MIME_COMPARE, PFB_FILTER_FILE_MIME, PFB_FILTER_FILE_MIME_COMPRESSED))) {
		$return_type = FALSE;
	}

	if (!in_array($type, array(PFB_FILTER_ON_OFF, PFB_FILTER_NUM))) {
		if (empty($input) || is_null($input)) {
			return $return_type;
		}
	}

	// issue #1768: ON_OFF/NUM skip the early return above (NULL==''/0 are legitimate
	// stored values), but still flow into the scalar ops below (preg_match/htmlspecialchars).
	// Coerce NULL -> '' here (not is_null-guard) so 'NULL==""' stays byte-identical while
	// null-deprecations stop; caller-side Undefined-array-key warnings are untouched.
	if (!is_array($input)) {
		$input = (string) ($input ?? '');
	}

	// issue #1070: every non-FILE_MIME type runs scalar string ops below (htmlspecialchars/
	// preg_match) that PHP 8 TypeErrors on an array -- reject an array up front, before any
	// such op runs, for those types. issue #1139: must run before the control-char loop
	// below, which itself TypeErrors on a nested (non-scalar) array element.
	if (is_array($input) && !in_array($type, array(PFB_FILTER_FILE_MIME_COMPARE, PFB_FILTER_FILE_MIME, PFB_FILTER_FILE_MIME_COMPRESSED))) {
		return $return_type;
	}

	// Check for control characters. The /u modifier is required: without it, \p{Cc}
	// classifies each raw BYTE as a Latin-1 codepoint, so a valid multibyte UTF-8
	// character (e.g. "€", "日") whose continuation byte falls in 0x80-0x9F is
	// falsely rejected while other non-ASCII bytes pass through unexamined -- and a
	// genuinely invalid-UTF-8 subject is silently accepted. With /u, preg_match()
	// returns FALSE (not 0) on invalid UTF-8, so the check must reject on `!== 0`
	// to fail closed (this is a PFBL-01 input-sanitisation gate) rather than open.
	// The reject above already returned for every non-FILE_MIME type, so this array
	// branch only ever sees FILE_MIME's flat literal-string arrays (ADR-48).
	// issue #1723: narrowed from \p{C} (Cc+Cf+Co+Cs+Cn) to \p{Cc}+BOM (\x{FEFF}).
	// Unicode format characters (Cf: ZWJ/ZWNJ, bidi marks, zero-width) are no
	// longer grounds to reject a whole field -- free-text fields must accept
	// Unicode; domain-shaped fields validate them via their type-specific
	// ASCII/IDNA rules below. Cc and the BOM stay rejected;
	// invalid UTF-8 stays fail-closed.
	if (is_array($input)) {
		foreach ($input as $vline) {
			if (preg_match("/[\p{Cc}\x{FEFF}]+/u", $vline) !== 0) {
				pfb_logger("{$header} Control characters found [ " . htmlspecialchars($vline) . " ]", 6);
				// ADR-48: this early return precedes the switch, so it also rejects
				// the FILE_MIME types -- fill the out-param for an opted-in caller
				// (keep the level-6 diagnostic; it is errlog-only, not the legacy
				// reject message the contract suppresses).
				if (is_array($reject_detail)) {
					$reject_detail = array('mime_raw' => 'control-characters', 'mime' => '', 'retval' => -1);
				}
				return $return_type;
			}
		}
	}
	else {
		// review of #4702 (owner rule): the whitespace around an address or a word is stripped, never a reason to refuse it.
		// Whitespace only, as Java's strip() takes it: a NUL or another control character is still refused below.
		if ($type === PFB_FILTER_IP || $type === PFB_FILTER_WORD) {
			$input = trim($input, " \t\n\r\x0B\f\x1C..\x1F");
		}
		if (preg_match("/[\p{Cc}\x{FEFF}]+/u", $input) !== 0) {
			pfb_logger("{$header} Control characters found [ " . htmlspecialchars($input) . " ]", 6);
			if (is_array($reject_detail)) {
				$reject_detail = array('mime_raw' => 'control-characters', 'mime' => '', 'retval' => -1);
			}
			return $return_type;
		}
	}

	$result = FALSE;
	switch ($type) {
		case PFB_FILTER_HTML:
			$result = htmlspecialchars(trim($input));
			break;
		case PFB_FILTER_WORD:
			// Validate for 'Any word character (letter, number, underscore)'
			if (!preg_match("/\W/", $input)) {
				$result = htmlspecialchars($input);
			}
			break;
		case PFB_FILTER_WORD_DOT:
			// Validate for '(letter, number, underscore, dash) dot (letter, number, underscore, dash)'
			if (preg_match("/^[a-zA-Z0-9_\-]+\.{1}[a-zA-Z0-9_\-]+$/", $input)) {
				$result = htmlspecialchars($input);
			}
			break;
		case PFB_FILTER_TLD:
			// Validate TLD. issue #1723: a non-ASCII (IDN) TLD is converted to its
			// punycode candidate before the charset check; on success the ORIGINAL
			// input is returned (the read path IDN-converts separately). issue #1812:
			// nontransitional CONTEXTJ validation rejects forbidden joiner placements.
			$candidate = $input;
			if (preg_match('/[^\x00-\x7F]/', $input)) {
				$candidate = idn_to_ascii($input, IDNA_CHECK_CONTEXTJ | IDNA_NONTRANSITIONAL_TO_ASCII);
				$candidate = empty($candidate) ? FALSE : $candidate;
			}
			if (($candidate !== FALSE) && preg_match("/^[a-zA-Z0-9_\.\-]+$/", $candidate)) {
				$result = htmlspecialchars($input);
			}
			break;
		case PFB_FILTER_DOMAIN:
			// Validate domain. issue #1723: a non-ASCII (Unicode/IDN) domain is
			// converted to its punycode candidate before the existing dots/length/
			// labels/charset checks run below; on success the ORIGINAL (Unicode)
			// input is returned (htmlspecialchars'd) -- callers use the return as
			// a pass/fail gate and persist the raw text, the read path
			// (pfb_text_area_decode()'s IDN branch) IDN-converts separately at
			// read time, so what is returned on success must not change. issue #1812:
			// validation uses nontransitional CONTEXTJ checks; read conversion stays
			// on pfb_idn_to_ascii_wildcard()'s existing default semantics.
			$candidate = $input;
			if (preg_match('/[^\x00-\x7F]/', $input)) {
				$wildcard = str_starts_with($input, '.');
				$host      = $wildcard ? substr($input, 1) : $input;
				if (pfb_is_blank($host)) {
					$candidate = FALSE;
				} else {
					$ascii = idn_to_ascii($host, IDNA_CHECK_CONTEXTJ | IDNA_NONTRANSITIONAL_TO_ASCII);
					$candidate = empty($ascii) ? FALSE : ($wildcard ? ".{$ascii}" : $ascii);
				}
			}
			if (($candidate !== FALSE) &&
			    (strpos($candidate, '.') !== FALSE) &&			// Exclude no dots
			    (strpos($candidate, '..') === FALSE) &&			// Exclude double dot
			    (strlen($candidate) < 255) &&				// Validate length of domain (Max 255 chars)
			    (pfb_validate_domain_labels($candidate) !== FALSE) &&	// Validate length of labels (Max of 63 chars)
			    (preg_match("/^[a-zA-Z0-9_\.\-]+$/", $candidate))) {  	// Exclude any other characters
				$result = TRUE;
			}
			if ($result) {
				$result = htmlspecialchars($input);
			}
			break;
		case PFB_FILTER_HOSTNAME:
			if (pfb_is_hostname($input)) {
				$result = htmlspecialchars($input);
			}
			break;
		case PFB_FILTER_IPV4:
			// Validate IPv4
			if (is_ipaddrv4($input)) {
				$result = htmlspecialchars($input);
			}
			break;
		case PFB_FILTER_IP:
			// Validate any IP address v4/v6
			if (is_ipaddr($input)) {
				$result = htmlspecialchars($input);
			}
			break;
		case PFB_FILTER_ALNUM:
			// Validate input is alphanumeric only
			if (ctype_alnum($input)) {
				$result = htmlspecialchars($input);
			}
			break;
		case PFB_FILTER_NUM:
			// Validate input is number only
			if (preg_match("/^[0-9]+$/", $input)) {
				$result = htmlspecialchars($input);
			}
			break;
		case PFB_FILTER_CSV:
			// Validate CSV string
			if (preg_match("/^[a-zA-Z0-9,_-]+$/", $input)) {
				$result = htmlspecialchars($input);
			}
			break;
		case PFB_FILTER_CSV_WHOIS:
			// Validate Whoisconvert string
			if (preg_match("/^[a-zA-Z0-9,\._\-]+$/", $input)) {
				$result = htmlspecialchars($input);
			}
			break;
		case PFB_FILTER_CSV_CRON:
			// Validate CSV string (cron hour setting)
			if ($input == '*' || preg_match("/^[0-9,]+$/", $input)) {
				$result = htmlspecialchars($input);
			}
			break;
		case PFB_FILTER_FILE_MIME_COMPARE:
			// Validate mime-type
			// $input [0] path/file, [1] mime-type to be validated against
			unset($retval);
			unset($output);
			if (!file_exists($input[0])) {
				pfb_logger("{$header} Invalid Mime-type (file missing): [" .  htmlspecialchars($input[0]) . "|" . htmlspecialchars($input[1]) . "]", 2);
				return FALSE;
			}
			exec("/usr/bin/file -b --mime-type " . escapeshellarg($input[0]) . " 2>&1", $output, $retval);
			if ($retval != 0 || empty($output[0]) || $output[0] !== $input[1]) {
				pfb_logger("{$header} Invalid Mime-type: [" .  htmlspecialchars($input[0]) . "|" . htmlspecialchars($input[1]) . "]", 2);
				return FALSE;
			}
			return TRUE;
			break;
		case PFB_FILTER_FILE_MIME:
			// Validate File Mime-types
			// $input [0] path/file (legacy, unused), [1] path/file [2] URL
			// The probed path ($input[1]) is escapeshellarg()'d at the sink below,
			// so callers need not pre-escape it.

			unset($retval);
			unset($output);
			if (!file_exists($input[1])) {
				// ADR-48: honour the out-param contract on EVERY reject path — an
				// opted-in caller emits the canonical line itself, so fill the detail
				// and suppress the legacy message (mirrors the mime-reject branch).
				if (is_array($reject_detail)) {
					$reject_detail = array('mime_raw' => 'file-not-found', 'mime' => '', 'retval' => -1);
				} else {
					pfb_logger("{$header} Downloaded file not found: [" .  htmlspecialchars($input[0]) . "|" . htmlspecialchars($input[1]) . "]", 2);
				}
				return FALSE;
			}
			exec("/usr/bin/file -b --mime-type " . escapeshellarg($input[1]) . " 2>&1", $output, $retval);
			if (!empty($output[0])) {
				$mime_raw = $output[0];
				$output[0] = pfb_mime_normalise($mime_raw);
				if ($output[0] !== $mime_raw) {
					// ADR-44: debug-log every normalisation event (raw -> canonical).
					pfb_logger("MIME normalised: raw=\"" . htmlspecialchars($mime_raw) . "\" -> canonical=\"" . htmlspecialchars($output[0]) . "\"", 5);
				}
			}
			if ($retval != 0 || empty($output[0]) || !pfb_mime_in_allowlist($output[0], $pfb['mime_types'])) {

				// Exceptions
				$hostname = parse_url($input[2], PHP_URL_HOST);
				if ($output[0] == 'text/x-asm' &&
				    ($hostname == 'easylist-downloads.adblockplus.org' || $hostname == 'easylist.to' )) {
					$output[0] = 'text/plain';
				}
				elseif ($output[0] == 'application/octet-stream' && $hostname == 'ipinfo.io') {
					$output[0] = 'text/plain';
				}
				else {
					$recovered = NULL;
					if ($output[0] === 'application/octet-stream' || empty($output[0])) {
						$recovered = pfb_octet_recover_type(
							$input[1],
							array('application/zip', 'application/gzip', 'application/x-bzip2', 'application/x-tar'),
							'pfb_validate_archive'
						);
					}
					if ($recovered !== NULL) {
						pfb_logger("MIME recovered: octet-stream positively identified as \"" . htmlspecialchars($recovered) . "\" via structural probe", 5);
						$output[0] = $recovered;
					} else {
						// ADR-48: opted-in caller (pre-set $reject_detail = array())
						// gets the raw detail back instead of the legacy message.
						if (is_array($reject_detail)) {
							$reject_detail = array(
								'mime_raw' => $mime_raw ?? $output[0],
								'mime'     => $output[0],
								'retval'   => $retval,
							);
						} else {
							pfb_logger("\n[PFB_FILTER - {$type}] Failed or invalid Mime Type: [" .  htmlspecialchars($output[0]) . "|" . htmlspecialchars($retval) . "]", 2);
						}
						unlink_if_exists($input[1]);
						return FALSE;
					}
				}
			}
			$result = htmlspecialchars($output[0]);
			break;
		case PFB_FILTER_FILE_MIME_COMPRESSED:
			// Validate File Mime-types in compressed files
			// $input [0] path/file (legacy, unused), [1] path/file [2] URL
			// The probed path ($input[1]) is escapeshellarg()'d at the sink below,
			// so callers need not pre-escape it.
			unset($retval);
			unset($output);
			if (!file_exists($input[1])) {
				// ADR-48: same out-param contract as the FILE_MIME branch above.
				if (is_array($reject_detail)) {
					$reject_detail = array('mime_raw' => 'file-not-found', 'mime' => '', 'retval' => -1);
				} else {
					pfb_logger("{$header} Downloaded file not found: [" .  htmlspecialchars($input[0]) . "|" . htmlspecialchars($input[1]) . "]", 2);
				}
				return FALSE;
			}
			exec("/usr/bin/file -bZ --mime-type " . escapeshellarg($input[1]) . " 2>&1", $output, $retval);
			if ($retval != 0 || empty($output[0]) || !pfb_mime_in_allowlist($output[0], $pfb['mime_types'])) {
				// ADR-48: same out-param contract as the FILE_MIME branch above.
				if (is_array($reject_detail)) {
					$reject_detail = array(
						'mime_raw' => $output[0],
						'mime'     => $output[0],
						'retval'   => $retval,
					);
				} else {
					pfb_logger("{$header} Failed or invalid Mime Type Compressed: [" .  htmlspecialchars($output[0]) . "|" . htmlspecialchars($retval) . "]", 2);
				}
				unlink_if_exists($input[1]);
				return FALSE;
			}
			$result = htmlspecialchars($output[0]);
			break;
		case PFB_FILTER_ATYPE:
			// Validate atype entry in category_edit.php
			if (preg_match("/^[a-zA-Z0-9\.|_]+$/", $input)) {
				$result = htmlspecialchars($input);
			}
			break;
		case PFB_FILTER_HEX_COLOR:
			// Alerts Tab - Hex code validation
			if ($input == 'none' || preg_match("/^#([a-fA-F0-9]{6}|[a-fA-F0-9]{3})$/", $input)) {
				$result = htmlspecialchars($input);
			}
			break;
		case PFB_FILTER_ON_OFF:
			// Validate on or off
			if ($input == 'on' || $input == '') {
				$result = htmlspecialchars($input);
			} else {
				pfb_logger("{$header} Invalid on/off [ " . htmlspecialchars($input) . " ]", 6);
			}
			break;
		case PFB_FILTER_TOKEN:
			// ADR-59: validate a base64url/JWT-shaped credential token (e.g. a Cloudflare
			// Radar API token) -- letters, digits, and the base64url/JWT punctuation set
			// '._~+/=-', bounded length so a pathological input can't be used for resource
			// exhaustion. PFB_FILTER_WORD ([A-Za-z0-9_] only) would reject a real token
			// (dashes, dots). Callers pass reference 'top1m_token' to suppress the
			// failed-validation log line below -- a rejected token must never be logged,
			// even at debug level (the secret itself, not just its download URL).
			if (strlen($input) >= 8 && strlen($input) <= 512 && preg_match("/^[A-Za-z0-9._~+\/=-]+$/D", $input)) {
				$result = htmlspecialchars($input);
			}
			break;
		default:
			pfb_logger("{$header} Type invalid [ " . htmlspecialchars($input) . " ]", 6);
			break;
	}

	if ($result && $escape) {
		$result = escapeshellarg($result);
	}

	// Log validation errors
	if (!empty($input) && empty($result) &&
	    !in_array($type, array(PFB_FILTER_FILE_MIME_COMPARE, PFB_FILTER_FILE_MIME, PFB_FILTER_FILE_MIME_COMPRESSED, PFB_FILTER_ON_OFF, PFB_FILTER_NUM))) {

		// Exceptions: parsed feed-line volume, plus write-only credentials whose rejected
		// values must never be logged: top1m_token (ADR-59), maxmind_key (#924),
		// and asn_token (#2922).
		if (in_array($reference, array('DNSBL_Download', 'top1m_token', 'maxmind_key', 'asn_token'))) {
			//
		} else {
			pfb_logger("{$header} Failed validation [ " . htmlspecialchars($input) . " ]", 6);
		}
	}

	return $result === FALSE ? $default : $result;
}

/**
 * The interface a stored VIP is on. An IP alias on a CARP VIP names it as `_vip<uniqid>`, which pfSense resolves to the CARP VIP's
 * interface (get_configured_vip_interface()); '' when that VIP is gone.
 * @param array<string,mixed> $vip
 */
function pfb_vip_interface(array $vip): string {
	$interface = (string) ($vip['interface'] ?? '');
	return str_starts_with($interface, '_vip') ? (string) get_configured_vip_interface($interface) : $interface;
}

function pfb_get_vips(): array {
	$vips = get_specialnet('', [SPECIALNET_VIPS]);
	$vips4 = [];
	$vips6 = [];

	foreach (get_configured_vip_list() as $vip_id => $vip_address) {
		if (!isset($vips[$vip_address])) {
			continue;
		}
		switch (is_ipaddr($vip_address)) {
			case 4:
				$vips4[$vip_id] = $vips[$vip_address];
				break;
			case 6:
				$vips6[$vip_id] = $vips[$vip_address];
				break;
			default:
				break;
		}
	}

	return [
		'v4' => $vips4,
		'v6' => $vips6
	];
}

function pfb_get_vip_options(int $family, bool $pkg_xml_format = FALSE) {
	$vips = pfb_get_vips();
	if ($family == AF_INET) {
		$selection = &$vips['v4'];
	} elseif ($family == AF_INET6) {
		$selection = &$vips['v6'];
	} else {
		$selection = [];
	}

	if ($pkg_xml_format) {
		$options = [[
			'id' => 'none',
			'descr' => ''
		]];
		foreach ($selection as $vip_id => $vip_address) {
			$options[] = [
				'id' => $vip_id,
				'descr' => $vip_address
			];
		}
	} else {
		$options = array_merge(
			['none' => ''],
			$selection
		);
	}

	return $options;
}

// [ ADR-13 ] Return the first of $candidates for the given family that is free to use as an auto-created VIP, or null if
// every candidate conflicts. A candidate is free iff it is (a) not the address of an existing CARP/IP-Alias VIP
// (get_configured_vip_list) and (b) overlaps no configured interface subnet (where_is_ipaddr_configured). Pure: enumerates
// state, creates/changes nothing. issue #3540: a non-NULL $address narrows the list to that one candidate, so a policy
// receiver follows its sender.
function pfb_pick_free_vip(int $family, ?string $address, iterable $candidates): ?string {

	// Bare stored addresses (pfb_get_vips() values are display labels), compared as binary so a
	// differently spelt IPv6 VIP still counts, as pfSense's own duplicate-address check does.
	$existing = array_map('inet_pton', get_configured_vip_list());

	foreach ($candidates as $candidate) {
		if ($address !== NULL && $candidate !== $address) {
			continue;
		}
		// (a) Not an address already used by an existing VIP.
		if (in_array(inet_pton($candidate), $existing, TRUE)) {
			continue;
		}
		// (b) Does not overlap any configured interface subnet — same call shape as
		// pfb_validate_vips.
		if (count(where_is_ipaddr_configured($candidate, '', TRUE, TRUE, ''))) {
			continue;
		}
		return $candidate;
	}

	return null;
}

/** Dedicated listener candidates, kept separate from the DNSBL sinkholes. */
function pfb_dns_listen_vip_candidates(int $family): iterable {
	if ($family === AF_INET) {
		yield from ['172.16.53.53', '192.168.53.53', '10.53.53.53'];
	} elseif ($family === AF_INET6) {
		for ($host = 0x53; $host <= 0xffff; $host++) {
			yield 'fd00:53:53:53:53:53:53:' . dechex($host);
		}
	}
}

// [ADR-13] Locate the index of the auto-managed DNSBL VIP this package owns inside a
// virtualip/vip array. Pure. Ownership requires BOTH: (1) MARKER — pfb_managed_obj_match($vip,
// $marker) (pfb_is_managed_obj($descr) AND a prefix match against PFB_AUTO_VIP_DESCR_V4/V6);
// (2) IP MATCH — when $match_ip is non-empty, $vip['subnet'] must identify the same address
// regardless of IPv6 spelling. A different address is never matched.
// Pass null to match on the marker alone (create).
function pfb_find_marked_vip(array $vips_config, string $marker, ?string $match_ip): ?int {
	$match_packed = $match_ip === null || $match_ip === '' ? NULL : @inet_pton($match_ip);
	if ($match_packed === FALSE) {
		return null;
	}
	foreach ($vips_config as $idx => $vip) {
		if (!pfb_managed_obj_match($vip, $marker)) {
			continue;
		}
		if ($match_packed !== NULL && @inet_pton((string) ($vip['subnet'] ?? '')) !== $match_packed) {
			continue;
		}
		if (is_int($idx)) {
			return $idx;
		}
	}
	return null;
}

// [ADR-13] DNS listener VIP lifecycle (#3688): creates the marked pfB_DNS_LISTEN_VIP_v4/v6 VIP(s) while the listener VIP is on
// and its selection is 'auto'; otherwise removes ONLY the marked + IP-matched VIP(s) this package recorded in
// pfb_dns_listen_added. A manual or address-drifted VIP is NEVER deleted. Apply order matches upstream firewall_virtual_ip.inc.
// PFBL-01: $interface must pass pfb_filter(PFB_FILTER_WORD) before use, else the run aborts;
// pinned by tests/php/PfbFilterContractTest.php.
// issue #3540: a policy receiver creates the VIP only at the synced pfb_dns_listen_auto4/6 address (not free =
// no VIP + $pfb['dns_listen_vip_conflict'] finding); any other node publishes the address it uses.
// Returns FALSE iff config.xml did not take the VIP write (no VIP is brought down or up live then).
function pfb_manage_dns_listen_vip(string $mode): bool {
	global $pfb;

	// Only the two lifecycle modes drive VIP management; anything else is a no-op.
	if ($mode !== 'enabled' && $mode !== 'disabled') {
		return TRUE;
	}

	$serve     = PfbConfig::read('gen/pfb_dns_listen_vip') === PfbToggle::On;
	$interface = (string) PfbConfig::read('gen/pfb_dns_listen_interface');

	// PFBL-01: $interface is a singular required parameter -- validate it as a \w-only
	// friendly interface name before anything else runs. On failure: log + abort the
	// whole run (no config read/write, no VIP operation).
	if (empty(pfb_filter($interface, PFB_FILTER_WORD, 'pfb_manage_dns_listen_vip'))) {
		pfb_logger("\npfb_manage_dns_listen_vip: DNS listener VIP interface failed validation [ " .
			substr(htmlspecialchars((string) $interface), 0, 100) . " ] *aborting*", 2);
		return TRUE;
	}

	// issue #3540: a node that accepted a policy payload follows its sender's synced address.
	$receiver = pfb_sync_receive_state_read($pfb['outpostdir'])['accepted_digest'] !== NULL;

	$dnsblcfg_path = PFB_SECTIONS['gen'];

	// Per-family descriptor table: marker, AF, subnet_bits, the stored selection key, the
	// synced-address config key and the family label of a conflict finding.
	$families = [];
	foreach ([['4', AF_INET, 32, 'IPv4'], ['6', AF_INET6, 128, 'IPv6']] as [$n, $af, $bits, $label]) {
		$families[] = [
			'marker'   => "pfB_DNS_LISTEN_VIP_v{$n}",
			'family'   => $af,
			'bits'     => $bits,
			'idkey'    => "pfb_dns_listen_vip{$n}",
			'addrkey'  => "pfb_dns_listen_auto{$n}",
			'label'    => $label,
			'managed'  => $serve && PfbConfig::read("gen/pfb_dns_listen_vip{$n}") === 'auto',
		];
	}

	$vips_config = config_get_path('virtualip/vip', []);
	$dnsblconfig = PfbConfig::readSection($dnsblcfg_path);
	$changed     = FALSE;
	$conflicts   = [];
	// Rows to take off their interface once config.xml took the write: a refused write changes nothing live.
	$bring_down  = [];
	$listen_owned = json_decode((string) PfbConfig::read('gen/pfb_dns_listen_added'), TRUE);
	$listen_owned = is_array($listen_owned) ? $listen_owned : [];

	foreach ($families as &$fam) {
		$synced = $receiver ? (string) ($dnsblconfig[$fam['addrkey']] ?? '') : '';
		$owned_address = (string) ($dnsblconfig[$fam['addrkey']] ?? '');
		// The VIP at the recorded address is ours; an operator's copy of the marker never displaces it. Reuse (not ownership) falls back
		// to the first marked row when ours moved, so an address edited in place keeps its VIP.
		$owned_vip = (string) ($listen_owned['vip' . ($fam['family'] === AF_INET ? '4' : '6')][0] ?? '');
		$idx    = ($owned_vip === '' ? null : pfb_find_marked_vip($vips_config, $fam['marker'], $owned_vip))
		    ?? pfb_find_marked_vip($vips_config, $fam['marker'], null);
		$selection = (string) ($dnsblconfig[$fam['idkey']] ?? '');
		if ($serve && $selection !== 'auto') {
			$selected = $fam['family'] === AF_INET ? get_configured_vip_ipv4($selection) : get_configured_vip_ipv6($selection);
			if (!$receiver && $owned_address !== ($selected ?? '')) {
				$dnsblconfig[$fam['addrkey']] = $selected ?? '';
				$changed = TRUE;
			}
			$valid_synced = $fam['family'] === AF_INET ? is_ipaddrv4($synced) : is_ipaddrv6($synced);
			$selected_is_synced = $selected !== NULL && $valid_synced && @inet_pton((string) $selected) === @inet_pton($synced);
			$fam['managed'] = $receiver && !in_array($selection, ['', 'none'], TRUE) && !$selected_is_synced
			    && $valid_synced && !is_linklocal($synced) && pfb_ipv4_from_mapped($synced) === NULL;
			if ($fam['managed']) {
				foreach ($vips_config as $row) {
					if (inet_pton((string) ($row['subnet'] ?? '')) === inet_pton($synced)) {
						$fam['managed'] = FALSE;
						break;
					}
				}
			}
		}
		// issue #3540: a marked VIP away from the synced address is replaced, not reused.
		$stale  = $fam['managed'] && $idx !== null && $synced !== ''
		    && @inet_pton((string) ($vips_config[$idx]['subnet'] ?? '')) !== @inet_pton($synced);
		$listen_synced_address = NULL;
		if ($fam['managed'] && $synced !== '' && ($idx === null || $stale)) {
			$valid_synced = $fam['family'] === AF_INET ? is_ipaddrv4($synced) : is_ipaddrv6($synced);
			$packed = $valid_synced ? @inet_pton($synced) : FALSE;
			// 0.0.0.0 and :: bind every interface, so they are not a dedicated listener VIP.
			$unspecified = $packed !== FALSE && $packed === inet_pton($fam['family'] === AF_INET ? '0.0.0.0' : '::');
			$listen_synced_address = $valid_synced && !$unspecified && !is_linklocal($synced) && pfb_ipv4_from_mapped($synced) === NULL
			    ? pfb_pick_free_vip($fam['family'], $synced, [$synced]) : NULL;
			// Keep the owned VIP until its replacement is known to be usable.
			if ($listen_synced_address === NULL) {
				$conflicts[] = $fam['label'];
				pfb_logger("\nDNS listener VIP: synced {$fam['label']} address [ " . substr(htmlspecialchars($synced), 0, 100) . " ] is not free or usable on this node; not created", 1);
				continue;
			}
		}

		if (!$fam['managed'] || $stale) {
			if (!$stale && $serve) {
				continue;
			}
			// issue #3540: a node that no longer manages the family publishes no address, whatever the guard deletes.
			if (!$receiver && ($dnsblconfig[$fam['addrkey']] ?? '') !== '') {
				unset($dnsblconfig[$fam['addrkey']]);
				$changed = TRUE;
			}
			// DELETE (marker + IP-match only). The address must match what the stored
			// config currently resolves to, so we never delete a marked VIP that is no
			// longer the one our config points at, and never an unmarked VIP.
			$match_ip = (string) ($listen_owned['vip' . ($fam['family'] === AF_INET ? '4' : '6')][0] ?? '');

			// Double-guard: marker match AND subnet must equal the stored resolved IP.
			// Use pfb_find_managed_obj with the guard to locate the row, then
			// pfb_remove_managed_obj with the same guard to strip it from config.
			$guard     = static function(array $row) use ($match_ip): bool {
				return ($row['subnet'] ?? '') === $match_ip;
			};
			$found_row = $match_ip === '' ? FALSE : pfb_find_managed_obj('virtualip/vip', $fam['marker'], $guard);
			if ($found_row === FALSE) {
				if ($stale) {
					// issue #3540: the guard keeps a marked VIP away from the synced address -> reported, not replaced.
					$conflicts[] = $fam['label'];
					pfb_logger("\nDNSBL auto-VIP: {$fam['marker']} at [ " . substr(htmlspecialchars((string) ($vips_config[$idx]['subnet'] ?? '')), 0, 100) .
						" ] is not the stored VIP; not moved to the synced address", 1);
				}
				continue;
			}

			// Drop it from config via the shared helper; the alias goes down live after the write.
			$bring_down[] = $found_row;
			pfb_logger("\nDNSBL auto-VIP: removed {$fam['marker']} at {$match_ip}", 1);
			pfb_remove_managed_obj('virtualip/vip', $fam['marker'], $guard);
			// issue #3540: drop the same rows from $vips_config; a re-read would lose rows added earlier in this call.
			$vips_config = array_values(array_filter($vips_config, static fn ($row): bool => !(pfb_managed_obj_match($row, $fam['marker']) && $guard($row))));

			$changed = TRUE;
			if (!$fam['managed']) {
				continue;
			}
			$idx = null;
		}

		// CREATE / ENSURE (idempotent). Reuse an existing marked VIP if present
		// (match on marker alone — its address is whatever we created earlier),
		// else pick a free candidate and create one.
		if ($idx !== null) {
			$vip     = $vips_config[$idx];
			$uniqid  = $vip['uniqid'] ?? uniqid();
			$address = (string) ($vip['subnet'] ?? '');
			if (!isset($vip['uniqid'])) {
				$vips_config[$idx]['uniqid'] = $uniqid;
				$changed = TRUE;
			}
			// Reconcile the interface: if dnsbl_interface changed while auto stayed on, a
			// reused VIP would otherwise keep its old interface and pfb_validate_vips()
			// would force-disable DNSBL on the mismatch. Repoint it; after the write the stale
			// alias goes down and the apply block below re-adds it live on the configured interface.
			if (($vip['interface'] ?? '') !== $interface) {
				$bring_down[] = $vips_config[$idx];
				$vips_config[$idx]['interface'] = $interface;
				$changed = TRUE;
			}
		} else {
			$address = $synced !== '' ? $listen_synced_address
			    : pfb_pick_free_vip($fam['family'], NULL, pfb_dns_listen_vip_candidates($fam['family']));
			if ($address === null) {
				if ($synced !== '') {
					// issue #3540: the synced address is taken here -> no VIP; reported as a Sync finding.
					$conflicts[] = $fam['label'];
					pfb_logger("\nDNSBL auto-VIP: synced {$fam['marker']} address [ " . substr(htmlspecialchars($synced), 0, 100) . " ] is not free on this node; not created", 1);
				} else {
					// No free candidate -> do not create; leave config as-is and log.
					pfb_logger("\nDNSBL auto-VIP: no free {$fam['marker']} address available; not created", 1);
				}
				continue;
			}
			$uniqid = uniqid();
			$vips_config[] = [
				'mode'        => 'ipalias',
				'interface'   => $interface,
				'type'        => 'single',
				'subnet'      => $address,
				'subnet_bits' => (string) $fam['bits'],
				'descr'       => $fam['marker'],
				'uniqid'      => $uniqid,
			];
			$listen_owned['vip' . ($fam['family'] === AF_INET ? '4' : '6')] = [$address];
			$dnsblconfig['pfb_dns_listen_added'] = (string) json_encode($listen_owned);
			$changed = TRUE;
			pfb_logger("\nDNSBL auto-VIP: created {$fam['marker']} at {$address}/{$fam['bits']} on {$interface}", 1);
		}

		$fam['address'] = $address;

		// issue #3540: publish the address in use for the policy receivers; a receiver never writes it.
		if (!$receiver && ($dnsblconfig[$fam['addrkey']] ?? '') !== $address) {
			$dnsblconfig[$fam['addrkey']] = $address;
			$changed = TRUE;
		}
	}
	unset($fam);

	$pfb['dns_listen_vip_conflict'] = $conflicts;

	if (!$changed) {
		return TRUE;
	}

	// Apply order mirrors upstream firewall_virtual_ip.inc: persist config first,
	// then bring the alias(es) up.
	config_set_path('virtualip/vip', $vips_config);
	PfbConfig::writeSectionSystem($dnsblcfg_path, $dnsblconfig);	// registered VIP ids and synced addresses go through the gateway
	if (pfb_dns_config_write_failed(write_config('pfBlockerNG: saving DNSBL auto-VIP changes'))) {
		return FALSE;
	}
	foreach ($bring_down as $row) {
		interface_vip_bring_down($row);
	}

	// Apply any created/ensured marked VIP live (config-first, then configure).
	if ($mode === 'enabled') {
		foreach ($families as $fam) {
			if (!$fam['managed']) {
				continue;
			}
			$idx = pfb_find_marked_vip($vips_config, $fam['marker'], $fam['address'] ?? null);
			if ($idx !== null) {
				$vip = $vips_config[$idx];
				interface_ipalias_configure($vip);
			}
		}
	}

	return TRUE;
}

// Issue #4053: delete the auto-created DNSBL block-page VIP an earlier version made, through the ADR-13 guard: the
// PFB_AUTO_VIP_DESCR_V4/V6 marker AND the address the stored pfb_dnsvip4/6 id resolves to. A manual or address-drifted VIP is
// never deleted. Then drop the block-page VIP and web server keys from the DNSBL section. TRUE when config changed (the
// caller writes it).
function pfb_dnsbl_vip_retire(): bool {
	$section = PFB_SECTIONS['dnsbl'];
	$dconfig = config_get_path($section, []);
	$dconfig = is_array($dconfig) ? $dconfig : [];
	$changed = FALSE;
	foreach ([AF_INET => PFB_AUTO_VIP_DESCR_V4, AF_INET6 => PFB_AUTO_VIP_DESCR_V6] as $family => $marker) {
		$id = (string) ($dconfig[$family === AF_INET ? 'pfb_dnsvip4' : 'pfb_dnsvip6'] ?? '');
		$ip = $id === '' ? '' : (string) (($family === AF_INET ? get_configured_vip_ipv4($id) : get_configured_vip_ipv6($id)) ?? '');
		$guard = static fn(array $row): bool => $ip !== '' && ($row['subnet'] ?? '') === $ip;
		$row = pfb_find_managed_obj('virtualip/vip', $marker, $guard);
		if ($row === FALSE) {
			if ($ip !== '') {
				pfb_logger("\nDNSBL: the VIP {$ip} stays as an ordinary pfSense VIP; pfBlockerNG no longer uses it", 1);
			}
			continue;
		}
		interface_vip_bring_down($row);
		pfb_remove_managed_obj('virtualip/vip', $marker, $guard);
		pfb_logger("\nDNSBL: removed the retired block-page VIP {$marker} at {$ip}", 1);
		$changed = TRUE;
	}
	$kept = array_diff_key($dconfig, array_flip(PFB_DNSBL_RETIRED_KEYS));
	if ($kept !== $dconfig) {
		PfbConfig::writeSectionRawSystem($section, $kept);
		$changed = TRUE;
	}
	return $changed;
}

/** Active listener VIP address => core VIP id. A stale manual id is warned about, never substituted; a receiver advertises only the synced address. */
function pfb_dns_listen_vips(): array {
	if (PfbConfig::read('gen/pfb_dns_listen_vip') !== PfbToggle::On) {
		return [];
	}
	$result = [];
	$vips = config_get_path('virtualip/vip', []);
	$receiver = pfb_sync_receive_state_read($GLOBALS['pfb']['outpostdir'])['accepted_digest'] !== NULL;
	foreach ([4, 6] as $family) {
		$id = (string) PfbConfig::read("gen/pfb_dns_listen_vip{$family}");
		// The address in use: a sender's own, a receiver's synced one.
		$published = (string) PfbConfig::read("gen/pfb_dns_listen_auto{$family}");
		if ($id === 'auto') {
			$idx = $published === '' ? NULL : pfb_find_marked_vip($vips, "pfB_DNS_LISTEN_VIP_v{$family}", $published);
			$id = $idx === NULL ? '' : '_vip' . ($vips[$idx]['uniqid'] ?? '');
		}
		if ($id === '' || $id === 'none') {
			continue;
		}
		$address = $family === 4 ? get_configured_vip_ipv4($id) : get_configured_vip_ipv6($id);
		$packed = $published === '' ? FALSE : @inet_pton($published);
		if ($receiver && $packed === FALSE) {
			continue;
		}
		// The sender's local id can resolve to another address here: the VIP that holds the synced address is the one to advertise.
		if ($receiver && $packed !== FALSE && ($address === NULL || @inet_pton($address) !== $packed)) {
			$address = NULL;
			foreach ($vips as $row) {
				if (@inet_pton((string) ($row['subnet'] ?? '')) === $packed) {
					$address = (string) $row['subnet'];
					$id = '_vip' . $row['uniqid'];
					break;
				}
			}
		}
		if ($address === NULL) {
			pfb_logger("\nDNS listener VIP: the selected IPv{$family} VIP no longer exists; no address substituted", 1);
			continue;
		}
		$result[$address] = $id;
	}
	return $result;
}

/**
 * Resolver VIP address per family, from pfb_dns_listen_vips().
 *
 * @param array<string,string> $vips
 * @return array<int,string>
 */
function pfb_dns_listen_family_addresses(array $vips): array {
	$addresses = [];
	foreach ($vips as $address => $id) {
		$addresses[str_contains($address, ':') ? 6 : 4] = $address;
	}
	return $addresses;
}

/**
 * Issue #3693: the DHCP/RA DNS-server lists that get no Resolver VIP. Foreign: names a server that is neither the interface's own
 * address nor ours. Frozen: non-empty while the interface's own address is unknown, so the list and its record stay as they are.
 *
 * @param array<int,string> $addresses Resolver VIP per family
 * @param array<string,mixed> $added decoded gen/pfb_dns_listen_added
 * @return array{0:array<string,array{interface:string,type:string,servers:list<string>,vip:string}>,1:array<string,array{interface:string,type:string}>} foreign and frozen, by path
 */
function pfb_dns_listen_foreign_scopes(array $addresses, array $added): array {
	$canonical = static fn (string $address): string => ($packed = @inet_pton($address)) === FALSE ? $address : (string) inet_ntop($packed);
	$foreign = [];
	$frozen = [];
	foreach (['dhcpd' => 4, 'dhcpdv6' => 6] as $section => $family) {
		if (!isset($addresses[$family])) {
			continue;
		}
		foreach (config_get_path($section, []) as $interface => $settings) {
			if (!is_array($settings)) {
				continue;
			}
			$interface = (string) $interface;
			$own = $family === 4 ? get_interface_ip($interface) : get_interface_ipv6($interface);
			$lists = $family === 4 ? ['dnsserver' => 'DHCPv4'] : ['dnsserver' => 'DHCPv6'] + (isset($settings['rasamednsasdhcp6']) ? [] : ['radnsserver' => 'RA']);
			foreach ($lists as $list => $type) {
				$path = "{$section}/{$interface}/{$list}";
				$stored = $settings[$list] ?? [];
				$entries = array_values(array_filter(is_array($stored) ? $stored : [], static fn ($server): bool => is_string($server) && $server !== ''));
				if (!is_string($own)) {
					if ($entries !== []) {
						$frozen[$path] = ['interface' => $interface, 'type' => $type];
					}
					continue;
				}
				$ours = array_map($canonical, array_filter([$own, $addresses[$family], ...(array) ($added[$path] ?? [])], 'is_string'));
				$servers = array_values(array_filter($entries, static fn (string $server): bool => !in_array($canonical($server), $ours, TRUE)));
				if ($servers !== []) {
					$foreign[$path] = ['interface' => $interface, 'type' => $type, 'servers' => $servers, 'vip' => $addresses[$family]];
				}
			}
		}
	}
	return [$foreign, $frozen];
}

/** VIP-only belongs to the proxy, not to standalone Unbound's listener policy. */
function pfb_dns_listen_vip_only(): bool {
	return PfbConfig::read('dns/pfb_dns') === PfbToggle::On
	    && PfbConfig::read('gen/pfb_dns_listen_vip_only') === PfbToggle::On;
}

/** Validate prospective VIP policy before creating VIPs or writing any settings. @return list<string> */
function pfb_validate_dns_listen_vip_only_post(array $post): array {
	if (pfb_cfg_toggle_read($post['pfb_dns_listen_vip_only'] ?? '') !== PfbToggle::On) {
		return [];
	}
	// The caller writes the posted pfB-DNS enable first. VIP-only is active only with pfB-DNS on: while it is off, an already stored
	// VIP-only mode is kept unchecked and only one newly turned on is refused, so turning pfB-DNS off is never refused.
	$error = gettext('VIP-only mode requires pfB-DNS and Resolver addresses enabled. Enable both first, or disable VIP-only mode.');
	if (PfbConfig::read('dns/pfb_dns') !== PfbToggle::On) {
		return PfbConfig::read('gen/pfb_dns_listen_vip_only') === PfbToggle::On ? [] : [$error];
	}
	if (pfb_cfg_toggle_read($post['pfb_dns_listen_vip'] ?? '') !== PfbToggle::On) {
		return [$error];
	}
	foreach ([4, 6] as $family) {
		$id = $post["pfb_dns_listen_vip{$family}"] ?? '';
		if (!is_string($id) || $id === '' || $id === 'none') {
			continue;
		}
		if ($id === 'auto' || ($family === 4 ? get_configured_vip_ipv4($id) : get_configured_vip_ipv6($id)) !== NULL) {
			return [];
		}
	}
	return [gettext('VIP-only mode requires at least one available Resolver VIP family. Select a VIP or Create VIP automatically, or disable VIP-only mode.')];
}

/**
 * DNS General's warning per foreign list: the interface, the list type and the servers found, as HTML.
 *
 * @return list<string>
 */
function pfb_dns_listen_foreign_warnings(): array {
	$added = json_decode((string) PfbConfig::read('gen/pfb_dns_listen_added'), TRUE);
	[$foreign] = pfb_dns_listen_foreign_scopes(pfb_dns_listen_family_addresses(pfb_dns_listen_vips()), is_array($added) ? $added : []);
	$descriptions = get_configured_interface_with_descr();
	$warnings = [];
	foreach ($foreign as $scope) {
		$description = $descriptions[$scope['interface']] ?? '';
		$name = $description === '' ? $scope['interface'] : "{$description} ({$scope['interface']})";
		$warnings[] = sprintf(
			gettext('Resolver addresses: the %1$s DNS servers of %2$s include %3$s, which pfBlockerNG did not add, so the Resolver VIP %4$s is not added there. Add %4$s to that list by hand if clients should use it.'),
			$scope['type'],
			htmlspecialchars($name),
			htmlspecialchars(implode(', ', $scope['servers'])),
			$scope['vip']
		);
	}
	return $warnings;
}

/**
 * The active Resolver VIPs the package created itself (the families whose selection is `auto`), in family order. Only these use
 * standard transport ports instead of configured ports: an address the operator chose may already serve something else there.
 *
 * @return list<string>
 */
function pfb_dns_listen_auto_vips(): array {
	$auto = [];
	foreach (array_keys(pfb_dns_listen_vips()) as $address) {
		$address = (string) $address;
		if (PfbConfig::read('gen/pfb_dns_listen_vip' . (str_contains($address, ':') ? '6' : '4')) === 'auto') {
			$auto[] = $address;
		}
	}
	return $auto;
}

/** The DNS > General save and the maintenance share the VIP lifecycle and append-only DNS-list ownership. @return bool FALSE iff config.xml did not take the VIP or the advertisement write */
function pfb_dns_listen_vips_apply(): bool {
	$before = array_column(config_get_path('virtualip/vip', []), 'subnet');
	if (!pfb_manage_dns_listen_vip('enabled')) {
		return FALSE;
	}
	$vips = pfb_dns_listen_vips();
	$addresses = pfb_dns_listen_family_addresses($vips);
	$raw = (string) PfbConfig::read('gen/pfb_dns_listen_added');
	$added = json_decode($raw, TRUE);
	$added = is_array($added) ? $added : [];
	[$foreign, $frozen] = pfb_dns_listen_foreign_scopes($addresses, $added);
	foreach ($foreign as $scope) {
		pfb_logger("\nDNS listener VIP: the {$scope['type']} DNS servers on {$scope['interface']} name " . implode(', ', $scope['servers']) . ', which pfBlockerNG did not add; the Resolver VIP is not added there', 1);
	}
	foreach ($frozen as $scope) {
		pfb_logger("\nDNS listener VIP: the {$scope['type']} DNS servers on {$scope['interface']} are left unchanged; the interface's own address is unknown", 1);
	}
	$next = [];
	$rows = config_get_path('virtualip/vip', []);
	foreach ([4, 6] as $family) {
		$marker = "pfB_DNS_LISTEN_VIP_v{$family}";
		$kept = (string) ($added["vip{$family}"][0] ?? '');
		$idx = $kept === '' ? NULL : pfb_find_marked_vip($rows, $marker, $kept);
		if ($idx === NULL) {
			// Owned: the recorded address, else the VIP this very call created. Any other marked row is the operator's.
			$idx = array_key_first(array_filter($rows, static fn ($row): bool => pfb_managed_obj_match($row, $marker) && !in_array($row['subnet'] ?? '', $before, TRUE)));
		}
		if ($idx !== NULL) {
			$next["vip{$family}"] = [(string) $rows[$idx]['subnet']];
		}
	}
	$changed = FALSE;
	$resolver_changed = FALSE;
	$dhcp_changed = FALSE;
	$vip_only = pfb_dns_listen_vip_only();
	$sync = static function (string $path, array $wanted, bool $csv = FALSE) use ($added, &$next, &$changed, &$resolver_changed, &$dhcp_changed): void {
		$stored = config_get_path($path, $csv ? '' : []);
		$list = $csv ? pfb_dns_proxy_tokens((string) $stored) : (is_array($stored) ? $stored : []);
		foreach ($added[$path] ?? [] as $address) {
			if (!in_array($address, $wanted, TRUE)) {
				$list = array_values(array_diff($list, [$address]));
			} elseif (in_array($address, $list, TRUE)) {
				$next[$path][] = $address;
			}
		}
		foreach ($wanted as $address) {
			if (!in_array($address, $list, TRUE)) {
				$list[] = $address;
				$next[$path][] = $address;
			}
		}
		$value = $csv ? implode(',', $list) : $list;
		if ($value !== $stored) {
			config_set_path($path, $value);
			$changed = TRUE;
			if ($csv) {
				$resolver_changed = TRUE;
			} else {
				$dhcp_changed = TRUE;
			}
		}
	};
	foreach (['dhcpd' => 4, 'dhcpdv6' => 6] as $section => $family) {
		foreach (config_get_path($section, []) as $interface => $settings) {
			if (!is_array($settings)) {
				continue;
			}
			$wanted = isset($addresses[$family]) ? [$addresses[$family]] : [];
			$lists = ['dnsserver' => $wanted];
			if ($family === 6) {
				$lists['radnsserver'] = isset($settings['rasamednsasdhcp6']) ? [] : $wanted;
			}
			foreach ($lists as $list => $list_wanted) {
				$path = "{$section}/{$interface}/{$list}";
				if ($vip_only && (isset($foreign[$path]) || isset($frozen[$path]))) {
					if (isset($added[$path])) {
						$next[$path] = $added[$path];
					}
					continue;
				}
				if (!isset($frozen[$path])) {
					$sync($path, isset($foreign[$path]) ? [] : $list_wanted);
				} elseif (isset($added[$path])) {
					$next[$path] = $added[$path];
				}
			}
		}
	}
	if (PfbConfig::read('dns/pfb_dns') !== PfbToggle::On) {
		$active = pfb_dns_proxy_tokens((string) config_get_path('unbound/active_interface', ''));
		$wanted = $active === [] || in_array('all', $active, TRUE) || $vips === [] ? [] : ['lo0', ...array_values($vips)];
		$sync('unbound/active_interface', $wanted, TRUE);
	} elseif (isset($added['unbound/active_interface'])) {
		$next['unbound/active_interface'] = $added['unbound/active_interface'];
	}
	$encoded = $next === [] ? '' : (string) json_encode($next);
	if ($encoded !== $raw) {
		PfbConfig::writeSystem('gen/pfb_dns_listen_added', $encoded);
		$changed = TRUE;
	}
	if ($changed) {
		if (pfb_dns_config_write_failed(write_config('pfBlockerNG: saving DNS listener advertisements'))) {
			return FALSE;
		}
		if ($resolver_changed) {
			require_once('unbound.inc');
			services_unbound_configure(TRUE);
		}
		if ($dhcp_changed) {
			services_dhcpd_configure();
		}
	}
	return TRUE;
}

/**
 * The quarter-hour maintenance's share of the Resolver VIPs (issue #4798): apply them as config.xml says now (an HA receive, a save whose
 * VIP write failed, a DHCP server added since), while Resolver addresses are on or the package still records a VIP or an advertisement.
 * A refused write is logged; the next run tries again.
 *
 * @param ?callable(): bool $skip asked only when there is something to apply: TRUE leaves it to the next run (an Update writes config.xml)
 */
function pfb_dns_listen_vips_upkeep(?callable $skip = NULL): void {
	if (PfbConfig::read('gen/pfb_dns_listen_vip') !== PfbToggle::On && PfbConfig::read('gen/pfb_dns_listen_added') === ''
	    && PfbConfig::read('gen/pfb_dns_listen_auto4') === '' && PfbConfig::read('gen/pfb_dns_listen_auto6') === '') {
		return;
	}
	if ($skip !== NULL && $skip()) {
		return;
	}
	pfb_config_own_copy();	// issue #5148: own copy and cached read, as pfb_global(); the HA receive runs no pfb_global()
	config_read_file(FALSE, TRUE);
	if (!pfb_dns_listen_vips_apply()) {
		pfb_logger("\nDNS listener VIP: the Resolver VIP or its advertisements could not be written; the next maintenance run tries again", 2);
	}
}

/** Uninstall removes recorded listener advertisements. It does not create a VIP. */
function pfb_dns_listen_advertisements_drop(): void {
	$added = json_decode((string) PfbConfig::read('gen/pfb_dns_listen_added'), TRUE);
	if (!is_array($added)) {
		return;
	}
	$changed = FALSE;
	$resolver_changed = FALSE;
	$dhcp_changed = FALSE;
	foreach ($added as $path => $addresses) {
		if (!is_string($path) || !str_contains($path, '/') || !is_array($addresses)) {
			continue;
		}
		$csv = $path === 'unbound/active_interface';
		$stored = config_get_path($path, $csv ? '' : []);
		$list = $csv ? pfb_dns_proxy_tokens((string) $stored) : (is_array($stored) ? $stored : []);
		$next = array_values(array_diff($list, $addresses));
		if ($next !== array_values($list)) {
			config_set_path($path, $csv ? implode(',', $next) : $next);
			$changed = TRUE;
			$resolver_changed = $resolver_changed || $csv;
			$dhcp_changed = $dhcp_changed || str_starts_with($path, 'dhcpd/') || str_starts_with($path, 'dhcpdv6/');
		}
	}
	if ($changed || PfbConfig::read('gen/pfb_dns_listen_added') !== '') {
		PfbConfig::writeSystem('gen/pfb_dns_listen_added', '');
		if (pfb_dns_config_write_failed(write_config('pfBlockerNG: removing DNS listener advertisements'))) {
			return;
		}
		if ($resolver_changed) {
			require_once('unbound.inc');
			services_unbound_configure(TRUE);
		}
		if ($dhcp_changed) {
			services_dhcpd_configure();
		}
	}
}

// Validate length of labels (Max of 63 chars)
function pfb_validate_domain_labels($input) {

	$labels = explode('.', $input);
	if (!empty($labels) && is_array($labels)) {
		foreach ($labels as $label) {
			if (strlen($label) > 63) {
				return FALSE;
			}
		}
		return TRUE;
	}
	return FALSE;
}


// Field-aware MaxMind credential notice. MaxMind GeoLite2 requires BOTH an
// Account ID and a License Key. Returns the notice naming the missing field(s),
// or '' when both are present.
function pfb_maxmind_credential_notice(string $maxmind_key, string $maxmind_account): string {
	$key_missing     = ($maxmind_key === '');
	$account_missing = ($maxmind_account === '');
	if (!$key_missing && !$account_missing) {
		return '';
	}
	if ($key_missing && $account_missing) {
		$need = 'an Account ID and License Key';
	} elseif ($account_missing) {
		$need = 'an Account ID';
	} else {
		$need = 'a License Key';
	}
	return "MaxMind now requires {$need}! Review the IP tab: MaxMind settings for more information.";
}


// Keep the harness override effective across repeated pfb_global() calls.
if (!defined('PFB_UNBOUND_CONTROL_BIN')) {
	define('PFB_UNBOUND_CONTROL_BIN', '/usr/sbin/chroot -u unbound -g unbound / /usr/local/sbin/unbound-control');
}

// Default per-hook timeout (seconds) when a hook does not set its own.
if (!defined('PFB_HOOK_TIMEOUT_DEFAULT')) {
	define('PFB_HOOK_TIMEOUT_DEFAULT', 60);
}

// Grace period (seconds) after SIGTERM before timeout(1) sends SIGKILL.
if (!defined('PFB_HOOK_KILL_GRACE')) {
	define('PFB_HOOK_KILL_GRACE', 5);
}

// Ceiling (seconds) for per-feed list pre/post transform scripts.
if (!defined('PFB_LIST_SCRIPT_TIMEOUT')) {
	define('PFB_LIST_SCRIPT_TIMEOUT', 300);
}

// Ceiling (seconds) for a nested `pfblockerng.php` re-entry launched from inside an
// update pass (issue #2016). Generous on purpose: it must exceed a full MaxMind +
// blacklist download pass on a slow link, and its only job is to stop a stalled child
// from holding the pass -- and pfblockerng_maintenance()'s log-maintenance gate -- open forever.
// Since issue #2851 it is also the ABSENT/INVALID value of the configurable budget
// (General -> Advanced, 'Database download timeout'), so a degraded setting lands here.
if (!defined('PFB_REENTRY_TIMEOUT')) {
	define('PFB_REENTRY_TIMEOUT', 1800);
}

// The DNSBL publication failure notice (plain text: notices are escaped); the stage and path go to the error log.
if (!defined('PFB_DNSBL_UPDATE_FAILED_NOTICE')) {
	define('PFB_DNSBL_UPDATE_FAILED_NOTICE', 'DNSBL lists could not be updated. Open "error.log" on "Logs" for details, fix the cause, then retry "Run Now" with "Run Scope" set to "DNSBL".');
}

// issue #2851: the window (whole seconds) an operator may configure the nested-pass
// budget to. BBcan177's case is a slow link or low-powered appliance needing longer than
// the default; the bounds keep that from degrading into an impractical or unbounded wait.
// pfblockerng.sh's pfb_reentry_timeout() mirrors both values (pinned by
// ReentryTimeoutSettingTest), so one stored value means the same seconds in both seams.
if (!defined('PFB_REENTRY_TIMEOUT_MIN')) {
	define('PFB_REENTRY_TIMEOUT_MIN', 60);
}
if (!defined('PFB_REENTRY_TIMEOUT_MAX')) {
	define('PFB_REENTRY_TIMEOUT_MAX', 7200);
}

// The re-entry target. Single-sourced so no caller composes the child command itself.
if (!defined('PFB_REENTRY_SCRIPT')) {
	define('PFB_REENTRY_SCRIPT', '/usr/local/www/pfblockerng/pfblockerng.php');
}

// Directory holding the admin-authored hook scripts the picker offers and the
// runner executes (ADR-12 security model: a hook runs a vetted on-box script
// file, never a GUI-entered command). A dedicated dir, separate from the per-feed
// list pre/post scripts (list_scripts/), so update hooks and feed transforms don't
// share a folder; hook scripts are named hook_pre_*/hook_post_* (.sh/.py/.star). Created
// at install by pfblockerng_install.inc (no shipped files live here).
if (!defined('PFB_HOOK_SCRIPT_DIR')) {
	define('PFB_HOOK_SCRIPT_DIR', '/usr/local/pkg/pfblockerng/hooks');
}

// ADR-19 pkg IO -- path/timeout rationale sits with the pfb_pkg_*() wrappers (issue #2148).
if (!defined('PFB_PKG_BIN')) {
	define('PFB_PKG_BIN', '/usr/local/sbin/pkg');
}

if (!defined('PFB_REPO_GENERATE_HOOK')) {
	define('PFB_REPO_GENERATE_HOOK', '/usr/local/etc/rc.d/pfblockerng_repo_generate.sh');
}
if (!defined('PFB_PKG_TIMEOUT')) {
	define('PFB_PKG_TIMEOUT', '/usr/bin/timeout -s TERM -k 5 60');
}

// The daemon-start command and stop/start budgets are named so a harness can override
// them before this file loads (issue #2613: the unit suite would otherwise start a real
// resolver or pay the appliance waits).
if (!defined('PFB_UNBOUND_START_CMD')) {
	define('PFB_UNBOUND_START_CMD', '/usr/local/sbin/unbound -c /var/unbound/unbound.conf 2>&1');
}
if (!defined('PFB_UNBOUND_STOP_WAIT')) {
	define('PFB_UNBOUND_STOP_WAIT', 30);
}
if (!defined('PFB_UNBOUND_KILL_WAIT')) {
	define('PFB_UNBOUND_KILL_WAIT', 5);
}
// issue #3094: callers treat any non-zero retval as a bad unbound.conf. A stop that
// could not be completed is not that, so it gets its own code to branch on.
if (!defined('PFB_UNBOUND_STOP_FAILED')) {
	define('PFB_UNBOUND_STOP_FAILED', -2);
}
if (!defined('PFB_UNBOUND_START_WAIT')) {
	define('PFB_UNBOUND_START_WAIT', 30);
}
if (!defined('PFB_UNBOUND_START_SETUP_WAIT')) {
	define('PFB_UNBOUND_START_SETUP_WAIT', 5);
}
// issue #2879: the wall deadline every synchronous `unbound-control` request/response
// call in this file runs under -- the same 30 s the sibling resolver waits use
// (PFB_UNBOUND_STOP_WAIT / PFB_UNBOUND_START_WAIT above, and issue #2015's resolver
// lookups), so no new operator setting appears. Overridable before load, like the budgets above.
if (!defined('PFB_UNBOUND_CONTROL_WAIT')) {
	define('PFB_UNBOUND_CONTROL_WAIT', 30);
}

// issue #3515: the DNS proxy takes the Resolver's client-facing place, so Unbound is moved onto loopback at runtime (issue #4303,
// pfb_core_unbound(); config.xml keeps the Resolver as the admin set it) and our clause moves Unbound's own sockets off the Listen Port,
// onto a pair of loopback ports: P (PROXYv2: it trusts the proxy's source address) and P+1 (plain), P being
// pfb_dns_proxy_backend_port(), 5353. The proxy serves the Listen Port on loopback and on pfB-DNS's own interface list (dns/pfb_dns_interface). Nothing checks which
// process holds the pair: Unbound binds it or fails, and pfB-DNS forwards to P while Unbound runs (issue #4352).
const PFB_DNS_PROXY_LOOPBACK = ['127.0.0.1', '::1'];
// Unbound's python_script value an earlier version stored while pfB-DNS fronted the Resolver (the upstream observer, removed in
// #4303): the apply removes it, as it removes the module's (pfb_unbound_python()).
const PFB_DNS_PROXY_OBSERVER = 'pfb_upstream_observer';
// The first and last line of the clause the Resolver hook (pfb_core_include.inc) appends to custom_options at runtime (issue #4303).
const PFB_DNS_PROXY_MARKER = '# pfBlockerNG DNS proxy';
const PFB_DNS_PROXY_MARKER_END = '# end pfBlockerNG DNS proxy';
// Why pfb_dns_resolver_takeover() names nothing while only the hook's name is missing from config.xml: the Outpost asks again
const PFB_DNS_HOOK_UNNAMED = "pfB-DNS's Resolver hook is not named yet; an Update names it";
// The notice of a Resolver that cannot be moved off port 53 (pfb_dns_resolver_takeover()), closed once it can or pfB-DNS is off.
const PFB_DNS_MOVE_NOTICE = 'pfBlockerNG DNS Resolver move';
// The notice that the admin stopped the service while pfB-DNS is on (pfb_core_stopped()), closed once it serves or pfB-DNS is off.
const PFB_DNS_STOPPED_NOTICE = 'pfBlockerNG pfB-DNS stopped';
// issue #4303: Core hosts pfB-DNS, so the gateway's pid is Core's (daemon(8) -p of pfb_core).
const PFB_DNS_PROXY_PIDFILE = '/var/run/pfb_core.pid';
// The GeoIP country database DNS Reply Logging reads (the gateway's --maxmind-db)
const PFB_DNS_PROXY_MAXMIND_DB = '/usr/local/share/pfb_core/geoip/GeoLite2-Country.mmdb';
// issue #3848: the parts the gateway's applied status reports `degraded` (the closed set of its ctl_status.go, in its order), each with
// what is lost; the status panel, the widget and the startup notice say it as "<label>: <reason>"
const PFB_DNS_PROXY_DEGRADED = [
	'dnsbl'           => 'DNSBL is not blocking',
	'dnsbl_settings'  => 'DNSBL settings are only partly read',
	'dns_name'        => 'DNS Name answers are not served',
	'ddr'             => 'DDR is off',
	'tls_certificate' => 'DoT, DoH and DoQ are not served: no usable certificate',
	'statistics'      => 'DNSBL statistics are not recorded',
];
// The Core dry run of a settings save (pfb_core_settings_validate()): the page's request waits on it.
const PFB_CORE_VALIDATE_TIMEOUT = 3;
// The Update page's calls to Core (the poll, Run Now, the status line, the Schedule section): a request holds a php-fpm worker while it
// waits, and the poll comes once a second, so a wedged Core must not hold one for pfb_core_call()'s default 30 s.
const PFB_CORE_PAGE_TIMEOUT = 5;
// Overridable before load (a unit test must not touch the appliance's rc.d), like the Unbound start budgets above;
// the wait is the seconds an activation gives the proxy to become READY (pfb_dns_proxy_await_ready()): 60 s, longer than
// the Unbound startup budget, as the gateway loads the DNSBL data first and that load grows with the lists (issue #4302).
// issue #4303: the rc script that runs pfB-DNS is Core's
if (!defined('PFB_DNS_PROXY_RCFILE')) {
	define('PFB_DNS_PROXY_RCFILE', '/usr/local/etc/rc.d/pfb_core.sh');
}
if (!defined('PFB_DNS_PROXY_START_WAIT')) {
	define('PFB_DNS_PROXY_START_WAIT', 60);
}
const PFB_DNS_PROXY_APPLIED_WAIT = 20;	// s: the apply's wait for Core to apply the reconfigure it asked for (issue #4303)
// Seconds a GetDNSStatus call (pfb_dns_core_status()) may take: above what a Core that serves needs, below the waits that poll it.
const PFB_DNS_STATUS_TIMEOUT = 3;
// Core's pidfile (daemon(8) -p). Kept in $pfb like the other runtime paths, so a unit test reads its own file.
$pfb['dns_proxy_pidfile'] = PFB_DNS_PROXY_PIDFILE;
// The certificate selected on the DNS General page (dns/pfb_dns_sslcertref): its chain and key for the gateway's DoT, DoH and DoQ, one PEM file written by pfb_dns_proxy_certificate_export().
// It is root's alone, in a directory root alone can enter and outside the Unbound chroot: the Outpost (--tls-pem) reads it and hands its
// content to Core with pfB-DNS's sockets, at start and at every reconcile, so Core never reads it. The second path is the copy an
// earlier build left in the chroot, readable by Unbound's user, which every refresh removes.
$pfb['dns_proxy_cert'] = '/var/etc/pfb_dns/tls.pem';
$pfb['dns_proxy_cert_legacy'] = '/var/unbound/pfb_dns_cert.pem';
// The installed package XML an aborted removal registers the package's menu entry and services from again (unit tests point it at
// the shipped file).
if (!defined('PFB_PACKAGE_XML')) {
	define('PFB_PACKAGE_XML', '/usr/local/pkg/pfblockerng.xml');
}
// issue #3841: pfb-core, the Core API daemon (go/pfb_core), ships as bin/pfb-core, built for the package's one architecture (#4322), with the files it ships in share/ beside it (#4454), and runs as the
// supervised rc service pfb_core (pfb_core_service()); PHP calls it with pfb_core_call(). docs/misc/core-api-protocol.md is the contract.
const PFB_CORE_DIR = '/usr/local/pkg/pfblockerng/core';
const PFB_CORE_RCFILE = '/usr/local/etc/rc.d/pfb_core.sh';
const PFB_CORE_API_VERSION = 'v1';
// The Public Suffix List Core ships in its share (#4454); the Alerts wildcard whitelist reads it too.
$pfb['dnsbl_psl'] = PFB_CORE_DIR . '/share/dnsbl_psl';
// issue #3924: the settings adapter Core runs once per settings call (--settings-backend-cmd): pfblockerng.inc's `core_settings` verb behind a sh wrapper (the package installs *.sh executable)
const PFB_CORE_SETTINGS_CMD = '/usr/local/pkg/pfblockerng/pfb_core_settings.sh';
// issue #4303: the Update's apply (pfb_core_update.sh, the `core_update` verb, issue #3941), maintenance (pfb_core_maintenance.sh), the every-minute
// metrics export and the day-change counter clearing (pfb_core_metrics.sh, pfb_core_counters.sh, issue #3996; no crontab entry) are the Outpost's
// jobs: their paths are compiled into it (go/pfb_outpost/jobs.go), and Core names each job (--update-cmd outpost:apply ...)
// Every crontab command an earlier version installed, as the substring install_cron_job() matches on (issue #3996); the trailing space
// after a verb keeps a user's own `clearip_backup` or `metrics_x` job out of reach.
const PFB_LEGACY_CRON_NEEDLES = [
	'pfblockerng.php cron-tick ', 'pfblockerng.php tick ', 'pfblockerng.php cron ', 'pfblockerng.php dcc ', 'pfblockerng.php ss_refresh ',
	'pfblockerng.php bl ', 'pfblockerng.php metrics ', 'pfblockerng.php clearip ', 'pfblockerng.php cleardnsbl ',
	"pfblockerng.php 'clearip' ", "pfblockerng.php 'cleardnsbl' ",
];
// The adapter reads at most this many bytes of request from stdin
const PFB_CORE_SETTINGS_MAX_REQUEST = 33554432;	// 32 MiB, as Core takes a reply: the feed projections carry custom lists
// issue #3927: the adapter's metrics waits, so the waits it chooses on a client-IP change (metrics lock, Core's two
// reconciles and two reads, issue #4449) end inside Core's 20 s write deadline (adapter.go writeTimeout, CoreSettingsAdapterDeadlineTest);
// write_config()'s own pfSense lock is not one
const PFB_CORE_SETTINGS_METRICS_LOCK_WAIT = 2.0;
const PFB_CORE_SETTINGS_SQLITE_WAIT_MS = 500;
// issue #3937: Core's feed projections, each over one config.xml section of groups, in the protocol's order
const PFB_CORE_FEED_SECTIONS = ['feeds/ipv4' => 'pfblockernglistsv4', 'feeds/ipv6' => 'pfblockernglistsv6', 'feeds/dnsbl' => 'pfblockerngdnsbl'];
// The Groups editor's update frequencies, and its feed states (native => stored)
const PFB_CORE_FEED_CRON = ['Never', '01hour', '02hours', '03hours', '04hours', '06hours', '08hours', '12hours', 'EveryDay', 'Weekly'];
const PFB_CORE_FEED_STATES = ['enabled' => 'Enabled', 'disabled' => 'Disabled', 'hold' => 'Hold', 'flex' => 'Flex'];
// Kept in $pfb like the other runtime paths, so a unit test points them at its own files. The socket's directory and the socket are
// open to unbound's group (0750, 0660; issue #4250), which pfB-DNS runs in; without that user they are root's alone (0700, 0600).
$pfb['core_socket'] = '/var/run/pfb_core/api.sock';
// issue #3842: Core's own storage and lock, its account's alone (0700, issue #4229). Not under /var: it survives a RAM-disk reboot.
$pfb['core_state'] = '/usr/local/etc/pfb_core';
// issue #4229: the account Core and its Update worker run as, never root, found by its name; it is made with uid and gid PFB_CORE_ID
// when both are free (free in freebsd-ports' UIDs and GIDs, and below pw's and pfSense's own ranges), else with ids pw picks
const PFB_CORE_USER = '_pfblockerng';
const PFB_CORE_ID = 753;
$pfb['core_log'] = '/var/log/pfblockerng/core.log';
// issue #4303: Core's pid, which the Outpost writes; daemon(8)'s child is the Outpost, whose pid is in core_outpost_pidfile
$pfb['core_pidfile'] = '/var/run/pfb_core.pid';
$pfb['core_outpost_pidfile'] = '/var/run/pfb_outpost.pid';
$pfb['core_daemon_pidfile'] = '/var/run/pfb_core_daemon.pid';
// issue #4451: the Outpost's count of Core's exits, which outlives the Outpost's restarts; safe mode while it says so (pfb_core_safe_mode())
$pfb['core_crash_file'] = '/var/run/pfb_core.crashes';
// issue #3908: serializes the rc script's starts (the lockf file, kept between starts)
$pfb['core_lockfile'] = '/var/run/pfb_core.lock';
// issue #3924: why Core was last not told that the DNS settings changed (kept until a notice succeeds); DNS General shows it
$pfb['core_settings_failed'] = "{$pfb['outpostdir']}/core_settings_failed";
// issue #3937: the key of the settings revision (root's alone, 0600), made on first use; a new key moves the revision once
$pfb['core_revision_key'] = "{$pfb['outpostdir']}/core_revision.key";

// [ $pfb ] pfBlockerNG global array. This needs to be called to get the updated settings.
function pfb_global() {
	global $g, $pfb;

	// Create folders if not exist; a removal creates nothing (issue #5288: pfSense 26.10 runs it twice in one `pkg delete`)
	if (($pfb['hook_lifecycle'] ?? '') !== 'uninstall') {
		foreach ($pfb['folder_array'] as $folder) {
			safe_mkdir("{$folder}", 0755);
		}
	}

	// Reload config.xml to get any recent changes
	pfb_config_own_copy();
	config_read_file(FALSE, TRUE);

	// General variables — registered sections read through the gateway (ADR-29).
	$pfb['config']		= PfbConfig::readSection('installedpackages/pfblockerng/config/0');
	$pfb['ipconfig']	= config_get_path('installedpackages/pfblockerngipsettings/config/0', []);
	$pfb['dnsblconfig']	= PfbConfig::readSection('installedpackages/pfblockerngdnsblsettings/config/0');
	$pfb['blconfig']	= config_get_path('installedpackages/pfblockerngblacklist', []);
	$pfb['config_global']	= config_get_path('installedpackages/pfblockerngglobal', []);

	$pfb['enable']		= PfbConfig::read('gen/enable_cb');		// Enable/Disable of pfBlockerNG
	$pfb['keep']		= PfbConfig::read('gen/pfb_keep');		// Keep blocklists on pfBlockerNG Disable (default ON via registry; #281)

	// ADR-11: opt-in per-type aggregate ("Uber") aliases. CSV scalar of the action types
	// to aggregate (subset of PFB_AGGREGATE_TYPES), default none.
	// CSV (a single string, like blacklist_selected) so it round-trips with no '<0>' list XML.
	$pfb['agg_types']	= pfb_agg_types(PfbConfig::read('gen/pfb_agg_types'));

	$pfb['supp']		= PfbConfig::read('ip/suppression');					// Enable Suppression (default on, issue #1907)
	$pfb['supp_cidr']	= PfbConfig::read('ip/suppression_cidr');				// Global Suppression CIDR Limit, IPv4 (issue #3413)
	$pfb['supp_cidr_v6']	= PfbConfig::read('ip/suppression_cidr_v6');				// Global Suppression CIDR Limit, IPv6
	$pfb['cc']		= PfbConfig::read('ip/database_cc') === PfbToggle::On;	// Disable Country database CRON updates
	$pfb['maxmind_locale']	= PfbConfig::read('ip/maxmind_locale');	// MaxMind Localized Language setting
	$pfb['asn_reporting']	= PfbConfig::read('ip/asn_reporting');	// ASN Reporting
	$pfb['asn_token']	= PfbConfig::read('ip/asn_token');	// ASN Token (IPinfo)

	$pfb['maxmind_account']	= pfb_filter(PfbConfig::read('ip/maxmind_account'), PFB_FILTER_WORD, 'pfb_global')	?: '';		// Maxmind Account ID
	$pfb['maxmind_key']	= pfb_filter(PfbConfig::read('ip/maxmind_key'), PFB_FILTER_WORD, 'maxmind_key')		?: '';		// Maxmind License Key (issue #924: log-safe reference -- a rejected key is never logged on this consumer path either)

	$pfb['dnsbl']		= PfbConfig::read('dnsbl/pfb_dnsbl');							// Enabled state of DNSBL
	// issue #3288: the DNSBL global policy read-only -- pfb_global() never
	// writes, so an unmigrated/legacy box (config restore or HA sync bypassing
	// pfb_run_migrations() entirely) stays correct via pfb_dnsbl_policy_config()'s
	// own fallback rather than trusting the raw stored fields blindly.
	$pfb_dnsbl_groups = config_get_path('installedpackages/pfblockerngdnsbl/config', []);
	$pfb_dnsbl_groups = is_array($pfb_dnsbl_groups) ? $pfb_dnsbl_groups : [];
	$pfb_dnsbl_policy = pfb_dnsbl_policy_config($pfb['dnsblconfig'], $pfb_dnsbl_groups);
	$pfb['dnsbl_global_log']	= $pfb_dnsbl_policy['mechanism'];	// the concrete mechanism (never '' / 'default')
	$pfb['dnsbl_global_mode']	= $pfb_dnsbl_policy['mode'];		// PfbDnsblGlobalMode: Default (live-inherit) | Override (enforce)
	$pfb['dnsbl_policy_legacy']	= $pfb_dnsbl_policy['legacy'];		// TRUE while dnsbl/global_log_mode is genuinely absent (not fresh)
	$pfb['dnsbl_top1m']	= PfbConfig::read('dnsbl/top1m_enable');							// TOP1M whitelist
	$pfb['dnsbl_top1m_type']	= PfbConfig::read('dnsbl/top1m_source');						// TOP1M type (PfbTop1mSource enum; legacy 'alexa' coalesces to Tranco, #877) (default Tranco)
	$pfb['pfb_dns']	= PfbConfig::read('dns/pfb_dns');							// [ #3515 ] pfB-DNS: DNS proxy front end, the only host of DNSBL (default off)
	// issue #4272: Strict / Allow Ports / Lenient (ADR-22's checkbox widened). New installs
	// default to Allow Ports; an upgrade keeps its behaviour (registry grandfather + adapter).
	$pfb['dnsbl_parse_mode']	= PfbConfig::read('dnsbl/pfb_dnsbl_parse_mode');						// DNSBL feed-line parsing mode (PfbDnsblParseMode enum)

	$pfb['dnsbl_py_reply']	= PfbConfig::read('dnsbl/pfb_py_reply');			// DNSBL Resolver python DNS Reply logging (default on, issue #1907)
	// ADR-08: IDN mode selector. PfbConfig::read() returns a PfbIdnMode enum via the
	// registry adapter: 'on' -> All (preserves block-all-IDN on upgrade); 'confusable'
	// -> Confusable; '' / 'off' / absent / the dropped 4.0.0-alpha 'all' -> Off. Downstream
	// consumers compare against the enum; Core's projection carries the canonical token.
	$pfb['dnsbl_idn']	= PfbConfig::read('dnsbl/pfb_idn');				// DNSBL Resolver python IDN mode (PfbIdnMode enum)
	$pfb['dnsbl_idn_block_malicious']	= PfbConfig::read('dnsbl/pfb_idn_block_malicious');		// Confusable: block malicious homoglyphs (default 'on')
	$pfb['dnsbl_idn_escalate_suspicious']	= PfbConfig::read('dnsbl/pfb_idn_escalate_suspicious');	// Confusable: escalate suspicious mixed-script to block (opt-in)
	$pfb['dnsbl_regex']	= PfbConfig::read('dnsbl/pfb_regex');			// DNSBL Resolver python regex
	$pfb['dnsbl_regex_list']= PfbConfig::read('dnsbl/pfb_regex_list');	// DNSBL Resolver python regex list
	$pfb['dnsbl_regex_cap']	= PfbConfig::read('dnsbl/pfb_regex_cap');			// DNSBL Resolver Python opt-in regex length cap
	$pfb['dnsbl_cname']	= PfbConfig::read('dnsbl/pfb_cname');			// DNSBL Resolver python CNAME Validation
	$pfb['dnsbl_tld_allow']	= PfbConfig::read('dnsbl/tld_allow');			// DNSBL Resolver TLD Allow option
	$pfb['dnsbl_psl_include_private'] = PfbConfig::read('dnsbl/pfb_psl_include_private');			// PSL PRIVATE recognition (default On)
	$pfb['dnsbl_psl_allow_private'] = PfbConfig::read('dnsbl/pfb_psl_allow_private');			// PSL PRIVATE TLD-Allow precision (default Off)
	$pfb['dnsbl_psl_feed_private_policy'] = PfbConfig::read('dnsbl/pfb_psl_feed_private_policy');	// issue #2371: feed-at-suffix PSL PRIVATE policy (PfbFeedSuffixPolicy enum; absent -> Honor)
	$pfb['dnsbl_psl_feed_icann_policy'] = PfbConfig::read('dnsbl/pfb_psl_feed_icann_policy');		// issue #2371: feed-at-suffix PSL ICANN policy (PfbFeedSuffixPolicy enum; absent -> Honor)
	$pfb['dnsbl_noaaaa']	= PfbConfig::read('dnsbl/pfb_noaaaa');			// DNSBL Resolver python no AAAA
	$pfb['dnsbl_noaaaa_list']=PfbConfig::read('dnsbl/pfb_noaaaa_list');	// DNSBL Resolver python no AAAA list

	$pfb['dnsbl_gp']		= PfbConfig::read('dnsbl/pfb_gp');		// DNSBL Resolver python - DNSBL Bypass
	$pfb['dnsbl_gp_bypass_list']	= PfbConfig::read('dnsbl/pfb_gp_bypass_list');	// DNSBL Resolver python - List of Local IPs to bypass DNSBL

	// SafeSearch — read via gateway (ADR-29).
	$pfb['safesearch_enable']	= PfbConfig::read('ss/safesearch_enable');
	$pfb['safesearch_youtube']	= PfbConfig::read('ss/safesearch_youtube');
	$pfb['safesearch_doh']		= PfbConfig::read('ss/safesearch_doh');
	$pfb['safesearch_doh_list']	= array_values(array_filter(array_map('trim', explode(',', PfbConfig::read('ss/safesearch_doh_list'))), 'strlen'));

	// DNSBL SafeSearch
	$pfb['dnsbl_safe_search'] = FALSE;
	if ($pfb['safesearch_enable'] !== 'Disable' ||
	    $pfb['safesearch_youtube'] !== 'Disable' ||
	    $pfb['safesearch_doh'] !== 'Disable') {
		$pfb['dnsbl_safe_search'] = TRUE;
	}

	// External DNS Server for TLD drill and CNAME Queries
	$pfb['extdns'] = pfb_filter($pfb['config_global']['pfbextdns'], PFB_FILTER_IPV4, 'pfb_global', '8.8.8.8');

	// Unbound chroot cmd
	$pfb['chroot_cmd'] = PFB_UNBOUND_CONTROL_BIN . " -c {$g['unbound_chroot_path']}/unbound.conf";

	// Max daily download failure threshold (default to '0' unlimited failures)
	$pfb['skipfeed']	= $pfb['config']['skipfeed'] != '' ? $pfb['config']['skipfeed'] : 0;

	if (config_path_enabled('unbound')) {
		$pfb['unbound_state'] = PfbToggle::On;
	} else {
		$pfb['unbound_state'] = PfbToggle::Off;
	}

	// cURL - system proxy server setttings, if configured
	if (!empty(config_get_path('system/proxyurl'))) {
		$pfb['curl_defaults'][CURLOPT_PROXY]			= config_get_path('system/proxyurl');
		if (!empty(config_get_path('system/proxyport'))) {
			$pfb['curl_defaults'][CURLOPT_PROXYPORT]	= config_get_path('system/proxyport');
		}
		if (!empty(config_get_path('system/proxyuser')) && !empty(config_get_path('system/proxypass'))) {
			$pfb['curl_defaults'][CURLOPT_PROXYAUTH]	= 'CURLAUTH_ANY | CURLAUTH_ANYSAFE';
			$pfb['curl_defaults'][CURLOPT_PROXYUSERPWD]	= config_get_path('system/proxyuser') . ':' . config_get_path('system/proxypass');
		}
	}
	else {
		$pfb['curl_defaults'][CURLOPT_TCP_FASTOPEN]		= TRUE;
	}

	// Set pfBlockerNG to disabled on 're-install', and through the whole disable pass (pfb_outpost_disable_pass()), whose
	// steps read the settings again
	if (!empty($pfb['install']) || !empty($pfb['disable_pass'])) {
		$pfb['enable'] = $pfb['dnsbl'] = PfbToggle::Off;
		$pfb['install']	= FALSE;
	}
}

// issue #3041: top-level const/define() run in file order, never hoisted; the
// CLI dispatch below calls pfb_global() before reaching a later declaration, so
// every dispatch-referenced constant must precede it.

// Hidden test/support override for the Software-page provenance gate (ADR-19). A file
// containing 'on' or 'off' FORCES the gate (case-insensitive, trimmed); absent or any other
// content => fall through to the auto-detect below. NOT a GUI knob: the webConfigurator never
// writes it. It lets CI render BOTH the enabled and disabled states deterministically (the
// Tier-A UI deploy is a sideloaded `pkg add`, whose %R is empty, so auto-detect alone could
// only ever show the hidden state), and gives support a force-on/off escape-hatch on a real box.
define('PFB_SOFTWARE_PANEL_OVERRIDE', '/var/db/pfb_outpost/.pfb_software_panel');

/** Churn-ratio threshold above which 'auto' mode falls back to -T replace (5%). */
const PFB_DELTA_CHURN_THRESHOLD = 0.05;

// Issue #4053: the DNSBL section keys of the removed block-page web server and its VIP, NAT and floating rules.
const PFB_DNSBL_RETIRED_KEYS = array(
	'pfb_dnsvip_auto', 'pfb_dnsbl_nonat', 'dnsbl_interface', 'pfb_dnsvip4', 'pfb_dnsvip6', 'pfb_dnsvip_auto4', 'pfb_dnsvip_auto6',
	'pfb_dnsport', 'pfb_dnsport_ssl', 'pfb_dnsbl_rule', 'dnsbl_allow_int', 'pfb_py_nolog', 'dnsbl_webpage',
	// Issue #4053 slice 3: the HSTS preload list existed only for the block page.
	'pfb_hsts',
	// The pre-2.x VIP keys the installer used to migrate.
	'pfb_dnsvip', 'pfb_dnsblv6', 'pfb_dnsvip_type', 'pfb_dnsvip_vhid', 'pfb_dnsvip_base', 'pfb_dnsvip_skew', 'pfb_dnsvip_pass',
);

// Concrete mechanisms; only group choices may use the inheritance token.
const PFB_DNSBL_CONCRETE_MECHANISMS = array(
	'disabled_log', 'disabled', 'nxdomain_log', 'nxdomain', 'nodata_log', 'nodata',
);

// issue #1898: the compatibility-only stored-key rename this migration still owns -- the
// dynamic per-feed row key. The scalar-section renames (TOP1M, TLD Allow, TLD Wildcard)
// now live as registry 'old_name' slots consumed by pfb_registry_pass() (issue #1921);
// this array covers only what that pass cannot reach, a key inside a per-row list section
// rather than a flat scalar section.
const PFB_LEGACY_KEY_RENAMES = array(
	array(
		'section' => 'installedpackages/pfblockerngdnsbl/config',
		'rows'    => TRUE,
		'keys'    => array('filter_alexa' => 'filter_top1m'),
	),
);

// CLI result for a pass deferred before work starts because a feed lock is held.
define('PFB_EXIT_LOCKED', 75);

// Seconds a package install/uninstall waits for an in-flight feed pass before it proceeds anyway.
define('PFB_INSTALL_FEED_PASS_WAIT', 300.0);

// Copied-object display label bytes; the sanitizer masks every other byte to '?', which is in the class so a label reads back.
const PFB_SYNC_COPIED_LABEL_CLASS = 'A-Za-z0-9_. ?-';

// Function to get pfBlockerNG package version
function pfb_pkg_ver() {
	$pkg_ver = 'v??';
	foreach (config_get_path('installedpackages/package', []) as $pkg_info_data) {
		if (strpos($pkg_info_data['name'], 'pfBlockerNG') !== FALSE) {
			$pkg_ver = 'v' . $pkg_info_data['version'];
			break;
		}
	}
	return $pkg_ver;
}


/**
 * issue #4450: a keep-off package removal removes Core's install, after Core has stopped: its database folder (the subfolder of
 * root's), its log and state folders (issue #3842: Core's data and lock; its settings live in config.xml) and its share. Core's
 * user may have made any of them, or anything in them, a link to a file of root's, so a link is removed as a link and never
 * followed. Root's database and log folders above Core's go once empty. A Core still running keeps its install (it could write
 * there again), and the removal says so; keep on leaves it for the reinstall.
 */
function pfb_core_install_remove(PfbToggle $keep): void {
	global $pfb;
	if ($keep === PfbToggle::On) {
		return;
	}
	// a supervisor that outlived the stop starts Core again
	if (isvalidpid($pfb['core_pidfile']) || isvalidpid($pfb['core_daemon_pidfile']) || isvalidpid($pfb['core_outpost_pidfile'])) {
		update_status(" Core is still running, so its folders are kept...");
		return;
	}
	foreach (array($pfb['dbdir'], $pfb['corelogdir'], $pfb['core_state'], $pfb['coreshare']) as $path) {
		pfb_remove_nofollow($path);
	}
	@rmdir($pfb['pkgdbdir']);
	@rmdir($pfb['logdir']);
}

/**
 * Remove $path and everything in it, a link as a link: rm(1) walks the tree without following a link, also one swapped in while
 * it walks (pfSense's rmdir_recursive() follows a link named as its argument, globs it, and stops at an entry named "0", as an
 * apply's first work folder is: issue #5087).
 */
function pfb_remove_nofollow(string $path): void {
	exec('/bin/rm -rf ' . escapeshellarg($path) . ' 2>/dev/null');
}

/** Remove each entry of root's folder $dir but $keep, Core's subfolder in it, which goes once Core has stopped (issue #4450). */
function pfb_remove_all_but(string $dir, string $keep): void {
	if (!is_dir($dir)) {
		return;
	}
	foreach (array_diff(scandir($dir) ?: array(), array('.', '..', basename($keep))) as $entry) {
		pfb_remove_nofollow("{$dir}/{$entry}");
	}
}


// The redirections of Core's launch in its rc script (pfb_core_service()).
const PFB_CORE_RC_QUIET = ' </dev/null >/dev/null 2>&1';

/**
 * (Re)generate /usr/local/etc/rc.d/pfb_core.sh, the Core API service (issue #3841). Start and stop run under one lock ($pfb['core_lockfile'],
 * waited for at most 20 s; a start or stop that cannot get it does nothing and exits 75). Start: keeps a pfb_core supervisor its pidfile names;
 * otherwise stops what is left (a survivor fails the start) and runs the package's pfb-outpost ($coreDir/bin/pfb-outpost) under daemon(8), restarted 5 s after it exits, with its output in
 * $pfb['core_log'] and the API socket $pfb['core_socket'] (issue #4303: the Outpost owns the socket and runs $coreDir/bin/pfb-core as its child, with
 * Core's pid in $pfb['core_pidfile'] and every flag below passed to Core), Core's
 * storage in $pfb['core_state'], its settings read and written through the Outpost's settings job (which runs PFB_CORE_SETTINGS_CMD; issue #3924: the start
 * pushes nothing) and its Updates applied by the apply job (issue #3941), its quarter-hour maintenance by the maintenance job, its every-minute
 * metrics export by the metrics job and its counter clearing at each local day change by the counters job (issue #3996; issue #4303: each a
 * program the Outpost runs as root, Core naming the job only). Core is also told, by flag, what its feed phase needs of this machine (issue #3975):
 * rsync and the cURL user agent. The Outpost is told the folders a file:// feed may sit in
 * (pfb_feed_local_dirs(), issue #4454), and serves Core such a feed's bytes.
 * A daemon(8) that fails, or no supervisor named by its pidfile within 5 s, fails the start; the start returns once the supervisor is
 * confirmed, not once the API socket listens (a caller that needs the API handles pfb_core_call()'s status 0). No executable pfb-outpost or
 * pfb-core for this machine starts nothing and is not a failure (a package built without it); an unknown machine fails. Stop: TERM to the
 * supervisor and pfb-outpost (which stops Core), KILL at 5 s to them and to a pfb-core still running, each signalled only while its pidfile names it and its command line is pfb_core's (the
 * supervisor's, also before daemon(8) sets its title); a Core still running at 7 s fails the stop and keeps the pidfiles, and a start
 * (or the script's own restart) over it fails.
 *
 * @param string $coreDir the package's core directory (a test points it at a temp directory)
 */
function pfb_core_service(string $coreDir = PFB_CORE_DIR): void {
	global $pfb;
	$prefix = LOG_PREFIX_PKG_PFBLOCKERNG;
	$daemonpid = escapeshellarg($pfb['core_daemon_pidfile']);
	$childpid = escapeshellarg($pfb['core_outpost_pidfile']);
	$corepid = escapeshellarg($pfb['core_pidfile']);
	$log = escapeshellarg($pfb['core_log']);
	$logFolder = escapeshellarg(dirname($pfb['core_log']));
	$socket = escapeshellarg($pfb['core_socket']);
	$state = escapeshellarg($pfb['core_state']);
	// issue #4303: Core names each program as the Outpost's job; the Outpost runs the program compiled into it (go/pfb_outpost/jobs.go)
	$settingsCmd = escapeshellarg('outpost:settings');
	$updateCmd = escapeshellarg('outpost:apply');
	$maintenanceCmd = escapeshellarg('outpost:maintenance');
	$metricsCmd = escapeshellarg('outpost:metrics');
	$countersCmd = escapeshellarg('outpost:counters');
	// issue #3975: what Core's feed phase reads of this machine, each value one quoted argument; the user agent is the one cURL sends, without the
	// line break a unique id may end with (Core refuses a user agent that holds one, and would not start)
	$feedFlags = ' --rsync-bin ' . escapeshellarg($pfb['rsync_bin'] ?? PFB_RSYNC_BIN);
	$feedFlags .= ' --user-agent ' . escapeshellarg(trim((string) $pfb['curl_defaults'][CURLOPT_USERAGENT]));
	// issue #4038: the Core Updater loop's folders; #3977: with its switch on, an Update is the loop, which runs --update-cmd once as
	// the Outpost apply, and its lines also go to the package log (--main-log)
	$loopFlags = '';
	foreach (['resource-dir' => "{$pfb['dbdir']}/store",
	    // issue #4450: Core's database folder is its subfolder of root's, and Core moves there what 4.0 kept at the top
	    'db-dir' => $pfb['dbdir'], 'db-from' => $pfb['pkgdbdir'], 'geoip-dir' => $pfb['geoipshare'], 'cc-dir' => $pfb['ccdir'],
	    // issue #4450: Core's GeoIP is in its own share, and Core moves there what an earlier install kept in the shared one
	    'geoip-from' => '/usr/local/share/GeoIP',
	    // issue #4450: Core logs in its own folder, and moves there the logs an earlier install kept in the package's
	    'log-dir' => $pfb['corelogdir'], 'log-from' => $pfb['logdir'],
	    // issue #4450: Core's ASN table is its own, started from the one the package ships
	    'asn-table' => '/usr/local/share/pfb_core/pfblockerng_asn.txt',
	    'asn-table-seed' => '/usr/local/www/pfblockerng/pfblockerng_asn.txt',
	    // issue #5107: Core runs the Starlark update hooks of an Update itself
	    'hook-dir' => PFB_HOOK_SCRIPT_DIR] as $flag => $path) {
		$loopFlags .= " --{$flag} " . escapeshellarg($path);
	}
	$loopFlags .= ' --update-loop --main-log ' . escapeshellarg("{$pfb['corelogdir']}/pfblockerng.log");
	$binary = escapeshellarg("{$coreDir}/bin/pfb-outpost");
	$coreBinary = escapeshellarg("{$coreDir}/bin/pfb-core");
	$lockfile = escapeshellarg($pfb['core_lockfile']);
	// pgrep/pkill -f patterns (extended regular expressions): the supervisor, by daemon(8)'s title or, until it is set, by its own command
	// line; pfb-outpost as daemon(8) runs it; and pfb-core as the Outpost runs it
	$supervisor = escapeshellarg('^(daemon: pfb_core\[|/usr/sbin/daemon .*-t pfb_core )');
	$child = escapeshellarg('^' . str_replace('.', '\.', $coreDir) . '/bin/pfb-outpost --socket( |$)');
	$core = escapeshellarg('^' . str_replace('.', '\.', $coreDir) . '/bin/pfb-core --link-fd( |$)');


	// issue #4303, #4448: Core hosts pfB-DNS, with its files; what it serves, and to whom, comes from the settings and the platform
	// document, whose ACL the Outpost walks from the Resolver's config. Issue #4449: the DNS statistics are Core's, in --db-dir; at
	// start Core moves the ones a 4.0 install kept in /var/unbound
	$dnsFlags = ' --dns-host --firewall-events';	// issue #4725: Core logs what the Outpost reads in the filter log (--filter-log)
	foreach (['stats-from' => '/var/unbound', 'maxmind-db' => PFB_DNS_PROXY_MAXMIND_DB] as $flag => $path) {
		$dnsFlags .= " --dns-{$flag} " . escapeshellarg($path);
	}
	$unboundConf = escapeshellarg('/var/unbound/unbound.conf');
	$cert = escapeshellarg($pfb['dns_proxy_cert']);
	$crash = escapeshellarg($pfb['core_crash_file']);
	// issue #4229: Core runs as its own account, which the Outpost hands Core's folders to before each start
	$coreUser = ' --core-user ' . PFB_CORE_USER . " --core-state {$state}";
	foreach (array($pfb['dbdir'], $pfb['corelogdir'], $pfb['coreshare']) as $folder) {
		$coreUser .= ' --core-folder ' . escapeshellarg($folder);
	}
	// issue #4454: the driver, not Core, holds the folders a file:// feed may sit in; the Outpost's localfeed job serves Core the bytes
	$feedDirs = '';
	foreach (pfb_feed_local_dirs() as $folder) {
		$feedDirs .= ' --feed-local-dir ' . escapeshellarg(rtrim($folder, '/'));
	}
	$account = PFB_CORE_USER;
	$id = PFB_CORE_ID;
	$daemon = "/usr/sbin/daemon -r -R 5 -t pfb_core -P {$daemonpid} -p {$childpid} -o {$log} \"\${binary}\" --socket {$socket} --core \"\${core}\" --core-pidfile {$corepid} --tls-pem {$cert} --crash-file {$crash} --unbound-conf {$unboundConf} --filter-log /var/log/filter.log{$coreUser}{$feedDirs} -- --state-dir {$state} --settings-backend-cmd {$settingsCmd} --update-cmd {$updateCmd} --maintenance-cmd {$maintenanceCmd} --metrics-cmd {$metricsCmd} --counters-cmd {$countersCmd} --zoneinfo /etc/localtime{$loopFlags}{$feedFlags}{$dnsFlags}";
	$quiet = PFB_CORE_RC_QUIET;
	$launch = "\t{$daemon}{$quiet}\n";
	$tls = pfb_dns_proxy_certificate_wanted();
	pfb_dns_proxy_certificate_refresh($tls);
	// A /var that came up empty (RAM disks) has no certificate file when the boot starts Core: PHP writes it first, bounded (timeout(1))
	// because a start runs under the start lock; a failure costs only the encrypted transports, which pfB-DNS reports
	$certWrite = !$tls ? '' : <<<EOF
	[ -s {$cert} ] || /usr/bin/timeout -s TERM -k 5 30 {$pfb['php']} -f /usr/local/pkg/pfblockerng/pfblockerng.inc dns_cert >/dev/null 2>&1 ||
		/usr/bin/logger -p daemon.warning -t pfb_dns_proxy "WARNING [{$prefix}] DNS proxy: the pfB-DNS certificate could not be written - DoT, DoH and DoQ are not served until it is"

EOF;
	// pfSense stops package services while pkg upgrades or reinstalls this package: a Core that serves pfB-DNS keeps serving, and the
	// install restarts it on the new binary. Only pfSense's own call has no argument.
	$keep = '';
	if (PfbConfig::read('dns/pfb_dns') === PfbToggle::On) {
		$keepCheck = pfb_rc_package_upgrade_keep();
		$keep = <<<EOF
	if [ "\$#" -eq 0 ]; then
{$keepCheck}
		if [ "\${keep}" = keep ]; then
			/usr/bin/logger -p daemon.info -t pfb_core "INFO [{$prefix}] Core API left running across the package upgrade, as it serves pfB-DNS; the install restarts it"
			return 0
		fi
	fi

EOF;
	}

	$rc		= array();
	$rc['file']	= 'pfb_core.sh';
	$rc['start']	= <<<EOF

	# Starts are serialized: the boot start and a package start both run this, and without the lock both can pass the "already serving?"
	# check before the first daemon(8) has written its pidfile and launch twice. lockf holds the lock (file kept, at most 20 s: a holder's
	# stop and confirmation take up to 12 s) while this script runs itself once more; the variable stops that run from locking again.
	if [ -z "\${PFB_CORE_START_LOCKED:-}" ]; then
		PFB_CORE_START_LOCKED=1 /usr/bin/lockf -k -t 20 {$lockfile} /bin/sh "\$0" start
		lockstatus="\$?"
		if [ "\${lockstatus}" -eq 75 ]; then
			/usr/bin/logger -p daemon.err -t pfb_core "ERROR [{$prefix}] Core API: another start or stop held the start lock for 20 s - not started"
		fi
		exit "\${lockstatus}"
	fi

	# Already serving: keep it (the package start after the boot start must not bounce it)
	if /bin/pgrep -F {$daemonpid} -f {$supervisor} >/dev/null 2>&1; then
		exit 0
	fi

	binary={$binary}
	core={$coreBinary}
	for program in "\${binary}" "\${core}"; do
		if [ ! -f "\${program}" ] || [ ! -x "\${program}" ]; then
			/usr/bin/logger -p daemon.info -t pfb_core "INFO [{$prefix}] Core API: \${program##*/} is not installed - not started"
			exit 0
		fi
	done

	# issue #4229: Core runs as its own account, which is Core's by its name and its shape (the comment, home and shell below), whatever
	# its ids. A missing account is made, with uid and gid {$id} when both are free, else with ids pw picks; an account of that name with
	# another shape is never taken over: Core is not started. pw shows root a record's password hash, dropped from the records logged
	user="\$(/usr/sbin/pw usershow -n {$account} 2>/dev/null)"
	user="\${user:+\${user%%:*}:\${user#*:*:}}"
	group="\$(/usr/sbin/pw groupshow -n {$account} 2>/dev/null)"
	group="\${group:+\${group%%:*}:\${group#*:*:}}"
	gid="\${group#*:}"
	gid="\${gid%%:*}"
	if [ -n "\${user}" ]; then
		usergid="\${user#*:*:}"
		ours=
		case "\${user}" in
		*":pfBlockerNG Core:/nonexistent:/usr/sbin/nologin") [ -z "\${group}" ] || [ "\${usergid%%:*}" != "\${gid}" ] || ours=1 ;;
		esac
		if [ -z "\${ours}" ]; then
			/usr/bin/logger -p daemon.err -t pfb_core "ERROR [{$prefix}] Core's account {$account} is not pfBlockerNG's (\${user} \${group}) - not started"
			exit 1
		fi
	else
		ids={$id}
		if /usr/sbin/pw usershow -u {$id} >/dev/null 2>&1; then
			ids=
		fi
		case "\$(/usr/sbin/pw groupshow -g {$id} 2>/dev/null)" in '' | "{$account}:"*) ;; *) ids= ;; esac
		[ -z "\${group}" ] || [ "\${gid}" = {$id} ] || ids=
		if { [ -n "\${group}" ] || /usr/sbin/pw groupadd -n {$account} \${ids:+-g "\${ids}"}; } &&
			/usr/sbin/pw useradd -n {$account} \${ids:+-u "\${ids}"} -g {$account} -c 'pfBlockerNG Core' -d /nonexistent -s /usr/sbin/nologin -h -; then
			:
		else
			/usr/bin/logger -p daemon.err -t pfb_core "ERROR [{$prefix}] Core's account {$account} could not be made - not started"
			exit 1
		fi
	fi

{$certWrite}
	# daemon(8) opens Core's log before the Outpost makes Core's folders: its folder is root's, and a RAM-disk /var lacks it at boot
	/bin/mkdir -p {$logFolder}
	rc_stop internal || exit 1
	# Anything the daemon runs that starts this service again must take the lock
	unset PFB_CORE_START_LOCKED
	# Detach std fds (#662): the caller's pipe (the package-manager capture during an install) must not stay open in the daemon
{$launch}	daemonstatus="\$?"
	if [ "\${daemonstatus}" -ne 0 ]; then
		/usr/bin/logger -p daemon.err -t pfb_core "ERROR [{$prefix}] Core API: daemon(8) failed with status \${daemonstatus} - not started"
		exit 1
	fi
	# daemon(8) returns before its supervisor has written its pidfile: wait (5 s) until the pidfile names it, so that the next
	# serialized start finds it serving
	tick=0
	while ! /bin/pgrep -F {$daemonpid} -f {$supervisor} >/dev/null 2>&1; do
		if [ "\${tick}" -ge 5 ]; then
			/usr/bin/logger -p daemon.err -t pfb_core "ERROR [{$prefix}] Core API: daemon(8) started no supervisor"
			exit 1
		fi
		/bin/sleep 1
		tick="\$((tick + 1))"
	done
	/usr/bin/logger -p daemon.info -t pfb_core "INFO [{$prefix}] Core API started"

EOF;
	$rc['stop']	= <<<EOF
{$keep}
	# The stop takes the starts' lock too: between daemon(8) creating its pidfile and writing its pid, an unlocked stop would see no
	# Core and remove the pidfile of a live supervisor. The start's own stop runs inside its lock (the variable is set)
	if [ -z "\${PFB_CORE_START_LOCKED:-}" ]; then
		# Only the admin's and pfSense's own call has no argument: the last step then says the service was stopped, not restarted
		stopped=
		[ "\$#" -ne 0 ] || stopped=1
		PFB_CORE_STOPPED="\${stopped}" PFB_CORE_START_LOCKED=1 /usr/bin/lockf -k -t 20 {$lockfile} /bin/sh "\$0" stop
		lockstatus="\$?"
		if [ "\${lockstatus}" -eq 75 ]; then
			/usr/bin/logger -p daemon.err -t pfb_core "ERROR [{$prefix}] Core API: another start or stop held the start lock for 20 s - not stopped"
		fi
		return "\${lockstatus}"
	fi

	# TERM at 0 s, KILL at 5 s, give up at 7 s keeping the pidfiles (they still name the survivor)
	# A pid is signalled only while its command line is pfb_core's: a stale pidfile may name a reused pid
	# Core gets no TERM: the Outpost stops it (issue #4303), and only a Core still running at 5 s is KILLed
	/bin/pkill -TERM -F {$daemonpid} -f {$supervisor} 2>/dev/null
	/bin/pkill -TERM -F {$childpid} -f {$child} 2>/dev/null
	waited=0
	killed=0
	while /bin/pgrep -F {$daemonpid} -f {$supervisor} >/dev/null 2>&1 || /bin/pgrep -F {$childpid} -f {$child} >/dev/null 2>&1 ||
		/bin/pgrep -F {$corepid} -f {$core} >/dev/null 2>&1; do
		if [ "\${waited}" -ge 5 ] && [ "\${killed}" -eq 0 ]; then
			/usr/bin/logger -p daemon.warning -t pfb_core "WARNING [{$prefix}] Core API ignored TERM for 5 s, sending KILL"
			/bin/pkill -KILL -F {$daemonpid} -f {$supervisor} 2>/dev/null
			/bin/pkill -KILL -F {$childpid} -f {$child} 2>/dev/null
			/bin/pkill -KILL -F {$corepid} -f {$core} 2>/dev/null
			killed=1
			continue
		fi
		if [ "\${waited}" -ge 7 ]; then
			/usr/bin/logger -p daemon.err -t pfb_core "ERROR [{$prefix}] Core API still running after KILL"
			return 1
		fi
		/bin/sleep 1
		waited="\$((waited + 1))"
	done
	/bin/rm -f {$daemonpid} {$childpid} {$corepid}
	# The Outpost asks for Unbound's return as it stops; again here, for an Outpost that died first: port 53 goes back to Unbound once
	# pfB-DNS is off (issue #4672: until then it stays silent, with a notice when the service was stopped). Core's stop does not fail on it
	# --foreground: timeout's default mode would wait for an Unbound this starts, then kill it
	/usr/bin/timeout --foreground -s TERM -k 5 60 {$pfb['php']} -f /usr/local/pkg/pfblockerng/pfblockerng.inc dns_unbound\${PFB_CORE_STOPPED:+ stopped} >/dev/null 2>&1 || :

	# A RAM-disk install (use_mfs_tmpvar) restores this archive at boot: write it when none exists yet (#3713)
	if [ ! -f '{$pfb['aliasarchive']}.zst' ] && [ ! -f '{$pfb['aliasarchive']}.bz2' ] &&
	    [ "\$(/usr/local/sbin/read_xml_tag.sh boolean system/use_mfs_tmpvar)" = 'true' ]; then
		/usr/bin/timeout -s TERM -k 5 60 {$pfb['php']} -f /usr/local/pkg/pfblockerng/pfblockerng.inc aliastables >/dev/null 2>&1 || :
	fi

EOF;
	// `pfb_core.sh restart` by hand: a survivor must fail it (pfSense's restart_service() runs stop, then start, itself)
	$rc['restart']	= "\trc_stop internal || return 1\n\trc_start\n";
	write_rcfile($rc);
}


/**
 * A curl handle that posts $params as one JSON object to /v1/<Method> on the Core's Unix socket.
 *
 * @param array<string, mixed> $params
 * @return CurlHandle|string the handle, or why the parameters cannot be sent
 */
function pfb_core_request(string $method, array $params, ?string $socket, int $timeout): CurlHandle|string {
	global $pfb;
	$payload = json_encode((object) $params);
	if ($payload === FALSE) {
		return 'the parameters cannot be encoded as JSON: ' . json_last_error_msg();
	}
	$ch = curl_init('http://localhost/' . PFB_CORE_API_VERSION . '/' . rawurlencode($method));
	curl_setopt_array($ch, [
		CURLOPT_UNIX_SOCKET_PATH => $socket ?? $pfb['core_socket'],
		CURLOPT_POST             => TRUE,
		CURLOPT_POSTFIELDS       => $payload,
		CURLOPT_HTTPHEADER       => ['Content-Type: application/json', 'Expect:'],
		CURLOPT_CONNECTTIMEOUT   => 5,
		CURLOPT_TIMEOUT          => $timeout,
	]);
	return $ch;
}

/**
 * Call a Core API method (docs/misc/core-api-protocol.md): POST /v1/<Method> on the Core's Unix socket, $params sent as one JSON object.
 *
 * @param array<string, mixed> $params the method's parameters (a mutating method's include its requestId)
 * @param int $timeout seconds the whole call may take
 * @return array{status: int, body: ?array, error: ?string} the HTTP status and the decoded reply object, the error envelope included;
 *   status 0 when no HTTP reply came, and error set (with body NULL) whenever there is no reply object to hand back
 */
function pfb_core_call(string $method, array $params = [], ?string $socket = NULL, int $timeout = 30): array {
	// TEST SEAM: a unit test answers Core in its own process (method, params, timeout => the reply)
	if (isset($GLOBALS['pfb_test_core_call'])) {
		return $GLOBALS['pfb_test_core_call']($method, $params, $timeout);
	}
	$ch = pfb_core_request($method, $params, $socket, $timeout);
	if (is_string($ch)) {
		return ['status' => 0, 'body' => NULL, 'error' => $ch];
	}
	curl_setopt($ch, CURLOPT_RETURNTRANSFER, TRUE);
	$reply = curl_exec($ch);
	$status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
	// Pages show this reason: curl_error() would name the socket
	$curlError = curl_strerror(curl_errno($ch));
	if (!is_string($reply)) {
		return ['status' => 0, 'body' => NULL, 'error' => "the pfBlockerNG service did not answer: {$curlError}"];
	}
	$body = json_decode($reply, TRUE);
	if (!is_array($body) || ($body !== [] && array_is_list($body))) {
		return ['status' => $status, 'body' => NULL, 'error' => 'the reply of the pfBlockerNG service is not a JSON object'];
	}
	return ['status' => $status, 'body' => $body, 'error' => NULL];
}

/** The driver files a 4.0 install keeps at the top of its database folder, root's now, which an upgrade copies into the driver's (issue #4450). */
const PFB_OUTPOST_ADOPTED = ['pfb_due_ledger.json', 'pfb_sync_status.json', 'pfb_sync_findings.json', 'pfb_sync_send.json',
	'pfb_sync_receive.json', 'pfb_sync_copied.json', '.pfb_cron_disable', '.pfb_software_panel', 'software_update.json'];

/**
 * Copies into $to each driver file an older package left in $from, root's database folder (issue #4450): only a regular
 * file of $owner with one link, and only the file examined (opened without waiting, so a pipe swapped in is refused, not
 * read), and only over a missing or older copy, as a run of 4.0 after a downgrade leaves the newer one in $from. The copy is
 * 0600 and keeps the source's time. Nothing in $from is changed.
 *
 * @return list<string> the names copied, sorted
 */
function pfb_outpost_adopt(string $from, string $to, int $owner = 0): array {
	$adopted = [];
	foreach (PFB_OUTPOST_ADOPTED as $name) {
		$source = "{$from}/{$name}";
		$target = "{$to}/{$name}";
		$st = @lstat($source);
		if ($st === FALSE || ($st['mode'] & 0170000) !== 0100000 || $st['nlink'] !== 1 || $st['uid'] !== $owner) {
			continue;
		}
		$have = @lstat($target);
		if ($have !== FALSE && $have['mtime'] >= $st['mtime']) {
			continue;
		}
		$in = @fopen($source, 'rbn');
		if ($in === FALSE) {
			continue;
		}
		$opened = fstat($in);
		$content = $opened !== FALSE && $opened['dev'] === $st['dev'] && $opened['ino'] === $st['ino'] ? stream_get_contents($in) : FALSE;
		fclose($in);
		$tmp = $content === FALSE ? FALSE : @tempnam($to, ".{$name}.");	// made 0600
		if ($tmp === FALSE) {
			continue;
		}
		if (@file_put_contents($tmp, $content) !== strlen($content) || !@touch($tmp, $st['mtime']) || !@rename($tmp, $target)) {
			@unlink($tmp);
			continue;
		}
		$adopted[] = $name;
	}
	sort($adopted);
	return $adopted;
}

/**
 * Moves back to $to, the top of root's folder, each settings-<family>.xml snapshot that a build after #4530 left in $from, the
 * driver's folder (issue #4450, owner, issuecomment-7585929159): only a snapshot the restore accepts (a regular 0600 file of
 * $owner with one link), and only over a missing or older one. One the top holds as new is kept, and the copy in $from is
 * removed; an entry at the top that the restore would refuse never costs that copy. A missing top folder is made, 0755,
 * as the snapshot save makes it. Both are on /var/db, so the move is a rename.
 */
function pfb_settings_slots_return(string $from, string $to, int $owner = 0): void {
	$restorable = static fn (array|false $st): bool => $st !== FALSE && ($st['mode'] & 0170000) === 0100000
		&& ($st['mode'] & 07777) === 0600 && $st['nlink'] === 1 && $st['uid'] === $owner;
	foreach (array_keys(PFB_SETTINGS_FAMILY_RANK) as $family) {
		$source = "{$from}/settings-{$family}.xml";
		$target = "{$to}/settings-{$family}.xml";
		$st = @lstat($source);
		if (!$restorable($st)) {
			continue;
		}
		if (!is_dir($to)) {
			@mkdir($to, 0755, TRUE);	// as the snapshot save makes it: a box where Core never started has no top folder
		}
		$have = @lstat($target);
		if ($have !== FALSE && $have['mtime'] >= $st['mtime']) {
			if ($restorable($have)) {
				@unlink($source);
			}
		} elseif (!@rename($source, $target)) {
			pfb_logger("\nPackage install: the settings snapshot {$source} was not moved to {$to}.\n", 1);
		}
	}
}

/** Left in the driver's folder by the first install (issue #4450): a later one copies no 4.0 file the driver has deleted since. */
const PFB_OUTPOST_ADOPTED_MARK = '.pfb_adopted';

/**
 * pfb_outpost_adopt() on the first install only. A feed pass 4.0 started holds 4.0's lock in $from, which this package's
 * hold does not see, so while that lock is there the copy first waits up to $wait_s for a running pass ($running, the
 * process list by default) to end: the ledgers it writes are then complete.
 *
 * @return list<string> the names copied, sorted
 */
function pfb_outpost_adopt_once(string $from, string $to, float $wait_s = PFB_INSTALL_FEED_PASS_WAIT, ?callable $running = NULL,
    int $owner = 0): array {
	$mark = "{$to}/" . PFB_OUTPOST_ADOPTED_MARK;
	if (file_exists($mark)) {
		return [];
	}
	if (is_file("{$from}/pfb_feed_pass.lock")) {
		$running ??= 'pfb_update_pass_running';
		$deadline = microtime(TRUE) + $wait_s;
		if ($running()) {
			pfb_logger("\nPackage install: waiting up to {$wait_s}s for the feed pass of the previous install to finish.\n", 1);
			do {
				usleep(500000);
			} while ($running() && microtime(TRUE) < $deadline);
		}
	}
	$adopted = pfb_outpost_adopt($from, $to, $owner);
	@touch($mark);
	return $adopted;
}

/** The Outpost apply's cursor file in the driver's folder (issue #4037), and the largest one that is read. */
const PFB_OUTPOST_CURSOR_FILE = 'pfb_apply_cursors.json';
const PFB_OUTPOST_CURSOR_MAX = 1048576;

/**
 * Fetch one part of a resource with GetResourceBody (docs/misc/core-api-protocol.md "GetResourceBody") into $file, a handle
 * open for reading and writing at its start, without holding the body in memory. On a failure the file holds no body: the
 * caller discards it.
 *
 * At most $max bytes of a body reach $file: a Content-Length over $max is refused before the body is read, and a body that
 * runs past $max is cut off there and refused. The caller derives $max from what GetResources said of the part: its line
 * count times the longest line the member rule admits (pfb_outpost_member_max() and its line feed). Any other answer is an
 * error envelope, read up to 64 KiB whatever the status, and its code is taken only by pfb_core_error_code().
 *
 * @param array<string, string> $params id, generation, part, and from with add and remove
 * @param resource $file
 * @param int $max the longest body taken, in bytes
 * @return array{status: int, code: ?string, error: ?string, local?: true} error NULL once the whole body is in $file; status
 *   0 when no whole HTTP reply came (no answer, or the transport ended it part way); code the error envelope's code; local
 *   when $file took fewer bytes than it was given (a full disk), which is this host's failure and not the body's
 */
function pfb_core_fetch_body(array $params, $file, int $max, ?string $socket = NULL, int $timeout = 30): array {
	$ch = pfb_core_request('GetResourceBody', $params, $socket, $timeout);
	if (is_string($ch)) {
		return ['status' => 0, 'code' => NULL, 'error' => $ch];
	}
	$body = static function ($ch): bool {
		$type = strtolower((string) curl_getinfo($ch, CURLINFO_CONTENT_TYPE));
		return (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE) === 200 && ($type === 'text/plain' || str_starts_with($type, 'text/plain;'));
	};
	$limit = static fn ($ch): int => $body($ch) ? $max : 65536;
	$over = FALSE;
	$short = FALSE;
	$length = NULL;
	$interim = FALSE;
	curl_setopt_array($ch, [
		// the Content-Length is judged at the end of the header block, once the status and the Content-Type are both known; each
		// status line starts a block of its own, and a block below 200 (an interim reply) is not judged
		CURLOPT_HEADERFUNCTION => static function ($ch, string $header) use ($limit, &$over, &$length, &$interim): int {
			if (preg_match('/^HTTP\/\S+\s+(\d{3})/', $header, $m) === 1) {
				$length = NULL;
				$interim = (int) $m[1] < 200;
			} elseif (preg_match('/^Content-Length:\s*(\d+)\s*$/Di', $header, $m) === 1) {
				$length = (float) $m[1];
			} elseif (trim($header) === '' && !$interim && $length !== NULL && $length > $limit($ch)) {
				$over = TRUE;
				return 0;
			}
			return strlen($header);
		},
		CURLOPT_WRITEFUNCTION  => static function ($ch, string $data) use ($file, $limit, &$over, &$short): int {
			if (ftell($file) + strlen($data) > $limit($ch)) {
				$over = TRUE;
				return 0;
			}
			$written = (int) @fwrite($file, $data);
			$short = $written !== strlen($data);
			return $written;
		},
	]);
	$done = curl_exec($ch);
	$status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
	$type = strtolower((string) curl_getinfo($ch, CURLINFO_CONTENT_TYPE));
	$curlError = curl_error($ch);
	if ($over) {
		return ['status' => $status, 'code' => NULL, 'error' => "GetResourceBody answered more than {$limit($ch)} bytes, the bound of this reply"];
	}
	if ($short) {
		return ['status' => $status, 'code' => NULL, 'error' => 'the body could not be written to its file', 'local' => TRUE];
	}
	if ($done !== TRUE) {
		// every refusal this side makes is caught above, so what is left is the transport's (a timeout, a reset, a short body, a reply curl cannot frame)
		return ['status' => 0, 'code' => NULL, 'error' => "the body did not arrive whole: {$curlError}"];
	}
	if ($body($ch)) {
		return ['status' => 200, 'code' => NULL, 'error' => NULL];
	}
	rewind($file);
	$code = pfb_core_error_code(json_decode((string) stream_get_contents($file), TRUE));
	return ['status' => $status, 'code' => $code,
		'error' => "GetResourceBody answered HTTP {$status}" . ($code === NULL ? " with a malformed reply ({$type})" : " ({$code})")];
}

/**
 * Stream a Core method's text/plain body to the output (issue #4453: a Logs page download) or to the open file $to, without
 * holding it in memory. $start runs once, with Core's Content-Length, after Core's headers and before the first byte, so the caller sends
 * its own headers only when a body follows; any other answer reaches no output.
 *
 * @param array<string, mixed> $params
 * @param callable(?int): void $start
 * @param int $timeout seconds the reply may stall: a long body to a slow browser keeps going while it moves
 * @param ?resource $to
 * @return ?string NULL once the whole body was sent; otherwise the error envelope's code, 'unreachable' when no whole reply came, or that
 *                 $to's disk is full
 */
function pfb_core_send_body(string $method, array $params, callable $start, ?string $socket = NULL, int $timeout = 60, $to = NULL): ?string {
	// TEST SEAM: a unit test answers Core in its own process, as pfb_core_call()'s
	if (isset($GLOBALS['pfb_test_core_body'])) {
		return $GLOBALS['pfb_test_core_body']($method, $params, $start, $to);
	}
	$ch = pfb_core_request($method, $params, $socket, $timeout);
	if (is_string($ch)) {
		return 'unreachable';
	}
	$status = 0;
	$length = NULL;
	$text = FALSE;
	$started = FALSE;
	$error = '';
	$full = FALSE;
	curl_setopt_array($ch, [
		CURLOPT_TIMEOUT         => 0,
		CURLOPT_LOW_SPEED_LIMIT => 1,
		CURLOPT_LOW_SPEED_TIME  => $timeout,
		// the reply starts at the end of a 200 text/plain header block: each status line starts a block of its own
		CURLOPT_HEADERFUNCTION  => static function ($ch, string $header) use ($start, &$status, &$length, &$text, &$started): int {
			if (preg_match('/^HTTP\/\S+\s+(\d{3})/', $header, $m) === 1) {
				[$status, $length, $text] = [(int) $m[1], NULL, FALSE];
			} elseif (preg_match('/^Content-Length:\s*(\d+)\s*$/Di', $header, $m) === 1) {
				$length = (int) $m[1];
			} elseif (preg_match('/^Content-Type:\s*text\/plain\s*(;|$)/i', $header) === 1) {
				$text = TRUE;
			} elseif (trim($header) === '' && $status === 200 && $text) {
				$started = TRUE;
				$start($length);
			}
			return strlen($header);
		},
		CURLOPT_WRITEFUNCTION   => static function ($ch, string $data) use (&$started, &$error, &$full, $to): int {
			if ($started && $to !== NULL) {
				$full = @fwrite($to, $data) !== strlen($data);
				return $full ? 0 : strlen($data);	// 0 ends the transfer
			} elseif ($started) {
				echo $data;
			} elseif (strlen($error) + strlen($data) <= 65536) {
				$error .= $data;
			} else {
				return 0;
			}
			return strlen($data);
		},
	]);
	$done = curl_exec($ch) === TRUE;
	if ($started) {
		return $done ? NULL : ($full ? 'no space for a temporary copy' : 'unreachable');
	}
	return $done ? pfb_core_error_code(json_decode($error, TRUE)) ?? 'malformed' : 'unreachable';
}

/** The "Last-…" line of the MaxMind version file Core writes (issue #4453: read through Core), or '' when Core has none. */
function pfb_maxmind_version(): string {
	$reply = pfb_core_call('ReadLog', ['type' => 'corelogs', 'name' => 'maxmind_ver', 'tail' => 100], NULL, PFB_CORE_PAGE_TIMEOUT);
	$data = $reply['status'] === 200 ? base64_decode((string) ($reply['body']['data'] ?? ''), TRUE) : FALSE;
	return is_string($data) && preg_match_all('/Last-.*/', $data, $m) > 0 ? end($m[0]) : '';
}

/** The first ASN table lines holding $term, ignoring case (issue #4453: searched by Core), or none when Core does not answer. */
function pfb_asn_search(string $term): array {
	$reply = pfb_core_call('SearchASN', ['term' => $term], NULL, PFB_CORE_PAGE_TIMEOUT);
	$asns = $reply['status'] === 200 ? $reply['body']['asns'] ?? NULL : NULL;
	return is_array($asns) ? array_values(array_filter($asns, 'is_string')) : [];
}

/** The GeoIP country folder's ISO list (issue #4453: read through Core), or '' when Core has none or does not answer. */
function pfb_geoip_isos(): string {
	$reply = pfb_core_call('GetGeoISOs', [], NULL, PFB_CORE_PAGE_TIMEOUT);
	$isos = $reply['status'] === 200 ? $reply['body']['isos'] ?? NULL : NULL;
	return is_string($isos) ? $isos : '';
}

/** The code of a Core API error envelope when it has the protocol's shape (lower-case letters and underscores, at most 64 bytes). */
function pfb_core_error_code(mixed $reply): ?string {
	$code = is_array($reply) ? $reply['error']['code'] ?? NULL : NULL;
	return is_string($code) && preg_match('/^[a-z_]{1,64}$/D', $code) === 1 ? $code : NULL;
}

/** Order two valid generations by value without arithmetic: a generation can exceed what a PHP integer holds. */
function pfb_outpost_generation_cmp(string $a, string $b): int {
	$a = ltrim($a, '0');
	$b = ltrim($b, '0');
	return strlen($a) <=> strlen($b) ?: strcmp($a, $b) <=> 0;
}

function pfb_outpost_digest_valid(mixed $digest): bool {
	return is_string($digest) && strlen($digest) === 32 && strspn($digest, '0123456789abcdef') === 32;
}

/**
 * The longest member of a resource, its line feed excluded: 64 bytes in an IP set of $family (no address or prefix the member
 * rule admits is longer than 49), else Core's 1 MiB.
 */
function pfb_outpost_member_max(?string $family): int {
	return $family === NULL ? 1048576 : 64;
}

/**
 * Whether pf reads $member as one entry of an IP set of $family ('ipv4' or 'ipv6'): one address, or one address, '/' and a
 * prefix length. inet_pton() must parse the address as the family, so a range, a netmask, a host name, a zone or white space
 * is refused, and hexadecimal digits may be in either case; the prefix length is decimal digits without a sign or a leading
 * zero, at most the family's width. The spelling is not compared with inet_ntop(): one spelling per network is Core's to
 * publish (decision on issue #4037).
 */
function pfb_outpost_ip_member_valid(string $member, string $family): bool {
	// the characters first (hexadecimal digits, '.', ':' and '/'): no platform's inet_pton() is asked what it makes of anything else
	if ($member === '' || strspn($member, '0123456789abcdefABCDEF.:/') !== strlen($member)) {
		return FALSE;
	}
	[$address, $prefix] = explode('/', $member, 2) + [1 => NULL];
	$bits = $family === 'ipv4' ? 32 : 128;
	$packed = @inet_pton($address);
	if (!is_string($packed) || strlen($packed) * 8 !== $bits) {
		return FALSE;
	}
	return $prefix === NULL || (ctype_digit($prefix) && ($prefix === '0' || $prefix[0] !== '0') && (int) $prefix <= $bits);
}

/**
 * Whether $member is a member of a resource: of an IP set of $family, or with $family NULL by Core's rule (not empty, valid
 * UTF-8, no control character, no leading '#').
 */
function pfb_outpost_member_valid(string $member, ?string $family): bool {
	if ($family !== NULL) {
		return pfb_outpost_ip_member_valid($member, $family);
	}
	return $member !== '' && $member[0] !== '#' && preg_match('/^\P{Cc}+$/Du', $member) === 1;
}

/**
 * Check a fetched part line by line, a line at a time: every line ends in a newline, is a member of the resource
 * (pfb_outpost_member_valid()), and comes strictly after the one before it in byte order (sorted and unique). A line that is
 * not a member is reported over an ordering fault, wherever it sits: an ordering fault is remembered and the read goes on.
 *
 * @param ?string $family 'ipv4' or 'ipv6' for an IP set or aggregate, NULL for any other resource
 * @return array{entries: int, error: ?string, order?: true} the line count, or why the part is refused whole; order when
 *   every line is a member but one does not come after the line before it
 */
function pfb_outpost_part_check(string $path, ?string $family): array {
	$fh = @fopen($path, 'rb');
	if ($fh === FALSE) {
		return ['entries' => 0, 'error' => "{$path} cannot be read"];
	}
	$max = pfb_outpost_member_max($family);
	$entries = 0;
	$prev = NULL;
	$error = NULL;
	$order = NULL;
	while ($error === NULL && ($line = fgets($fh, $max + 2)) !== FALSE) {
		$entries++;
		$member = substr($line, 0, -1);
		if (!str_ends_with($line, "\n")) {
			$error = "line {$entries} is longer than a member or ends without a newline";
		} elseif (!pfb_outpost_member_valid($member, $family)) {
			$error = "line {$entries} is not a member";
		} elseif ($order === NULL && $prev !== NULL && strcmp($prev, $member) >= 0) {
			$order = "line {$entries} does not come after the line before it in byte order";
		}
		$prev = $member;
	}
	fclose($fh);
	if ($error === NULL && $order === NULL) {
		return ['entries' => $entries, 'error' => NULL];
	}
	return ['entries' => 0, 'error' => "{$path}: " . ($error ?? $order)] + ($error === NULL ? ['order' => TRUE] : []);
}

/**
 * Write to $out the mirror with the members of $remove taken out and those of $add put in, by one pass over the three sorted
 * files, a line at a time: no member list is held in memory. A remove line the mirror lacks, an add line it already holds,
 * a member named by both parts, or an input out of byte order stops the merge, and $out is removed.
 *
 * @return array{entries: int, error: ?string, local?: true} the members written, or why the merge stopped; local when this
 *   host could not open the add or remove part or create, write or close $out. A mirror it cannot open is not local: a full
 *   body would rebuild it.
 */
function pfb_outpost_mirror_merge(string $mirror, string $remove, string $add, string $out): array {
	$names = ['the mirror', 'the remove part', 'the add part'];
	$in = [@fopen($mirror, 'rb'), @fopen($remove, 'rb'), @fopen($add, 'rb')];
	@unlink($out);
	$w = in_array(FALSE, $in, TRUE) ? FALSE : @fopen($out, 'xb');
	$error = $w === FALSE ? 'an input cannot be read or the result cannot be created' : NULL;
	$local = $in[1] === FALSE || $in[2] === FALSE || ($w === FALSE && $in[0] !== FALSE);
	$prev = [NULL, NULL, NULL];
	$next = static function (int $i) use (&$in, &$prev, &$error, $names): ?string {
		$line = $error === NULL ? fgets($in[$i]) : FALSE;
		if ($line === FALSE) {
			return NULL;
		}
		$member = substr($line, 0, -1);
		if (!str_ends_with($line, "\n") || ($prev[$i] !== NULL && strcmp($prev[$i], $member) >= 0)) {
			$error = "{$names[$i]} is not in canonical form";
			return NULL;
		}
		return $prev[$i] = $member;
	};
	$entries = 0;
	[$m, $r, $a] = [$next(0), $next(1), $next(2)];
	while ($error === NULL) {
		// the lowest line of the three inputs, and which of them hold it
		$x = NULL;
		foreach ([$m, $r, $a] as $line) {
			if ($line !== NULL && ($x === NULL || strcmp($line, $x) < 0)) {
				$x = $line;
			}
		}
		if ($x === NULL) {
			break;
		}
		if ($r === $x && $a === $x) {
			$error = 'both the remove part and the add part name a member';
		} elseif ($r === $x) {
			if ($m !== $x) {
				$error = 'the remove part names a member the mirror does not hold';
			} else {
				[$m, $r] = [$next(0), $next(1)];
			}
		} elseif ($a === $x && $m === $x) {
			$error = 'the add part names a member the mirror already holds';
		} else {
			$line = "{$x}\n";
			if (fwrite($w, $line) !== strlen($line)) {
				$error = "{$out} cannot be written";
				$local = TRUE;
			}
			$entries++;
			if ($a === $x) {
				$a = $next(2);
			} else {
				$m = $next(0);
			}
		}
	}
	foreach ($in as $fh) {
		if ($fh !== FALSE) {
			fclose($fh);
		}
	}
	if ($w !== FALSE && !fclose($w) && $error === NULL) {
		$error = "{$out} cannot be written";
		$local = TRUE;
	}
	if ($error !== NULL) {
		@unlink($out);
		return ['entries' => 0, 'error' => $error] + ($local ? ['local' => TRUE] : []);
	}
	return ['entries' => $entries, 'error' => NULL];
}

/**
 * What a GetResources item answers to the cursor sent: 'unchanged' at the cursor's generation, a 'full' body, a 'delta' from
 * the cursor's generation to a later one, each with every key its kind needs; NULL for anything else. Generations are
 * compared by value: "007" is generation 7.
 *
 * @param array<mixed> $item
 * @param array{generation?: string, digest?: string} $sent the cursor sent, [] for none
 */
function pfb_outpost_reply_kind(array $item, array $sent): ?string {
	$kind = $item['kind'] ?? NULL;
	$generation = $item['generation'] ?? NULL;
	$from = $sent['generation'] ?? NULL;
	if (!pfb_core_generation($generation)) {
		return NULL;
	}
	if ($kind === 'unchanged') {
		return $from !== NULL && pfb_outpost_generation_cmp($generation, $from) === 0 ? 'unchanged' : NULL;
	}
	if (!pfb_outpost_digest_valid($item['digest'] ?? NULL) || !is_int($item['entries'] ?? NULL) || $item['entries'] < 0
		|| !is_array($item['metadata'] ?? NULL)) {
		return NULL;
	}
	if ($kind === 'full') {
		return 'full';
	}
	$counted = is_int($item['addEntries'] ?? NULL) && $item['addEntries'] >= 0 && is_int($item['removeEntries'] ?? NULL)
		&& $item['removeEntries'] >= 0;
	return $kind === 'delta' && $from !== NULL && $counted && pfb_core_generation($item['from'] ?? NULL)
		&& pfb_outpost_generation_cmp($item['from'], $from) === 0 && pfb_outpost_generation_cmp($generation, $from) > 0 ? 'delta' : NULL;
}

/**
 * Fetch the parts of an answer to their files, each bounded by its line count, then check each against the member rule, the
 * canonical order and that line count. Every part is fetched before any is checked: a part refused here is never asked for
 * again. A delta part out of order, or of another line count, is verify unless a part holds a line that is not a member.
 *
 * @param array<string, array{string, int}> $parts part name => [its file, the line count the reply named]
 * @param ?string $from the delta's from, NULL for a full body
 * @return ?array{string, string, ?string} NULL once every part is in its file and checked, else [failure, error, code]: a
 *   failure of pfb_outpost_fetch(), or pruned for a part the store no longer holds
 */
function pfb_outpost_parts_fetch(string $id, string $generation, array $parts, ?string $from, ?string $family, ?string $socket,
	int $timeout): ?array {
	foreach ($parts as $part => [$path, $lines]) {
		@unlink($path);
		$fh = @fopen($path, 'x+b');
		if ($fh === FALSE) {
			return ['mirror', "{$path} cannot be created", NULL];
		}
		$line = pfb_outpost_member_max($family) + 1;
		$bound = $lines > intdiv(PHP_INT_MAX, $line) ? PHP_INT_MAX : $lines * $line;
		$got = pfb_core_fetch_body(['id' => $id, 'generation' => $generation, 'part' => $part] + ($from === NULL ? [] : ['from' => $from]),
			$fh, $bound, $socket, $timeout);
		fclose($fh);
		if ($got['error'] !== NULL) {
			$failure = match (TRUE) {
				isset($got['local'])           => 'mirror',
				$got['code'] === 'not_found'   => 'pruned',
				$got['status'] === 0           => 'unreachable',
				$got['code'] === 'unavailable' => 'unavailable',
				default                        => 'body',
			};
			return [$failure, $got['error'], $got['code']];
		}
	}
	$mismatch = NULL;
	foreach ($parts as $part => [$path, $lines]) {
		$checked = pfb_outpost_part_check($path, $family);
		if ($checked['error'] !== NULL) {
			// a delta part of members out of order did not arrive as described; a line that is not a member is never retried
			if ($from === NULL || !isset($checked['order'])) {
				return ['members', $checked['error'], NULL];
			}
			$mismatch ??= ['verify', $checked['error'], NULL];
		} elseif ($checked['entries'] !== $lines) {
			$mismatch ??= ['verify', "the {$part} part holds {$checked['entries']} lines, not {$lines}", NULL];
		}
	}
	return $mismatch;
}

/**
 * Fetch one resource from the Core API for the Outpost apply (docs/misc/core-api-protocol.md "Resources", spec section 8.2)
 * and bring its mirror to the generation Core serves. The cursor sent is the stored one only while the mirror on disk is the
 * body it records (the same digest); an edited mirror, a missing one, or one that is not a regular file sends none, so Core
 * answers full. A delta's parts are fetched to $workdir/add and $workdir/remove and merged into the mirror. A delta whose part
 * does not arrive as the reply described it (too long, not plain text, another line count, out of byte order or a repeated
 * line), whose parts name one member in both, or whose merge is not the reply's digest and entries, or whose mirror this host
 * cannot open for the merge, is discarded and the full body fetched instead; a part with a line that is not a member (even
 * beside one out of order), or that the transport ends part way, or that this host cannot write, is not, nor is a new mirror
 * this host cannot stage. Every part is checked by pfb_outpost_part_check() and the new mirror verified and synced before it replaces the old one by
 * rename: any failure leaves the old mirror in place. With $stage the rename is the caller's: the new mirror is left synced
 * beside the old one, at `staged`, for the caller to check and then rename over the mirror, or remove.
 *
 * Any failure of the transfer itself, a reply curl cannot frame included, counts as unreachable and does not fall back.
 *
 * An empty IP set's mirror is its family's placeholder address (issue #4196). For an IP set, only a placeholder mirror is the
 * empty body a cursor of no entries records: the cursor is sent, and a delta from it merges into an empty base; an empty file
 * there sends none, so the full body brings the placeholder. An aggregate is never padded: its empty body is an empty file.
 *
 * failure, when ok is FALSE: unreachable (no whole HTTP reply), core_unavailable (the call answered unavailable), refused (any
 * other error answered to the call; code names it), unavailable (the resource or its body), reply (an answer of the wrong
 * shape, a generation going backwards in a delta included), body (a body longer than its bound, not plain text, refused by
 * an error envelope, or pruned twice), members (a line that is not a member, or a full body out of byte order or repeating
 * a line), verify (a body that is not the line
 * count or digest the reply named), mirror (a file beside the mirror, a part, the merged mirror, or the rename could not be
 * written, or the disk took fewer bytes of a part than it was given).
 *
 * @param ?array{generation: string, digest: string, entries: int} $cursor what the cursor file holds for $id, NULL for none
 * @param string $workdir a directory of this resource's own for the delta parts
 * @return array{ok: bool, kind: ?string, failure: ?string, code: ?string, error: ?string, fellBack: bool, generation: ?string,
 *   digest: ?string, entries: ?int, metadata: ?array<mixed>, addEntries: int, removeEntries: int, add: ?string, remove: ?string,
 *   mirror: string, staged: ?string} kind unchanged, delta, full, or not_found (the resource left the configuration); staged the
 *   new mirror a $stage fetch of a delta or a full body left beside the old one
 */
function pfb_outpost_fetch(string $id, ?array $cursor, string $mirror, string $workdir, ?string $socket = NULL, int $timeout = 30,
    bool $stage = FALSE): array {
	$empty = ['ok' => FALSE, 'kind' => NULL, 'failure' => NULL, 'code' => NULL, 'error' => NULL, 'fellBack' => FALSE,
		'generation' => NULL, 'digest' => NULL, 'entries' => NULL, 'metadata' => NULL, 'addEntries' => 0, 'removeEntries' => 0,
		'add' => NULL, 'remove' => NULL, 'mirror' => $mirror, 'staged' => NULL];
	$result = $empty;
	$fail = static function (string $failure, string $error, ?string $code = NULL) use (&$result, $mirror): array {
		return ['failure' => $failure, 'error' => "{$mirror}: {$error}", 'code' => $code] + $result;
	};
	[$resourceKind, $family] = preg_match('~^ip-(set|aggregate)/[^/]+/(ipv[46])$~D', $id, $m) === 1 ? [$m[1], $m[2]] : [NULL, NULL];
	$staged = "{$mirror}.new";
	[$add, $remove] = ["{$workdir}/add", "{$workdir}/remove"];
	$discard = static function () use ($staged, $add, $remove): void {
		foreach ([$staged, $add, $remove] as $path) {
			@unlink($path);
		}
	};
	$sent = [];
	// issue #4196: an empty IP set's mirror holds the placeholder address, as the update pass leaves an empty list, so that
	// pfSense's filter reload finds a table file it does not fetch again; it stands for Core's empty body. An aggregate is never
	// padded, as Core's union keeps the placeholder out of one (ipset.Union)
	$placeholder = $resourceKind !== 'set' ? NULL
		: pfb_placeholder_for_family(pfb_ip_placeholder(), $family === 'ipv6' ? 'v6' : 'v4') . "\n";
	clearstatcache(TRUE, $mirror);
	$base = $mirror;	// what a delta merges into: an empty base for a placeholder mirror
	// a mirror that is not the body the cursor records is not that generation's: send no cursor. The placeholder is compared on a
	// bounded read, not with pfb_member_file_is_placeholder_only(), which reads a mirror of any size whole
	if ($cursor !== NULL && !is_link($mirror) && is_file($mirror)) {
		// an empty IP set's mirror is its placeholder only: an empty file (an apply before the placeholder) is fetched again
		$emptySet = $placeholder !== NULL && $cursor['entries'] === 0;
		$padded = $emptySet && @file_get_contents($mirror, FALSE, NULL, 0, 64) === $placeholder;
		if ($padded || (!$emptySet && pfb_content_hash($mirror) === $cursor['digest'])) {
			$sent = ['generation' => (string) $cursor['generation'], 'digest' => $cursor['digest']];
			$base = $padded ? '/dev/null' : $mirror;
		}
	}
	// a body pruned by a publish that raced the read: ask again once (protocol "GetResourceBody")
	$raced = 0;
	while (TRUE) {
		// each pass describes only what its own answer said
		$result = ['fellBack' => $result['fellBack']] + $empty;
		$asked = pfb_core_call('GetResources', ['resources' => [$id => (object) $sent]], $socket, $timeout);
		if ($asked['status'] === 0) {
			return $fail('unreachable', (string) $asked['error']);
		}
		if ($asked['status'] !== 200) {
			$code = pfb_core_error_code($asked['body']);
			return $fail($code === 'unavailable' ? 'core_unavailable' : 'refused', "GetResources answered HTTP {$asked['status']}", $code);
		}
		$items = $asked['body']['resources'] ?? NULL;
		$item = is_array($items) && array_keys($items) === [$id] ? $items[$id] : NULL;
		if (!is_array($item)) {
			return $fail('reply', 'GetResources did not answer one item for the resource');
		}
		if (isset($item['error'])) {
			$code = $item['error']['code'] ?? NULL;
			if ($code === 'not_found') {
				return ['ok' => TRUE, 'kind' => 'not_found'] + $result;
			}
			return $code === 'unavailable' ? $fail('unavailable', 'the store cannot serve the resource', 'unavailable')
				: $fail('reply', 'the item holds an unknown error');
		}
		$kind = pfb_outpost_reply_kind($item, $sent);
		if ($kind === NULL) {
			return $fail('reply', 'the item is not an answer to the cursor sent');
		}
		if ($kind === 'unchanged') {
			return ['ok' => TRUE, 'kind' => 'unchanged', 'generation' => $item['generation']] + $result;
		}
		$result = ['generation' => $item['generation'], 'digest' => $item['digest'], 'entries' => $item['entries'],
			'metadata' => $item['metadata']] + $result;
		$failed = $kind === 'full'
			? pfb_outpost_parts_fetch($id, $item['generation'], ['members' => [$staged, $item['entries']]], NULL, $family, $socket, $timeout)
			: pfb_outpost_parts_fetch($id, $item['generation'], ['add' => [$add, $item['addEntries']], 'remove' => [$remove, $item['removeEntries']]],
				$item['from'], $family, $socket, $timeout);
		if ($failed === NULL) {
			// a full body's line count was checked with its part
			$merged = $kind === 'delta' ? pfb_outpost_mirror_merge($base, $remove, $add, $staged) : ['entries' => $item['entries'], 'error' => NULL];
			if (isset($merged['local'])) {
				$failed = ['mirror', (string) $merged['error'], NULL];
			} elseif ($merged['error'] !== NULL || $merged['entries'] !== $item['entries'] || pfb_content_hash($staged) !== $item['digest']) {
				$failed = ['verify', 'the new mirror is not the body the reply named', NULL];
			}
		}
		if ($failed !== NULL) {
			$discard();
			[$failure, $error, $code] = $failed;
			if ($failure === 'pruned' && $raced++ === 0) {
				continue;
			}
			// a delta that is not what the reply described is discarded and the full body applied (spec section 8.3)
			if ($kind === 'delta' && ($failure === 'verify' || ($failure === 'body' && $code === NULL))) {
				$result['fellBack'] = TRUE;
				$sent = [];
				continue;
			}
			return $fail($failure === 'pruned' ? 'body' : $failure, $error, $code);
		}
		$pad = $placeholder !== NULL && $item['entries'] === 0;	// verified as Core's empty body, an empty IP set's mirror is its placeholder
		$fh = @fopen($staged, $pad ? 'wb' : 'r+b');
		$synced = $fh !== FALSE && (!$pad || fwrite($fh, $placeholder) === strlen($placeholder)) && fsync($fh);
		if ($fh !== FALSE) {
			fclose($fh);
		}
		if (!$synced || (!$stage && !@rename($staged, $mirror))) {
			$discard();
			return $fail('mirror', 'the new mirror cannot replace the old one');
		}
		return ['ok' => TRUE, 'kind' => $kind, 'staged' => $stage ? $staged : NULL] + ($kind === 'full' ? [] : ['addEntries' => $item['addEntries'],
			'removeEntries' => $item['removeEntries'], 'add' => $add, 'remove' => $remove]) + $result;
	}
}

/** The cursor file: $path, or with NULL pfb_apply_cursors.json in the driver's folder. */
function pfb_outpost_cursor_path(?string $path): string {
	global $pfb;
	return $path ?? "{$pfb['outpostdir']}/" . PFB_OUTPOST_CURSOR_FILE;
}

/**
 * Read the Outpost's cursor file: per resource id, the generation, digest and entries it applied. A file that is missing,
 * not a regular file (a symbolic link is not followed), larger than PFB_OUTPOST_CURSOR_MAX, not JSON or not of schema 1, or
 * that holds one invalid entry, is "no cursors" and the error says why: every resource is then answered full.
 *
 * @param ?string $path NULL for {$pfb['outpostdir']}/pfb_apply_cursors.json
 * @return array{cursors: array<string, array{generation: string, digest: string, entries: int}>, error: ?string}
 */
function pfb_outpost_cursors_read(?string $path = NULL): array {
	$path = pfb_outpost_cursor_path($path);
	$none = static fn (string $why): array => ['cursors' => [], 'error' => "the cursor file {$path} {$why}: no cursor is trusted"];
	clearstatcache(TRUE, $path);
	$stat = @lstat($path);
	if ($stat === FALSE) {
		return $none('does not exist');
	}
	if (($stat['mode'] & 0170000) !== 0100000 || $stat['size'] > PFB_OUTPOST_CURSOR_MAX) {
		return $none('is not a regular file of at most ' . (PFB_OUTPOST_CURSOR_MAX >> 20) . ' MiB');
	}
	$doc = json_decode((string) @file_get_contents($path, FALSE, NULL, 0, PFB_OUTPOST_CURSOR_MAX), TRUE, 8);
	$entries = is_array($doc) && ($doc['schema'] ?? NULL) === 1 ? $doc['resources'] ?? NULL : NULL;
	if (!is_array($entries)) {
		return $none('is not of schema 1');
	}
	$cursors = [];
	foreach ($entries as $id => $c) {
		if (!is_array($c) || !pfb_outpost_cursor_valid((string) $id, $c['generation'] ?? NULL, $c['digest'] ?? NULL, $c['entries'] ?? NULL)) {
			return $none('holds an entry that is not a cursor');
		}
		$cursors[(string) $id] = ['generation' => $c['generation'], 'digest' => $c['digest'], 'entries' => $c['entries']];
	}
	return ['cursors' => $cursors, 'error' => NULL];
}

function pfb_outpost_cursor_valid(string $id, mixed $generation, mixed $digest, mixed $entries): bool {
	return pfb_core_resource_id($id) && pfb_core_generation($generation) && pfb_outpost_digest_valid($digest)
		&& is_int($entries) && $entries >= 0;
}

/**
 * Write the cursor file whole, mode 0600 from its creation: a new temporary file beside it, synced, then renamed over it (a
 * symbolic link there is replaced, never followed). Only while this process holds the apply lock (the feed-pass lock).
 *
 * @param array<string, array{generation: string, digest: string, entries: int}> $cursors
 * @return ?string NULL once written, else why not
 */
function pfb_outpost_cursors_write(array $cursors, string $path): ?string {
	if (!isset($GLOBALS['pfb_feed_pass_lock']) || !is_resource($GLOBALS['pfb_feed_pass_lock'])) {
		return "the cursor file {$path} is written only under the apply lock";
	}
	ksort($cursors, SORT_STRING);
	$json = json_encode(['schema' => 1, 'resources' => (object) $cursors], JSON_UNESCAPED_SLASHES);
	if ($json === FALSE || strlen($json) >= PFB_OUTPOST_CURSOR_MAX) {
		return "the cursor file {$path} is not written: its document cannot be encoded in " . (PFB_OUTPOST_CURSOR_MAX >> 20) . ' MiB';
	}
	$json .= "\n";
	$tmp = "{$path}.tmp";
	@unlink($tmp);
	$umask = umask(0077);
	$fh = @fopen($tmp, 'xb');
	umask($umask);
	$written = $fh !== FALSE && fwrite($fh, $json) === strlen($json) && fflush($fh) && fsync($fh);
	if ($fh !== FALSE) {
		fclose($fh);
	}
	if (!$written || !@rename($tmp, $path)) {
		@unlink($tmp);
		return "the cursor file {$path} cannot be written";
	}
	return NULL;
}

/**
 * Record that the Outpost applied $generation of resource $id, whose body has $digest and $entries members. An untrusted
 * cursor file is replaced whole: losing the other cursors is safe, their resources are answered full.
 *
 * @return ?string NULL once recorded, else why not
 */
function pfb_outpost_cursor_advance(string $id, string $generation, string $digest, int $entries, ?string $path = NULL): ?string {
	$path = pfb_outpost_cursor_path($path);
	if (!pfb_outpost_cursor_valid($id, $generation, $digest, $entries)) {
		return 'refusing to record a cursor that is not one';
	}
	$cursors = pfb_outpost_cursors_read($path)['cursors'];
	$cursors[$id] = ['generation' => $generation, 'digest' => $digest, 'entries' => $entries];
	return pfb_outpost_cursors_write($cursors, $path);
}

/**
 * Forget the cursor of resource $id, a resource that left the configuration.
 *
 * @return ?string NULL once written, else why not
 */
function pfb_outpost_cursor_drop(string $id, ?string $path = NULL): ?string {
	$path = pfb_outpost_cursor_path($path);
	$cursors = pfb_outpost_cursors_read($path)['cursors'];
	unset($cursors[$id]);
	return pfb_outpost_cursors_write($cursors, $path);
}

/**
 * Core's native `settings/dns` fields (docs/misc/core-api-protocol.md, issue #3913), from config.xml: each value is what
 * the retired PHP ini writer wrote for it (#3977), so the in-memory config of a page that has not saved yet answers too. The noAAAA and
 * Group Policy switches and lists (issue #4036) are those of pfB-DNS's noAAAA and Group Policy bypass tables:
 * pfb_core_dns_list_fields() describes them.
 *
 * The pfB-DNS switch (issue #4038) is today's reader as pfb_dnsbl_active() compares it; the adapter's write refuses a change to it.
 *
 * @return array<string, mixed> the 20 fields, in the protocol's order
 */
function pfb_core_dns_settings(): array {
	$lists = pfb_core_dns_list_fields();
	$on = static fn(string $key): bool => pfb_cfg_toggle_read(PfbConfig::read($key)) === PfbToggle::On;
	$cap = (string) PfbConfig::read('dnsbl/pfb_py_cache_max');
	$cap = pfb_decision_cache_max_in_range(['pfb_py_cache_max' => $cap]) ? (int) $cap : 10000;	// issue #4607: out of range is the default
	$control = $on('dnsbl/pfb_control');
	return [
		'replyLogging'          => $on('dnsbl/pfb_py_reply'),
		'tldWildcard'           => !empty(PfbConfig::read('dnsbl/tld_wildcard')),
		'pslIncludePrivate'     => $on('dnsbl/pfb_psl_include_private'),
		'pslAllowPrivate'       => $on('dnsbl/pfb_psl_allow_private'),
		'pslFeedPrivatePolicy'  => PfbConfig::read('dnsbl/pfb_psl_feed_private_policy')->value,
		'pslFeedIcannPolicy'    => PfbConfig::read('dnsbl/pfb_psl_feed_icann_policy')->value,
		'idnMode'               => PfbConfig::read('dnsbl/pfb_idn')->value,
		'idnBlockMalicious'     => $on('dnsbl/pfb_idn_block_malicious'),
		'idnEscalateSuspicious' => $on('dnsbl/pfb_idn_escalate_suspicious'),
		'decisionCacheMax'      => $cap,
		'cnameValidation'       => $on('dnsbl/pfb_cname'),
		'control'               => $control,
		'controlLegacy'         => $control && $on('dnsbl/pfb_control_legacy'),
		'regexCap'              => $on('dnsbl/pfb_regex_cap'),
		'metricsClientIp'       => $on('gen/pfb_metrics_client_ip'),
	] + array_replace($lists, pfb_core_table_read(array_diff_key($lists, ['noAaaaList' => TRUE])),
		['noAaaaList' => pfb_core_noaaaa_list(pfb_core_table_text($lists['noAaaaList'][0]))])
		+ ['pfbDnsEnabled' => PfbConfig::read('dns/pfb_dns') === PfbToggle::On];
}

/**
 * The `settings/dns` fields of the noAAAA and Group Policy settings (issue #4036), a table as pfb_core_policy_ip_fields() describes one.
 * A noAAAA entry is a domain as pfB-DNS keys its table, with a leading dot for the wildcard flag (pfb_core_noaaaa_entry()); a bypass
 * entry is an address or CIDR (pfb_core_gp_entry()). The noAAAA list holds one entry per domain (pfb_core_noaaaa_list()).
 *
 * @return array<string, array{0: string, 1: string, 2: mixed}>
 */
function pfb_core_dns_list_fields(): array {
	return [
		'noAaaa'                => ['dnsbl/pfb_noaaaa', 'toggle', NULL],
		'noAaaaList'            => ['dnsbl/pfb_noaaaa_list', 'text', ['domain', static fn(string $v): bool => pfb_core_noaaaa_entry($v) === $v, 'pfb_core_noaaaa_entry']],
		'groupPolicy'           => ['dnsbl/pfb_gp', 'toggle', NULL],
		'groupPolicyBypassList' => ['dnsbl/pfb_gp_bypass_list', 'text', ['cidr', 'pfb_core_gp_entry_valid', 'pfb_core_gp_entry']],
	];
}

/**
 * The noAAAA entry of one text area line as pfB-DNS takes it: the row the retired PHP ini writer wrote (lower-cased, comment
 * cut, IDN punycoded), its one leading dot kept as the wildcard flag. NULL for no entry, and for a row pfB-DNS skips or can never match:
 * a second leading dot (the writer skips it), a comma (the row splits in three), a `%`, white space.
 */
function pfb_core_noaaaa_entry(string $line): ?string {
	$row = (string) (pfb_text_area_decode(base64_encode($line), TRUE, TRUE, TRUE)[0][0] ?? '');
	$wildcard = str_starts_with($row, '.') ? '.' : '';
	$domain = substr($row, strlen($wildcard));
	return preg_match('/^[\x21\x22\x24\x26-\x2b\x2d\x2f-\x40\x5b-\x7e][\x21\x22\x24\x26-\x2b\x2d-\x40\x5b-\x7e]*$/D', $domain) === 1 ? $wildcard . $domain : NULL;
}

/**
 * The noAAAA list of the text area $stored64 (base64): one entry per domain, the form of its last line, as pfB-DNS keeps the last row's
 * flag; listed in the order of those last lines.
 *
 * @return list<array{domain: string}>
 */
function pfb_core_noaaaa_list(string $stored64): array {
	$entries = [];
	foreach (pfb_core_table_text_lines($stored64) as $line) {
		$entry = pfb_core_noaaaa_entry($line);
		if ($entry !== NULL) {
			$domain = ltrim($entry, '.');
			unset($entries[$domain]);
			$entries[$domain] = ['domain' => $entry];
		}
	}
	return array_values($entries);
}

/**
 * The Group Policy bypass entry of one text area line as pfB-DNS takes it: the row the retired PHP ini writer wrote, stripped,
 * when pfb_core_gp_entry_valid() holds it; NULL otherwise.
 */
function pfb_core_gp_entry(string $line): ?string {
	$entry = pfb_core_regex_entry((string) (pfb_text_area_decode(base64_encode($line), TRUE, TRUE, FALSE)[0][0] ?? ''));
	return $entry !== NULL && pfb_core_gp_entry_valid($entry) ? $entry : NULL;
}

/**
 * Whether $entry is a bypass entry Core holds: lower case, an IP address without a zone, or one with a prefix length of digits within
 * its family (leading zeros included, as pfB-DNS reads them). pfB-DNS also takes a netmask prefix and a zone, which the DNSBL page never saves.
 */
function pfb_core_gp_entry_valid(string $entry): bool {
	[$address, $bits] = [...explode('/', $entry, 2), NULL];
	$packed = filter_var($address, FILTER_VALIDATE_IP) === FALSE ? FALSE : inet_pton($address);
	return $packed !== FALSE && $entry === strtolower($entry) && ($bits === NULL || (ctype_digit($bits) && (int) $bits <= strlen($packed) * 8));
}

/**
 * The revision of Core's settings as config.xml projects them (issue #3924): 52 bits of the HMAC-SHA256 of their JSON, exact in PHP,
 * JSON and JS and never 0. Core and the Outpost compare it for equality only: equal settings, equal revision, on this box. Keyed
 * (issue #3937) because the settings hold feed credentials and Core shows the revision to its clients: without the key it confirms
 * no guess. Every caller passes all of the projections (pfb_core_settings()).
 *
 * @param array<string, array<string, mixed>> $settings
 */
function pfb_core_settings_revision(array $settings): int {
	return (int) hexdec(substr(hash_hmac('sha256', (string) json_encode($settings, JSON_INVALID_UTF8_SUBSTITUTE), pfb_core_revision_key()), 0, 13)) ?: 1;
}

/**
 * The revision key at $pfb['core_revision_key']: 32 random bytes, created 0600 when missing (issue #3937), or when shorter, which
 * only an interrupted create left (issue #4199). Throws when unusable.
 */
function pfb_core_revision_key(): string {
	global $pfb;
	$path = $pfb['core_revision_key'];
	if (!file_exists($path) && !is_dir(dirname($path))) {
		@mkdir(dirname($path), 0755, TRUE);
	}
	$key = @file_get_contents($path);
	if (!is_string($key) || strlen($key) < 32) {
		// issue #4199: creates run one at a time under the lock, and each writes the key whole under a staged name before it is
		// linked into place, so a create that is killed leaves no short key, only a staged one the next create removes. A key
		// an older create left short was never published whole: it goes. The second of two first callers reads the first's key.
		$lock = @fopen("{$path}.lock", 'c');
		$written = TRUE;
		if ($lock !== FALSE && pfb_flock_bounded($lock, LOCK_EX, 10.0)) {
			$key = @file_get_contents($path);
			if (!is_string($key) || strlen($key) < 32) {
				if (is_string($key)) {
					@unlink($path);
				}
				$staged = "{$path}.new";
				@unlink($staged);
				$fh = @fopen($staged, 'x');
				$written = $fh !== FALSE && chmod($staged, 0600) && fwrite($fh, random_bytes(32)) === 32 && fsync($fh);
				if ($fh !== FALSE) {
					fclose($fh);
				}
				$written = $written && @link($staged, $path);
				@unlink($staged);
				$key = @file_get_contents($path);
			}
		}
		if ($lock !== FALSE) {
			fclose($lock);
		}
		if (!$written) {
			throw new RuntimeException("cannot write the settings revision key {$path}");
		}
	}
	if (!is_string($key) || strlen($key) !== 32) {
		throw new RuntimeException("cannot read the settings revision key {$path}");
	}
	return $key;
}

/**
 * The system proxy as Core's fields: values cURL uses are represented in Go or explicitly marked unusable.
 *
 * @return array{proxyUrl: string, proxyUser: string, proxyPassword: string, proxyUnusable: bool}
 */
function pfb_core_proxy_settings(): array {
	$empty = static fn(bool $unusable = FALSE): array => [
		'proxyUrl'      => '',
		'proxyUser'     => '',
		'proxyPassword' => '',
		'proxyUnusable' => $unusable,
	];
	$rawProxy = config_get_path('system/proxyurl');
	if (empty($rawProxy)) {
		return $empty();
	}
	if (!is_scalar($rawProxy)) {
		return $empty(TRUE);
	}
	$proxy = (string) $rawProxy;
	if (preg_match('/[\x00-\x20\x7F]/', $proxy) === 1) {
		return $empty(TRUE);
	}

	$scheme = 'http';
	if (preg_match('/^([A-Za-z][A-Za-z0-9+.-]*):\/\//', $proxy, $match) === 1) {
		$scheme = strtolower($match[1]);
		$url = $proxy;
	} elseif (filter_var($proxy, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== FALSE) {
		$url = "http://[{$proxy}]";
	} else {
		$url = "http://{$proxy}";
	}
	$parts = parse_url($url);
	if ($parts === FALSE) {
		return $empty(TRUE);
	}
	$rawHost = $parts['host'] ?? '';
	if (str_starts_with($rawHost, '[') && str_ends_with($rawHost, ']')) {
		$rawHost = substr($rawHost, 1, -1);
	}
	if (!in_array($scheme, ['http', 'https', 'socks5', 'socks5h'], TRUE)
		|| (filter_var($rawHost, FILTER_VALIDATE_IP) === FALSE
			&& preg_match('/^(?:[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,251}[A-Za-z0-9_])?\.?)$/D', $rawHost) !== 1)) {
		return $empty(TRUE);
	}

	$host = str_contains($rawHost, ':') ? "[{$rawHost}]" : $rawHost;
	$urlPort = $parts['port'] ?? NULL;
	if ($urlPort !== NULL) {
		$port = $urlPort;
	} else {
		$storedPort = is_scalar($value = config_get_path('system/proxyport')) ? (string) $value : '';
		$defaultPort = $scheme === 'https' ? 443 : 1080;
		$port = $storedPort === '' || $storedPort === '0' ? $defaultPort : ((int) $storedPort ?: $defaultPort);
	}
	if (!is_int($port) || $port < 1 || $port > 65535) {
		return $empty(TRUE);
	}

	$user = rawurldecode($parts['user'] ?? '');
	$password = rawurldecode($parts['pass'] ?? '');
	$configuredUser = is_scalar($value = config_get_path('system/proxyuser')) ? (string) $value : '';
	$configuredPassword = is_scalar($value = config_get_path('system/proxypass')) ? (string) $value : '';
	if ($configuredUser !== '' && $configuredUser !== '0' && $configuredPassword !== '' && $configuredPassword !== '0') {
		$user = $configuredUser;
		$password = $configuredPassword;
	}
	return [
		'proxyUrl'      => "{$scheme}://{$host}:{$port}",
		'proxyUser'     => $user,
		'proxyPassword' => $password,
		'proxyUnusable' => FALSE,
	];
}

/** Whether $address is one Core may list as the box's own: an IP address, not unspecified, link-local or an IPv4-mapped IPv6 one. */
function pfb_core_ingest_self_valid(string $address): bool {
	$packed = filter_var($address, FILTER_VALIDATE_IP) === FALSE ? FALSE : inet_pton($address);
	if ($packed === FALSE || trim($packed, "\0") === '') {
		return FALSE;
	}
	return strlen($packed) === 4
		? !str_starts_with($packed, "\xa9\xfe")
		: !str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff") && !(ord($packed[0]) === 0xfe && (ord($packed[1]) & 0xc0) === 0x80);
}

/** Whether $entry is an allowlist entry Core's list can hold: an IP address, or one with a prefix length of plain digits within its family, no zone. */
function pfb_core_ingest_entry_valid(string $entry): bool {
	[$address, $bits] = [...explode('/', $entry, 2), NULL];
	$packed = filter_var($address, FILTER_VALIDATE_IP) === FALSE ? FALSE : inet_pton($address);
	return $packed !== FALSE && ($bits === NULL || (preg_match('/^(?:0|[1-9][0-9]*)$/D', $bits) === 1 && (int) $bits <= strlen($packed) * 8));
}

/**
 * Core's read-only `ingest` (issue #3975, docs/misc/core-api-protocol.md): the package settings and the platform facts its feed phase reads,
 * as today's PHP reads them (tests/core/fixtures/settings_ingest_parity.json). `suppressionCidrV4` and `V6` are the IP page's global limits
 * (0: Disabled), a value the page never offers reading as 0 as a group's own `suppressionCidr` does. The allowlist is what
 * pfb_feed_internal_allowlist() returns less what Core's list cannot hold (a zone, a prefix length with a leading zero), each once. `selfAddresses`
 * are the box's own addresses pfSense lists (get_configured_ip_addresses(), get_configured_ipv6_addresses()) beyond the loopbacks, each once and without the ones Core refuses to list (unspecified,
 * link-local, IPv4-mapped): the interfaces' addresses, the virtual IPs and the PPPoE server's, IPv4 then IPv6, as pfSense lists them.
 *
 * `scheduledWorkDisabled` is pfb_cron_disabled(), `packageDisabled` the master switch General `enable_cb` off (issue #4563).
 * `applyWindow` is the apply window `gen/pfb_quiet_hours` as pfb_quiet_hours_bounds() reads it, zero-padded, or '' for every value
 * today's reader takes as no window (tests/core/fixtures/settings_apply_window_parity.json). `skipFeedLimit` is the retry cap
 * `gen/skipfeed` (0: none) when it is one the General page offers, else 0. `feedSanity` is the ADR-49 switch
 * `gen/pfb_feed_sanity`, `requireConverterScripts` the General page's `gen/pfb_require_converter_scripts`.
 *
 * @return array<string, mixed> the 18 fields, in the protocol's order
 */
function pfb_core_ingest_settings(): array {
	$on = static fn(string $key): bool => PfbConfig::read($key) === PfbToggle::On;
	$limit = static function (string $key, int $max): int {
		$stored = (string) PfbConfig::read($key);
		return ctype_digit($stored) && (int) $stored >= 1 && (int) $stored <= $max ? (int) $stored : 0;
	};
	$listed = static fn(array $values, callable $valid): array => array_values(array_unique(array_filter(array_map('strval', $values), $valid)));
	$self = $listed(array_merge(array_values(get_configured_ip_addresses()), array_values(get_configured_ipv6_addresses())), 'pfb_core_ingest_self_valid');
	$window = pfb_quiet_hours_bounds(pfb_core_table_text('gen/pfb_quiet_hours'));	// an array stored there is no window, and no warning
	return [
		'suppression'       => $on('ip/suppression'),
		'suppressionCidrV4' => $limit('ip/suppression_cidr', 17),
		'suppressionCidrV6' => $limit('ip/suppression_cidr_v6', 64),
		'dnsblIp'           => pfb_dnsblip_action_value(pfb_core_table_text('dnsbl/action')) !== 'Disabled',	// an array stored there is no action, and no warning
		'dnsblParseMode'    => PfbConfig::read('dnsbl/pfb_dnsbl_parse_mode')->value,
		'feedHostFilter'    => pfb_feed_filter_enabled(),
		'feedHostAllowlist' => array_map(static fn(string $entry): array => ['cidr' => $entry], $listed(pfb_feed_internal_allowlist(), 'pfb_core_ingest_entry_valid')),
		'selfAddresses'     => array_map(static fn(string $address): array => ['address' => $address], $self),
	] + pfb_core_proxy_settings() + [
		'scheduledWorkDisabled' => pfb_cron_disabled(),
		'packageDisabled'       => !$on('gen/enable_cb'),
		'applyWindow'           => $window === NULL ? '' : sprintf('%02d:%02d-%02d:%02d', intdiv($window[0], 60), $window[0] % 60, intdiv($window[1], 60), $window[1] % 60),
		'skipFeedLimit'         => (int) (pfb_schedule_numeric_token(pfb_core_table_text('gen/skipfeed'), 0, 6) ?? 0),
		'feedSanity'            => $on('gen/pfb_feed_sanity'),
		'requireConverterScripts' => $on('gen/pfb_require_converter_scripts'),
	];
}

/**
 * The faults of Core's value for a read-only projection (`ingest`, `maintenance`) against $current (what config.xml and the platform project
 * now): every field must be what it is, no more and no fewer. Core never changes it and refuses a change before it asks, so a fault is a
 * client that bypassed Core.
 *
 * @param array<mixed> $wanted
 * @param array<string, mixed> $current
 * @return list<array{field: string, message: string}>
 */
function pfb_core_ingest_faults(array $wanted, array $current, string $id = 'ingest'): array {
	// Core's JSON lists an object's members in its own order: a list keeps its order, an object is compared by member
	$sorted = static function (mixed $value) use (&$sorted): mixed {
		if (is_array($value)) {
			$value = array_map($sorted, $value);
			array_is_list($value) || ksort($value);
		}
		return $value;
	};
	$faults = [];
	foreach (array_unique(array_merge(array_keys($current), array_keys($wanted))) as $name) {
		if (!array_key_exists($name, $current)) {
			$faults[] = ['field' => "{$id}.{$name}", 'message' => 'no such field'];
		} elseif (!array_key_exists($name, $wanted) || $sorted($wanted[$name]) !== $sorted($current[$name])) {
			$faults[] = ['field' => "{$id}.{$name}", 'message' => 'read-only: config.xml and the platform own it'];
		}
	}
	return $faults;
}

/**
 * Core's read-only `hooks` (issue #4031, docs/misc/core-api-protocol.md): the stored Update hook rows in list order, `id` a row's index
 * in that list. A row is listed when today's runner could run it: `when` is `pre` or `post` and `script` a bare file name
 * hook_<when>_*.sh, .py or .star (pfb_hook_script_valid(); whether the file exists is for whoever runs it) without a control character.
 * `enabled` is the runner's exact `on`, `timeout` pfb_hook_timeout() (the default for a non-scalar), `description` the sanitized text.
 * `credentialSets` are a Starlark hook's sets (issue #5490, pfb_hook_credential_sets()); another hook has none.
 *
 * @return array{rows: list<array{id: string, when: string, script: string, description: string, timeout: int, enabled: bool,
 *   credentialSets: list<array{id: string}>}>}
 */
function pfb_core_hooks_settings(): array {
	$rows = [];
	foreach (array_values(pfb_hook_rows(config_get_path('installedpackages/pfblockerng/config/0', []))) as $n => $hook) {
		$when = is_array($hook) ? ($hook['when'] ?? NULL) : NULL;
		$script = is_array($hook) ? ($hook['script'] ?? NULL) : NULL;
		if (!in_array($when, ['pre', 'post'], TRUE) || !is_string($script) || preg_match("/^hook_{$when}_[^\\/\\p{C}]*\\.(?:sh|py|star)\$/Du", $script) !== 1) {
			continue;
		}
		$rows[] = [
			'id'          => (string) $n,
			'when'        => $when,
			'script'      => $script,
			'description' => is_scalar($hook['description'] ?? NULL) ? pfb_sanitize_text((string) $hook['description']) : '',
			'timeout'     => is_scalar($hook['timeout'] ?? '') ? pfb_hook_timeout($hook) : PFB_HOOK_TIMEOUT_DEFAULT,
			'enabled'     => ($hook['enabled'] ?? '') === 'on',
			'credentialSets' => str_ends_with($script, '.star')
				? array_map(static fn(string $id): array => ['id' => $id], pfb_hook_credential_sets($hook['credential_sets'] ?? NULL)) : [],
		];
	}
	return ['rows' => $rows];
}

/**
 * The table-driven projections (issue #4031, docs/misc/core-api-protocol.md), in the protocol's order after `ingest` (`feeds/geoip` sits
 * between the two, pfb_core_settings()): projection id => its fields (pfb_core_table_read(), _faults() and _merge() take the table of one).
 *
 * @return array<string, array<string, array{0: string, 1: string, 2: mixed}>>
 */
function pfb_core_table_projections(): array {
	return ['policy/ip' => pfb_core_policy_ip_fields(), 'policy/dnsbl' => pfb_core_policy_dnsbl_fields(), 'extras' => pfb_core_extras_fields()];
}

/**
 * Core's `extras` fields (issue #4031), a table as pfb_core_policy_ip_fields() describes one: the MaxMind account and key as pfb_global()
 * filters them (a word, not `0`), the locale the IP page offers (`en` for any other), the IPinfo and TOP1M tokens when they hold no control
 * character, the TOP1M source as its gateway adapter reads it. The key and the two tokens are secrets: Core's API hides them, not this read.
 *
 * @return array<string, array{0: string, 1: string, 2: mixed}>
 */
function pfb_core_extras_fields(): array {
	$word = static fn(string $v): bool => $v !== '0' && preg_match('/^[A-Za-z0-9_]+$/D', $v) === 1;
	$token = static fn(string $v): bool => preg_match('/^[^\p{C}]+$/Du', $v) === 1;
	$same = static fn(array $tokens): array => array_combine($tokens, $tokens);
	return [
		'maxmindAccount'     => ['ip/maxmind_account', 'value', $word],
		'maxmindKey'         => ['ip/maxmind_key', 'value', $word],
		'maxmindLocale'      => ['ip/maxmind_locale', 'enum', $same(['en', 'fr', 'pt-BR', 'de', 'ja', 'zh-CN', 'es'])],
		'maxmindCsvDisabled' => ['ip/database_cc', 'toggle', NULL],
		'ipinfoToken'        => ['ip/asn_token', 'value', static fn(string $v): bool => $v !== '0' && $token($v)],	// the registry reads a stored 0 as none
		'top1mProvider'      => ['dnsbl/top1m_source', 'adapted', $same(array_column(PfbTop1mSource::cases(), 'value'))],
		'top1mToken'         => ['dnsbl/top1m_token', 'value', $token],
	];
}

/**
 * Core's `policy/ip` fields in the protocol's order, each as [config key, kind, argument]. The key is path-form `<PFB_SECTIONS alias>/<key>`,
 * registered (read and written through PfbConfig) or not (config_set_path). Kinds: 'toggle'; 'enable' (a bool stored as Enable or Disable);
 * 'int' (0: not set, stored as ''; else 1 to the argument, stored as decimal text); 'range' (the argument [lowest, highest, default], plain digits as text);
 * 'enum' (the argument maps each token to its stored text, the first token being the default); 'adapted' (an enum read through its gateway
 * adapter); 'value' (a string the argument accepts, else ''); 'csv', 'list' and 'text' (a list of objects
 * holding one string, the argument [that field, its validity test, ...]: the CSV passing PFB_FILTER_CSV as a whole, a CSV taken as it
 * is (the third element says whether each token is trimmed), the lines of a base64 text area (the third and fourth elements, when given,
 * are the line's entry and a text's lines, as pfb_core_table_line_entry() and pfb_core_table_text_lines())); 'derived' (the Outpost's
 * own answer, never stored: [the kind and argument its value is checked with, what reads it given the interface lookup]); 'string' and
 * 'objects' (the argument [key field, the table of an item]) only inside a derived value.
 *
 * @return array<string, array{0: string, 1: string, 2: mixed}>
 */
function pfb_core_policy_ip_fields(): array {
	$token = static fn(string $field, string $pattern): array => [$field, static fn(string $entry): bool => preg_match($pattern, $entry) === 1];
	return [
		'dedup'                  => ['ip/enable_dup', 'toggle', NULL],
		'aggregate'              => ['ip/enable_agg', 'toggle', NULL],
		'max'                    => ['rep/enable_rep', 'toggle', NULL],
		'maxLimit'               => ['rep/p24_max_var', 'int', 50],
		'pMax'                   => ['rep/enable_pdup', 'toggle', NULL],
		'pMaxLimit'              => ['rep/p24_pmax_var', 'int', 50],
		'dMax'                   => ['rep/enable_dedup', 'toggle', NULL],
		'dMaxLimit'              => ['rep/p24_dmax_var', 'int', 50],
		'countryWhitelistAction' => ['rep/ccwhite', 'enum', ['ignore' => 'ignore', 'match' => 'match']],
		'countryBlacklistAction' => ['rep/ccblack', 'enum', ['none' => '', 'block' => 'block', 'match' => 'match']],
		'countryWhitelist'       => ['rep/ccexclude', 'csv', $token('code', '/^[A-Z][A-Z0-9]$/D')],
		'etBlock'                => ['rep/etblock', 'csv', $token('category', '/^ET_[A-Za-z0-9_]+$/D')],
		'etMatch'                => ['rep/etmatch', 'csv', $token('category', '/^ET_[A-Za-z0-9_]+$/D')],
		'suppressionV4'          => ['ip/v4suppression', 'text', ['cidr', static fn(string $entry): bool => pfb_core_policy_cidr_valid($entry, 'ipv4')]],
		'suppressionV6'          => ['ip/v6suppression', 'text', ['cidr', static fn(string $entry): bool => pfb_core_policy_cidr_valid($entry, 'ipv6')]],
		// the Uber aggregate selection, read as pfb_global() reads it; an array stored there selects nothing, without a warning
		'aggregates'             => ['', 'derived', ['list', ['class', static fn(string $v): bool => in_array($v, ['deny', 'permit', 'match', 'native'], TRUE)],
			static fn(callable $interfaces): array => array_map(static fn(string $type): array => ['class' => strtolower($type)],
				pfb_agg_types(pfb_core_table_text('gen/pfb_agg_types')))]],
	];
}

/**
 * Whether $entry is a suppression entry Core's list can hold: one the IP page accepts (pfb_validate_suppression_line()) that is also a
 * CIDR of its family as netip.ParsePrefix reads it (an address, then / and a prefix length of plain digits within the page's range), lower-case, no zone.
 */
function pfb_core_policy_cidr_valid(string $entry, string $family): bool {
	$v6 = $family === 'ipv6';
	[$min, $max] = $v6 ? [32, 128] : [8, 32];
	return preg_match('/^([^\/%]+)\/(0|[1-9][0-9]{0,2})$/D', $entry, $parts) === 1 && $entry === strtolower($entry)
		&& (int) $parts[2] >= $min && (int) $parts[2] <= $max
		&& filter_var($parts[1], FILTER_VALIDATE_IP, $v6 ? FILTER_FLAG_IPV6 : FILTER_FLAG_IPV4) !== FALSE
		&& pfb_validate_suppression_line($entry, $family) === NULL;
}

/**
 * Core's `policy/dnsbl` fields in the protocol's order (pfb_core_policy_ip_fields() describes the table): the DNSBL settings page, its
 * SafeSearch and Regex lists, and the logging policy the Outpost derives from them and from the groups. A text area is read as its
 * consumer read it: the whitelist lower-cased, IDN punycoded, a domain the filter accepts, the TLD lists as
 * pfb_text_area_decode(TRUE, FALSE, TRUE) gives them, the Regex list as pfB-DNS does (pfb_core_regex_lines()).
 *
 * @return array<string, array{0: string, 1: string, 2: mixed}>
 */
function pfb_core_policy_dnsbl_fields(): array {
	$entry = static function (string $line): ?string {
		$read = trim(pfb_text_area_decode(base64_encode($line), TRUE, FALSE, TRUE)[0] ?? '');
		return $read === '' ? NULL : $read;
	};
	$lower = static fn(string $field, callable $also): array => [$field, static fn(string $v): bool => preg_match('/^[^\p{C}\p{Z}A-Z]+$/Du', $v) === 1 && $also($v), $entry];
	$word = static fn(string $v): bool => preg_match('/^[A-Za-z0-9_]+$/D', $v) === 1;
	$tld = static fn(bool $trim): array => ['tld', static fn(string $v): bool => preg_match('/^[^\p{C}\p{Z},]+$/Du', $v) === 1, $trim];
	$mechanisms = array_fill_keys(PFB_DNSBL_CONCRETE_MECHANISMS, '');
	$group = ['name' => ['', 'string', $word], 'logging' => ['', 'enum', $mechanisms], 'primary' => ['', 'toggle', NULL], 'top1mFilter' => ['', 'toggle', NULL]];
	return [
		'enabled'           => ['dnsbl/pfb_dnsbl', 'toggle', NULL],
		'whitelist'         => ['dnsbl/whitelist', 'text', $lower('domain', static fn(string $v): bool => !empty(pfb_filter($v, PFB_FILTER_DOMAIN, 'pfb_core_settings')))],
		'top1m'             => ['dnsbl/top1m_enable', 'toggle', NULL],
		'top1mCount'        => ['dnsbl/top1m_count', 'range', [1, 1000000, 1000]],
		'top1mInclusions'   => ['dnsbl/top1m_inclusion', 'csv', ['tld', static fn(string $v): bool => preg_match('/^[A-Za-z0-9_-]+$/D', $v) === 1]],
		'tldBlacklist'      => ['dnsbl/tld_wildcard_blacklist', 'text', $lower('tld', static fn(string $v): bool => TRUE)],
		'tldExclusions'     => ['dnsbl/tld_wildcard_exclusion', 'text', $lower('domain', static fn(string $v): bool => TRUE)],
		'tldAllow'          => ['dnsbl/tld_allow', 'toggle', NULL],
		'tldAllowGtld'      => ['dnsbl/tld_allow_gtld', 'list', $tld(FALSE)],
		'tldAllowCctld'     => ['dnsbl/tld_allow_cctld', 'list', $tld(FALSE)],
		'tldAllowItld'      => ['dnsbl/tld_allow_itld', 'list', $tld(FALSE)],
		'tldAllowBgtld'     => ['dnsbl/tld_allow_bgtld', 'list', $tld(FALSE)],
		'regex'             => ['dnsbl/pfb_regex', 'toggle', NULL],
		'regexList'         => ['dnsbl/pfb_regex_list', 'text', ['pattern', static fn(string $v): bool => preg_match('/\p{C}/u', $v) === 0 && pfb_core_regex_entry($v) === $v,
			'pfb_core_regex_entry', 'pfb_core_regex_lines']],
		'safeSearch'        => ['ss/safesearch_enable', 'enable', NULL],
		'safeSearchYoutube' => ['ss/safesearch_youtube', 'enum', ['Disable' => 'Disable', 'Moderate' => 'Moderate', 'Strict' => 'Strict']],
		'safeSearchDoh'     => ['ss/safesearch_doh', 'enable', NULL],
		'safeSearchDohList' => ['ss/safesearch_doh_list', 'list', ['host', $tld(FALSE)[1], TRUE]],
		'dnsblIpAction'     => ['dnsbl/action', 'enum', pfb_core_geoip_fields()['action'][2]],
		'logging'           => ['', 'derived', ['enum', $mechanisms, static fn(callable $interfaces): string => pfb_core_dnsbl_policy()[0]['mechanism']]],
		'blacklistLogging'  => ['', 'derived', ['enum', $mechanisms, static fn(callable $interfaces): string => pfb_core_dnsbl_blacklist_logging()]],
		'groups'            => ['', 'derived', ['objects', ['name', $group], 'pfb_core_dnsbl_groups']],
	];
}

/**
 * The DNSBL logging policy and the stored DNSBL groups, as pfb_global() reads them (pfb_dnsbl_policy_config()).
 *
 * @return array{0: array{mode: PfbDnsblGlobalMode, mechanism: string, legacy: bool}, 1: array<mixed>}
 */
function pfb_core_dnsbl_policy(): array {
	$groups = config_get_path('installedpackages/pfblockerngdnsbl/config', []);
	$groups = is_array($groups) ? $groups : [];
	return [pfb_dnsbl_policy_config(PfbConfig::readSection(PFB_SECTIONS['dnsbl']), $groups), $groups];
}

/** The mechanism the Blacklist categories log with (pfb_dnsbl_effective_logging() over their stored blacklist_logging, as the apply pass reads it). */
function pfb_core_dnsbl_blacklist_logging(): string {
	$policy = pfb_core_dnsbl_policy()[0];
	$stored = config_get_path('installedpackages/pfblockerngblacklist', []);
	return pfb_dnsbl_effective_logging(pfb_dnsbl_blacklist_logging(is_array($stored) ? $stored : []), $policy['mechanism'], $policy['mode'], $policy['legacy']);
}

/**
 * The groups `feeds/dnsbl` projects, in its order, each with what the apply pass makes of its stored logging, order and TOP1M filter:
 * the mechanism it logs with, whether it goes first (stored order primary) and whether it filters TOP1M.
 *
 * @param callable(): array<string, string> $interfaces
 * @return list<array{name: string, logging: string, primary: bool, top1mFilter: bool}>
 */
function pfb_core_dnsbl_groups(callable $interfaces): array {
	[$policy, $stored] = pfb_core_dnsbl_policy();
	$groups = [];
	foreach (pfb_core_feed_groups('feeds/dnsbl', $interfaces) as $n => $group) {
		if (!pfb_core_feed_name_valid($group['name'], 'dnsbl')) {
			continue;	// a stored name Core has not written back clean yet (issue #3977)
		}
		$groups[] = [
			'name'        => $group['name'],
			'logging'     => pfb_dnsbl_effective_logging($stored[$n]['logging'] ?? NULL, $policy['mechanism'], $policy['mode'], $policy['legacy']),
			'primary'     => ($stored[$n]['order'] ?? NULL) === 'primary',
			'top1mFilter' => pfb_cfg_toggle_read($stored[$n]['filter_top1m'] ?? NULL) === PfbToggle::On,
		];
	}
	return $groups;
}

/**
 * The lines of a Regex list as pfB-DNS reads them (loadUserRegexEntries in the decider's pfb_unbound_build.go): the stored
 * text is strictly valid base64 (pfb_core_strict_base64()) of valid UTF-8, else the list has no line; lines end at a CR or an LF.
 *
 * @return list<string>
 */
function pfb_core_regex_lines(string $stored64): array {
	$text = pfb_core_strict_base64(trim($stored64));
	if ($text === NULL || $text === '' || !mb_check_encoding($text, 'UTF-8')) {
		return [];
	}
	return preg_split('/\r\n?|\n/', rtrim($text, "\r\n"));
}

/** The entry of a Regex list line as pfB-DNS takes it: the line trimmed of Python's white space, NULL when that is empty or starts a comment. */
function pfb_core_regex_entry(string $line): ?string {
	$space = '[\t-\r \x1c-\x1f\x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}]+';	// Python's str.strip() set: PCRE's \s also takes U+180E
	$entry = (string) preg_replace("/^{$space}|{$space}\$/Du", '', $line);
	return $entry === '' || $entry[0] === '#' ? NULL : $entry;
}

/**
 * base64.b64decode(validate=True) as Python 3.11 runs it (binascii.a2b_base64, strict mode), which pfB-DNS mirrors: only the base64
 * alphabet, padding only after a quad's second character and never followed by data, a missing padding is an error. NULL when it fails.
 */
function pfb_core_strict_base64(string $text): ?string {
	if (str_starts_with($text, '=')) {
		return NULL;
	}
	$data = '';
	$quad = $pads = 0;
	$padding = FALSE;
	for ($i = 0, $n = strlen($text); $i < $n; $i++) {
		if ($text[$i] === '=') {
			$padding = TRUE;
			if ($quad >= 2 && $quad + ++$pads >= 4) {
				return $i + 1 < $n ? NULL : (string) base64_decode($data);
			}
		} elseif ($padding || !preg_match('/^[A-Za-z0-9+\/]$/D', $text[$i])) {
			return NULL;
		} else {
			$data .= $text[$i];
			$quad = ($quad + 1) % 4;
		}
	}
	return $quad === 0 ? (string) base64_decode($data) : NULL;
}

/** The text stored at the path-form $key: '' for an absent or non-scalar value (an array where a scalar belongs). */
function pfb_core_table_text(string $key): string {
	[$alias, $bare] = explode('/', $key, 2);
	$stored = PfbConfig::readSection(PFB_SECTIONS[$alias])[$bare] ?? NULL;
	return is_scalar($stored) ? (string) $stored : '';
}

/** The entry of one line of a text area, as pfb_text_area_decode() reads it (comment cut, lower-cased, trimmed), NULL for a blank or comment line. */
function pfb_core_table_line_entry(string $line): ?string {
	$entry = rtrim(pfb_text_area_decode(base64_encode($line), FALSE, TRUE), "\n");
	return $entry === '' ? NULL : $entry;
}

/** The lines of the text area $stored64 (base64) as pfb_text_area_decode() splits them: sanitized, blank ones included. @return list<string> */
function pfb_core_table_text_lines(string $stored64): array {
	$decoded = (string) base64_decode($stored64);
	pfb_text_area_log_nul_rows($decoded);
	$text = rtrim(pfb_sanitize_text_area($decoded), "\n");
	return $text === '' ? [] : explode("\n", $text);
}

/**
 * The values of the table $fields from config.xml, never failing whatever it holds: a value that is no valid one is the field's default, a
 * list item that is none is left out, and every item is listed once (the first). 'csv' lists are the stored CSV's tokens when the whole
 * CSV passes pfb_filter()'s PFB_FILTER_CSV rule, none otherwise; 'list' lists are its tokens as they are (trimmed, or not); 'text' lists are
 * the entries of the text area's lines; a 'derived' value is what its reader answers.
 *
 * @param array<string, array{0: string, 1: string, 2: mixed}> $fields
 * @param ?callable(): array<string, string> $interfaces realif => IPv4 address; pfb_core_interface_addresses() by default (a test seam)
 * @return array<string, mixed>
 */
function pfb_core_table_read(array $fields, ?callable $interfaces = NULL): array {
	$values = [];
	foreach ($fields as $name => [$key, $kind, $arg]) {
		if ($kind === 'derived') {
			$values[$name] = $arg[2]($interfaces ?? 'pfb_core_interface_addresses');
			continue;
		}
		$text = $kind === 'toggle' ? '' : pfb_core_table_text($key);
		$tokens = match ($kind) {
			'csv'   => preg_match('/^[a-zA-Z0-9,_-]+$/D', $text) === 1 ? explode(',', $text) : [],
			'list'  => $arg[2] ? array_map('trim', explode(',', $text)) : explode(',', $text),
			'text'  => array_filter(array_map($arg[2] ?? 'pfb_core_table_line_entry', ($arg[3] ?? 'pfb_core_table_text_lines')($text)), 'is_string'),
			default => [],
		};
		$values[$name] = match ($kind) {
			'toggle'              => pfb_cfg_toggle_read(PfbConfig::read($key)) === PfbToggle::On,
			'enable'              => $text === 'Enable',
			'int'                 => preg_match('/^[1-9][0-9]{0,8}$/D', $text) === 1 && (int) $text <= $arg ? (int) $text : 0,
			'range'               => preg_match('/^[0-9]{1,7}$/D', $text) === 1 && (int) $text >= $arg[0] && (int) $text <= $arg[1] ? (int) $text : $arg[2],
			'enum'                => ($token = array_search($text, $arg, TRUE)) === FALSE ? array_key_first($arg) : $token,
			'adapted'             => PfbConfig::read($key)->value,
			'value'               => $arg($text) ? $text : '',
			'csv', 'list', 'text' => array_map(static fn(string $entry): array => [$arg[0] => $entry], array_values(array_unique(array_filter($tokens, $arg[1])))),
		};
	}
	return $values;
}

/**
 * The faults of Core's value for the projection $id: exactly the fields of $fields, each of its native type and within its rules, each
 * list an array of objects holding the one string field with its key unique (an 'objects' list's items are held to their own table). A
 * derived field is checked as the kind it names. Field names are `<id>.<field>[<i>].<item field>`.
 *
 * @param array<string, array{0: string, 1: string, 2: mixed}> $fields
 * @return list<array{field: string, message: string}>
 */
function pfb_core_table_faults(mixed $value, array $fields, string $id): array {
	$checks = $kinds = [];
	foreach ($fields as $name => [, $kind, $arg]) {
		if ($kind === 'derived') {
			[$kind, $arg] = $arg;
		}
		$kinds[$name] = [$kind, $arg];
		$checks[$name] = match ($kind) {
			'toggle', 'enable'              => static fn(mixed $v): ?string => is_bool($v) ? NULL : 'not a bool',
			'int'                           => static fn(mixed $v): ?string => is_int($v) && $v >= 0 && $v <= $arg ? NULL : "not an integer from 0 to {$arg}",
			'range'                         => static fn(mixed $v): ?string => is_int($v) && $v >= $arg[0] && $v <= $arg[1] ? NULL : "not an integer from {$arg[0]} to {$arg[1]}",
			'enum', 'adapted'               => static fn(mixed $v): ?string => is_string($v) && array_key_exists($v, $arg) ? NULL : 'not a valid value',
			'value'                         => static fn(mixed $v): ?string => is_string($v) && ($v === '' || $arg($v)) ? NULL : 'not a valid value',
			'string'                        => static fn(mixed $v): ?string => is_string($v) && $arg($v) ? NULL : 'not a valid value',
			'csv', 'list', 'text', 'objects' => static fn(mixed $v): ?string => is_array($v) && array_is_list($v) ? NULL : 'not a list',
		};
	}
	$faults = pfb_core_object_faults($value, $checks, $id);
	foreach ($kinds as $name => [$kind, $arg]) {
		if (!in_array($kind, ['csv', 'list', 'text', 'objects'], TRUE) || !is_array($value[$name] ?? NULL) || !array_is_list($value[$name])) {
			continue;
		}
		$seen = [];
		foreach ($value[$name] as $i => $item) {
			$itemFaults = $kind === 'objects' ? pfb_core_table_faults($item, $arg[1], "{$id}.{$name}[{$i}]")
				: pfb_core_object_faults($item, [$arg[0] => static fn(mixed $v): ?string => is_string($v) && $arg[1]($v)
					// a text entry its own reader would cut or skip (a `#`) would not be read back
					&& ($kind !== 'text' || ($arg[2] ?? 'pfb_core_table_line_entry')($v) === $v) ? NULL : 'not a valid value'], "{$id}.{$name}[{$i}]");
			$faults = array_merge($faults, $itemFaults);
			if ($itemFaults !== []) {
				continue;
			}
			if (isset($seen[$item[$arg[0]]])) {
				$faults[] = ['field' => "{$id}.{$name}[{$i}].{$arg[0]}", 'message' => "repeats an earlier item's"];
			}
			$seen[$item[$arg[0]]] = TRUE;
		}
	}
	return $faults;
}

/**
 * The text area $stored64 (base64) with its entries changed to $wanted: every line whose entry stays is kept as it is, a line that holds
 * no entry (blank, comment, no valid one) is kept, a line whose entry went is dropped, and each new entry is appended as its own line.
 * $entryOf and $linesOf are the field's own reading of a line and of a text (the defaults are pfb_core_table_line_entry() and
 * pfb_core_table_text_lines()): a kept line is one the read gives an entry that stays.
 *
 * @param list<string> $wanted
 * @param callable(string): bool $valid
 * @param ?callable(string): ?string $entryOf
 * @param ?callable(string): list<string> $linesOf
 */
function pfb_core_table_text_rewrite(string $stored64, array $wanted, callable $valid, ?callable $entryOf = NULL, ?callable $linesOf = NULL): string {
	$kept = $present = [];
	foreach (($linesOf ?? 'pfb_core_table_text_lines')($stored64) as $line) {
		$entry = ($entryOf ?? 'pfb_core_table_line_entry')($line);
		if ($entry === NULL || !$valid($entry) || in_array($entry, $wanted, TRUE)) {
			$kept[] = $line;
			$present[$entry ?? ''] = TRUE;
		}
	}
	foreach ($wanted as $entry) {
		if (!isset($present[$entry])) {
			$kept[] = $entry;
		}
	}
	return base64_encode(implode("\n", $kept));
}

/**
 * Core's value for the projection of $fields merged into config.xml: only what differs from $current (the projection config.xml has now)
 * is stored, a list when its entries changed (a text area's by set, not order); a derived field is never stored. Returns the registered keys
 * to write, key => stored text, for the caller's PfbConfig::writeSystem(); an unregistered key goes into $sections as config path => text,
 * like the schedule's.
 *
 * @param array<string, mixed> $wanted a value pfb_core_table_faults() accepts
 * @param array<string, mixed> $current
 * @param array<string, array{0: string, 1: string, 2: mixed}> $fields
 * @param array<string, mixed> $sections config path => the value to set
 * @return array<string, string>
 */
function pfb_core_table_merge(array $wanted, array $current, array $fields, array &$sections): array {
	$registry = pfb_cfg_registry();
	$keys = [];
	foreach ($fields as $name => [$key, $kind, $arg]) {
		if ($kind === 'derived') {
			continue;
		}
		$value = $wanted[$name];
		if (is_array($value)) {
			[$want, $was] = [array_column($value, $arg[0]), array_column($current[$name], $arg[0])];
			if ($kind === 'text') {
				sort($want, SORT_STRING);
				sort($was, SORT_STRING);
			}
			if ($want === $was) {
				continue;
			}
		} elseif ($value === $current[$name]) {
			continue;
		}
		$stored = match ($kind) {
			'toggle'      => $value ? 'on' : '',
			'enable'      => $value ? 'Enable' : 'Disable',
			'int'         => $value > 0 ? (string) $value : '',
			'range'       => (string) $value,
			'enum', 'adapted' => $arg[$value],
			'value'       => $value,
			'csv', 'list' => implode(',', array_column($value, $arg[0])),
			'text'        => pfb_core_table_text_rewrite(pfb_core_table_text($key), array_column($value, $arg[0]), $arg[1], $arg[2] ?? NULL, $arg[3] ?? NULL),
		};
		[$alias, $bare] = explode('/', $key, 2);
		if (isset($registry[$key])) {
			$keys[$key] = $stored;
		} else {
			$sections[PFB_SECTIONS[$alias] . "/{$bare}"] = $stored;
		}
	}
	return $keys;
}

/**
 * The GeoIP continents as alias => their config.xml section, in $pfb['continents'] order: `pfblockerng` and the continent's name in
 * lower case without spaces, the name the apply pass builds (issue #4031).
 *
 * @return array<string, string>
 */
function pfb_core_geoip_sections(): array {
	global $pfb;
	$sections = [];
	foreach ($pfb['continents'] as $continent => $alias) {
		$sections[$alias] = 'pfblockerng' . strtolower(str_replace(' ', '', $continent));
	}
	return $sections;
}

/**
 * The fields of one `feeds/geoip` group as [config key in the continent's section, kind, argument] for pfb_core_table_faults(): the name is
 * one of the nine, the action one of an IP group's (pfb_group_action_valid()), the list class the derived one, and each country list's items
 * hold a code: a country, an A1 or A2 prefix before it, a _rep suffix after (the names of the files the apply pass reads, A1_US_rep).
 *
 * @return array<string, array{0: string, 1: string, 2: mixed}>
 */
function pfb_core_geoip_fields(): array {
	$actions = ['Disabled', 'Deny_Inbound', 'Deny_Outbound', 'Deny_Both', 'Permit_Inbound', 'Permit_Outbound', 'Permit_Both', 'Match_Inbound', 'Match_Outbound',
		'Match_Both', 'Alias_Deny', 'Alias_Permit', 'Alias_Match', 'Alias_Native'];
	$country = ['code', static fn(string $entry): bool => preg_match('/^(?:A[12]_)?[A-Z][A-Z0-9](?:_rep)?$/D', $entry) === 1];
	return [
		'name'        => ['', 'enum', array_fill_keys(array_keys(pfb_core_geoip_sections()), '')],
		'action'      => ['action', 'enum', array_combine($actions, $actions)],
		'listClass'   => ['', 'enum', array_fill_keys(PFB_CORE_LIST_CLASSES, '')],
		'countriesV4' => ['countries4', 'csv', $country],
		'countriesV6' => ['countries6', 'csv', $country],
	];
}

/**
 * Core's `feeds/geoip` groups (issue #4031), one per continent in $pfb['continents'] order, from config.xml and never failing whatever it
 * holds: an action the apply pass skips is Disabled, a country token that is none of the codes of pfb_core_geoip_fields() is left out and
 * a repeated one listed once, a section or key that is not what the Continents page saves reads as its default.
 *
 * @return list<array<string, mixed>>
 */
function pfb_core_geoip_groups(): array {
	$fields = pfb_core_geoip_fields();
	$groups = [];
	foreach (pfb_core_geoip_sections() as $alias => $section) {
		$stored = config_get_path("installedpackages/{$section}/config/0");
		$stored = is_array($stored) ? $stored : [];
		$action = pfb_group_action_valid($stored['action'] ?? NULL, 'geoip') ? $stored['action'] : 'Disabled';
		$countries = static fn(string $field): array => array_map(static fn(string $code): array => ['code' => $code], array_values(array_unique(array_filter(
			is_string($stored[$fields[$field][0]] ?? NULL) ? explode(',', $stored[$fields[$field][0]]) : [], $fields[$field][2][1]))));
		$groups[] = ['name' => $alias, 'action' => $action, 'listClass' => pfb_core_list_class($action, $stored), 'countriesV4' => $countries('countriesV4'),
			'countriesV6' => $countries('countriesV6')];
	}
	return $groups;
}

/**
 * The faults of Core's value for `feeds/geoip` (issue #4031): exactly `groups`, a list of objects with exactly the fields of
 * pfb_core_geoip_fields() within their rules, holding each of the nine continents once.
 *
 * @return list<array{field: string, message: string}>
 */
function pfb_core_geoip_faults(mixed $value): array {
	$faults = pfb_core_object_faults($value, ['groups' => static fn(mixed $v): ?string => is_array($v) && array_is_list($v) ? NULL : 'not a list'], 'feeds/geoip');
	if ($faults !== [] || !is_array($value)) {
		return $faults;
	}
	$fields = pfb_core_geoip_fields();
	$seen = [];
	foreach ($value['groups'] as $i => $group) {
		$faults = array_merge($faults, pfb_core_table_faults($group, $fields, "feeds/geoip.groups[{$i}]"));
		$name = is_array($group) && is_string($group['name'] ?? NULL) ? $group['name'] : '';
		if (isset($seen[$name])) {
			$faults[] = ['field' => "feeds/geoip.groups[{$i}].name", 'message' => 'not unique'];
		}
		$seen[$name] = TRUE;
	}
	if (array_diff(array_keys($fields['name'][2]), array_keys($seen)) !== []) {
		$faults[] = ['field' => 'feeds/geoip.groups', 'message' => 'must hold each of the ' . count($fields['name'][2]) . ' continents'];
	}
	return $faults;
}

/**
 * Core's `feeds/geoip` value merged into config.xml: for each continent only the action and the country lists that differ from $current
 * (what the read gives now) go into $sections as config path => text, in the continent's section; the list class is derived and never stored.
 *
 * @param array<string, mixed> $wanted a value pfb_core_geoip_faults() accepts
 * @param array<string, mixed> $current
 * @param array<string, mixed> $sections config path => the value to set
 */
function pfb_core_geoip_merge(array $wanted, array $current, array &$sections): void {
	$fields = pfb_core_geoip_fields();
	$sectionOf = pfb_core_geoip_sections();
	$now = array_column($current['groups'], NULL, 'name');
	foreach ($wanted['groups'] as $group) {
		$set = [];
		foreach (['action', 'countriesV4', 'countriesV6'] as $field) {
			if ($group[$field] !== $now[$group['name']][$field]) {
				$set[$fields[$field][0]] = is_array($group[$field]) ? implode(',', array_column($group[$field], 'code')) : $group[$field];
			}
		}
		if ($set === []) {
			continue;
		}
		$path = "installedpackages/{$sectionOf[$group['name']]}/config";
		$list = is_array(config_get_path($path, []));
		$entry = config_get_path("{$path}/0");
		// pfSense's config_set_path() leaves a scalar where a list or an entry belongs untouched: Core's keys replace that scalar alone
		if ($list && (is_array($entry) || empty($entry))) {
			foreach ($set as $key => $value) {
				$sections["{$path}/0/{$key}"] = $value;
			}
		} elseif ($list) {
			$sections["{$path}/0"] = $set;
		} else {
			$sections[$path] = [$set];
		}
	}
}

/**
 * Core's read-only `maintenance` (issue #3996, docs/misc/core-api-protocol.md): what Core needs to decide its three timed lanes. The
 * Outpost only reports: `enabled` is General `enable_cb`, `scheduledWorkDisabled` the cron-disable sentinel's presence, `metricsExport` the
 * General option, and the two cadences the dashboard widget's stored `widget-clearip` / `widget-cleardnsbl` (unregistered keys, read through
 * the section), anything but `daily` and `weekly` reading `never` (tests/core/fixtures/settings_maintenance_parity.json). Issue #4450: the
 * caps of the logs Core trims follow, each log's line count and age, then the trim margin.
 *
 * @return array<string, mixed> the fields, in the protocol's order
 */
function pfb_core_maintenance_settings(): array {
	$stored = PfbConfig::readSection('installedpackages/pfblockerngglobal');
	$cadence = static fn(string $key): string => in_array($stored[$key] ?? NULL, ['daily', 'weekly'], TRUE) ? $stored[$key] : 'never';
	$settings = [
		'enabled'               => PfbConfig::read('gen/enable_cb') === PfbToggle::On,
		'scheduledWorkDisabled' => pfb_cron_disabled(),
		'metricsExport'         => PfbConfig::read('gen/pfb_metrics_export') === PfbToggle::On,
		'clearIpCounters'       => $cadence('widget-clearip'),
		'clearDnsblCounters'    => $cadence('widget-cleardnsbl'),
	];
	// issue #4450: the caps of the logs Core trims, from the General page's setting for each; a line count of 0 is no limit, and
	// a stored 0, which the page never saves, is its default
	foreach (['Log' => 'log', 'Errlog' => 'errlog', 'Extraslog' => 'extraslog', 'Dnslog' => 'dnslog', 'Dnsreplylog' => 'dnsreplylog',
	    'DnsblParseErr' => 'dnsbl_parse_err', 'IpParseErr' => 'ip_parse_err', 'IpBlocklog' => 'ip_blocklog', 'IpPermitlog' => 'ip_permitlog',
	    'IpMatchlog' => 'ip_matchlog', 'Unilog' => 'unilog'] as $field => $log) {
		$lines = pfb_log_max_lines(PfbConfig::read("gen/log_max_{$log}"));
		$settings["logMaxLines{$field}"] = $lines === 'nolimit' ? 0 : ($lines ?: 20000);
		$settings["logMaxDays{$field}"] = pfb_log_max_days(PfbConfig::read("gen/log_max_days_{$log}"));
	}
	$settings['logTrimMarginPct'] = pfb_log_trim_margin_pct(PfbConfig::read('gen/pfb_log_trim_margin_pct'));
	return $settings;
}

/**
 * The read-only `pfbdns` projection (issues #4303, #4298): pfB-DNS's own settings as DNS > General stores them, which Core derives
 * what pfB-DNS serves from. Lists and ports are the stored text: Core checks them. The custom servers are one per line.
 *
 * @return array<string, bool|int|string>
 */
function pfb_core_pfbdns_settings(): array {
	$values = ['interfaces' => (string) pfb_dns_proxy_setting('pfb_dns_interface')];
	foreach (['dot', 'doh', 'doq'] as $kind) {
		$values[$kind] = pfb_dns_proxy_setting("pfb_dns_{$kind}") === PfbToggle::On;
		$values["{$kind}Port"] = (string) pfb_dns_proxy_setting("pfb_dns_{$kind}_port");
		$values["{$kind}Port6"] = (string) PfbConfig::read("dns_shared/pfb_dns_{$kind}_port6");
		$values["{$kind}Interfaces"] = (string) pfb_dns_proxy_setting("pfb_dns_{$kind}_interface");
	}
	$cache = static fn(string $key, int $max): int => min(max((int) PfbConfig::read($key), 0), $max);
	return $values + [
		'dohTrusted'          => (string) PfbConfig::read('dns_shared/pfb_dns_doh_trusted'),
		'dnsName'             => pfb_dns_proxy_name_normalized(PfbConfig::read('dns/pfb_dns_name')) ?? '',
		'ddr'                 => PfbConfig::read('dns_shared/pfb_dns_ddr') === PfbToggle::On,
		'ddrDoH443Interfaces' => (string) PfbConfig::read('dns/pfb_dns_ddr_doh_443_interfaces'),
		'vipOnly'             => pfb_dns_listen_vip_only(),
		'mode'                => PfbConfig::read('dns/pfb_dns_mode') === 'standalone' ? 'standalone' : 'unbound',
		'servers'             => PfbConfig::read('dns/pfb_dns_servers') === 'custom' ? 'custom' : 'system',
		'customServers'       => implode("\n", array_map(static fn(array $row): string => implode(' ', array_filter([$row['transport'], $row['address'],
		    $row['host']], static fn(string $v): bool => $v !== '')), pfb_dns_custom_rows((string) PfbConfig::read('dns/pfb_dns_custom_servers')))),
		'transport'           => (string) PfbConfig::read('dns/pfb_dns_transport'),
		'cacheMaxTime'        => $cache('dns/pfb_dns_cache_max', 604800),
		'cacheSize'           => $cache('dns/pfb_dns_cache_size', 1000000),
	];
}

/**
 * issue #4410: the stored custom server rows (base64 JSON), each a transport, a Hostname, an IP Address and a description; anything
 * else stored is no row.
 *
 * @return list<array{transport: string, host: string, address: string, descr: string}>
 */
function pfb_dns_custom_rows(string $stored64): array {
	$rows = json_decode((string) base64_decode($stored64, TRUE), TRUE);
	if (!is_array($rows) || !array_is_list($rows)) {
		return [];
	}
	$out = [];
	foreach ($rows as $row) {
		if (is_array($row) && is_string($row['transport'] ?? NULL) && is_string($row['host'] ?? NULL) && is_string($row['address'] ?? NULL)
		    && is_string($row['descr'] ?? NULL)) {
			$out[] = ['transport' => $row['transport'], 'host' => $row['host'], 'address' => $row['address'], 'descr' => $row['descr']];
		}
	}
	return $out;
}

/**
 * issue #4410: the custom server rows as stored (base64 JSON); no row is '', as nothing stored reads.
 *
 * @param list<array{transport: string, host: string, address: string, descr: string}> $rows
 */
function pfb_dns_custom_rows_stored(array $rows): string {
	return $rows === [] ? '' : base64_encode((string) json_encode($rows, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
}

/**
 * issue #4410: the custom server rows the page posts (pfb_dns_server_transport-N, pfb_dns_server_host-N, pfb_dns_server_address-N,
 * pfb_dns_server_descr-N), in row order, sanitized. A Normal row has no Hostname: the page hides it, and whatever it still holds is
 * ignored. A row with neither a Hostname nor an IP Address is none, except a Normal one with a description, which is kept for the save
 * to refuse (it has no IP Address).
 *
 * @param array<string, mixed> $post
 * @return list<array{transport: string, host: string, address: string, descr: string}>
 */
function pfb_dns_custom_rows_post(array $post): array {
	$rows = [];
	foreach (array_keys($post) as $key) {
		if (!is_string($key) || preg_match('/\Apfb_dns_server_transport-(\d{1,4})\z/', $key, $m) !== 1) {
			continue;
		}
		$field = static fn(string $name): string => is_string($post["pfb_dns_server_{$name}-{$m[1]}"] ?? NULL)
		    ? trim(pfb_sanitize_text($post["pfb_dns_server_{$name}-{$m[1]}"])) : '';
		$row = ['transport' => $field('transport'), 'host' => $field('transport') === 'normal' ? '' : $field('host'), 'address' => $field('address'),
		    'descr' => $field('descr')];
		if ($row['host'] !== '' || $row['address'] !== '' || ($row['transport'] === 'normal' && $row['descr'] !== '')) {
			$rows[(int) $m[1]] = $row;
		}
	}
	ksort($rows);
	return array_values($rows);
}

/**
 * issue #4410: why the save refuses one custom server row, each reason a sentence with the row's values escaped: a transport from the
 * list; an IP Address that is one IPv4 or IPv6 address, with no zone, and that a Normal row has; a Hostname that is a DNS hostname,
 * never an IP address, with Encrypted (Auto) or (DoH) optionally with DoH's port (host:port).
 *
 * @param array{transport: string, host: string, address: string, descr: string} $row
 * @return list<string>
 */
function pfb_dns_custom_row_errors(array $row): array {
	$errors = [];
	if (!array_key_exists($row['transport'], pfb_dns_transport_options())) {
		$errors[] = gettext('Select a transport from the list.');
	}
	if ($row['address'] !== '' && (!is_ipaddr($row['address']) || str_contains($row['address'], '%'))) {	// Core forwards to no zone
		$errors[] = sprintf(gettext('IP Address "%s" is not one IPv4 or IPv6 address.'), htmlspecialchars($row['address']));
	} elseif ($row['address'] === '' && $row['transport'] === 'normal') {
		$errors[] = gettext('IP Address is required for a Normal server.');
	}
	$doh = in_array($row['transport'], ['auto', 'doh'], TRUE);
	[$name, $port] = explode(':', $row['host'], 2) + [1 => NULL];
	if ($row['host'] !== '' && !(is_hostname($name) && str_contains($name, '.') && !is_ipaddr($name)
	    && ($port === NULL || ($doh && pfb_dns_proxy_listener_port($port) !== NULL)))) {
		$errors[] = sprintf($doh ? gettext('Hostname "%s" is not a DNS hostname, optionally with :port.')
		    : gettext('Hostname "%s" is not a DNS hostname.'), htmlspecialchars($row['host']));
	}
	return $errors;
}

/**
 * issue #4410: DNS General's check of one custom server row as it is typed (transport, host, address): the save's reasons when it
 * would refuse the row, without asking Core; otherwise Core's server check of that row alone, Normal ones included, bounded as on
 * DNS > Status, in its table (pfb_dns_server_check()), or why Core refused the row, which marks it in error. The HTML is the row's
 * inline result, escaped here. ok is FALSE when Core did not answer: nothing was checked, so the page keeps the row's previous result.
 *
 * @param array<string, mixed> $post
 * @return array{ok: bool, errors: list<string>, html: string}
 */
function pfb_dns_custom_row_check(array $post): array {
	$row = pfb_dns_custom_rows_post(array_combine(array_map(static fn(string $f): string => "pfb_dns_server_{$f}-0", ['transport', 'host', 'address', 'descr']),
	    [$post['transport'] ?? '', $post['host'] ?? '', $post['address'] ?? '', $post['descr'] ?? '']))[0] ?? NULL;
	if ($row === NULL) {
		return ['ok' => TRUE, 'errors' => [], 'html' => ''];
	}
	$errors = pfb_dns_custom_row_errors($row);
	if ($errors !== []) {
		return ['ok' => TRUE, 'errors' => $errors, 'html' => implode('', array_map(static fn(string $e): string => '<p class="text-danger">'
		    . htmlspecialchars($e, ENT_QUOTES, 'UTF-8', FALSE) . '</p>', $errors))];	// the values are escaped already
	}
	$reply = pfb_core_call('CheckUpstreamServers', ['row' => ['transport' => $row['transport'], 'host' => $row['host'],
	    'address' => $row['address']]], NULL, 15);
	if ($reply['status'] >= 400 && $reply['status'] < 500 && is_array($reply['body']['error'] ?? NULL)) {	// Core refused the row
		$why = implode(': ', array_filter(array_merge([(string) ($reply['body']['error']['message'] ?? '')],
		    array_map(static fn(mixed $f): string => (string) (is_array($f) ? ($f['message'] ?? '') : ''), (array) ($reply['body']['error']['fieldErrors'] ?? []))),
		    static fn(string $s): bool => $s !== ''));
		$why = htmlspecialchars(sprintf(gettext('This server is not valid: %s'), $why));
		return ['ok' => TRUE, 'errors' => [$why], 'html' => "<p class=\"text-danger\">{$why}</p>"];
	}
	return ['ok' => $reply['status'] === 200 && is_array($reply['body']['servers'] ?? NULL), 'errors' => [], 'html' => pfb_dns_server_check($reply, TRUE)];
}

/**
 * The DNS General page's forwarding fields (issue #4298), sanitized: Mode, DNS servers and Transport among their choices, the cache
 * time and size whole numbers in range, and each custom server row (issue #4410) as pfb_dns_custom_row_errors() checks it. Standalone mode with pfB-DNS on is refused with Custom and no server, or System and no usable server.
 *
 * @param array<string, mixed> $post
 * @return list<string>
 */
function pfb_validate_dns_forwarding_post(array $post): array {
	$errors = [];
	if (!in_array($post['pfb_dns_mode'] ?? '', ['unbound', 'standalone'], TRUE) || !in_array($post['pfb_dns_servers'] ?? '', ['system', 'custom'], TRUE)
	    || !array_key_exists((string) ($post['pfb_dns_transport'] ?? ''), pfb_dns_transport_options())) {
		$errors[] = gettext('Forwarding: select a Mode, DNS servers and Transport from the lists.');
	}
	foreach (['pfb_dns_cache_max' => [gettext('Maximum cache time'), 604800], 'pfb_dns_cache_size' => [gettext('Cache size'), 1000000]] as $field => [$label, $max]) {
		$value = (string) ($post[$field] ?? '');
		if (!ctype_digit($value) || strlen($value) > 7 || (int) $value > $max) {
			$errors[] = sprintf(gettext('Forwarding: %1$s must be a whole number from 0 to %2$d.'), $label, $max);
		}
	}
	$rows = pfb_dns_custom_rows_post($post);
	foreach ($rows as $i => $row) {
		foreach (pfb_dns_custom_row_errors($row) as $error) {
			$errors[] = sprintf(gettext('Forwarding: custom server %1$d: %2$s'), $i + 1, $error);
		}
	}
	// Core does not take Standalone over from the Resolver with no server to forward to; turning pfB-DNS off needs none
	$standalone = ($post['pfb_dns_mode'] ?? '') === 'standalone' && pfb_cfg_toggle_read($post['pfb_dns'] ?? '') === PfbToggle::On;
	if ($standalone && ($post['pfb_dns_servers'] ?? '') === 'custom' && $rows === []) {
		$errors[] = gettext('Forwarding: Standalone mode with Custom DNS servers needs at least one server.');
	}
	if ($standalone && ($post['pfb_dns_servers'] ?? '') === 'system' && !pfb_dns_system_server_usable((string) ($post['pfb_dns_transport'] ?? ''))) {
		$errors[] = gettext('Forwarding: Standalone mode with System DNS servers needs a server in System > General Setup.');
	}
	return $errors;
}

/**
 * Is there a System DNS server Standalone mode can forward to (issue #4303, Core's forwardConfig()): one in System > General Setup, or a
 * learned one that may override them (with the Normal System transport only, issue #4410), that is neither loopback nor one of the box's
 * own addresses, which would be pfB-DNS itself.
 */
function pfb_dns_system_server_usable(string $transport): bool {
	$system = (array) config_get_path('system/dnsserver', []);
	if (config_path_enabled('system', 'dnsallowoverride') && $transport === 'normal') {	// issue #4410: encrypted leaves the learned ones out
		$system = array_merge($system, (array) get_dynamic_nameservers());
	}
	$own = array_filter(array_merge(['::1'], array_values((array) get_configured_ip_addresses()), array_values((array) get_configured_ipv6_addresses())),
	    static fn($a): bool => is_string($a) && is_ipaddr($a));
	$own = array_map('inet_pton', $own);
	return array_filter($system, static fn($a): bool => is_string($a) && is_ipaddr($a) && !str_starts_with($a, '127.')
	    && !in_array(inet_pton($a), $own, TRUE)) !== [];
}


/**
 * The DNS platform driver's data (issues #4303, #4298), raw as pfSense holds it: what each interface-list token resolves to, the
 * configured interfaces and VIPs with their descriptions, the Resolver VIPs, the Resolver, the System > General Setup servers and the
 * learned ones, host and domain overrides, and, as the Resolver's Register DHCP options say, static DHCP mappings and Kea's control
 * sockets and lease files. The Outpost reads Kea at those paths itself and hands Core the rest as its platform document (issue #4448);
 * Core owns every rule.
 *
 * @return array<string, mixed>
 */
function pfb_core_dns_platform(): array {
	$described = (array) get_configured_interface_with_descr();
	$addrs = static fn(array $list): array => array_values(array_filter($list, static fn($a): bool => is_string($a) && is_ipaddr($a)));
	$interfaces = [
		'all' => ['state' => 'up', 'addresses' => $addrs(array_merge(array_values((array) get_configured_ip_addresses()), array_values((array) get_configured_ipv6_addresses())))],
		'lo0' => ['state' => 'up', 'addresses' => ['127.0.0.1', '::1']],
	];
	$carriers = [];
	foreach ($described as $interface => $description) {
		$info = get_interface_info($interface);
		$own = $addrs([get_interface_ip($interface), get_interface_ipv6($interface)]);
		$interfaces[$interface] = ['state' => ($info && ($info['status'] != 'up' || !$info['enable'])) ? 'down' : 'up', 'addresses' => $own];
		$carriers[] = ['description' => (string) $description, 'addresses' => $own];
	}
	$vips = [];
	foreach (config_get_path('virtualip/vip', []) as $vip) {
		$address = (string) ($vip['subnet'] ?? '');
		if (!is_ipaddr($address)) {
			continue;
		}
		$interfaces['_vip' . ($vip['uniqid'] ?? '')] = ['state' => 'up', 'addresses' => [$address]];
		$on = pfb_vip_interface($vip);
		$vips[] = ['address' => $address, 'description' => $on === 'lo0' ? 'Localhost' : (string) ($described[$on] ?? '')];
	}
	$auto = pfb_dns_listen_auto_vips();
	$resolverVips = [];
	foreach (pfb_dns_listen_vips() as $address => $id) {
		$resolverVips[] = ['address' => (string) $address, 'id' => (string) $id, 'auto' => in_array((string) $address, $auto, TRUE)];
	}
	$servers = [];
	foreach (array_values((array) config_get_path('system/dnsserver', [])) as $i => $address) {
		if (is_string($address) && is_ipaddr($address)) {
			$host = config_get_path('system/dns' . ($i + 1) . 'host', '');
			$servers[] = ['address' => $address, 'host' => is_string($host) ? $host : ''];
		}
	}
	$hosts = [];
	foreach (config_get_path('unbound/hosts', []) as $row) {
		$aliases = [];
		foreach ((array) ($row['aliases']['item'] ?? []) as $alias) {
			$aliases[] = ['host' => (string) ($alias['host'] ?? ''), 'domain' => (string) ($alias['domain'] ?? '')];
		}
		$hosts[] = ['host' => (string) ($row['host'] ?? ''), 'domain' => (string) ($row['domain'] ?? ''),
			'addresses' => $addrs(explode(',', (string) ($row['ip'] ?? ''))), 'aliases' => $aliases];
	}
	$maps = [];
	foreach (config_path_enabled('unbound', 'regdhcpstatic') ? ['dhcpd' => 'ipaddr', 'dhcpdv6' => 'ipaddrv6'] : [] as $section => $field) {
		foreach (config_get_path($section, []) as $settings) {
			foreach ((array) ($settings['staticmap'] ?? []) as $map) {
				if (is_array($map) && is_ipaddr($map[$field] ?? '')) {
					$maps[] = ['hostname' => (string) ($map['hostname'] ?? ''), 'domain' => (string) ($map['domain'] ?? ''), 'address' => $map[$field]];
				}
			}
		}
	}
	$overrides = [];
	foreach (config_get_path('unbound/domainoverrides', []) as $row) {
		$overrides[] = ['domain' => (string) ($row['domain'] ?? ''), 'address' => (string) ($row['ip'] ?? ''),
			'tls' => isset($row['forward_tls_upstream']), 'host' => (string) ($row['tls_hostname'] ?? '')];
	}
	// A Listen Port on Unbound's backend pair is reported, never served: pfB-DNS stays on 53 rather than take Unbound's port (issue #3848)
	return [
		'interfaces' => $interfaces, 'carriers' => $carriers, 'vips' => $vips, 'resolverVips' => $resolverVips,
		'resolver' => ['enabled' => config_path_enabled('unbound'), 'port' => (pfb_dns_proxy_listen_port_conflict() === NULL) ? pfb_dns_proxy_port() : '53', 'backendPort' => pfb_dns_proxy_backend_port(),
			'loopback' => pfb_dns_proxy_upstream_address()],
		'system' => ['hostname' => (string) config_get_path('system/hostname', ''), 'domain' => (string) config_get_path('system/domain', ''),
			'servers' => $servers, 'dynamicServers' => $addrs((array) get_dynamic_nameservers()),
			'allowOverride' => config_path_enabled('system', 'dnsallowoverride')],
		'hostOverrides' => $hosts, 'staticMaps' => $maps, 'domainOverrides' => $overrides,
		'kea' => (config_get_path('dhcpbackend', '') === 'kea' && config_path_enabled('unbound', 'regdhcp')) ? pfb_core_kea_paths() : (object) [],
	];
}

/**
 * What pfSense calls the things a firewall event names (issue #4724): each interface's device with its description, and the names of
 * the addresses and the port forwards' targets it knows.
 *
 * @return array{interfaces: object, clients: object}
 */
function pfb_core_firewall_platform(): array {
	$interfaces = ['enc0' => 'IPsec'];
	foreach ((array) get_configured_interface_with_descr() as $interface => $description) {
		$device = (string) get_real_interface($interface);
		if ($device !== '') {
			$interfaces[$device] = (string) $description;
		}
	}
	try {
		$clients = array_map('strval', pfb_collect_localhosts());
	} catch (Throwable $e) { // pfB-DNS's facts are in the same answer: they go without the clients' names
		pfb_logger("\nThe clients' names cannot be read: " . $e->getMessage(), 6);
		$clients = [];
	}
	return ['interfaces' => (object) $interfaces, 'clients' => (object) $clients];
}

/**
 * The entries of alias $name's firewall table, none when there is no such table.
 *
 * @return list<string>
 * @throws RuntimeException when pfctl cannot read it
 */
function pfb_core_alias_table(string $name): array {
	global $pfb;

	$entries = pfb_crowdsec_table_entries($name);
	if ($entries === NULL) {
		exec(escapeshellarg($pfb['pfctl'] ?? '/sbin/pfctl') . ' -s Tables 2>/dev/null', $tables, $rc);
		// one that is listed now may have been made since the first question
		if ($rc !== 0 || (in_array($name, array_map('trim', $tables), TRUE) && ($entries = pfb_crowdsec_table_entries($name)) === NULL)) {
			throw new RuntimeException("pfctl cannot read the table {$name}");
		}
	}
	return $entries ?? [];
}

/**
 * The current members of each alias a User Group can point at (issue #1621), as networks, those of nested aliases and resolved host names
 * too. All of them, not those the stored User Groups name: until the next Update Core serves the policies of the last one. NULL when they
 * cannot be read: pfB-DNS's facts are in the same answer, and go without them.
 *
 * @return object|null alias name => list of networks
 */
function pfb_core_client_policy_aliases(): ?object {
	$aliases = [];
	try {
		alias_make_table();
		foreach (pfb_policy_alias_names() as $name) {
			// pfSense expands to nothing an alias with a host name among its members: what that resolves to is in the alias's table only
			$networks = pfb_core_networks(filter_expand_alias_array($name));
			$aliases[$name] = $networks !== [] ? $networks : pfb_core_networks(pfb_core_alias_table($name));
		}
	} catch (Throwable $e) {
		pfb_logger("\nThe firewall aliases cannot be read: " . $e->getMessage(), 6);
		return NULL;
	}
	return (object) $aliases;
}

/**
 * The addresses and networks among $entries, once each, as networks Core can parse; anything else is dropped.
 *
 * @param array<mixed> $entries
 * @return list<string>
 */
function pfb_core_networks(array $entries): array {
	$networks = [];
	foreach ($entries as $entry) {
		[$address, $bits] = explode('/', trim((string) $entry), 2) + [1 => NULL];
		$packed = str_contains($address, '%') ? FALSE : @inet_pton($address);
		$bits ??= $packed === FALSE ? '' : (string) (strlen($packed) * 8);
		if ($packed !== FALSE && ctype_digit($bits) && (int) $bits <= strlen($packed) * 8) {
			$networks[inet_ntop($packed) . '/' . (int) $bits] = TRUE;
		}
	}
	return array_keys($networks);
}

/**
 * pfSense's Schedules (issue #1621) as Core evaluates them: each one's time ranges, with the fields config.xml holds.
 *
 * @return object Schedule name => list of time ranges
 */
function pfb_core_client_policy_schedules(): object {
	$schedules = [];
	foreach ((array) config_get_path('schedules/schedule', []) as $schedule) {
		if (!is_array($schedule) || (string) ($schedule['name'] ?? '') === '') {
			continue;
		}
		$ranges = array_filter((array) ($schedule['timerange'] ?? []), 'is_array');
		$schedules[$schedule['name']] = array_values(array_map(static fn(array $range): object =>
			(object) array_map('strval', array_intersect_key($range, ['month' => 1, 'day' => 1, 'position' => 1, 'hour' => 1])), $ranges));
	}
	return (object) $schedules;
}

/**
 * Kea's control sockets and lease files, as its own configuration names them (pfSense writes it): empty strings for what it lacks.
 *
 * @return array{socket4: string, socket6: string, file4: string, file6: string}
 */
function pfb_core_kea_paths(): array {
	$paths = ['socket4' => '', 'socket6' => '', 'file4' => '', 'file6' => ''];
	foreach ([4 => 'Dhcp4', 6 => 'Dhcp6'] as $family => $key) {
		$conf = json_decode((string) @file_get_contents("/usr/local/etc/kea/kea-dhcp{$family}.conf"), TRUE);
		$section = is_array($conf) ? ($conf[$key] ?? []) : [];
		$socket = $section['control-socket']['socket-name'] ?? '';
		$leases = $section['lease-database']['name'] ?? '';
		$paths["socket{$family}"] = is_string($socket) ? $socket : '';
		$paths["file{$family}"] = is_string($leases) ? $leases : '';
	}
	return $paths;
}

/**
 * Unbound while pfB-DNS is on (issues #4298, #4303, #4672), which the Outpost runs through the adapter. `stop` stops it (Standalone).
 * `move` has it run on loopback: regenerated, when it does not already run so for this takeover, so that the Resolver hook
 * (pfb_core_include.inc) moves the Resolver, as it does at pfSense's own regenerations; config.xml is never written. A Resolver that
 * cannot be moved (pfb_dns_resolver_takeover()) is not regenerated, and a regeneration the hook did not move is refused. `start` asks
 * for Unbound's return: while pfB-DNS is on and the Resolver can be moved it is kept off port 53 ($held), regenerated only when its
 * unbound.conf is unmoved, also when it does not run yet (pfSense may be about to start it); otherwise it is given back as config.xml has it, started when stopped and regenerated when moved, never while the Resolver
 * is disabled. A `move` or `start` that could not name the hook is refused with no notice.
 *
 * @return string|null why the move was refused (the operator gets a notice; Unbound keeps its port), NULL when done
 */
function pfb_core_unbound(string $action, ?bool &$held = NULL): ?string {
	global $pfb;

	$held = FALSE;
	pfb_dns_resolver_hook_keep();
	$takeover = pfb_dns_resolver_takeover($why);
	if ($action === 'stop') {
		if (is_service_running('unbound')) {
			killbypid('/var/run/unbound.pid', 5);
		}
		pfb_core_dns_notice('', PFB_DNS_STOPPED_NOTICE);
		return NULL;
	}
	$conf = (string) @file_get_contents("{$pfb['dnsbldir']}/unbound.conf");
	$moved = str_contains($conf, "\n# takeover {"); // only the hook writes it; an admin may have pasted the marker
	$running = is_service_running('unbound');
	if ($takeover === NULL) {
		if ($why === PFB_DNS_HOOK_UNNAMED) {
			return $why; // config.xml could not be written, which pfSense files a notice of: the Outpost asks again
		}
		if ($action === 'move') {
			$why ??= pfb_dns_proxy_move_refusal() ?? 'pfB-DNS is off';
			if (pfb_dns_wanted()) {
				pfb_dns_resolver_move_notice($why);
			}
			return $why;
		}
		if (config_path_enabled('unbound') && (!$running || $moved)) {
			services_unbound_configure(FALSE);
		}
		pfb_core_dns_notice('', PFB_DNS_STOPPED_NOTICE);
		return NULL;
	}
	if ($action === 'move' ? !$running || !str_contains($conf, "\n# takeover " . json_encode($takeover) . "\n") : !$moved) {
		pfb_dns_resolver_hook_stage();
		services_unbound_configure(FALSE);
		if (!str_contains((string) @file_get_contents("{$pfb['dnsbldir']}/unbound.conf"), PFB_DNS_PROXY_MARKER)) {
			$why = "pfSense regenerated the DNS Resolver without pfB-DNS's Resolver hook";
			pfb_dns_resolver_move_notice($why);
			return $action === 'move' ? $why : NULL;
		}
	}
	if ($action === 'start') {
		$held = TRUE;
	} else {
		pfb_core_dns_notice('', PFB_DNS_STOPPED_NOTICE);
	}
	return NULL;
}

/**
 * The admin stopped the service (issue #4672): while pfB-DNS is on, nothing answers on port 53, and a notice on this box says so; also in
 * Standalone with the Resolver disabled, where there is no Unbound to hold.
 */
function pfb_core_stopped(): void {
	pfb_core_unbound('start', $held);
	if ($held || (!config_path_enabled('unbound') && pfb_dns_proxy_standalone_serves())) {
		pfb_dns_proxy_notify(PFB_DNS_STOPPED_NOTICE, 'pfB-DNS is stopped: nothing answers DNS on port 53 until the pfBlockerNG Core service starts again. ' .
		    'Start pfb_core in Status > Services, or turn pfB-DNS off in Firewall > pfBlockerNG > DNS > General.',
		    '/pfblockerng/pfblockerng_dns_general.php', TRUE);
	}
}

/** pfB-DNS's own notice $id (issue #4298: the forwarding fallback): filed with $text, closed by ''. */
function pfb_core_dns_notice(string $text, string $id = 'pfBlockerNG pfB-DNS', string $url = '/pfblockerng/pfblockerng_dns_general.php'): void {
	if ($text !== '') {
		pfb_dns_proxy_notify($id, $text, $url);
		return;
	}
	foreach (get_notices() ?: [] as $key => $row) {
		if (($row['id'] ?? NULL) === htmlentities($id)) {
			close_notice($key);
		}
	}
}

/** The Outpost's safe-mode notice (issue #4451): Core exited too often and runs for DNS only. */
const PFB_CORE_SAFE_MODE_NOTICE = 'pfBlockerNG Core safe mode';

/**
 * Core's crash-loop safe mode (issue #4451), as the Outpost's crash file holds it: since when (Unix seconds) and Core's last exit;
 * NULL while Core runs with every part (no file, a file without safe mode, or one the Outpost would not read either).
 *
 * @return ?array{since: int, last: string}
 */
function pfb_core_safe_mode(): ?array {
	global $pfb;
	$crashes = json_decode((string) @file_get_contents($pfb['core_crash_file']), TRUE);
	$since = is_array($crashes) ? ($crashes['safe'] ?? 0) : 0;
	return is_int($since) && $since > 0 ? ['since' => $since, 'last' => (string) ($crashes['last'] ?? '')] : NULL;
}

/**
 * Resets safe mode (issue #4451; the GUI, `pfblockerng.inc core_reset` and the package install): the crash count goes, the notice
 * closes and, unless $restart is FALSE (the install restarts the service itself), the Outpost restarts and starts Core with every part again. TRUE
 * when safe mode was on.
 */
function pfb_core_safe_mode_reset(bool $restart = TRUE): bool {
	global $pfb;
	$wasSafe = pfb_core_safe_mode() !== NULL;
	unlink_if_exists($pfb['core_crash_file']);
	pfb_core_dns_notice('', PFB_CORE_SAFE_MODE_NOTICE);
	if ($restart) {
		// not restart_service(): between two starts of the DNS-only Core there is no Core pid, and it would only start, a no-op while the Outpost lives
		mwexec(PFB_CORE_RCFILE . ' restart');
	}
	return $wasSafe;
}

/**
 * Every projection Core reads through its settings adapter, in the protocol's order (issue #3937): `dns`, then each feed projection
 * as `groups`, config.xml's groups that project (pfb_core_feed_groups()) with their feeds, in config order, then `schedule` (issue #3941)
 * the read-only `ingest` (issue #3975), then the table-driven projections (pfb_core_table_projections(), issue #4031) and `feeds/geoip`
 * (pfb_core_geoip_groups(), issue #4031), the read-only `hooks` (pfb_core_hooks_settings()), the read-only `maintenance` (issue #3996), and the read-only
 * `pfbdns`, `crowdsec` (issue #4303), `events` (issue #4724) and `credentials` (issue #4983), then `policy/clients` (issue #1621).
 *
 * @param ?callable(): array<string, string> $interfaces realif => IPv4 address; pfb_core_interface_addresses() by default (a test seam)
 * @return array<string, array<string, mixed>>
 */
function pfb_core_settings(?callable $interfaces = NULL): array {
	$settings = ['dns' => pfb_core_dns_settings()];
	foreach (array_keys(PFB_CORE_FEED_SECTIONS) as $projection) {
		$groups = [];
		foreach (pfb_core_feed_groups($projection, $interfaces ?? 'pfb_core_interface_addresses') as $group) {
			$group['feeds'] = array_values($group['feeds']);
			$groups[] = $group;
		}
		$settings[$projection] = ['groups' => $groups];
	}
	$settings['schedule'] = pfb_core_schedule_settings($settings);
	$settings['ingest'] = pfb_core_ingest_settings();
	$tables = pfb_core_table_projections();
	$table = static fn(string $id): array => pfb_core_table_read($tables[$id], $interfaces ?? 'pfb_core_interface_addresses');
	$settings += ['policy/ip' => $table('policy/ip'), 'feeds/geoip' => ['groups' => pfb_core_geoip_groups()], 'policy/dnsbl' => $table('policy/dnsbl'),
		'extras' => $table('extras')];
	$settings['hooks'] = pfb_core_hooks_settings();
	$settings['maintenance'] = pfb_core_maintenance_settings();
	$settings['pfbdns'] = pfb_core_pfbdns_settings();
	$settings['crowdsec'] = pfb_core_crowdsec_settings();
	$settings['events'] = pfb_core_events_settings();
	$settings['spoa'] = pfb_core_spoa_settings();
	$settings['credentials'] = pfb_core_credentials_settings();
	$settings['policy/clients'] = pfb_core_policy_clients_settings();
	return $settings;
}

/**
 * The fields of the `policy/clients` projection (issue #1621), nested tables for pfb_core_table_faults(). They hold a value to its
 * shape alone: whether its parts fit together is Core's to say (go/pfb_core/clientpolicy).
 *
 * @return array<string, array{0: string, 1: string, 2: mixed}>
 */
function pfb_core_policy_clients_fields(): array {
	$matches = static fn(string $pattern): array => ['', 'string', static fn(string $v): bool => preg_match($pattern, $v) === 1];
	$name = $matches('/^[^\p{C}<>"]{1,128}$/Du');
	$id = $matches('/^[A-Za-z0-9._-]{1,128}$/D');
	$nameOrNone = $matches('/^[^\p{C}<>"]{0,128}$/Du');
	$text = $matches('/^[^\p{C}<>"]*$/Du');
	$list = static fn(string $key, array $fields): array => ['', 'objects', [$key, $fields]];
	$refs = static fn(string $field): array => $list($field, [$field => $name]);
	return [
		'users'      => $list('name', ['name' => $name, 'description' => $text, 'identifiers' => $refs('identifier')]),
		'userGroups' => $list('id', ['id' => $id, 'name' => $name, 'description' => $text,
			'users' => $refs('user'), 'networks' => $refs('network'), 'aliases' => $list('alias', ['alias' => $name, 'label' => $nameOrNone])]),
		'policies'   => $list('id', ['id' => $id, 'name' => $name, 'description' => $text, 'enabled' => ['', 'toggle', NULL], 'userGroups' => $refs('group'),
			'schedule' => $nameOrNone, 'scheduleLabel' => $nameOrNone, 'bypassAll' => ['', 'toggle', NULL], 'dnsblGroups' => $refs('group')] + pfb_core_policy_content_fields()),
		'policyOnlyGroups' => $refs('group'),
	];
}

/**
 * The fields of what one Group Policy decides by beside its DNSBL groups (issue #1621), named as Baseline's own settings in `dns` and
 * `policy/dnsbl` where they say the same, and held to the same shape.
 *
 * @return array<string, array{0: string, 1: string, 2: mixed}>
 */
function pfb_core_policy_content_fields(): array {
	$toggle = ['', 'toggle', NULL];
	$list = static fn(string $key, string $pattern, ?callable $also = NULL): array => ['', 'objects', [$key, [$key => ['', 'string',
		static fn(string $v): bool => preg_match($pattern, $v) === 1 && ($also === NULL || $also($v))]]]];
	$domain = $list('domain', '/^[a-z0-9_.-]{1,254}$/D', static fn(string $v): bool => str_contains($v, '.') && !str_contains($v, '..')
		&& max(array_map('strlen', explode('.', $v))) <= 63);
	$regex = $list('pattern', '/^[^\p{C}\p{Z}#](?:[^\p{C}]*[^\p{C}\p{Z}])?$/Du');
	$listed = '/^[^\p{C}\p{Z},]+$/Du';
	$enum = static fn(string ...$tokens): array => ['', 'enum', array_fill_keys($tokens, '')];
	// a feature the policy switches on, or off there and in every later policy and Baseline, or leaves to the next one
	$feature = $enum('fallthrough', 'on', 'off');
	return [
		'permit'                => $domain,
		'deny'                  => $domain,
		'permitRegex'           => $regex,
		'denyRegex'             => $regex,
		'regex'                 => $feature,
		'tldWildcard'           => $feature,
		'tldExclusions'         => $list('domain', '/^[^\p{C}\p{Z}A-Z#]+$/Du'),
		'tldAllow'              => $feature,
		'tldAllowList'          => $list('tld', $listed),
		'top1m'                 => $feature,
		'top1mCount'            => ['', 'range', [1, 1000000, 1000]],
		'top1mInclusions'       => $list('tld', '/^[A-Za-z0-9_-]+$/D'),
		'idnMode'               => $enum('fallthrough', 'off', 'confusable', 'on'),
		'idnBlockMalicious'     => $toggle,
		'idnEscalateSuspicious' => $toggle,
		'cnameValidation'       => $feature,
		'noAaaa'                => $feature,
		'noAaaaList'            => $list('domain', '/^\.?[\x21\x22\x24\x26-\x2b\x2d\x2f-\x40\x5b-\x7e][\x21\x22\x24\x26-\x2b\x2d-\x40\x5b-\x7e]*$/D'),
		'safeSearch'            => $feature,
		'safeSearchYoutube'     => $enum('fallthrough', 'Disable', 'Moderate', 'Strict'),
		'safeSearchDoh'         => $feature,
		'safeSearchDohList'     => $list('host', $listed),
		'logging'               => $enum(...PFB_DNSBL_CONCRETE_MECHANISMS),
	];
}

/**
 * The `policy/clients` projection: the JSON document in dnsbl/pfb_client_policies (base64), or its lists empty for none. One that does
 * not read, or has another shape, reads as none too and the log says so: Core would refuse it, and every other setting with it.
 *
 * @return array<string, list<array<string, mixed>>>
 */
function pfb_core_policy_clients_settings(): array {
	$fields = pfb_core_policy_clients_fields();
	$stored = pfb_core_table_text('dnsbl/pfb_client_policies');
	if ($stored !== '') {
		$value = json_decode((string) base64_decode($stored, TRUE), TRUE);
		if (pfb_core_table_faults($value, $fields, 'policy/clients') === []) {
			return pfb_core_table_ordered($value, $fields);
		}
		pfb_logger("\nThe stored client policies cannot be read: no User, User Group or Group Policy is in force\n", 2);
	}
	return array_fill_keys(array_keys($fields), []);
}

/** The text dnsbl/pfb_client_policies holds for $clients, which pfb_core_policy_clients_settings() reads back; '' for none. */
function pfb_core_policy_clients_stored(array $clients): string {
	return array_filter($clients) === [] ? '' : base64_encode((string) json_encode($clients, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
}

/**
 * $value with the fields of each object in the order of their table, whatever order they came in: Core sorts them, and a comparison
 * or the revision must not see that as a change.
 *
 * @param array<string, mixed> $value a value pfb_core_table_faults() accepts
 * @param array<string, array{0: string, 1: string, 2: mixed}> $fields
 * @return array<string, mixed>
 */
function pfb_core_table_ordered(array $value, array $fields): array {
	$ordered = [];
	foreach ($fields as $name => [, $kind, $arg]) {
		$ordered[$name] = $kind === 'objects' ? array_map(static fn(array $item): array => pfb_core_table_ordered($item, $arg[1]), $value[$name]) : $value[$name];
	}
	return $ordered;
}

/**
 * The read-only `credentials` projection (issue #4983): config.xml's credential sets, in order, as values by field, without an unusable or
 * repeated id or name; a value no request can carry reads as none. A field the catalog renamed (`was`) is there by each of its names.
 * The values are secrets: Core's API hides them, not this read.
 *
 * @return array{sets: list<array{id: string, values: list<array{name: string, value: string}>}>}
 */
function pfb_core_credentials_settings(): array {
	$sets = [];
	$catalog = NULL;
	foreach (PfbConfig::readSection(PFB_SECTIONS['credentials']) as $stored) {
		$id = is_array($stored) ? $stored['id'] ?? NULL : NULL;
		if (!is_string($id) || preg_match('/^[A-Za-z0-9_-]{1,64}$/D', $id) !== 1 || isset($sets[$id])) {
			continue;
		}
		$values = [];
		foreach (is_array($stored['item'] ?? NULL) ? $stored['item'] : [] as $item) {
			$name = is_array($item) ? $item['name'] ?? NULL : NULL;
			if (is_string($name) && preg_match('/^[A-Za-z0-9_]+$/D', $name) === 1 && !isset($values[$name])) {
				$value = $item['value'] ?? NULL;
				$values[$name] = ['name' => $name, 'value' => is_string($value) && preg_match('/^[^\x00-\x1f\x7f]*$/Du', $value) === 1 ? $value : ''];
			}
		}
		$catalog ??= pfb_catalog_credentials();
		foreach ($catalog[$id]['fields'] ?? [] as $name => $field) {
			$names = [$name, ...$field['was'] ?? []];
			$held = $values[$name] ?? array_values(array_intersect_key($values, array_flip($names)))[0] ?? NULL;
			foreach ($held === NULL ? [] : $names as $alias) {
				$values[$alias] ??= ['name' => $alias, 'value' => $held['value']];
			}
		}
		$sets[$id] = ['id' => $id, 'values' => array_values($values)];
	}
	return ['sets' => array_values($sets)];
}

/**
 * The read-only `events` projection (issue #4724): what Core makes its event logs by, from the General, IP and Reputation pages.
 *
 * @return array<string, bool|string>
 */
function pfb_core_events_settings(): array {
	return [
		'syslog'   => PfbConfig::read('gen/log_syslog') === PfbToggle::On,
		'rdns'     => pfb_resolve_enabled(),
		'asn'      => PfbConfig::read('ip/asn_reporting') !== 'disabled'
		    || !empty(PfbConfig::readSection(PFB_SECTIONS['ip'])['asn_token']),
		'etHeader' => trim((string) config_get_path(PFB_SECTIONS['rep'] . '/et_header', '')),
	];
}

/**
 * realif => its IPv4 address ('' when it has none), for every interface the Groups editor offers as a Source Interface (issue #3937).
 *
 * @return array<string, string>
 */
function pfb_core_interface_addresses(): array {
	$addresses = [];
	foreach (array_keys(get_configured_interface_list_by_realif()) as $realif) {
		$addresses[(string) $realif] = (string) find_interface_ip($realif);
	}
	return $addresses;
}

/** The feed formats of a group type (the Groups editor's choices). @return list<string> */
function pfb_core_feed_formats(string $gtype): array {
	return $gtype === 'dnsbl' ? ['auto', 'rsync'] : ['auto', 'geoip', 'regex', 'whois', 'asn', 'rsync'];
}

/** A group name the download path takes: a word, at most 24 characters for an IP group (its alias is pfB_<name>_v4). */
function pfb_core_feed_name_valid(mixed $name, string $gtype): bool {
	return is_string($name) && preg_match('/^[A-Za-z0-9_]+$/D', $name) === 1 && ($gtype === 'dnsbl' || strlen($name) <= 24);
}

/** A script name Core may run from its script directory (issue #3946): a file name that is not `.` or `..`, does not start with `-` and holds no `/` or control character. */
function pfb_core_script_name_valid(string $name): bool {
	return $name !== '' && $name !== '.' && $name !== '..' && $name[0] !== '-' && preg_match('/^[^\/\p{C}]+$/uD', $name) === 1;
}

/**
 * A non-ASN feed URL with the `&amp;` layers upstream 3.1.0_14 added on every save decoded, and how many it decoded (issue #4472):
 * `&amp;` becomes `&` again until none is left, so no layer is ever left over. Bounded by the URL itself: each pass shortens it by 4
 * bytes per `&amp;`, so there are fewer than strlen($url) / 4 passes. Only `&amp;` is a layer: any other entity, and `&amp` with no `;`,
 * is text the URL holds. An ASN source is returned as it is (the editor stores it htmlentities()d).
 *
 * @return array{0: string, 1: int}
 */
function pfb_feed_url_unescape_layers(string $url, string $format): array {
	$layers = 0;
	if (strtolower($format) === 'asn') {
		return [$url, 0];
	}
	while (str_contains($url, '&amp;')) {
		$url = str_replace('&amp;', '&', $url);
		$layers++;
	}
	return [$url, $layers];
}

/** A non-ASN feed URL with its `&amp;` layers decoded (issue #4472, pfb_feed_url_unescape_layers()). */
function pfb_feed_url_unescape(string $url, string $format): string {
	return pfb_feed_url_unescape_layers($url, $format)[0];
}

/**
 * A stored feed source as Core's [url, credentials] (issue #3937): an ASN source unescaped (the editor stores it htmlentities()d),
 * any other source with the `&amp;` layers of issue #4472 decoded, a local path as a file:// URL, and a scheme URL's userinfo (from
 * :// to the last @ before the first /, ? or #) split off.
 *
 * @return array{0: string, 1: string}
 */
function pfb_core_feed_url_read(string $stored, string $format): array {
	$url = $format === 'asn' ? html_entity_decode($stored) : pfb_feed_url_unescape($stored, $format);
	if (str_starts_with($url, '/')) {
		return ["file://{$url}", ''];
	}
	if (preg_match('/^([A-Za-z][A-Za-z0-9+.-]*:\/\/)([^\/?#]*)@/', $url, $m) === 1) {
		return [$m[1] . substr($url, strlen($m[0])), $m[2]];
	}
	return [$url, ''];
}

/**
 * Why Core's feed download would refuse a stored feed source, or NULL when it accepts it (issue #4510): Core's CheckFeedURL runs
 * the download's own gate over the settings' feed-host policy, so no PHP resolves a feed host. The source goes as Core reads it
 * (pfb_core_feed_url_read(), credentials left out). A Core that gives no verdict refuses: its download would not run either.
 */
function pfb_feed_url_core_refusal(string $source, string $format): ?string {
	$reply = pfb_core_call('CheckFeedURL', ['url' => pfb_core_feed_url_read($source, $format)[0], 'rsync' => $format === 'rsync'],
	    NULL, PFB_CORE_PAGE_TIMEOUT);
	$allowed = $reply['status'] === 200 ? $reply['body']['allowed'] ?? NULL : NULL;
	if (!is_bool($allowed)) {
		return 'the source could not be checked because the pfBlockerNG service did not answer; save again to retry';
	}
	return $allowed ? NULL : 'the source is not allowed: ' . (string) ($reply['body']['reason'] ?? '');
}

/** Core's url and credentials as the Groups editor stores the source: what pfb_core_feed_url_read() reads back (issue #3937). */
function pfb_core_feed_url_stored(string $url, string $credentials, string $format): string {
	$scheme = strpos($url, '://');
	if ($credentials !== '' && $scheme !== FALSE) {
		$url = substr($url, 0, $scheme + 3) . "{$credentials}@" . substr($url, $scheme + 3);
	}
	if (str_starts_with($url, 'file:///')) {
		$url = substr($url, 7);
	}
	return $format === 'asn' ? htmlentities($url) : $url;
}

/**
 * The faults of a native object against $fields (field => its check: NULL when the value is valid, else why not): an object holds
 * exactly those fields (issue #3937).
 *
 * @param array<string, callable(mixed): ?string> $fields
 * @return list<array{field: string, message: string}>
 */
function pfb_core_object_faults(mixed $object, array $fields, string $prefix): array {
	if (!is_array($object) || ($object !== [] && array_is_list($object))) {
		return [['field' => $prefix, 'message' => 'not an object']];
	}
	$faults = [];
	foreach (array_keys(array_diff_key($object, $fields)) as $name) {
		$faults[] = ['field' => "{$prefix}.{$name}", 'message' => 'no such field'];
	}
	foreach ($fields as $name => $check) {
		$message = array_key_exists($name, $object) ? $check($object[$name]) : 'required';
		if ($message !== NULL) {
			$faults[] = ['field' => "{$prefix}.{$name}", 'message' => $message];
		}
	}
	return $faults;
}

/** The formats of a feed that take no credential set: Core's list (checkCredential() in go/pfb_core/settings). */
const PFB_CORE_FEED_FORMATS_WITHOUT_SET = ['geoip', 'asn', 'whois', 'rsync'];

/** The request headers the download sets itself or that change how it is framed or routed: Core's list (go/pfb_core/feedcred). */
const PFB_CORE_FEED_RESERVED_HEADERS = ['accept-encoding', 'connection', 'content-length', 'expect', 'host', 'if-modified-since', 'if-none-match',
	'keep-alive', 'proxy-authorization', 'proxy-connection', 'range', 'te', 'trailer', 'transfer-encoding', 'upgrade'];

/**
 * Why a native feed cannot use a credential set as it asks to, NULL when it can or uses none (issue #4983): Core's rule (checkCredential()
 * in go/pfb_core/settings, feedcred.Check()), as Core refuses its whole settings over one feed that breaks it.
 *
 * @param array<string, mixed> $feed its fields each of their type
 */
function pfb_core_feed_credential_fault(array $feed): ?string {
	$basic = $feed['basicUser'] !== '' || $feed['basicPassword'] !== '';
	if ($feed['credential'] === '') {
		return $basic || $feed['headers'] !== [] ? 'headers and Basic credentials need a credential set' : NULL;
	}
	$host = preg_match('/^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\/?#]*/', $feed['url'], $m) === 1 ? $m[0] : '';
	$names = array_map(static fn(array $h): string => strtolower($h['name']), $feed['headers']);
	$field = static fn(string $v): bool => $v === '' || preg_match('/^[A-Za-z0-9_]+$/D', $v) === 1;
	return match (TRUE) {
		$feed['credentials'] !== ''
			=> 'a feed has a credential set or credentials of its own, not both',
		in_array($feed['format'], PFB_CORE_FEED_FORMATS_WITHOUT_SET, TRUE)
			=> 'a feed of this format takes no credential set',
		preg_match('/\{[A-Za-z0-9_]+\}/', $host === '' ? $feed['url'] : $host) === 1
			=> 'a credential field can stand only after the URL\'s host',
		($basic || $names !== []) && preg_match('/^https?:\/\//i', $host) !== 1
			=> 'headers and Basic credentials need an http:// or https:// URL',
		!$field($feed['basicUser']) || !$field($feed['basicPassword'])
			=> 'a Basic credential names a credential field',
		array_filter($names, static fn(string $n): bool => preg_match('/^[a-z0-9!#$%&\'*+.^_`|~-]+$/D', $n) !== 1) !== []
			=> 'a header\'s name is not valid',
		array_intersect($names, PFB_CORE_FEED_RESERVED_HEADERS) !== []
			=> 'a header is set by the download itself',
		count(array_unique($names)) !== count($names)
			=> 'a header is given twice',
		$basic && in_array('authorization', $names, TRUE)
			=> 'an Authorization header and Basic credentials exclude each other',
		array_filter($feed['headers'], static fn(array $h): bool => preg_match('/^[^\x00-\x1f\x7f]*$/Du', $h['value']) !== 1) !== []
			=> 'a header\'s value holds a control character',
		default => NULL,
	};
}

/**
 * The faults of one native feed of a $gtype group (issue #3937): a word header that is not reserved, its type's tokens, url and
 * credentials free of control characters and < > ", a url (without the _API_KEY_ placeholder) unless the feed is disabled, a url
 * and credentials that read back as they are once stored, and a use of a credential set that Core accepts (issue #4983).
 *
 * @return list<array{field: string, message: string}>
 */
function pfb_core_feed_faults(mixed $feed, string $gtype, string $prefix, bool $stored = FALSE): array {
	$text = static fn(mixed $v): ?string => is_string($v) && preg_match('/[\p{C}<>"]/u', $v) === 0 ? NULL : 'holds a control character, < > or "';
	$string = static fn(mixed $v): ?string => is_string($v) ? NULL : 'not a string';
	$fields = [
		// a header as stored goes to Core as it is (issue #3977: Core strips what is not a word character); Core writes a word
		'header'      => static fn(mixed $v): ?string => is_string($v) && $v !== '' && ($stored || preg_match('/^[A-Za-z0-9_]+$/D', $v) === 1)
			&& pfb_header_reserved_error($v) === '' ? NULL : 'not a word, or reserved',
		'state'       => static fn(mixed $v): ?string => is_string($v) && isset(PFB_CORE_FEED_STATES[$v]) ? NULL : 'not a valid value',
		'format'      => static fn(mixed $v): ?string => in_array($v, pfb_core_feed_formats($gtype), TRUE) ? NULL : 'not a valid value',
		'url'         => $text,
		'credentials' => $text,
		'credential'  => static fn(mixed $v): ?string => is_string($v) && preg_match('/^[A-Za-z0-9_-]{0,64}$/D', $v) === 1 ? NULL : 'not a valid value',
		'basicUser'     => $string,
		'basicPassword' => $string,
		'headers'     => static fn(mixed $v): ?string => is_array($v) && array_is_list($v) && array_filter($v, static fn(mixed $h): bool => !is_array($h)
			|| count($h) !== 2 || !is_string($h['name'] ?? NULL) || !is_string($h['value'] ?? NULL)) === [] ? NULL : 'not a list of name and value',
	];
	if ($gtype === 'dnsbl') {
		$fields['action'] = static fn(mixed $v): ?string => in_array($v, ['deny', 'permit'], TRUE) ? NULL : 'not a valid value';
	}
	$faults = pfb_core_object_faults($feed, $fields, $prefix);
	if ($faults !== [] || !is_array($feed)) {
		return $faults;
	}
	$credential = pfb_core_feed_credential_fault($feed);
	if ($credential !== NULL) {
		$faults[] = ['field' => "{$prefix}.credential", 'message' => $credential];
	} elseif ($feed['state'] !== 'disabled' && ($feed['url'] === '' || str_contains($feed['url'], '_API_KEY_'))) {
		$faults[] = ['field' => "{$prefix}.url", 'message' => 'a feed that is not disabled needs a url without the _API_KEY_ placeholder'];
	} elseif ($feed['format'] !== 'asn' && (str_contains($feed['url'], '&amp;') || str_contains($feed['credentials'], '&amp;'))) {
		// issue #4472: a stored &amp; in the url or its credentials is read back as & (pfb_feed_url_unescape()), so it is refused, saying why
		foreach (['url', 'credentials'] as $field) {
			if (str_contains($feed[$field], '&amp;')) {
				$faults[] = ['field' => "{$prefix}.{$field}", 'message' => 'holds the HTML entity &amp;, which is read back as &: write & (or %26amp; if the server needs that text)'];
			}
		}
	} elseif (pfb_core_feed_url_read(pfb_core_feed_url_stored($feed['url'], $feed['credentials'], $feed['format']), $feed['format']) !== [$feed['url'], $feed['credentials']]) {
		$faults[] = ['field' => "{$prefix}.url", 'message' => 'does not read back as written: credentials need a scheme:// url without userinfo, a local path is a file:/// url'];
	}
	return $faults;
}

/**
 * One stored group's feeds as Core's native feeds, keyed by row index (issue #3937): each token as the download path reads it, and
 * a row that breaks a rule of pfb_core_feed_faults() or repeats a header before it left out.
 *
 * @param array<mixed> $stored
 * @return array<int, array<string, mixed>>
 */
function pfb_core_feed_rows_native(array $stored, string $gtype): array {
	$feeds = $headers = [];
	foreach (is_array($stored['row'] ?? NULL) ? $stored['row'] : [] as $r => $row) {
		if (!is_array($row)) {
			continue;
		}
		$cell = static fn(string $key): string => is_scalar($row[$key] ?? NULL) ? (string) $row[$key] : '';
		$format = strtolower($cell('format'));
		$format = in_array($format, pfb_core_feed_formats($gtype), TRUE) ? $format : 'auto';
		[$url, $credentials] = pfb_core_feed_url_read($cell('url'), $format);
		$feed = ['header' => $cell('header'), 'state' => array_search($cell('state'), PFB_CORE_FEED_STATES, TRUE) ?: 'enabled', 'format' => $format,
			'url' => $url, 'credentials' => $credentials, 'credential' => $cell('credential'), 'basicUser' => $cell('basic_user'),
			'basicPassword' => $cell('basic_password'), 'headers' => []];
		// An entry that is no header keeps its place, without a name: the row then does not project, as no request is sent without a header
		foreach (is_array($row['headers']['item'] ?? NULL) ? $row['headers']['item'] : [] as $header) {
			$part = static fn(string $key): string => is_array($header) && is_string($header[$key] ?? NULL) ? $header[$key] : '';
			$feed['headers'][] = ['name' => $part('name'), 'value' => $part('value')];
		}
		if ($gtype === 'dnsbl') {
			$feed['action'] = ($row['action'] ?? NULL) === 'Permit' ? 'permit' : 'deny';
		}
		if (!isset($headers[$feed['header']]) && pfb_core_feed_faults($feed, $gtype, '', TRUE) === []) {
			$feeds[$r] = $feed;
			$headers[$feed['header']] = TRUE;
		}
	}
	return $feeds;
}

/** The list classes Core reads of an IP group or a GeoIP continent (issue #4031): where the apply pass keeps the list, `none` for a Disabled group. */
const PFB_CORE_LIST_CLASSES = ['none', 'deny', 'permit', 'match', 'native'];

/**
 * The list class of a group or continent whose valid action is $action, from its stored keys (issue #4031): the folder pfb_determine_list_detail()
 * builds its list in. A Disabled one has none, an Advanced Inbound/Outbound inversion (stored on, any case) forces native, else the action
 * says: Match, Permit, Deny, or Alias_Native.
 *
 * @param array<mixed> $stored
 */
function pfb_core_list_class(string $action, array $stored): string {
	return match (TRUE) {
		$action === 'Disabled'                                                                                                         => 'none',
		pfb_dnsbl_toggle_enabled($stored['autoaddrnot_in'] ?? '') || pfb_dnsbl_toggle_enabled($stored['autoaddrnot_out'] ?? '') => 'native',
		str_contains($action, 'Match')                                                                                                 => 'match',
		str_contains($action, 'Permit')                                                                                                => 'permit',
		str_contains($action, 'Deny')                                                                                                  => 'deny',
		default                                                                                                                        => 'native',
	};
}

/**
 * One stored group as Core's native group (issue #3937), its `feeds` keyed by row index (pfb_core_feed_rows_native()): each token as
 * the download path reads it (an invalid action is Disabled, an unknown frequency Never, a script its file name or none, a custom
 * list as valid UTF-8). NULL when its Source Interface names an interface with no IPv4 address or none that exists: such a group
 * has no address to bind, and the default route is not one (issue #3946).
 *
 * @param array<mixed> $stored
 * @param callable(): array<string, string> $interfaces
 * @return ?array<string, mixed>
 */
function pfb_core_feed_group_native(array $stored, string $gtype, callable $interfaces): ?array {
	$text = static fn(string $key): string => is_scalar($stored[$key] ?? NULL) ? (string) $stored[$key] : '';
	$script = static function (string $path): string {
		$name = basename($path);
		return pfb_core_script_name_valid($name) ? $name : '';
	};
	$srcint = $text('srcint');
	$bindAddress = match ($srcint) { '' => '', 'lo0' => '127.0.0.1', default => $interfaces()[$srcint] ?? '' };
	if ($srcint !== '' && $bindAddress === '') {
		return NULL;
	}
	$group = [
		'name'            => $text('aliasname'),
		'action'          => pfb_group_action_valid($stored['action'] ?? NULL, $gtype) ? $stored['action'] : 'Disabled',
		'updateFrequency' => in_array($stored['cron'] ?? NULL, PFB_CORE_FEED_CRON, TRUE) ? $stored['cron'] : 'Never',
		'bindAddress'     => $bindAddress,
		'preScript'       => $script($text('script_pre')),
		'postScript'      => $script($text('script_post')),
		'customList'      => mb_scrub((string) base64_decode($text('custom')), 'UTF-8'),
	];
	if ($gtype === 'ipv4') {
		$cidr = $text('suppression_cidr');
		$group['suppressionCidr'] = ctype_digit($cidr) && (int) $cidr <= 32 ? (int) $cidr : 0;
	}
	if ($gtype !== 'dnsbl') {
		$group['whoisConvert'] = ($stored['whois_convert'] ?? NULL) === 'on';
		$group['listClass'] = pfb_core_list_class($group['action'], $stored);
	}
	$group['feeds'] = pfb_core_feed_rows_native($stored, $gtype);
	return $group;
}

/**
 * config.xml's groups of $projection as Core's native groups, keyed by their index in the section (issue #3937): a name and a header
 * go as stored, for Core to sanitise (issue #3977); a group with no name, an IP group named over 24 characters, one that repeats the
 * name of an earlier group, or one whose Source Interface does not resolve (pfb_core_feed_group_native()) does not project. A name or a header an earlier group holds stays that group's, whether or
 * not it projects, so hiding a group never promotes a later duplicate (issue #3946).
 *
 * @param callable(): array<string, string> $interfaces
 * @return array<int, array<string, mixed>>
 */
function pfb_core_feed_groups(string $projection, callable $interfaces): array {
	$gtype = substr($projection, 6);
	$section = config_get_path('installedpackages/' . PFB_CORE_FEED_SECTIONS[$projection] . '/config', []);
	$groups = $named = $seen = [];
	foreach (is_array($section) ? $section : [] as $n => $stored) {
		// a name as stored goes to Core as it is (issue #3977: Core strips what is not a word character)
		$name = $stored['aliasname'] ?? NULL;
		if (!is_array($stored) || !is_string($name) || $name === '' || ($gtype !== 'dnsbl' && strlen($name) > 24) || isset($named[$name])) {
			continue;
		}
		$named[$stored['aliasname']] = TRUE;
		$group = pfb_core_feed_group_native($stored, $gtype, $interfaces);
		// A header names one file in the type's directory: an earlier group's feed has it
		$feeds = array_filter($group['feeds'] ?? pfb_core_feed_rows_native($stored, $gtype), static fn(array $feed): bool => !isset($seen[$feed['header']]));
		$seen += array_fill_keys(array_column($feeds, 'header'), TRUE);
		if ($group !== NULL) {
			$group['feeds'] = $feeds;
			$groups[$n] = $group;
		}
	}
	return $groups;
}

/**
 * Every feed header of $groups (native groups, as pfb_core_feed_groups() gives them), in order.
 *
 * @param array<int|string, array<string, mixed>> $groups
 * @return list<string>
 */
function pfb_core_feed_headers(array $groups): array {
	return array_merge([], ...array_map(static fn(array $g): array => array_column($g['feeds'], 'header'), array_values($groups)));
}

/**
 * The faults of Core's value for a feed projection (issue #3937): exactly `groups`, a list of groups with unique names that no stored
 * group the read left out holds, each with exactly its type's fields within their rules, and its feeds as pfb_core_feed_faults() checks
 * them, with unique headers that no stored row the read left out holds (issue #3946).
 *
 * @param callable(): array<string, string> $interfaces
 * @return list<array{field: string, message: string}>
 */
function pfb_core_feed_projection_faults(mixed $value, string $projection, callable $interfaces): array {
	$gtype = substr($projection, 6);
	$list = static fn(mixed $v): ?string => is_array($v) && array_is_list($v) ? NULL : 'not a list';
	$faults = pfb_core_object_faults($value, ['groups' => $list], $projection);
	if ($faults !== [] || !is_array($value)) {
		return $faults;
	}
	$script = static fn(mixed $v): ?string => $v === '' || (is_string($v) && pfb_core_script_name_valid($v)) ? NULL
		: 'not a file name: not "." or "..", no leading "-", no "/" or control character';
	$fields = [
		'name'            => static fn(mixed $v): ?string => pfb_core_feed_name_valid($v, $gtype) ? NULL : 'not a word (of at most 24 characters for an IP group)',
		'action'          => static fn(mixed $v): ?string => pfb_group_action_valid($v, $gtype) ? NULL : 'not a valid value',
		'updateFrequency' => static fn(mixed $v): ?string => in_array($v, PFB_CORE_FEED_CRON, TRUE) ? NULL : 'not a valid value',
		'bindAddress'     => static fn(mixed $v): ?string => is_string($v) && ($v === '' || $v === '127.0.0.1' || in_array($v, $interfaces(), TRUE))
			? NULL : 'no interface holds this IPv4 address',
		'preScript'       => $script,
		'postScript'      => $script,
		'customList'      => static fn(mixed $v): ?string => is_string($v) ? NULL : 'not a string',
	];
	if ($gtype === 'ipv4') {
		$fields['suppressionCidr'] = static fn(mixed $v): ?string => is_int($v) && $v >= 0 && $v <= 32 ? NULL : 'not an integer from 0 to 32';
	}
	if ($gtype !== 'dnsbl') {
		$fields['whoisConvert'] = static fn(mixed $v): ?string => is_bool($v) ? NULL : 'not a bool';
		// Derived from the stored keys the Outpost owns (pfb_core_list_class()): a client's value is checked and never stored
		$fields['listClass'] = static fn(mixed $v): ?string => in_array($v, PFB_CORE_LIST_CLASSES, TRUE) ? NULL : 'not a valid value';
	}
	$fields['feeds'] = $list;
	$names = $headers = [];
	$section = config_get_path('installedpackages/' . PFB_CORE_FEED_SECTIONS[$projection] . '/config', []);
	$current = pfb_core_feed_groups($projection, $interfaces);
	$byName = array_combine(array_column($current, 'name'), array_keys($current));
	// What the read left out still holds its name and its headers in config.xml, and Core may repeat neither
	$section = is_array($section) ? $section : [];
	$storedNames = array_column($section, 'aliasname');
	$storedHeaders = array_column(array_merge([], ...array_filter(array_column($section, 'row'), 'is_array')), 'header');
	$projectedHeaders = pfb_core_feed_headers($current);
	foreach ($value['groups'] as $i => $group) {
		$prefix = "{$projection}.groups[{$i}]";
		$faults = array_merge($faults, pfb_core_object_faults($group, $fields, $prefix));
		if (!is_array($group)) {
			continue;
		}
		$name = is_string($group['name'] ?? NULL) ? $group['name'] : '';
		if ($name !== '' && isset($names[$name])) {
			$faults[] = ['field' => "{$prefix}.name", 'message' => 'not unique'];
		}
		$names[$name] = TRUE;
		if ($name !== '' && !isset($byName[$name]) && in_array($name, $storedNames, TRUE)) {
			$faults[] = ['field' => "{$prefix}.name", 'message' => 'a stored group of this name does not project: edit it on the Groups page'];
		}
		$feeds = is_array($group['feeds'] ?? NULL) && array_is_list($group['feeds']) ? $group['feeds'] : [];
		foreach ($feeds as $j => $feed) {
			$faults = array_merge($faults, pfb_core_feed_faults($feed, $gtype, "{$prefix}.feeds[{$j}]"));
			$header = is_array($feed) && is_string($feed['header'] ?? NULL) ? $feed['header'] : '';
			if ($header !== '' && isset($headers[$header])) {
				$faults[] = ['field' => "{$prefix}.feeds[{$j}].header", 'message' => "not unique in {$projection}: a header names one file of the type"];
			}
			// A row of the group's own that does not project would be the one that stays when the header comes to this group
			$n = $byName[$name] ?? NULL;
			$ownHidden = $n !== NULL && !in_array($header, array_column($current[$n]['feeds'], 'header'), TRUE)
				&& in_array($header, array_column(is_array($section[$n]['row'] ?? NULL) ? $section[$n]['row'] : [], 'header'), TRUE);
			if ($header !== '' && ($ownHidden || (!in_array($header, $projectedHeaders, TRUE) && in_array($header, $storedHeaders, TRUE)))) {
				$faults[] = ['field' => "{$prefix}.feeds[{$j}].header", 'message' => 'a stored row of this header does not project: edit or remove it on the Groups page'];
			}
			$headers[$header] = TRUE;
		}
		// The apply path ignores every row of a group whose first row has no source: a feed added to one would never be downloaded
		$n = $byName[$name] ?? NULL;
		$first = $n === NULL ? NULL : ($section[$n]['row'][0] ?? NULL);
		if (is_array($first) && ($first['url'] ?? '') === ''
		    && array_diff(array_column(array_filter($feeds, 'is_array'), 'header'), array_column($current[$n]['feeds'], 'header')) !== []) {
			$faults[] = ['field' => "{$prefix}.feeds", 'message' => 'the group\'s first row has no source, so pfBlockerNG ignores every row of it: remove that row on the Groups page before adding a feed'];
		}
	}
	return $faults;
}

/**
 * A stored group with Core's $wanted native group merged in (issue #3937): the config.xml key of every field whose native value
 * differs from $current (what the read gives for $stored; [] for a new group), and the feeds matched by header the same way: a new
 * one appended with its projected keys only, a projected one $wanted lacks deleted, every other row left where it is.
 *
 * @param array<mixed> $stored
 * @param array<string, mixed> $current
 * @param array<string, mixed> $wanted a group pfb_core_feed_projection_faults() accepts
 * @param callable(): array<string, string> $interfaces
 * @param array<string, string> $renamed stored header => the header Core sanitised it to (issue #3977)
 * @return array<mixed>
 */
function pfb_core_feed_group_patch(array $stored, array $current, array $wanted, callable $interfaces, array $renamed = []): array {
	$keys = [
		'name'            => ['aliasname', $wanted['name']],
		'action'          => ['action', $wanted['action']],
		'updateFrequency' => ['cron', $wanted['updateFrequency']],
		'bindAddress'     => ['srcint', match ($wanted['bindAddress']) {
			''          => '',
			'127.0.0.1' => 'lo0',
			default     => (string) array_search($wanted['bindAddress'], $interfaces(), TRUE),
		}],
		'preScript'       => ['script_pre', $wanted['preScript']],
		'postScript'      => ['script_post', $wanted['postScript']],
		'customList'      => ['custom', base64_encode($wanted['customList'])],
	];
	if (array_key_exists('suppressionCidr', $wanted)) {
		$keys['suppressionCidr'] = ['suppression_cidr', $wanted['suppressionCidr'] === 0 ? 'Disabled' : (string) $wanted['suppressionCidr']];
	}
	if (array_key_exists('whoisConvert', $wanted)) {
		$keys['whoisConvert'] = ['whois_convert', $wanted['whoisConvert'] ? 'on' : ''];
	}
	foreach ($keys as $field => [$key, $token]) {
		if ($wanted[$field] !== ($current[$field] ?? NULL)) {
			$stored[$key] = $token;
		}
	}

	$rows = is_array($stored['row'] ?? NULL) ? $stored['row'] : [];
	$was = $current['feeds'] ?? [];
	$merged = pfb_core_merge_keyed($rows, $was, $wanted['feeds'], 'header', 'header', static function (?int $r, array $feed) use ($rows, $was): array {
		$row = $r === NULL ? [] : $rows[$r];
		// A new row stores no key for a credential field left at its default
		$old = $r === NULL ? ['credential' => '', 'basicUser' => '', 'basicPassword' => '', 'headers' => []] : $was[$r];
		$url = pfb_core_feed_url_stored($feed['url'], $feed['credentials'], $feed['format']);
		// The order the Groups editor stores a row in; the stored url depends on the format too (an ASN source is escaped)
		$cells = ['format' => ['format', $feed['format']], 'state' => ['state', PFB_CORE_FEED_STATES[$feed['state']]], 'url' => ['url', $url],
			'credentials' => ['url', $url], 'header' => ['header', $feed['header']], 'credential' => ['credential', $feed['credential']],
			'basicUser' => ['basic_user', $feed['basicUser']], 'basicPassword' => ['basic_password', $feed['basicPassword']],
			'headers' => ['headers', $feed['headers'] === [] ? '' : ['item' => $feed['headers']]]];
		if (array_key_exists('action', $feed)) {
			$cells['action'] = ['action', ucfirst($feed['action'])];
		}
		foreach ($cells as $field => [$key, $token]) {
			if ($feed[$field] !== ($old[$field] ?? NULL) || ($key === 'url' && $feed['format'] !== ($old['format'] ?? NULL))) {
				$row[$key] = $token;
			}
		}
		return $row;
	}, $renamed);
	if ($merged !== array_values($rows)) {
		$stored['row'] = $merged;
	}
	return $stored;
}

/**
 * $stored (a section's groups or a group's rows) with Core's $wanted list merged in by key (issue #3937): the entries Core keeps take
 * the slots of the projected ones it keeps ($current, by stored index) in Core's order, each built by $patch(its stored index, the wanted entry);
 * new ones are appended (index NULL); every stored entry under a key Core dropped goes, the duplicates the read left out included; an
 * entry that does not project keeps its slot.
 *
 * @param array<mixed> $stored
 * @param array<int, array<string, mixed>> $current
 * @param list<array<string, mixed>> $wanted
 * @param callable(?int, array<string, mixed>): array<mixed> $patch
 * @param array<string, string> $renamed stored key => the key Core sanitised it to: Core's entry under the sanitised key is the stored one
 * @return list<mixed>
 */
function pfb_core_merge_keyed(array $stored, array $current, array $wanted, string $key, string $storedKey, callable $patch, array $renamed = []): array {
	$index = array_combine(array_column($current, $key), array_keys($current));
	// issue #3977: a key Core sanitised => the key stored; a stored key Core left out (renamed to '') keeps its entry as it is
	$was = array_flip(array_filter($renamed, static fn(string $clean): bool => $clean !== ''));
	$left = array_map('strval', array_keys(array_filter($renamed, static fn(string $clean): bool => $clean === '')));
	$kept = $new = [];
	foreach ($wanted as $entry) {
		$k = isset($index[$entry[$key]]) ? $entry[$key] : ($was[$entry[$key]] ?? $entry[$key]);
		$i = $index[$k] ?? NULL;
		unset($index[$k]);
		if ($i === NULL) {
			$new[] = $patch(NULL, $entry);
		} else {
			$kept[] = $patch($i, $entry);
		}
	}
	$dropped = array_values(array_diff(array_map('strval', array_keys($index)), $left));	// a key PHP made an int is its string
	$merged = $stored;
	$slots = array_keys(array_filter($current, static fn(array $c): bool => !in_array((string) $c[$key], [...$dropped, ...$left], TRUE)));
	foreach ($slots as $k => $slot) {
		$merged[$slot] = $kept[$k];
	}
	$merged = array_filter($merged, static fn(mixed $e): bool => !is_array($e) || !is_scalar($e[$storedKey] ?? NULL) || !in_array((string) $e[$storedKey], $dropped, TRUE));
	return array_values(array_merge($merged, $new));
}

/**
 * config.xml's section of $projection with Core's $wanted groups merged in (issue #3937), NULL when nothing would change: groups are
 * matched by name and patched (pfb_core_feed_group_patch()), a new one appended with its projected keys only, a projected one
 * $wanted lacks deleted; a group that does not project stays where it is.
 *
 * @param list<array<string, mixed>> $wanted groups pfb_core_feed_projection_faults() accepts
 * @param callable(): array<string, string> $interfaces
 * @return ?list<mixed>
 */
function pfb_core_feed_merge(string $projection, array $wanted, callable $interfaces, array $renamed = []): ?array {
	$section = config_get_path('installedpackages/' . PFB_CORE_FEED_SECTIONS[$projection] . '/config', []);
	$section = is_array($section) ? $section : [];
	$current = pfb_core_feed_groups($projection, $interfaces);
	$headers = $renamed['header'] ?? [];
	$merged = pfb_core_merge_keyed($section, $current, $wanted, 'name', 'aliasname', static fn(?int $n, array $group): array =>
		pfb_core_feed_group_patch($n === NULL ? [] : $section[$n], $n === NULL ? [] : $current[$n], $group, $interfaces, $headers), $renamed['name'] ?? []);
	// A header Core dropped from the type goes from every group: a duplicate the read left out never becomes it; a renamed one is
	// kept, and so is every header of a group Core left out (issue #3977)
	$left = array_keys(array_filter($renamed['name'] ?? [], static fn(string $clean): bool => $clean === ''));
	$leftGroups = array_filter($current, static fn(array $group): bool => in_array((string) $group['name'], array_map('strval', $left), TRUE));
	$dropped = array_diff(pfb_core_feed_headers($current), pfb_core_feed_headers($wanted), array_keys($headers), pfb_core_feed_headers($leftGroups));
	foreach ($merged as $n => $group) {
		if ($dropped !== [] && is_array($group) && is_array($group['row'] ?? NULL)) {
			$rows = array_values(array_filter($group['row'], static fn(mixed $row): bool => !is_array($row) || !in_array($row['header'] ?? NULL, $dropped, TRUE)));
			if ($rows !== array_values($group['row'])) {
				$merged[$n]['row'] = $rows;
			}
		}
	}
	return $merged === array_values($section) ? NULL : $merged;
}

/** A stored schedule token as the schedule projection reads it (a canonical decimal in range, a multiple of $step): else $default. */
function pfb_core_schedule_token(mixed $value, int $min, int $max, int $default, int $step = 1): int {
	$n = is_string($value) && preg_match('/^(?:0|[1-9][0-9]*)$/D', $value) === 1 ? (int) $value : -1;
	return $n >= $min && $n <= $max && $n % $step === 0 ? $n : $default;
}

/**
 * The index in $section of the first group of each name: the only one of that name the feed projections can project (a later one
 * never does, nor does the first when it is hidden, pfb_core_feed_groups()).
 *
 * @return array<string, int>
 */
function pfb_core_schedule_group_slots(mixed $section): array {
	$index = [];
	foreach (is_array($section) ? $section : [] as $n => $group) {
		if (is_array($group) && is_string($group['aliasname'] ?? NULL)) {
			$index[$group['aliasname']] ??= $n;
		}
	}
	return $index;
}

/**
 * A Blacklist provider's title, feed, username or password as Core takes it (issue #3978): a string of UTF-8 without a control
 * character or a BOM, the characters the GUI's free-text filter refuses (#1723); it goes into a transfer's URL or authorization.
 */
function pfb_core_text_ok(mixed $value): bool {
	return is_string($value) && preg_match('/[\p{Cc}\x{FEFF}]/u', $value) === 0;
}

/**
 * The Blacklist's items as Core's `categoryProviders`, keyed by their index in `item` (issues #3941, #3978): an item whose id is no
 * identity or holds a comma, that is Shallalist, has no feed, has categories outside [A-Za-z0-9_,.-], has a title, feed, username or
 * password that pfb_core_text_ok() refuses, or repeats an id before it, is left out. An absent title, username or password reads as
 * empty.
 *
 * @param array<mixed> $blacklist
 * @return array<int, array{id: string, selected: bool, categories: string, title: string, feed: string, username: string, password: string}>
 */
function pfb_core_schedule_providers(array $blacklist): array {
	$csv = $blacklist['blacklist_selected'] ?? NULL;
	$chosen = is_string($csv) && $csv !== '' ? array_flip(explode(',', $csv)) : [];
	$providers = $ids = [];
	foreach (is_array($blacklist['item'] ?? NULL) ? $blacklist['item'] : [] as $n => $item) {
		if (!is_array($item)) {
			continue;
		}
		$id = $item['xml'] ?? NULL;
		$categories = $item['selected'] ?? '';
		[$title, $feed, $username, $password] = array_map(static fn(string $key): ?string => ($item[$key] ?? NULL) === NULL ? ''
			: (pfb_core_text_ok($item[$key]) ? $item[$key] : NULL), ['title', 'feed', 'username', 'password']);
		if (pfb_blacklist_identity_valid($id) && !str_contains($id, ',') && $title !== NULL && $title !== 'Shallalist' && $feed !== NULL
		    && $feed !== '' && is_string($categories) && preg_match('/^[A-Za-z0-9_,.-]*$/D', $categories) === 1 && $username !== NULL
		    && $password !== NULL && !isset($ids[$id])) {
			$providers[$n] = ['id' => $id, 'selected' => isset($chosen[$id]), 'categories' => $categories, 'title' => $title, 'feed' => $feed,
				'username' => $username, 'password' => $password];
			$ids[$id] = TRUE;
		}
	}
	return $providers;
}

/**
 * Core's native `schedule` (issue #3941, docs/misc/core-api-protocol.md), from config.xml: the scheduler's inputs
 * (categoryUpdates: a blacklist_enable that is not empty and not Disable), each slot field that is not valid read as its default
 * (Sunday 00:00). `groups` are the ones the feed projections project, in their order, so the groups of $feeds
 * (the feed projections: read here when not given) and nothing else.
 *
 * @param ?array<string, array<string, mixed>> $feeds
 * @param ?callable(): array<string, string> $interfaces realif => IPv4 address; pfb_core_interface_addresses() by default (a test seam)
 * @return array<string, mixed>
 */
function pfb_core_schedule_settings(?array $feeds = NULL, ?callable $interfaces = NULL): array {
	$groups = [];
	foreach (PFB_CORE_FEED_SECTIONS as $projection => $section) {
		$native = $feeds[$projection]['groups'] ?? pfb_core_feed_groups($projection, $interfaces ?? 'pfb_core_interface_addresses');
		$stored = config_get_path("installedpackages/{$section}/config", []);
		$at = pfb_core_schedule_group_slots($stored);
		foreach ($native as $group) {
			if (!pfb_core_feed_name_valid($group['name'], substr($projection, 6))) {
				continue;	// a stored name Core has not written back clean yet (issue #3977): the next read lists it
			}
			$slot = $stored[$at[$group['name']]];
			$groups[] = ['id' => substr($projection, 6) . "/{$group['name']}", 'override' => ($slot['schedule_override'] ?? NULL) === 'on',
				'weekday' => pfb_core_schedule_token($slot['schedule_weekday'] ?? NULL, 1, 7, 7),
				'hour'    => pfb_core_schedule_token($slot['schedule_hour'] ?? NULL, 0, 23, 0),
				'minute'  => pfb_core_schedule_token($slot['schedule_minute'] ?? NULL, 0, 45, 0, 15)];
		}
	}
	$blacklist = PfbConfig::readSection('installedpackages/pfblockerngblacklist');
	return [
		'scheduledUpdates'  => pfb_cfg_toggle_read(PfbConfig::read('gen/pfb_scheduled_feed_updates')) === PfbToggle::On,
		'weekday'           => pfb_core_schedule_token(PfbConfig::read('gen/pfb_schedule_weekday'), 1, 7, 7),
		'hour'              => pfb_core_schedule_token(PfbConfig::read('gen/pfb_schedule_hour'), 0, 23, 0),
		'minute'            => pfb_core_schedule_token(PfbConfig::read('gen/pfb_schedule_minute'), 0, 45, 0, 15),
		'groups'            => $groups,
		'categoryUpdates'   => !empty($blacklist['blacklist_enable']) && $blacklist['blacklist_enable'] !== 'Disable',
		'categoryFrequency' => in_array($blacklist['blacklist_freq'] ?? NULL, ['EveryDay', 'Weekly'], TRUE) ? $blacklist['blacklist_freq'] : 'Never',
		'categoryProviders' => array_values(pfb_core_schedule_providers($blacklist)),
	];
}

/**
 * The faults of Core's value for `schedule` (issue #3941): exactly its fields within their rules, each group and provider once and one
 * $current (the schedule config.xml projects now) holds: Core cannot create them here.
 *
 * @param array<string, mixed> $current
 * @return list<array{field: string, message: string}>
 */
function pfb_core_schedule_faults(mixed $value, array $current): array {
	$bool = static fn(mixed $v): ?string => is_bool($v) ? NULL : 'not a bool';
	$int = static fn(int $min, int $max, int $step = 1): callable => static fn(mixed $v): ?string => is_int($v) && $v >= $min && $v <= $max && $v % $step === 0
		? NULL : "not an integer from {$min} to {$max}" . ($step > 1 ? ", a multiple of {$step}" : '');
	$list = static fn(mixed $v): ?string => is_array($v) && array_is_list($v) ? NULL : 'not a list';
	$slot = ['weekday' => $int(1, 7), 'hour' => $int(0, 23), 'minute' => $int(0, 45, 15)];
	$faults = pfb_core_object_faults($value, ['scheduledUpdates' => $bool] + $slot + ['groups' => $list, 'categoryUpdates' => $bool,
		'categoryFrequency' => static fn(mixed $v): ?string => in_array($v, ['Never', 'EveryDay', 'Weekly'], TRUE) ? NULL : 'not a valid value',
		'categoryProviders' => $list], 'schedule');
	if (!is_array($value)) {
		return $faults;
	}
	$id = static fn(string $pattern): callable => static fn(mixed $v): ?string => is_string($v) && preg_match($pattern, $v) === 1 && $v !== '0' ? NULL : 'not a valid id';
	$text = static fn(mixed $v): ?string => pfb_core_text_ok($v) ? NULL : 'not text without a control character or a BOM';
	$items = [
		'groups'            => ['id' => $id('/^(?:ipv4|ipv6|dnsbl)\/[A-Za-z0-9_]+$/D'), 'override' => $bool] + $slot,
		'categoryProviders' => ['id' => $id('/^[A-Za-z0-9_-]+$/D'), 'selected' => $bool,
			'categories' => static fn(mixed $v): ?string => is_string($v) && preg_match('/^[A-Za-z0-9_,.-]*$/D', $v) === 1 ? NULL : 'holds a character outside A-Z a-z 0-9 _ , . -',
			'title' => $text, 'feed' => $text, 'username' => $text, 'password' => $text],
	];
	foreach ($items as $field => $fields) {
		$known = array_flip(array_column($current[$field], 'id'));
		$seen = [];
		foreach (is_array($value[$field] ?? NULL) && array_is_list($value[$field]) ? $value[$field] : [] as $i => $item) {
			$prefix = "schedule.{$field}[{$i}]";
			$itemFaults = pfb_core_object_faults($item, $fields, $prefix);
			$faults = array_merge($faults, $itemFaults);
			if (!is_array($item) || !is_string($item['id'] ?? NULL)) {
				continue;
			}
			if (isset($seen[$item['id']])) {
				$faults[] = ['field' => "{$prefix}.id", 'message' => 'not unique'];
			} elseif ($fields['id']($item['id']) === NULL && !isset($known[$item['id']])) {
				$faults[] = ['field' => "{$prefix}.id", 'message' => 'config.xml holds no such ' . ($field === 'groups' ? 'group' : 'provider') . ': Core cannot create one here'];
			}
			$seen[$item['id']] = TRUE;
		}
	}
	return $faults;
}

/**
 * Core's `schedule` merged into config.xml (issue #3941), what differs from $current (the schedule config.xml projects now) only: the
 * General keys as registry key => stored value, which the caller writes; every other changed value goes into $sections as config
 * path => value, over what the feed merge put there (a group it deleted is not patched). A group or provider Core leaves out of its
 * list stays as it is. A group whose override is on gets all three slot keys when any of its fields changes, so the stored
 * override becomes whole (the read fills a missing field with its default until then).
 *
 * @param array<string, mixed> $wanted a value pfb_core_schedule_faults() accepts
 * @param array<string, mixed> $current
 * @param array<string, mixed> $sections config path => the value to set
 * @return array<string, string>
 */
function pfb_core_schedule_merge(array $wanted, array $current, array &$sections): array {
	$cell = static fn(mixed $value): string => is_bool($value) ? ($value ? 'on' : '') : (string) $value;
	$keys = [];
	foreach (['scheduledUpdates' => 'pfb_scheduled_feed_updates', 'weekday' => 'pfb_schedule_weekday', 'hour' => 'pfb_schedule_hour', 'minute' => 'pfb_schedule_minute'] as $field => $key) {
		if ($wanted[$field] !== $current[$field]) {
			$keys["gen/{$key}"] = $cell($wanted[$field]);
		}
	}
	$currentGroups = array_column($current['groups'], NULL, 'id');
	foreach (PFB_CORE_FEED_SECTIONS as $projection => $section) {
		$path = "installedpackages/{$section}/config";
		$groups = $sections[$path] ?? config_get_path($path, []);
		$at = pfb_core_schedule_group_slots($groups);
		$prefix = substr($projection, 6) . '/';
		$patched = FALSE;
		foreach ($wanted['groups'] as $group) {
			$now = $currentGroups[$group['id']] ?? NULL;
			$n = $now !== NULL && str_starts_with($group['id'], $prefix) ? ($at[substr($group['id'], strlen($prefix))] ?? NULL) : NULL;
			$keysOf = ['override' => 'schedule_override', 'weekday' => 'schedule_weekday', 'hour' => 'schedule_hour', 'minute' => 'schedule_minute'];
			$changed = $n === NULL ? [] : array_filter(array_keys($keysOf), static fn(string $field): bool => $group[$field] !== $now[$field]);
			foreach ($changed === [] || !$group['override'] ? $changed : array_unique([...$changed, 'weekday', 'hour', 'minute']) as $field) {
				$groups[$n][$keysOf[$field]] = $cell($group[$field]);
				$patched = TRUE;
			}
		}
		if ($patched) {
			$sections[$path] = $groups;
		}
	}
	$blacklist = 'installedpackages/pfblockerngblacklist';
	if ($wanted['categoryUpdates'] !== $current['categoryUpdates']) {
		$sections["{$blacklist}/blacklist_enable"] = $wanted['categoryUpdates'] ? 'Enable' : 'Disable';
	}
	if ($wanted['categoryFrequency'] !== $current['categoryFrequency']) {
		$sections["{$blacklist}/blacklist_freq"] = $wanted['categoryFrequency'];
	}
	$list = PfbConfig::readSection($blacklist);
	$items = is_array($list['item'] ?? NULL) ? $list['item'] : [];
	$providers = pfb_core_schedule_providers($list);
	$at = array_combine(array_column($providers, 'id'), array_keys($providers));
	$csv = is_string($list['blacklist_selected'] ?? NULL) && $list['blacklist_selected'] !== '' ? explode(',', $list['blacklist_selected']) : [];
	$was = $csv;
	$patched = FALSE;
	foreach ($wanted['categoryProviders'] as $provider) {
		$n = $at[$provider['id']] ?? NULL;
		if ($n === NULL) {
			continue;
		}
		foreach (['categories' => 'selected', 'username' => 'username', 'password' => 'password'] as $field => $key) {
			if ($provider[$field] !== $providers[$n][$field]) {
				$items[$n][$key] = $provider[$field];
				$patched = TRUE;
			}
		}
		if ($provider['selected'] !== $providers[$n]['selected']) {
			$csv = $provider['selected'] ? [...$csv, $provider['id']] : array_values(array_diff($csv, [$provider['id']]));
		}
	}
	if ($patched) {
		$sections["{$blacklist}/item"] = $items;
	}
	if ($csv !== $was) {
		$sections["{$blacklist}/blacklist_selected"] = implode(',', $csv);
	}
	return $keys;
}

/**
 * Core's `settings/dns` fields in the protocol's order, each with the config.xml key it is stored in and what it may hold: 'bool',
 * 'int' (1000 to 5000000) or the list of an enum's tokens.
 *
 * @return array<string, array{0: string, 1: string|list<string>}>
 */
function pfb_core_dns_fields(): array {
	$policy = array_column(PfbFeedSuffixPolicy::cases(), 'value');
	return [
		'replyLogging'          => ['dnsbl/pfb_py_reply', 'bool'],
		'tldWildcard'           => ['dnsbl/tld_wildcard', 'bool'],
		'pslIncludePrivate'     => ['dnsbl/pfb_psl_include_private', 'bool'],
		'pslAllowPrivate'       => ['dnsbl/pfb_psl_allow_private', 'bool'],
		'pslFeedPrivatePolicy'  => ['dnsbl/pfb_psl_feed_private_policy', $policy],
		'pslFeedIcannPolicy'    => ['dnsbl/pfb_psl_feed_icann_policy', $policy],
		'idnMode'               => ['dnsbl/pfb_idn', array_column(PfbIdnMode::cases(), 'value')],
		'idnBlockMalicious'     => ['dnsbl/pfb_idn_block_malicious', 'bool'],
		'idnEscalateSuspicious' => ['dnsbl/pfb_idn_escalate_suspicious', 'bool'],
		'decisionCacheMax'      => ['dnsbl/pfb_py_cache_max', 'int'],
		'cnameValidation'       => ['dnsbl/pfb_cname', 'bool'],
		'control'               => ['dnsbl/pfb_control', 'bool'],
		'controlLegacy'         => ['dnsbl/pfb_control_legacy', 'bool'],
		'regexCap'              => ['dnsbl/pfb_regex_cap', 'bool'],
		'metricsClientIp'       => ['gen/pfb_metrics_client_ip', 'bool'],
	];
}

/**
 * One refusal of the settings adapter's protocol.
 *
 * @param list<array{field: string, message: string}> $fieldErrors
 * @return array{version: int, error: array<string, mixed>}
 */
function pfb_core_settings_refusal(string $code, string $message, array $fieldErrors = []): array {
	return ['version' => 1, 'error' => ['code' => $code, 'message' => $message] + ($fieldErrors === [] ? [] : ['fieldErrors' => $fieldErrors])];
}

/**
 * The refusal for a malformed settings adapter request, NULL for a well-formed one: nothing is locked or written before it passes.
 * A request holds exactly the keys of its op, and a write's `settings` exactly `dns` (the 20 fields, each of its native type and
 * range, the lists as pfb_core_table_faults() holds them, no noAAAA domain listed twice), the feed projections
 * (pfb_core_feed_projection_faults(), issue #3937), `schedule` (pfb_core_schedule_faults(), issue #3941) and `ingest` (an object
 * here; pfb_core_settings_backend() holds it to what config.xml and the platform project, issue #3975) and the table-driven
 * projections (pfb_core_table_faults(), issue #4031), `feeds/geoip` (pfb_core_geoip_faults()) and `policy/clients` (its shape).
 *
 * @param array<mixed> $request
 * @param ?callable(): array<string, string> $interfaces realif => IPv4 address; pfb_core_interface_addresses() by default (a test seam)
 * @return ?array{version: int, error: array<string, mixed>}
 */
function pfb_core_settings_request_refusal(array $request, ?callable $interfaces = NULL): ?array {
	if (($request['version'] ?? NULL) !== 1) {
		return pfb_core_settings_refusal('invalid_argument', 'version must be 1');
	}
	$op = $request['op'] ?? NULL;
	$keys = is_string($op) ? (['read' => ['version', 'op'], 'write' => ['version', 'op', 'expectedRevision', 'settings'], 'notify' => ['version', 'op', 'faults'],
		'dns' => ['version', 'op'], 'unbound' => ['version', 'op', 'action'], 'dns_notice' => ['version', 'op', 'text'],
		'core_notice' => ['version', 'op', 'text'], 'listeners' => ['version', 'op']][$op] ?? NULL) : NULL;
	if ($keys === NULL) {
		return pfb_core_settings_refusal('invalid_argument', 'op must be "read", "write", "notify", "dns", "unbound", "dns_notice", "core_notice" or "listeners"');
	}
	// issue #3977: a write may name, for each value Core sanitised on its read, the value stored (`renamed`)
	$optional = ['write' => ['renamed']][$op] ?? [];
	if (array_diff(array_keys($request), $keys, $optional) !== [] || array_diff($keys, array_keys($request)) !== []) {
		return pfb_core_settings_refusal('invalid_argument', "a {$op} request holds exactly " . implode(', ', $keys) . ($optional === [] ? '' : ', and may hold ' . implode(', ', $optional)));
	}
	if ($op === 'read' || $op === 'dns' || $op === 'listeners') {
		return NULL;
	}
	if ($op === 'unbound') {
		return in_array($request['action'], ['stop', 'move', 'start'], TRUE) ? NULL
			: pfb_core_settings_refusal('invalid_argument', 'action is "stop", "move" or "start"', [['field' => 'action', 'message' => 'not "stop", "move" or "start"']]);
	}
	if ($op === 'dns_notice' || $op === 'core_notice') {
		return is_string($request['text']) ? NULL
			: pfb_core_settings_refusal('invalid_argument', 'text is a string', [['field' => 'text', 'message' => 'not a string']]);
	}
	if ($op === 'notify') {
		$faults = $request['faults'];
		return is_array($faults) && array_is_list($faults) && array_filter($faults, 'is_string') === $faults ? NULL
			: pfb_core_settings_refusal('invalid_argument', 'faults is a list of strings', [['field' => 'faults', 'message' => 'not a list of strings']]);
	}
	$renamedFields = array_fill_keys(array_keys(PFB_CORE_FEED_SECTIONS), ['name', 'header']);
	$renamed = $request['renamed'] ?? [];
	$maps = is_array($renamed) ? $renamed : [NULL];
	foreach ($maps as $projection => $fields) {
		$known = $renamedFields[$projection] ?? NULL;
		// a key is a JSON object's string, which json_decode() may give as an int ("-5"): only the values are checked
		if ($known === NULL || !is_array($fields) || array_diff(array_keys($fields), $known) !== []
		    || array_filter($fields, static fn(mixed $map): bool => !is_array($map) || array_filter($map, 'is_string') !== $map) !== []) {
			return pfb_core_settings_refusal('invalid_argument', 'renamed maps a feed projection\'s name or header from each stored string to the string Core sanitised it to',
				[['field' => 'renamed', 'message' => 'not a valid value']]);
		}
	}
	if (!is_int($request['expectedRevision']) || $request['expectedRevision'] < 0) {
		return pfb_core_settings_refusal('invalid_argument', 'expectedRevision must be a non-negative integer', [['field' => 'expectedRevision', 'message' => 'must be a non-negative integer']]);
	}
	$settings = $request['settings'];
	$projections = ['dns', ...array_keys(PFB_CORE_FEED_SECTIONS), 'schedule', 'ingest', ...array_keys(pfb_core_table_projections()), 'feeds/geoip', 'hooks', 'maintenance', 'pfbdns', 'crowdsec', 'spoa', 'events', 'credentials', 'policy/clients'];
	if (!is_array($settings) || count($settings) !== count($projections) || array_diff($projections, array_keys($settings)) !== [] || !is_array($settings['dns'])
	    || !is_array($settings['ingest']) || !is_array($settings['maintenance']) || !is_array($settings['hooks']) || !is_array($settings['pfbdns'])
	    || !is_array($settings['crowdsec']) || !is_array($settings['spoa']) || !is_array($settings['events'])
	    || !is_array($settings['credentials'])) {
		return pfb_core_settings_refusal('invalid_argument', 'settings must hold exactly ' . implode(', ', $projections));
	}
	$dns = $settings['dns'];
	$fields = pfb_core_dns_fields();
	$lists = pfb_core_dns_list_fields();
	$faults = [];
	foreach (array_keys(array_diff_key($dns, $fields, $lists, ['pfbDnsEnabled' => TRUE])) as $name) {
		$faults[] = ['field' => "dns.{$name}", 'message' => 'no such field'];
	}
	// issue #4038: the pfB-DNS switch is the DNS page's; a write carries it as read, and the write refuses a change to it
	if (!array_key_exists('pfbDnsEnabled', $dns)) {
		$faults[] = ['field' => 'dns.pfbDnsEnabled', 'message' => 'required'];
	} elseif (!is_bool($dns['pfbDnsEnabled'])) {
		$faults[] = ['field' => 'dns.pfbDnsEnabled', 'message' => 'not a valid value'];
	}
	foreach ($fields as $name => [, $type]) {
		if (!array_key_exists($name, $dns)) {
			$faults[] = ['field' => "dns.{$name}", 'message' => 'required'];
			continue;
		}
		$value = $dns[$name];
		$valid = match (TRUE) {
			$type === 'bool' => is_bool($value),
			$type === 'int'  => is_int($value) && $value >= 1000 && $value <= 5000000,
			default          => is_string($value) && in_array($value, $type, TRUE),
		};
		if (!$valid) {
			$faults[] = ['field' => "dns.{$name}", 'message' => 'not a valid value'];
		}
	}
	// Core holds controlLegacy false while control is off, so it never asks for the other: it would not read back
	if (($dns['controlLegacy'] ?? NULL) === TRUE && ($dns['control'] ?? NULL) !== TRUE) {
		$faults[] = ['field' => 'dns.controlLegacy', 'message' => 'requires control'];
	}
	$listFaults = pfb_core_table_faults(array_intersect_key($dns, $lists), $lists, 'dns');
	if ($listFaults === []) {
		$domains = [];
		foreach ($dns['noAaaaList'] as $i => $item) {
			$domain = ltrim($item['domain'], '.');
			if (isset($domains[$domain])) {
				$listFaults[] = ['field' => "dns.noAaaaList[{$i}].domain", 'message' => 'names the domain of an earlier item'];
			}
			$domains[$domain] = TRUE;
		}
	}
	$faults = array_merge($faults, $listFaults);
	foreach (array_keys(PFB_CORE_FEED_SECTIONS) as $projection) {
		$faults = array_merge($faults, pfb_core_feed_projection_faults($settings[$projection], $projection, $interfaces ?? 'pfb_core_interface_addresses'));
	}
	$faults = array_merge($faults, pfb_core_schedule_faults($settings['schedule'], pfb_core_schedule_settings(NULL, $interfaces)));
	foreach (pfb_core_table_projections() as $id => $fields) {
		$faults = array_merge($faults, pfb_core_table_faults($settings[$id], $fields, $id));
	}
	$faults = array_merge($faults, pfb_core_geoip_faults($settings['feeds/geoip']),
		pfb_core_table_faults($settings['policy/clients'], pfb_core_policy_clients_fields(), 'policy/clients'));
	return $faults === [] ? NULL : pfb_core_settings_refusal('invalid_argument', 'the settings are not valid', $faults);
}

/**
 * The settings adapter Core runs on pfSense (issue #3924, docs/misc/core-api-protocol.md): one request, one reply, over config.xml's
 * values of every projection (pfb_core_settings()). `read` answers them with their revision. `write` stores what differs from
 * config.xml with one write_config(), taking no lock (issue #5330): each changed `dns` field in its registered key, and each feed
 * projection merged into its section (pfb_core_feed_merge(), issue #3937) and `schedule` merged into its keys (pfb_core_schedule_merge(),
 * issue #3941) and each table-driven projection merged into its keys (pfb_core_table_merge(), issue #4031); `ingest` is never written (a write that changes it is `invalid_argument`), nor is a Blacklist provider's title or feed (issue #3978, the same way). It compares no
 * revision (pfSense's last writer wins with the whole file) and refuses with `unavailable` when it could not change config.xml (a refused write_config(), a client-IP metrics privacy step that failed). A malformed request is `invalid_argument` and touches nothing,
 * except that a malformed `read` may version an empty pending marker (issue #5513), which stays pending.
 * The interface lookup runs at most once per request. Calls Core, which waits on this, only for its DNS statistics methods: the client-IP
 * privacy step (pfb_metrics_client_save(), issue #4449).
 *
 * @param array<mixed> $request
 * @param string $metricsDir node_exporter's textfile directory (a test seam)
 * @param ?callable(): array<string, string> $interfaces realif => IPv4 address; pfb_core_interface_addresses() by default (a test seam)
 * @return array<string, mixed> the reply
 */
function pfb_core_settings_backend(array $request, string $metricsDir = '/var/tmp/node_exporter', ?callable $interfaces = NULL): array {
	global $pfb;
	// Before config.xml is read (issue #5513): a change saved and marked after this stays pending
	$marked = ($request['op'] ?? NULL) === 'read' && is_file(pfb_pending_changes_marker()) ? pfb_pending_changes_token() : NULL;
	pfb_config_own_copy();	// issue #5148: own copy and cached read, as pfb_global(); the core_settings verb runs no pfb_global()
	config_read_file(FALSE, TRUE);
	$lookup = $interfaces ?? 'pfb_core_interface_addresses';
	$addresses = NULL;
	// One answer per request: an address the request was validated against cannot vanish before it is stored as its interface
	$interfaces = static function () use ($lookup, &$addresses): array {
		return $addresses ??= $lookup();
	};
	$refusal = pfb_core_settings_request_refusal($request, $interfaces);
	if ($refusal !== NULL) {
		return $refusal;
	}
	if ($request['op'] === 'notify') {
		pfb_core_settings_notify($request['faults']);
		return ['version' => 1];
	}
	// issues #4303, #4298: the DNS platform driver
	if ($request['op'] === 'dns') {
		$aliases = pfb_core_client_policy_aliases();
		return ['version' => 1, 'dns' => pfb_core_dns_platform(), 'firewall' => pfb_core_firewall_platform()]
			+ ($aliases === NULL ? [] : ['aliases' => $aliases]) + ['schedules' => pfb_core_client_policy_schedules()];
	}
	if ($request['op'] === 'unbound') {
		$why = pfb_core_unbound($request['action'], $held);
		// issue #4672: a start that kept Unbound off port 53 says so, and the Outpost asks again
		return $why !== NULL ? pfb_core_settings_refusal('unavailable', $why) : ['version' => 1] + ($held ? ['held' => TRUE] : []);
	}
	if ($request['op'] === 'dns_notice') {
		pfb_core_dns_notice($request['text']);
		return ['version' => 1];
	}
	// issue #4451: the Outpost's safe-mode notice, filed when Core spent its crash budget
	if ($request['op'] === 'core_notice') {
		pfb_core_dns_notice($request['text'], PFB_CORE_SAFE_MODE_NOTICE, '/pfblockerng/pfblockerng_general.php');
		return ['version' => 1];
	}
	// issue #4303: what the Outpost binds for Core, pfB-DNS's listeners and the SPOA listener, without the whole settings read
	if ($request['op'] === 'listeners') {
		return ['version' => 1, 'listeners' => ['pfbdns' => pfb_core_pfbdns_settings(), 'pfbDns' => PfbConfig::read('dns/pfb_dns') === PfbToggle::On,
			'enabled' => PfbConfig::read('gen/enable_cb') === PfbToggle::On, 'spoa' => pfb_spoa_listen_address(), 'dns' => pfb_core_dns_platform()]];
	}
	if ($request['op'] === 'read') {
		// JSON carries text only. issue #4263: a token outside the apply's rule never leaves the Outpost (a mebibyte of it would put Core's request over
		// what the apply reads); answered as none, while pendingApply counts the marker, and the apply replaces the token
		$token = pfb_pending_token_valid($marked) ? $marked : NULL;
		$settings = pfb_core_settings($interfaces);
		// issue #4038: pending state beside the token, outside the settings and their revision; Core never reads the token to decide it.
		// pfb_core_update_pending_apply() on the marker as it is now, not the token taken first: a save marked meanwhile counts (issue #5513).
		// It reads no file that is absent: a read must not warn
		$applied = pfb_pending_changes_marker() . '.applied';
		$now = is_file(pfb_pending_changes_marker()) ? @file_get_contents(pfb_pending_changes_marker()) : FALSE;
		$pending = ($now !== FALSE && $now !== (is_file($applied) ? @file_get_contents($applied) : FALSE))
			|| pfb_due_ledger_is_pending('cron', (string) $pfb['outpostdir']);
		$platform = ['pendingToken' => $token, 'pendingApply' => $pending];
		// issue #4599: an install lifecycle the resync could not hand Core waits for the apply that carries it (#3977)
		$recorded = is_file(pfb_resync_lifecycle_file()) ? @file_get_contents(pfb_resync_lifecycle_file()) : FALSE;
		$lifecycle = $recorded === FALSE ? NULL : pfb_resync_lifecycle_read($recorded);
		if ($lifecycle !== NULL) {
			$platform['pendingApply'] = TRUE;
			$platform['lifecycle'] = $lifecycle;
		} elseif ($recorded !== FALSE) {
			pfb_resync_lifecycle_drop($recorded);
			pfb_logger("\nPackage resync: the recorded install lifecycle was unreadable and was discarded\n", 1);
		}
		return ['version' => 1, 'revision' => pfb_core_settings_revision($settings), 'settings' => $settings, 'platform' => $platform];
	}
	$fields = pfb_core_dns_fields();
	$dnsLists = pfb_core_dns_list_fields();
	$wanted = $request['settings']['dns'];
	$now = pfb_core_settings($interfaces);
	// issue #3975: Core holds a read-only projection as it read it, so a difference is a write of it or a read config.xml has moved past
	foreach (['ingest', 'maintenance', 'hooks', 'pfbdns', 'crowdsec', 'spoa', 'events', 'credentials'] as $id) {
		$readOnly = pfb_core_ingest_faults($request['settings'][$id], $now[$id], $id);
		if ($readOnly !== []) {
			return pfb_core_settings_refusal('invalid_argument', "{$id} is read-only: config.xml and the platform own it", $readOnly);
		}
	}
	// issue #4038: the pfB-DNS switch is the DNS page's, so a difference is a write of it or a read config.xml has moved past
	if ($request['settings']['dns']['pfbDnsEnabled'] !== $now['dns']['pfbDnsEnabled']) {
		return pfb_core_settings_refusal('invalid_argument', 'dns.pfbDnsEnabled is read-only: the DNS page owns it',
			[['field' => 'dns.pfbDnsEnabled', 'message' => 'read-only: the DNS page owns it']]);
	}
	// issue #3978: a provider's title and feed are the package's Blacklist definitions, so a difference is a write or an older read
	$packaged = array_column($now['schedule']['categoryProviders'], NULL, 'id');
	$fixed = [];
	foreach ($request['settings']['schedule']['categoryProviders'] as $i => $provider) {
		foreach (['title', 'feed'] as $field) {	// the check above refused an id config.xml lacks
			if ($provider[$field] !== $packaged[$provider['id']][$field]) {
				$fixed[] = ['field' => "schedule.categoryProviders[{$i}].{$field}", 'message' => 'set by the package: Core cannot change it'];
			}
		}
	}
	if ($fixed !== []) {
		return pfb_core_settings_refusal('invalid_argument', "a Blacklist provider's title and feed are the package's", $fixed);
	}
	$current = pfb_core_dns_settings();
	// issue #4036: an entry a write adds to the noAAAA list passes the DNSBL page's rule, or the page's next save fails; a held one round-trips
	$held = array_column($current['noAaaaList'], 'domain');
	$added = array_filter(array_column($wanted['noAaaaList'], 'domain'), static fn(string $domain): bool => !in_array($domain, $held, TRUE)
		&& empty(pfb_filter(rtrim($domain, '.'), PFB_FILTER_DOMAIN, 'pfb_core_settings')));
	if ($added !== []) {
		return pfb_core_settings_refusal('invalid_argument', 'a noAAAA entry the DNSBL page would refuse', array_map(static fn(int $i): array =>
			['field' => "dns.noAaaaList[{$i}].domain", 'message' => 'must be a domain the DNSBL page accepts'], array_keys($added)));
	}
	$changed = array_keys(array_filter(array_intersect_key($wanted, $fields), static fn(mixed $value, string $field): bool => $value !== $current[$field], ARRAY_FILTER_USE_BOTH));
	$sections = [];
	foreach (PFB_CORE_FEED_SECTIONS as $projection => $section) {
		$merged = pfb_core_feed_merge($projection, $request['settings'][$projection]['groups'], $interfaces, $request['renamed'][$projection] ?? []);
		if ($merged !== NULL) {
			$sections["installedpackages/{$section}/config"] = $merged;
		}
	}
	$keys = pfb_core_schedule_merge($request['settings']['schedule'], $now['schedule'], $sections);
	foreach (pfb_core_table_projections() as $id => $table) {
		$keys += pfb_core_table_merge($request['settings'][$id], $now[$id], $table, $sections);
	}
	pfb_core_geoip_merge($request['settings']['feeds/geoip'], $now['feeds/geoip'], $sections);
	$keys += pfb_core_table_merge(array_intersect_key($wanted, $dnsLists), array_intersect_key($current, $dnsLists), $dnsLists, $sections);
	$clients = pfb_core_table_ordered($request['settings']['policy/clients'], pfb_core_policy_clients_fields());
	if ($clients !== $now['policy/clients']) {
		$keys['dnsbl/pfb_client_policies'] = pfb_core_policy_clients_stored($clients);
	}
	if ($changed === [] && $sections === [] && $keys === []) {
		return ['version' => 1, 'revision' => pfb_core_settings_revision($now)];
	}
	// A legacy token stored beneath a control that was off would surface when control turns on: write the off Core asked for
	if ($wanted['control'] && !$wanted['controlLegacy'] && !in_array('controlLegacy', $changed, TRUE)
	    && pfb_cfg_toggle_read(PfbConfig::read('dnsbl/pfb_control_legacy')) === PfbToggle::On) {
		$changed[] = 'controlLegacy';
	}
	$written = NULL;
	$persist = static function () use ($changed, $wanted, $fields, $sections, $keys, &$written): bool {
		foreach ($changed as $field) {
			$value = $wanted[$field];
			PfbConfig::writeSystem($fields[$field][0], is_bool($value) ? ($value ? 'on' : '') : (string) $value);
		}
		foreach ($keys as $key => $value) {
			PfbConfig::writeSystem($key, $value);
		}
		foreach ($sections as $path => $groups) {
			config_set_path($path, $groups);
		}
		$written = write_config('[pfBlockerNG] pfBlockerNG Core saved the settings');
		return $written !== FALSE && $written !== -1;
	};
	if ($wanted['metricsClientIp'] === $current['metricsClientIp']) {
		$persist();
	} else {
		// The General page's order (pfb_metrics_client_save()): off purges client identities before the configuration says so; on
		// writes the configuration before Core grants
		$error = pfb_metrics_client_save($wanted['metricsClientIp'] ? PfbToggle::On : PfbToggle::Off, $persist, $metricsDir,
		    PFB_CORE_SETTINGS_METRICS_LOCK_WAIT, PFB_CORE_SETTINGS_SQLITE_WAIT_MS);
		if ($error !== NULL) {
			pfb_dns_config_write_failed($written);	// a refused write leaves its change in this process's copy of the configuration: read it again
			return pfb_core_settings_refusal('unavailable', $error);
		}
	}
	if (pfb_dns_config_write_failed($written)) {
		return pfb_core_settings_refusal('unavailable', 'pfSense refused the configuration write');
	}
	pfb_mark_pending_changes();	// the DNSBL fields apply on the next Update, as the DNSBL save's
	return ['version' => 1, 'revision' => pfb_core_settings_revision(pfb_core_settings($interfaces))];
}

/**
 * The pfSense notification driver (issue #3977): Core's faults, the stored settings it leaves out, as one notice, filed only
 * when its text changed (pfb_dns_proxy_notify()); no fault closes every row of the notice, by its key.
 *
 * @param list<string> $faults
 */
function pfb_core_settings_notify(array $faults): void {
	$id = 'pfBlockerNG Core settings';
	if ($faults !== []) {
		pfb_dns_proxy_notify($id, 'pfBlockerNG ignores stored settings it cannot use: ' . implode(' ', array_map(static fn(string $f): string =>
			rtrim($f, '.') . '.', $faults)) . ' Correct them on the pages of Firewall > pfBlockerNG: DNS > Group Policies for a Group Policy, the group pages for the rest.', '/pfblockerng/pfblockerng_category.php');
		return;
	}
	foreach (get_notices() ?: [] as $key => $row) {
		if (($row['id'] ?? NULL) === htmlentities($id)) {
			close_notice($key);
		}
	}
}

/**
 * The `core_settings` verb's work: $stdin is the request, the return value the reply's JSON text (what goes to stdout and nothing
 * else). A request over PFB_CORE_SETTINGS_MAX_REQUEST bytes or no JSON object is refused; anything the adapter throws is `unavailable`.
 */
function pfb_core_settings_serve(string $stdin): string {
	$request = strlen($stdin) > PFB_CORE_SETTINGS_MAX_REQUEST ? NULL : json_decode($stdin, TRUE);
	try {
		$reply = is_array($request)
			? pfb_core_settings_backend($request)
			: pfb_core_settings_refusal('invalid_argument', 'the request is not one JSON object of at most ' . PFB_CORE_SETTINGS_MAX_REQUEST . ' bytes');
	} catch (Throwable $e) {
		$reply = pfb_core_settings_refusal('unavailable', 'the settings adapter failed: ' . $e->getMessage());
	}
	return (string) json_encode($reply, JSON_INVALID_UTF8_SUBSTITUTE);
}

/**
 * Tell Core that config.xml's settings (`settings/dns`, the feed projections) may have changed (issue #3924): Core reads them again
 * through its settings adapter.
 * Forced (a page save, after its write_config()) always tells; unforced (the quarter-hour maintenance) asks Core's revision first and
 * tells only when it is not the one config.xml projects, so a restore or a revert reaches Core by the next maintenance run. NULL when
 * Core was told (or agrees), else the reason: logged once per outage and kept in $pfb['core_settings_failed'] until a notice succeeds,
 * which the next maintenance run retries by finding Core's revision still different. A failure never undoes the change; with pfB-DNS off it
 * also gives Unbound port 53 back.
 * With $pending_apply (an HA receive, issue #4599) a forced notice also says a change waits for an apply: Core starts it at once
 * inside the apply window, else when the window opens, as for any pending change.
 *
 * @param ?callable $call pfb_core_call() by default (a test seam)
 * @param ?int $generation set to the pfB-DNS reconfigure generation Core's answer names (issue #4303), else NULL
 * @param ?string $instance set to the Core instance that generation belongs to (dnsInstance, issue #4459); both are set, or neither
 */
function pfb_core_settings_changed(?callable $call = NULL, bool $force = FALSE, ?int &$generation = NULL, ?string &$instance = NULL,
    bool $pending_apply = FALSE): ?string {
	global $pfb;
	$call ??= 'pfb_core_call';
	$answered = static fn(array $r): bool => $r['status'] === 200 && $r['body'] !== NULL;
	$failure = static fn(array $r): string => $r['error']
		?? "the pfBlockerNG service answered {$r['status']}: " . ($r['body']['error']['code'] ?? '') . ': ' . ($r['body']['error']['message'] ?? '');
	$reason = NULL;
	$tell = $force;
	if (!$force) {
		$r = $call('GetSettings', ['projectionIds' => ['dns']]);
		if ($answered($r)) {
			$tell = ($r['body']['revision'] ?? NULL) !== pfb_core_settings_revision(pfb_core_settings());
		} else {
			$reason = $failure($r);
		}
	}
	$generation = $instance = NULL;
	if ($tell) {
		$r = $call('SettingsChanged', $pending_apply ? ['pendingApply' => TRUE] : []);
		$reason = $answered($r) ? NULL : $failure($r);
		if ($reason === NULL && is_int($r['body']['dnsGeneration'] ?? NULL) && is_string($r['body']['dnsInstance'] ?? NULL)) {
			[$generation, $instance] = [$r['body']['dnsGeneration'], $r['body']['dnsInstance']];
		}
	}
	if ($reason === NULL) {
		unlink_if_exists($pfb['core_settings_failed']);
		return NULL;
	}
	// issue #4672: with no Core to have the Outpost do it, pfB-DNS turned off gives Unbound port 53 back here
	if (!pfb_dns_on()) {
		pfb_core_unbound('start');
	}
	pfb_metrics_log_once($pfb['core_settings_failed'], "Core settings: pfBlockerNG Core was not told that the settings changed: {$reason}\n");
	@file_put_contents($pfb['core_settings_failed'], $reason);
	return $reason;
}

/**
 * Core's dry run of `settings/dns` as config.xml holds it NOW (a page calls this after its in-memory writes, before write_config()).
 * One message per fault Core refuses it for; [] when Core accepts it or cannot judge (down, no such method, an error, no answer within
 * PFB_CORE_VALIDATE_TIMEOUT): the page's own checks decide then, and the notice after
 * the save reports Core's state. Messages are not HTML-escaped.
 *
 * @param ?callable $call pfb_core_call() by default (a test seam); gets the method, the parameters, NULL and the timeout
 * @param array<string, bool|int|string> $dns native fields a save will change but has not put into config.xml yet
 * @return list<string>
 */
function pfb_core_settings_validate(?callable $call = NULL, array $dns = []): array {
	$call ??= 'pfb_core_call';
	$r = $call('ValidateSettings', ['changes' => ['dns' => array_merge(pfb_core_dns_settings(), $dns)]], NULL, PFB_CORE_VALIDATE_TIMEOUT);
	$error = $r['body']['error'] ?? [];
	if ($r['status'] !== 400 || ($error['code'] ?? NULL) !== 'invalid_argument') {
		return [];
	}
	$messages = [];
	$text = static fn(mixed $value): string => is_scalar($value) ? (string) $value : '';
	foreach ((array) ($error['fieldErrors'] ?? []) as $fault) {
		$fault = (array) $fault;
		$messages[] = 'DNS settings: ' . preg_replace('/^changes\.(dns\.)?/', '', $text($fault['field'] ?? '')) . ': ' . $text($fault['message'] ?? '');
	}
	return $messages ?: ['DNS settings: ' . $text($error['message'] ?? '')];
}


/**
 * Is this an address a client can be given: valid, no zone, not link-local, not loopback (127.0.0.0/8, ::1)?
 *
 * @phpstan-assert-if-true string $address
 */
function pfb_dns_proxy_usable_address(mixed $address): bool {
	if (!is_string($address) || !is_ipaddr($address) || strpos($address, '%') !== FALSE || is_linklocal($address)) {
		return FALSE;
	}
	$packed = (string) inet_pton($address);
	return $packed !== inet_pton('::1') && !(strlen($packed) === 4 && $packed[0] === "\x7f");
}

/**
 * Addresses a DNS proxy listener binds for an interface list, derived the way pfSense's unbound.inc binds them.
 * An explicit list: each interface that is up and enabled (an IP entry verbatim, else its IPv4 and IPv6 address).
 * 'all' makes Unbound bind a wildcard, which the proxy cannot (one wildcard UDP socket cannot answer from
 * the address a client queried), so it gets every address of the box as pfSense lists them, CARP and IP-alias VIPs
 * included; an empty list is no address at all, not a wildcard. Valid, unscoped, non-link-local, non-loopback addresses
 * only, once each, in derivation order: loopback is not derived here. Core derives pfB-DNS's own listeners by the same rules (pfb_dns_config.go).
 *
 * $skipped gets, in list order, each entry that added no address and why: 'unknown' (not 'all', 'lo0' or an IP, and no configured
 * interface), 'down' (down or disabled) or 'no address' (nothing usable after the filters above). 'lo0' (Localhost, which the
 * callers add) is never reported, and with 'all' in the list no named entry is.
 *
 * A Resolver VIP (pfb_dns_listen_vips()) joins the addresses of the list, so a client that still queries an interface address is served
 * (issue #3694); a family in $vip_only has its VIP take the place of that family's addresses instead (pfb_dns_proxy_vip_only_families()).
 * A list that names no usable address gets no VIP, unless it is loopback only.
 * Explicit VIP-only mode ignores interface selections and returns active VIPs only; missing VIPs never restore ordinary endpoints.
 *
 * @param list<string> $interfaces
 * @param list<int> $vip_only the IP families (4, 6) whose VIP replaces the addresses of that family
 * @param list<array{interface:string,why:string}>|null $skipped
 * @return list<string>
 */
function pfb_dns_proxy_interface_addresses(array $interfaces, array $vip_only, ?array &$skipped = NULL): array {
	$skipped = [];
	if (pfb_dns_listen_vip_only()) {
		return array_keys(pfb_dns_listen_vips());
	}
	$listen = [];
	foreach (in_array('all', $interfaces, TRUE) ? ['all'] : $interfaces as $interface) {
		if ($interface === 'all') {
			$found = array_merge(array_values((array) get_configured_ip_addresses()), array_values((array) get_configured_ipv6_addresses()));
		} else {
			// Same skip as unbound.inc: an interface that is down or disabled is not bound.
			$info = get_interface_info($interface);
			if ($info && (($info['status'] != 'up') || !$info['enable'])) {
				$skipped[] = ['interface' => $interface, 'why' => 'down'];
				continue;
			}
			$found = is_ipaddr($interface) ? [$interface] : [get_interface_ip($interface), get_interface_ipv6($interface)];
		}

		$usable = FALSE;
		foreach ($found as $address) {
			if (!pfb_dns_proxy_usable_address($address)) {
				continue;
			}
			$listen[$address] = $address;
			$usable = TRUE;
		}
		if (!$usable && $interface !== 'all' && $interface !== 'lo0') {
			$known = is_ipaddr($interface) || array_key_exists($interface, (array) get_configured_interface_with_descr());
			$skipped[] = ['interface' => $interface, 'why' => $known ? 'no address' : 'unknown'];
		}
	}
	$loopback_only = $interfaces !== [] && array_diff($interfaces, ['lo0']) === [];
	if ($listen === [] && !$loopback_only) {
		return [];
	}
	foreach (pfb_dns_listen_vips() as $vip => $id) {
		$v6 = str_contains($vip, ':');
		$replaced = FALSE;
		if (in_array($v6 ? 6 : 4, $vip_only, TRUE)) {
			foreach ($listen as &$address) {
				if (str_contains($address, ':') === $v6) {
					$address = $vip;
					$replaced = TRUE;
				}
			}
			unset($address);
		}
		if (!$replaced) {
			$listen[$vip] = $vip;
		}
	}
	return array_values(array_unique($listen));
}

/**
 * The IP families whose Resolver VIP stands in for a listener's configured addresses instead of joining them (issue #3694).
 * Explicit VIP-only mode restricts every transport. Otherwise only DoH using port 443 replaces its family's interface addresses,
 * since port 443 there belongs to the webConfigurator or a reverse proxy. Advertising 443 for an interface changes no listener.
 *
 * @param string $kind 'plain', 'dot', 'doh' or 'doq'
 * @return list<int> 4 and/or 6
 */
function pfb_dns_proxy_vip_only_families(string $kind): array {
	if (pfb_dns_listen_vip_only()) {
		return [4, 6];
	}
	if ($kind !== 'doh') {
		return [];
	}
	return array_values(array_filter([4, 6], static fn (int $family): bool => pfb_dns_proxy_doh_port_443($family === 6)));
}

/**
 * Addresses the DNS proxy binds for plain DNS: those of pfB-DNS's own interface list (dns/pfb_dns_interface), and the Resolver VIPs.
 *
 * @param list<array{interface:string,why:string}>|null $skipped as in pfb_dns_proxy_interface_addresses()
 * @return list<string>
 */
function pfb_dns_proxy_listen(?array &$skipped = NULL): array {
	return pfb_dns_proxy_interface_addresses(
		pfb_dns_proxy_tokens((string) pfb_dns_proxy_setting('pfb_dns_interface')),
		pfb_dns_proxy_vip_only_families('plain'),
		$skipped
	);
}

/**
 * The label of each address pfB-DNS can serve, for the status panel's Interface column: 127.0.0.1 and ::1 are `Localhost`; every other
 * address is the pfSense description of the interface that carries it (get_interface_ip(), get_interface_ipv6()) or of the interface a
 * VIP is on (pfb_vip_interface()). In display order: Localhost, then the interfaces as get_configured_interface_with_descr() lists
 * them. An address two interfaces carry belongs to the first whose description is a safe label (pfb_dns_listener_label_valid()): an
 * interface or VIP with any other description owns nothing, so that the panel and the gateway own the same addresses. An address that
 * is none (an interface with nothing assigned, a non-address) is left out. Keys are the host as pfb_dns_proxy_host_port() spells it
 * (an IPv4-mapped address as its IPv4 one), so that a lookup by the host of a gateway address finds them (issue #3849).
 *
 * @return array<string,string> address (no port, no brackets) => label
 */
function pfb_dns_proxy_address_interfaces(): array {
	$labels = [];
	foreach (PFB_DNS_PROXY_LOOPBACK as $address) {
		$labels[$address] = 'Localhost';
	}
	$interfaces = (array) get_configured_interface_with_descr();
	foreach ($interfaces as $interface => $description) {
		if (!pfb_dns_listener_label_valid($description)) {
			continue;
		}
		foreach ([get_interface_ip($interface), get_interface_ipv6($interface)] as $address) {
			if (($canonical = pfb_dns_canonical_ip($address)) !== NULL) {
				$labels[pfb_ipv4_from_mapped($canonical) ?? $canonical] ??= $description;
			}
		}
	}
	foreach (config_get_path('virtualip/vip', []) as $vip) {
		$interface = pfb_vip_interface($vip);
		$description = $interface === 'lo0' ? 'Localhost' : ($interfaces[$interface] ?? NULL);
		if (pfb_dns_listener_label_valid($description) && ($canonical = pfb_dns_canonical_ip($vip['subnet'] ?? '')) !== NULL) {
			$labels[pfb_ipv4_from_mapped($canonical) ?? $canonical] ??= $description;
		}
	}
	return $labels;
}

/** How a skipped-interface warning for an interface that is down or disabled ends: logged, never a notice (issue #3627). */
const PFB_DNS_PROXY_DOWN_WARNING = 'is down or disabled; it adds no listener';

/**
 * One "DNS proxy: ..." line per entry pfb_dns_proxy_interface_addresses() reported. The name is the stored text, verbatim: the
 * line reaches the log and a notice (pfb_dns_proxy_notify(), whose file_notice() stores the text encoded itself), so
 * encoding it here would encode it twice.
 *
 * @param string $label which listener the list belongs to: 'plain DNS', 'DoT', 'DoH' or 'DoQ'
 * @param list<array{interface:string,why:string}> $skipped
 * @return list<string>
 */
function pfb_dns_proxy_skipped_warnings(string $label, array $skipped): array {
	$warnings = [];
	foreach ($skipped as $entry) {
		$name = $entry['interface'];
		$warnings[] = match ($entry['why']) {
			'unknown' => "DNS proxy: {$label} interface \"{$name}\" is not a configured interface; it is skipped",
			'down' => "DNS proxy: {$label} interface {$name} " . PFB_DNS_PROXY_DOWN_WARNING,
			default => "DNS proxy: {$label} interface {$name} has no usable address; it adds no listener",
		};
	}
	return $warnings;
}

/**
 * The addresses plain DNS is served on besides loopback, and the warning for each setting that left one out: an interface that adds
 * no address (pfb_dns_proxy_skipped_warnings()) or a stored list that names none. Core logs its own copy of these warnings;
 * pfb_dns_proxy_startup_check() files them in the startup notice.
 *
 * @param list<string> $warnings gets the "DNS proxy: ..." lines
 * @return list<string>
 */
function pfb_dns_proxy_plain_listen(array &$warnings): array {
	$listen = pfb_dns_proxy_listen($skipped);
	array_push($warnings, ...pfb_dns_proxy_skipped_warnings('plain DNS', $skipped));
	if (pfb_dns_proxy_tokens((string) pfb_dns_proxy_setting('pfb_dns_interface')) === []) {
		$warnings[] = 'DNS proxy: the stored plain DNS interface list names no interface; plain DNS is served on loopback only';
	}
	return $listen;
}

/** The distinct, non-empty words of a space/comma separated settings list, in order. */
function pfb_dns_proxy_tokens(string $list): array {
	return array_values(array_unique(preg_split('/[\s,]+/', $list, -1, PREG_SPLIT_NO_EMPTY) ?: []));
}

/** The port as the gateway is given it: 1-65535 in at most 5 decimal digits, leading zeros canonicalized away ("00443" gives "443"), no sign or whitespace; else NULL. */
function pfb_dns_proxy_listener_port(mixed $port): ?string {
	return (is_string($port) && ctype_digit($port) && strlen($port) <= 5 && (int) $port >= 1 && (int) $port <= 65535) ? (string) (int) $port : NULL;
}

/**
 * The listener settings pfb_dns_proxy_seed() writes, bare key => runtime value, for every one not seeded yet (the listener
 * interface is '' in config.xml). Taken from the DNS Resolver, which config.xml keeps as the admin set it (issue #4303). [] when
 * none is unseeded.
 *
 * @return array<string,mixed>
 */
function pfb_dns_proxy_seed_values(): array {
	$live = config_get_path('unbound/active_interface', '');
	$active = is_string($live) ? $live : '';
	$ssl = config_get_path('unbound/enablessl', NULL) !== NULL;
	$tlsport = config_get_path('unbound/tlsport', '');
	$sslcertref = config_get_path('unbound/sslcertref', '');
	$sslcertref = is_scalar($sslcertref) ? trim((string) $sslcertref) : '';

	$values = [];
	$stored = PfbConfig::read('dns/pfb_dns_interface');
	if ($stored === '') {
		$tokens = implode(',', pfb_dns_proxy_tokens($active));
		$values['pfb_dns_interface'] = ($tokens === '') ? 'all' : $tokens;
		$values['pfb_dns_dot'] = $ssl ? PfbToggle::On : PfbToggle::Off;
		$values['pfb_dns_dot_port'] = pfb_dns_proxy_listener_port($tlsport) ?? '853';
		$values['pfb_dns_sslcertref'] = $sslcertref;
		// A peer's explicit transport choices must survive first-load interface seeding (#3649).
		foreach (PfbConfig::readSection(PFB_SECTIONS['dns_shared']) as $key => $value) {
			if ($key === 'pfb_dns_dot' || $key === 'pfb_dns_dot_port') {
				unset($values[$key]);
			}
		}
	}
	$list = $values['pfb_dns_interface'] ?? $stored;
	foreach (['pfb_dns_dot_interface', 'pfb_dns_doh_interface', 'pfb_dns_doq_interface'] as $key) {
		if (PfbConfig::read("dns/{$key}") === '') {
			$values[$key] = $list;
		}
	}
	return $values;
}

/**
 * The value pfB-DNS serves a listener setting with: the stored one, or for a setting not seeded yet the one
 * pfb_dns_proxy_seed() would write. Reads only; $key is bare, e.g. 'pfb_dns_dot_port'.
 */
function pfb_dns_proxy_setting(string $key): mixed {
	$seed = pfb_dns_proxy_seed_values();
	return array_key_exists($key, $seed) ? $seed[$key] : PfbConfig::read(pfb_dns_config_key($key));
}

/**
 * Write pfb_dns_proxy_seed_values() into this process's config copy (PfbConfig::writeSystem); TRUE iff anything was written.
 * The caller calls write_config().
 */
function pfb_dns_proxy_seed(): bool {
	$values = pfb_dns_proxy_seed_values();
	foreach ($values as $key => $value) {
		PfbConfig::writeSystem(pfb_dns_config_key($key), $value);
	}
	return $values !== [];
}

/** TRUE iff $entry is an IP address or an address/prefix a DoH front end may be trusted as: no zone id, no zero-padded prefix, no shell text. */
function pfb_dns_proxy_trusted_entry(string $entry): bool {
	// is_subnet() accepts a zero-padded prefix ("/08"); the gateway's netip.ParsePrefix rejects it, so only plain numbers pass.
	if (strpos($entry, '%') !== FALSE || preg_match('~^[^/]+(?:/(?:0|[1-9][0-9]{0,2}))?$~', $entry) !== 1) {
		return FALSE;
	}
	return is_ipaddr($entry) || is_subnet($entry);
}

/**
 * The DNS Name of a posted or stored value (issue #3694): trimmed, one trailing dot stripped, its case kept. '' is no name (DDR then
 * answers nothing); NULL is a value that is no valid name: not text, over 253 characters, fewer than two labels, a label that is not
 * 1-63 ASCII letters, digits and hyphens (or that starts or ends with a hyphen), a last label of digits only (an IPv4 literal), or
 * resolver.arpa or a name under it, which DDR answers for itself. The gateway refuses to start with anything else.
 */
function pfb_dns_proxy_name_normalized(mixed $value): ?string {
	if (!is_string($value)) {
		return NULL;
	}
	$name = trim($value);
	if ($name === '') {
		return '';
	}
	if (str_ends_with($name, '.')) {
		$name = substr($name, 0, -1);
	}
	$label = '[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?';
	$lower = strtolower($name);
	if (strlen($name) > 253 || preg_match('/\A(?:' . $label . '\.)+(' . $label . ')\z/', $name, $last) !== 1 || ctype_digit($last[1])
	    || $lower === 'resolver.arpa' || str_ends_with($lower, '.resolver.arpa')) {
		return NULL;
	}
	return $name;
}

/**
 * The options of pfB-DNS's four interface lists, token => label, which its page offers and validates against: All,
 * Localhost and what the DNS Resolver's Network Interfaces offer (interfaces, unmanaged virtual IPs as _vip<uniqid>;
 * no link-local entries), then unavailable stored tokens except package-owned VIPs. Reading options never changes storage.
 *
 * @return array<string,string>
 */
function pfb_dns_proxy_interface_options(): array {
	$options = ['all' => gettext('All'), 'lo0' => gettext('Localhost')] + get_possible_listen_ips();
	$owned = [];
	foreach (config_get_path('virtualip/vip', []) as $vip) {
		if (pfb_is_managed_obj($vip['descr'] ?? '')) {
			$owned['_vip' . ($vip['uniqid'] ?? '')] = TRUE;
		}
	}
	$options = array_diff_key($options, $owned);
	foreach (['pfb_dns_interface', 'pfb_dns_dot_interface', 'pfb_dns_doh_interface', 'pfb_dns_doq_interface'] as $key) {
		foreach (pfb_dns_proxy_tokens((string) pfb_dns_proxy_setting($key)) as $token) {
			if (!isset($owned[$token])) {
				$options[$token] ??= "{$token} (not currently available)";
			}
		}
	}
	return $options;
}

/**
 * Save-time input errors of pfB-DNS's listener settings on DNS > General. Every posted value was already sanitized at
 * ingestion. A port is a whole number 1-65535, each of the four interface lists (DNS, DoT, DoH, DoQ) an array of at
 * least one entry of $valid_iface_list, a trusted entry an IP or CIDR prefix, the certificate one of $valid_cert_refs
 * (the refids the page's selector offers) and required once DoT, DoH or DoQ is on, the DNS Name empty or a valid name
 * (pfb_dns_proxy_name_normalized()) and required while pfB-DNS is on with DoT, DoH, DoQ or DDR.
 *
 * @param array<string,mixed> $post
 * @param list<string> $valid_iface_list
 * @param list<string> $valid_cert_refs
 * @return list<string>
 */
function pfb_validate_dns_proxy_listeners_post(array $post, array $valid_iface_list, array $valid_cert_refs): array {
	$errors = [];
	foreach (['dot' => 'DoT', 'doh' => 'DoH', 'doq' => 'DoQ'] as $kind => $label) {
		if (pfb_dns_proxy_listener_port($post["pfb_dns_{$kind}_port"] ?? '') === NULL) {
			$errors[] = "{$label} Port must be a whole number from 1 to 65535.";
		}
		$port6 = $post["pfb_dns_{$kind}_port6"] ?? '';
		if ($port6 !== '' && pfb_dns_proxy_listener_port($port6) === NULL) {
			$errors[] = "{$label} IPv6 Port must be a whole number from 1 to 65535.";
		}
	}

	foreach (['pfb_dns_interface' => 'DNS', 'pfb_dns_dot_interface' => 'DoT', 'pfb_dns_doh_interface' => 'DoH', 'pfb_dns_doq_interface' => 'DoQ'] as $field => $label) {
		$interfaces = $post[$field] ?? NULL;
		if (!is_array($interfaces) || $interfaces === []) {
			$errors[] = "{$label}: select at least one interface.";
			continue;
		}
		foreach ($interfaces as $interface) {
			if (!is_string($interface) || !in_array($interface, $valid_iface_list, TRUE)) {
				$errors[] = "{$label}: Invalid interface selection: " . htmlspecialchars(is_string($interface) ? $interface : '', ENT_QUOTES);
			}
		}
	}

	$certref = $post['pfb_dns_sslcertref'] ?? '';
	if ($certref !== '' && !(is_string($certref) && in_array($certref, $valid_cert_refs, TRUE))) {
		$errors[] = 'SSL/TLS Certificate: the selected certificate does not exist.';
	} elseif ($certref === '' && (($post['pfb_dns_dot'] ?? '') === 'on' || ($post['pfb_dns_doh'] ?? '') === 'on' || ($post['pfb_dns_doq'] ?? '') === 'on')) {
		$errors[] = 'DoT, DoH and DoQ need a certificate: select one in SSL/TLS Certificate.';
	}

	$name = pfb_dns_proxy_name_normalized($post['pfb_dns_name'] ?? '');
	if ($name === NULL) {
		$errors[] = 'DNS Name must be a fully qualified domain name of ASCII letters, digits and hyphens, such as fw.example.lan. An IP address, a wildcard and a name under resolver.arpa are not accepted.';
	} elseif ($name === '' && ($post['pfb_dns'] ?? '') === 'on'
	    && (($post['pfb_dns_dot'] ?? '') === 'on' || ($post['pfb_dns_doh'] ?? '') === 'on'
	    || ($post['pfb_dns_doq'] ?? '') === 'on' || ($post['pfb_dns_ddr'] ?? '') === 'on')) {
		$errors[] = 'DNS Name is required for DoT, DoH, DoQ or DDR: enter the name the certificate covers, or disable these services.';
	}

	// issue #3694: "Advertise DoH on port 443" chooses among the DoH interfaces of this very post and the Resolver VIPs the operator chose
	$doh_443 = $post['pfb_dns_ddr_doh_443_interfaces'] ?? [];
	if (is_array($doh_443) && $doh_443 !== []) {
		$offered = pfb_dns_proxy_ddr_doh_443_options(array_values(array_filter((array) ($post['pfb_dns_doh_interface'] ?? []), 'is_string')));
		foreach ($doh_443 as $token) {
			if (!is_string($token) || !array_key_exists($token, $offered)) {
				$errors[] = 'Advertise DoH on port 443: Invalid selection: ' . htmlspecialchars(is_string($token) ? $token : '', ENT_QUOTES);
			}
		}
	}

	$trusted = $post['pfb_dns_doh_trusted'] ?? '';
	$bad = is_string($trusted) ? array_filter(pfb_dns_proxy_tokens($trusted), static fn (string $entry): bool => !pfb_dns_proxy_trusted_entry($entry)) : ['(not text)'];
	if ($bad !== []) {
		$errors[] = 'DoH: Trusted front ends must be IP addresses or CIDR prefixes separated by spaces or commas: ' .
		    htmlspecialchars(implode(' ', $bad), ENT_QUOTES);
	}
	return $errors;
}

/** Is the STORED DoH port of this family 443, as the gateway reads it: does DoH listen on 443 there already? */
function pfb_dns_proxy_doh_port_443(bool $ipv6 = FALSE): bool {
	$port = $ipv6 ? PfbConfig::read('dns_shared/pfb_dns_doh_port6') : '';
	return pfb_dns_proxy_listener_port($port === '' ? PfbConfig::read('dns_shared/pfb_dns_doh_port') : $port) === '443';
}

/**
 * The options of "Advertise DoH on port 443" (issue #3694), token => label: the DoH interface tokens, those of the stored list or of $doh_tokens
 * while a POST is judged, except Localhost, labelled as pfb_dns_proxy_interface_options() labels them; then each Resolver VIP the operator chose
 * (a stored selection that is not '', 'none' or 'auto') not listed yet, under its address. The VIP the package created is never offered: it serves
 * DoH on 443 itself (--doh-listen-443), so DDR advertises 443 there with no choice to make.
 *
 * @param list<string>|null $doh_tokens
 * @return array<string,string>
 */
function pfb_dns_proxy_ddr_doh_443_options(?array $doh_tokens = NULL): array {
	$labels = pfb_dns_proxy_interface_options();
	$auto_ids = array_intersect_key(pfb_dns_listen_vips(), array_flip(pfb_dns_listen_auto_vips()));
	$options = [];
	foreach ($doh_tokens ?? pfb_dns_proxy_tokens((string) pfb_dns_proxy_setting('pfb_dns_doh_interface')) as $token) {
		if ($token !== 'lo0' && !in_array($token, $auto_ids, TRUE)) {
			$options[$token] = $labels[$token] ?? $token;
		}
	}
	foreach ([4, 6] as $family) {
		$id = (string) PfbConfig::read("gen/pfb_dns_listen_vip{$family}");
		if (!in_array($id, ['', 'none', 'auto'], TRUE)) {
			$address = ($family === 4) ? get_configured_vip_ipv4($id) : get_configured_vip_ipv6($id);
			$options[$id] ??= $address ?? "{$id} (not currently available)";
		}
	}
	return $options;
}

/**
 * The addresses DDR advertises DoH on port 443 for (issue #3694, --ddr-doh-443 ADDR), in the order DoH listens on them. Of the addresses DoH
 * listens on (its interface list's and the Resolver VIPs: pfb_dns_proxy_interface_addresses()): a Resolver VIP whose id is selected under
 * "Advertise DoH on port 443", and any other address that a selected interface carries; choosing an interface never advertises a VIP that joins
 * its addresses. The VIP the package created is not chosen: it serves 443 itself (--doh-listen-443). Nothing while DoH is off.
 *
 * @return list<string>
 */
function pfb_dns_proxy_ddr_doh_443_addresses(): array {
	$selected = pfb_dns_proxy_tokens((string) PfbConfig::read('dns/pfb_dns_ddr_doh_443_interfaces'));
	if ($selected === [] || pfb_dns_proxy_setting('pfb_dns_doh') !== PfbToggle::On) {
		return [];
	}
	$vips = pfb_dns_listen_vips();
	$automatic = pfb_dns_listen_auto_vips();
	$carried = pfb_dns_proxy_interface_addresses($selected, []);
	$addresses = [];
	foreach (pfb_dns_proxy_interface_addresses(pfb_dns_proxy_tokens((string) pfb_dns_proxy_setting('pfb_dns_doh_interface')), pfb_dns_proxy_vip_only_families('doh')) as $address) {
		$vip = $vips[$address] ?? NULL;
		if (!in_array($address, $automatic, TRUE) &&
		    (($vip === NULL) ? in_array($address, $carried, TRUE) : in_array($vip, $selected, TRUE))) {
			$addresses[] = $address;
		}
	}
	return $addresses;
}

/**
 * The canonical stored value of each setting from a validated POST: a toggle is on only for 'on', a
 * port loses its leading zeros (an unusable one keeps the stored value), interface and trusted lists are deduplicated, the DNS Name
 * loses its trailing dot (pfb_dns_proxy_name_normalized()), and the DoH on port 443 selection is a deduplicated list (none when it is not an array).
 *
 * @param array<string,mixed> $post
 * @return array<string,string> config key => stored string
 */
function pfb_dns_proxy_listeners_stored(array $post): array {
	$list = static fn (string $key): string => implode(',', array_unique(array_filter((array) ($post[$key] ?? []), 'is_string')));
	$stored = ['pfb_dns_interface' => $list('pfb_dns_interface')];
	foreach (['dot', 'doh', 'doq'] as $kind) {
		$stored["pfb_dns_{$kind}"] = pfb_filter($post["pfb_dns_{$kind}"] ?? '', PFB_FILTER_ON_OFF, 'pfb_dns') ?: '';
		$stored["pfb_dns_{$kind}_port"] = pfb_dns_proxy_listener_port($post["pfb_dns_{$kind}_port"] ?? '') ?? PfbConfig::read("dns_shared/pfb_dns_{$kind}_port");
		$port6 = $post["pfb_dns_{$kind}_port6"] ?? '';
		$stored["pfb_dns_{$kind}_port6"] = $port6 === '' ? '' : (pfb_dns_proxy_listener_port($port6) ?? PfbConfig::read("dns_shared/pfb_dns_{$kind}_port6"));
		$stored["pfb_dns_{$kind}_interface"] = $list("pfb_dns_{$kind}_interface");
		if ($kind === 'doh') {
			$stored['pfb_dns_doh_trusted'] = implode(' ', pfb_dns_proxy_tokens((string) ($post['pfb_dns_doh_trusted'] ?? '')));
		}
	}
	$certref = $post['pfb_dns_sslcertref'] ?? '';
	$stored['pfb_dns_sslcertref'] = is_string($certref) ? $certref : '';
	$stored['pfb_dns_name'] = pfb_dns_proxy_name_normalized($post['pfb_dns_name'] ?? '') ?? '';
	$stored['pfb_dns_ddr'] = pfb_filter($post['pfb_dns_ddr'] ?? '', PFB_FILTER_ON_OFF, 'pfb_dns') ?: '';
	$doh_443 = $post['pfb_dns_ddr_doh_443_interfaces'] ?? [];
	$stored['pfb_dns_ddr_doh_443_interfaces'] = is_array($doh_443) ? $list('pfb_dns_ddr_doh_443_interfaces') : '';
	return $stored;
}

/**
 * The warnings for each group that is on: a group without a valid DNS Name, a parsable port or an interface list that names an
 * interface is left out, and an interface that is none, is down or has no address is named. Stored values are untrusted (a
 * hand-edited config.xml).
 *
 * @return list<string> one line per group left out (its name, port or interface list is unusable) and per interface that adds no listener
 */
function pfb_dns_proxy_tls_warnings(): array {
	$warnings = [];
	$name = pfb_dns_proxy_name_normalized(PfbConfig::read('dns/pfb_dns_name'));
	foreach (['dot' => 'DoT', 'doh' => 'DoH', 'doq' => 'DoQ'] as $kind => $label) {
		if (pfb_dns_proxy_setting("pfb_dns_{$kind}") !== PfbToggle::On) {
			continue;
		}
		if ($name === NULL || $name === '') {
			$warnings[] = "DNS proxy: {$label} requires a valid DNS Name; {$label} is not served";
			continue;
		}
		if (pfb_dns_proxy_listener_port(pfb_dns_proxy_setting("pfb_dns_{$kind}_port")) === NULL) {
			$warnings[] = "DNS proxy: the stored {$label} port is not a whole number from 1 to 65535; {$label} is not served";
			continue;
		}
		$interfaces = pfb_dns_proxy_tokens((string) pfb_dns_proxy_setting("pfb_dns_{$kind}_interface"));
		if ($interfaces === []) {
			$warnings[] = "DNS proxy: the stored {$label} interface list names no interface; {$label} is not served";
			continue;
		}
		pfb_dns_proxy_interface_addresses($interfaces, pfb_dns_proxy_vip_only_families($kind), $skipped);
		array_push($warnings, ...pfb_dns_proxy_skipped_warnings($label, $skipped));
	}
	return $warnings;
}

// Ranges pfB-DNS never warns about (issue #3583): the private and local ones a public CA cannot certify (RFC 9462 section 4.3), and the
// reserved, documentation, benchmarking and deprecated site-local (fec0::/10, RFC 3879 section 4) ones, where a missing SAN is not
// actionable either.
const PFB_DNS_PROXY_NON_PUBLIC = [
	'0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.0.2.0/24', '192.168.0.0/16',
	'198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '::/128', '::1/128', 'fc00::/7', 'fe80::/10', 'fec0::/10', '2001:db8::/32',
];

/**
 * Is this a public address: a valid one outside every range of PFB_DNS_PROXY_NON_PUBLIC? An IPv4-mapped IPv6 address
 * (::ffff:a.b.c.d) is classified by its IPv4 address. Compares the packed bytes (pfb_ip_in_cidr()), so spelling does not matter.
 */
function pfb_dns_proxy_public_address(string $address): bool {
	if (@inet_pton($address) === FALSE) {
		return FALSE;
	}
	$address = pfb_ipv4_from_mapped($address) ?? $address;
	foreach (PFB_DNS_PROXY_NON_PUBLIC as $range) {
		if (pfb_ip_in_cidr($address, $range)) {
			return FALSE;
		}
	}
	return TRUE;
}

/**
 * The subjectAltName entries of a config.xml <cert> entry that name an address or a host: the iPAddress ones as packed addresses
 * (inet_pton bytes => TRUE, so that two spellings of one address match) and the dNSName ones lower-cased, in the certificate's order.
 * A certificate that cannot be decoded or parsed has none.
 *
 * @param array<string,mixed> $entry
 * @return array{ip: array<string,true>, dns: list<string>}
 */
function pfb_dns_proxy_certificate_sans(array $entry): array {
	$sans = ['ip' => [], 'dns' => []];
	try {
		$parsed = @openssl_x509_parse(pfb_dns_proxy_pem_field($entry, 'cert', 'crt'));
	} catch (RuntimeException $e) {
		return $sans;
	}
	while (openssl_error_string() !== FALSE) {
		continue; // the parse leaves its reason in OpenSSL's error queue, which is the next caller's
	}
	// shortcut: openssl_x509_parse() gives the SANs as one text, so a crafted DNS or URI SAN containing ", IP Address:x" or ", DNS:x" reads as
	// an SAN of its own and can silence an advisory for its own certificate; an entry with a NUL byte is skipped (inet_pton() throws on
	// one). Upgrade if pfSense exposes the SANs structured.
	foreach (explode(', ', is_array($parsed) ? (string) ($parsed['extensions']['subjectAltName'] ?? '') : '') as $san) {
		if (str_contains($san, "\0")) {
			continue;
		}
		if (str_starts_with($san, 'IP Address:')) {
			if (($packed = @inet_pton(substr($san, 11))) !== FALSE) {
				$sans['ip'][$packed] = TRUE;
			}
		} elseif (str_starts_with($san, 'DNS:')) {
			$sans['dns'][] = strtolower(substr($san, 4));
		}
	}
	return $sans;
}

/**
 * The DNS General page's DNS Name and DDR certificate warnings (issues #3583, #3694), from the stored settings. Never blocks a save.
 *   - a DNS Name, DoT, DoH or DoQ on and a certificate selected: one text when no dNSName SAN of it covers the name, which is the name
 *     itself or `*.<parent>` for a name of exactly one label under <parent>, ASCII case-insensitive; an iPAddress SAN never does.
 *   - DDR on and a DNS Name, with a certificate selected: one text per public IPv4 address that DoT, DoH or DoQ listens on and that is
 *     not an iPAddress SAN of the certificate. A client verifying DDR (RFC 9462 section 4.2) checks the address it queried against that
 *     SAN, so it will not use those transports there. A public IPv6 address is never named: the gateway does designate on it, but a
 *     global prefix changes and no certificate keeps an IP SAN for it. The DoH listener is left out on an address advertised on 443
 *     (pfb_dns_proxy_ddr_doh_443_addresses()) while DoH does not listen on 443 there itself: its clients then reach a reverse proxy, whose
 *     certificate is not visible here (on 443 they reach this listener, so it is checked). The VIP the package created is checked like any
 *     address; it is private, so it never warns.
 *
 * @return list<string> HTML; the DDR address texts start "DDR: " and name the address and the transports it serves
 */
function pfb_dns_proxy_ddr_warnings(): array {
	$ddr = pfb_dns_proxy_setting('pfb_dns_ddr') === PfbToggle::On;
	$name = pfb_dns_proxy_name_normalized(PfbConfig::read('dns/pfb_dns_name')) ?? '';
	if ($name === '') {
		return [];
	}
	$ref = trim((string) pfb_dns_proxy_setting('pfb_dns_sslcertref'));
	$certificate = ($ref === '') ? NULL : (lookup_cert($ref)['item'] ?? NULL);
	if (!is_array($certificate)) {
		return [];
	}

	$warnings = [];
	$sans = NULL;
	if (pfb_dns_proxy_tls_wanted()) {
		$sans = pfb_dns_proxy_certificate_sans($certificate);
		$lower = strtolower($name);
		if (!in_array($lower, $sans['dns'], TRUE) && !in_array('*.' . substr($lower, (int) strpos($lower, '.') + 1), $sans['dns'], TRUE)) {
			$warnings[] = sprintf(
				'DNS Name: the selected SSL/TLS Certificate has no DNS name SAN for %s; clients that connect by that name will not accept it.',
				htmlspecialchars($name)
			);
		}
	}
	if (!$ddr) {
		return $warnings;
	}

	// A transport listens when pfb_dns_proxy_tls_warnings() leaves it served: toggle on, usable port, an interface list with an address.
	$advertised = pfb_dns_proxy_ddr_doh_443_addresses();
	$served = [];
	foreach (['dot' => 'DoT', 'doh' => 'DoH', 'doq' => 'DoQ'] as $kind => $label) {
		if (pfb_dns_proxy_setting("pfb_dns_{$kind}") !== PfbToggle::On ||
		    pfb_dns_proxy_listener_port(pfb_dns_proxy_setting("pfb_dns_{$kind}_port")) === NULL) {
			continue;
		}
		$interfaces = pfb_dns_proxy_tokens((string) pfb_dns_proxy_setting("pfb_dns_{$kind}_interface"));
		foreach (pfb_dns_proxy_interface_addresses($interfaces, pfb_dns_proxy_vip_only_families($kind)) as $address) {
			$ipv6 = str_contains($address, ':') && pfb_ipv4_from_mapped($address) === NULL;
			if ($kind === 'doh' && in_array($address, $advertised, TRUE) && !pfb_dns_proxy_doh_port_443($ipv6)) {
				continue;
			}
			// Public IPv6 prefixes can change: warn only for public IPv4, without changing DDR's per-address designations.
			if (!$ipv6 && pfb_dns_proxy_public_address($address)) {
				$packed = (string) inet_pton($address);
				$served[$packed] ??= ['address' => $address, 'labels' => []];
				$served[$packed]['labels'][$label] = $label;
			}
		}
	}

	if ($served !== []) {
		$sans ??= pfb_dns_proxy_certificate_sans($certificate);
	}
	foreach ($served as $packed => $listener) {
		if (!isset($sans['ip'][$packed])) {
			$names = array_keys($listener['labels']);
			$last = array_pop($names);
			$warnings[] = sprintf(
				'DDR: %s on %s will not be used by clients that verify DDR, because the selected SSL/TLS Certificate has no IP address SAN for it.',
				($names === []) ? $last : implode(', ', $names) . " and {$last}",
				htmlspecialchars($listener['address'])
			);
		}
	}
	return $warnings;
}

/**
 * Does the gateway serve an encrypted transport: is pfB-DNS's DoT, DoH or DoQ toggle on?
 */
function pfb_dns_proxy_tls_wanted(): bool {
	foreach (['dot', 'doh', 'doq'] as $kind) {
		if (pfb_dns_proxy_setting("pfb_dns_{$kind}") === PfbToggle::On) {
			return TRUE;
		}
	}
	return FALSE;
}

/**
 * One field of a config.xml <cert> or <ca> entry, base64 decoded (whitespace inside the text is ignored).
 *
 * @param array<string,mixed> $entry
 * @throws RuntimeException naming the entry and the problem when the field is missing or is not base64
 */
function pfb_dns_proxy_pem_field(array $entry, string $kind, string $field): string {
	$label = "<{$kind}> \"" . trim((string) ($entry['refid'] ?? '')) . '"';
	$compact = str_replace([' ', "\t", "\r", "\n"], '', (string) ($entry[$field] ?? ''));
	if ($compact === '') {
		throw new RuntimeException("{$label} has no {$field}");
	}
	$decoded = base64_decode($compact, TRUE);
	if ($decoded === FALSE) {
		throw new RuntimeException("{$field} of {$label} is not valid base64");
	}
	return $decoded;
}

/**
 * Write the certificate chain and private key of the certificate selected on the DNS General page (dns/pfb_dns_sslcertref) to one PEM file the
 * gateway serves DoT, DoH and DoQ from: the certificate, the CAs its caref leads to nearest first (a missing CA or a loop ends the chain), then
 * the key. The file is mode 0600 in a directory of mode 0700 (made, or closed again, here), outside the Unbound chroot, and belongs
 * to the user that writes it, root on a box: the Outpost reads it and hands it to Core at every reconcile (pfSense writes the Resolver's
 * own sslcert.crt and sslcert.key the same way: unbound.inc unbound_generate_config(): lookup_cert(), the chain, chmod 0600 for the
 * key), so that the user Core runs as never has to read the key. Content that is already in the file is not rewritten (only its mode is kept right); a changed one replaces it atomically, a
 * temporary file in the same directory renamed over it, so a reader never sees half of it. A certificate that cannot be used (none
 * selected, no such certificate, bad base64, an encrypted key, a key that is not the certificate's) writes nothing: the file keeps
 * the certificate it has.
 *
 * @param string|null $path the file; NULL = $pfb['dns_proxy_cert'] (a test points it at a temporary directory)
 * @return string|null NULL once the file holds the pfB-DNS certificate; else why it could not be written. The refid in the text is the
 *         stored one, verbatim: pfb_dns_proxy_notify() has file_notice() encode the text, so encoding it here would encode it twice
 */
function pfb_dns_proxy_certificate_export(?string $path = NULL): ?string {
	global $pfb;

	$path ??= $pfb['dns_proxy_cert'];
	$ref = trim((string) pfb_dns_proxy_setting('pfb_dns_sslcertref'));
	if ($ref === '') {
		return 'no certificate is selected in the pfB-DNS SSL/TLS Certificate field';
	}
	$cert = lookup_cert($ref)['item'] ?? NULL;
	if (!is_array($cert)) {
		return "there is no certificate with refid \"{$ref}\" (the pfB-DNS SSL/TLS Certificate field)";
	}

	try {
		$leaf = pfb_dns_proxy_pem_field($cert, 'cert', 'crt');
		$chain = [$leaf];
		$seen = [];
		for ($caref = trim((string) ($cert['caref'] ?? '')); $caref !== '' && !isset($seen[$caref]); ) {
			$seen[$caref] = TRUE;
			$ca = lookup_ca($caref)['item'] ?? NULL;
			if (!is_array($ca)) {
				break;
			}
			$chain[] = pfb_dns_proxy_pem_field($ca, 'ca', 'crt');
			$caref = trim((string) ($ca['caref'] ?? ''));
		}
		$key = pfb_dns_proxy_pem_field($cert, 'cert', 'prv');
	} catch (RuntimeException $e) {
		return $e->getMessage();
	}
	if (str_contains($key, '-----BEGIN ENCRYPTED PRIVATE KEY-----') || str_contains($key, 'Proc-Type: 4,ENCRYPTED')) {
		return 'the private key of the pfB-DNS certificate is encrypted with a passphrase; use a key without one';
	}
	$matches = @openssl_x509_check_private_key($leaf, $key);
	while (openssl_error_string() !== FALSE) {
		continue; // the check leaves its reason in OpenSSL's error queue, which is the next caller's
	}
	if (!$matches) {
		return "the private key of <cert> \"{$ref}\" does not belong to its certificate, or one of them is not valid PEM";
	}

	$content = implode("\n", array_map('trim', $chain)) . "\n" . trim($key) . "\n";
	// A directory only the user running this (root, on a box) can enter, closed again if it was left open; no chown anywhere: the file
	// belongs to whoever wrote it, never to the gateway's user, which is not to read it
	$dir = dirname($path);
	if (!is_dir($dir) && !@mkdir($dir, 0700, TRUE) && !is_dir($dir)) {
		return "cannot create {$dir}";
	}
	if (!@chmod($dir, 0700)) {
		return "cannot close {$dir} to everyone but its owner";
	}
	if (@file_get_contents($path) === $content) {
		return @chmod($path, 0600) ? NULL : "cannot give {$path} mode 0600";
	}
	$tmp = tempnam($dir, '.' . basename($path) . '.');
	if ($tmp === FALSE) {
		return "cannot create a temporary file in {$dir}";
	}
	// The mode before the key goes in, so it is never readable by anyone else; the rename is what a reader sees
	if (!@chmod($tmp, 0600) || @file_put_contents($tmp, $content) !== strlen($content) || !@rename($tmp, $path)) {
		@unlink($tmp);
		return "cannot write {$path}";
	}
	return NULL;
}

/**
 * Keep the gateway's certificate file as the one selected on the DNS General page (dns/pfb_dns_sslcertref): the root-only file written
 * (pfb_dns_proxy_certificate_export()) while an encrypted transport is wanted; the file and any copy an earlier build left in the Unbound
 * chroot are removed otherwise, so that no key stays on disk for a service that does not use it. The Outpost hands the file's content to
 * the running gateway at the reconcile that follows (the apply's settings change, Core's wake after its maintenance). A certificate that
 * cannot be written is a notice, one per distinct reason (pfb_dns_proxy_notify()); the file keeps the one it has, and the next apply or
 * maintenance tries again.
 *
 * @return bool FALSE iff a certificate is wanted and could not be written
 */
function pfb_dns_proxy_certificate_refresh(bool $wanted): bool {
	global $pfb;

	unlink_if_exists($pfb['dns_proxy_cert_legacy']);
	if (!$wanted) {
		unlink_if_exists($pfb['dns_proxy_cert']);
		return TRUE;
	}
	$why = pfb_dns_proxy_certificate_export();
	if ($why !== NULL) {
		pfb_dns_proxy_notify('pfBlockerNG DNS Proxy certificate', "pfB-DNS: DoT, DoH and DoQ got no new certificate: {$why}. The one already in place, if any, keeps being served.",
		    '/pfblockerng/pfblockerng_dns_general.php');
	}
	return $why === NULL;
}

/** The maintenance's share of the certificate: the file follows the certificate selected on the DNS General page (dns/pfb_dns_sslcertref) between applies, and Core's wake after the maintenance hands a renewal to the running gateway without an apply or a restart (issue #4599). */
function pfb_dns_proxy_certificate_sync(): void {
	pfb_dns_proxy_certificate_refresh(pfb_dns_proxy_certificate_wanted());
}

/**
 * Is the certificate file wanted: an encrypted transport on, and pfB-DNS on in Unbound mode with the Resolver enabled, or on in Standalone
 * mode? The apply and the maintenance both ask this (issue #4622). Standalone counts whether or not it has a server to forward to now: a
 * learned one comes back with no apply, and the gateway then serves with the file this keeps.
 */
function pfb_dns_proxy_certificate_wanted(): bool {
	return pfb_dns_proxy_tls_wanted() && (pfb_dns_standalone() ? pfb_dns_on() : pfb_dns_proxy_unbound_serves());
}

/**
 * The rc stop's package-upgrade check, shared by pfB-DNS and the CrowdSec bouncer: sets `keep` to "keep" when an ancestor is
 * pfSense's `rc.packages ... DEINSTALL` and the nearest classifiable pkg/pkg-static ancestor's operation (as pfb_pkg_operation()
 * classifies it) is an install, upgrade or reinstall. The walk is bounded (64 processes) and splits argv words without globbing.
 */
function pfb_rc_package_upgrade_keep(): string {
	return <<<'SH'
		keep="$(
			set -f
			pid="$$"
			deinstall=''
			op=''
			hops=0
			while [ "${hops}" -lt 64 ]; do
				line="$(/bin/ps -ww -o ppid= -o args= -p "${pid}" 2>/dev/null)" || break
				set -- ${line}
				[ "$#" -ge 2 ] || break
				ppid="$1"
				shift
				seen=''
				for word in "$@"; do
					if [ "${seen}" = 1 ] && [ "${word}" = DEINSTALL ]; then deinstall=1; fi
					[ "${word}" != /etc/rc.packages ] || seen=1
				done
				if [ -z "${op}" ]; then
					case "${1##*/}" in
						pkg|pkg-static)
							shift
							while [ "$#" -gt 0 ]; do
								case "$1" in
									-*=*) shift ;;
									-[ojcrCR]|--option|--jail|--chroot|--rootdir|--config|--repo-conf-dir) shift; [ "$#" -eq 0 ] || shift ;;
									-*) shift ;;
									*) break ;;
								esac
							done
							if [ "$#" -gt 0 ]; then
								sub="$1"
								shift
								case "${sub}" in
									[Dd][Ee][Ll][Ee][Tt][Ee]|[Rr][Ee][Mm][Oo][Vv][Ee]|[Aa][Uu][Tt][Oo][Rr][Ee][Mm][Oo][Vv][Ee]) op=delete ;;
									[Uu][Pp][Gg][Rr][Aa][Dd][Ee]) op=upgrade ;;
									[Ii][Nn][Ss][Tt][Aa][Ll][Ll])
										op=install
										for flag in "$@"; do
											case "${flag}" in
												--force) op=reinstall ;;
												-[!-]*) case "${flag}" in *f*) op=reinstall ;; esac ;;
											esac
										done
										;;
								esac
							fi
							;;
					esac
				fi
				case "${ppid}" in
					''|*[!0-9]*) break ;;
				esac
				{ [ "${ppid}" -gt 1 ] && [ "${ppid}" != "${pid}" ]; } || break
				pid="${ppid}"
				hops="$((hops + 1))"
			done
			if [ "${deinstall}" = 1 ]; then
				case "${op}" in
					install|upgrade|reinstall) echo keep ;;
				esac
			fi
		)"
SH;
}

/**
 * Have Core serve pfB-DNS as config.xml says now (issue #4303): Core reads its settings and the DNS platform data again (a forced
 * SettingsChanged) and reconfigures pfB-DNS in its own process, latest first, retrying a start that fails; a Core that does not run is
 * started through its rc script, which reads them at start (restart_service() does nothing while the package's service entry is
 * absent: an install runs this before pfSense registers it, issue #3561). FALSE when Core could not be told or started. $generation and
 * $instance are the reconfigure generation Core named and the Core instance it belongs to (pfb_dns_proxy_await_applied()), or NULL when
 * Core was started rather than told: it serves the settings it reads at its start.
 */
function pfb_dns_proxy_reconfigure(?int &$generation = NULL, ?string &$instance = NULL): bool {
	$generation = $instance = NULL;
	if (!isvalidpid(PFB_DNS_PROXY_PIDFILE)) {
		pfb_core_service();
		return mwexec(PFB_DNS_PROXY_RCFILE . ' start') === 0;
	}
	return pfb_core_settings_changed(NULL, TRUE, $generation, $instance) === NULL;
}

/**
 * Regenerate the proxy's rc script, restart it and wait for it to become READY: the module host starts anew, with
 * its lists and settings read again. A proxy that is not ready within the startup budget is reported by the startup notice and left running
 * (pfb_dns_proxy_confirm_ready()).
 *
 * @return bool TRUE iff the proxy is ready
 */
function pfb_dns_proxy_restart(): bool {
	pfb_dns_proxy_reconfigure($generation, $instance);
	pfb_dns_proxy_await_applied($generation, (string) $instance);
	return pfb_dns_proxy_confirm_ready();
}

/**
 * Wait (bounded, PFB_DNS_PROXY_APPLIED_WAIT) until Core has applied the reconfigure generation SettingsChanged named (issue #4303), as
 * GetDNSStatus reports it (#4459): Core reconfigures pfB-DNS after it answered, and a listener change restarts the gateway then. NULL
 * (Core named none, or was not told) waits for nothing. The wait ends once the Core told, $instance (the instance SettingsChanged named
 * with the generation), reports that generation or a newer one applied, or a stop or a failed start for it or a newer one (only the start's retry,
 * 30 s later, could apply it); or once another Core answers: a new Core counts from 0 and serves the settings it read at its start. A
 * Core that does not answer meanwhile is waited for.
 */
function pfb_dns_proxy_await_applied(?int $generation, string $instance): void {
	if ($generation === NULL) {
		return;
	}
	$deadline = hrtime(TRUE) + PFB_DNS_PROXY_APPLIED_WAIT * 1000000000;
	while (hrtime(TRUE) < $deadline) {
		$status = pfb_dns_core_status();
		if ($status !== NULL && ($status['instance'] !== $instance || $status['generation'] >= $generation ||
		    (in_array($status['outcome']['state'], ['stopped', 'failed'], TRUE) && $status['outcome']['generation'] >= $generation))) {
			return;
		}
		usleep(100000);
	}
}

/**
 * pfB-DNS's state as Core reports it (GetDNSStatus, issue #4459): the Core instance, the reconfigure generation applied, the outcome
 * (state starting, serving, stopped or failed, the generation it is for, and a failed start's error, kept while Core retries that start),
 * the gateway's applied status (NULL while it serves nothing) and what the decider loaded (dnsbl: entries, regex, rejects, ledger; NULL without the module). NULL when Core
 * does not answer, or answers no such status.
 *
 * @return array{instance: string, generation: int, outcome: array{state: string, generation: int, error?: string}, status: ?array<string,mixed>, dnsbl: ?array<string,mixed>}|null
 */
function pfb_dns_core_status(): ?array {
	$reply = pfb_core_call('GetDNSStatus', [], NULL, PFB_DNS_STATUS_TIMEOUT);
	$body = $reply['body'];
	if ($reply['status'] !== 200 || !is_array($body) || !is_string($body['instance'] ?? NULL) || !is_int($body['generation'] ?? NULL) ||
	    !is_array($body['outcome'] ?? NULL) || !is_string($body['outcome']['state'] ?? NULL) || !is_int($body['outcome']['generation'] ?? NULL) ||
	    !is_string($body['outcome']['error'] ?? '') ||
	    !is_array($body['status'] ?? []) || !is_array($body['dnsbl'] ?? [])) {
		return NULL;
	}
	return $body;
}

/** Prefer native lo0 IPv4 when available; otherwise the gateway must reach Unbound over IPv6. */
function pfb_dns_proxy_upstream_address(): string {
	return get_interface_ip('lo0') === '127.0.0.1' ? '127.0.0.1' : '::1';
}

/**
 * The serving gateway's applied status, from GetDNSStatus (pfb_dns_core_status()); NULL is unavailable, never saved intent. Addresses are
 * parsed once and returned in PHP's spelling (issue #3849).
 */
function pfb_dns_proxy_applied_status(): ?array {
	$status = pfb_dns_core_status();
	if (($status['outcome']['state'] ?? NULL) !== 'serving' || !is_array($status['status'])) {
		return NULL;
	}
	// pfb_core_call() decodes objects as arrays, so an empty object came as []: these two are objects of the status
	foreach (['name_answers', 'advertisements'] as $field) {
		if (is_array($status['status'][$field] ?? NULL)) {
			$status['status'][$field] = (object) $status['status'][$field];
		}
	}
	$data = json_decode((string) json_encode($status['status']));
	if (!$data instanceof stdClass) {
		return NULL;
	}
	foreach (['version', 'pid', 'ready', 'dns_name', 'listeners', 'name_answers', 'ddr', 'advertisements'] as $field) {
		if (!property_exists($data, $field)) {
			return NULL;
		}
	}
	if ($data->version !== 1 || !is_int($data->pid) || $data->pid < 1 || $data->ready !== TRUE ||
	    !is_string($data->dns_name) || pfb_dns_proxy_name_normalized($data->dns_name) !== $data->dns_name ||
	    !is_bool($data->ddr) || !is_array($data->listeners) || !array_is_list($data->listeners) ||
	    !$data->name_answers instanceof stdClass || !$data->advertisements instanceof stdClass) {
		return NULL;
	}
	$ip = static function (mixed $value): ?string {
		// inet_pton() throws ValueError on NUL and '@' does not suppress it: reject NUL before any native call. A zone is refused here,
		// not left to the libc (some inet_pton() strip it).
		if (!is_string($value) || strpbrk($value, "\0%") !== FALSE) {
			return NULL;
		}
		$packed = @inet_pton(pfb_ipv4_from_mapped($value) ?? $value);
		return $packed === FALSE ? NULL : (string) inet_ntop($packed);
	};
	// The gateway omits an upstream it does not canonicalise (hostname, scoped IPv6, odd port); a present one must be a numeric endpoint.
	if (property_exists($data, 'upstream') && ($data->upstream = pfb_dns_proxy_endpoint($data->upstream)) === NULL) {
		return NULL;
	}
	// issue #3848: absent from a gateway older than the field (nothing degraded); present, a list of {part, reason} rows, each part of the closed set once
	$degraded = [];
	if (property_exists($data, 'degraded')) {
		if (!is_array($data->degraded) || !array_is_list($data->degraded)) {
			return NULL;
		}
		foreach ($data->degraded as $row) {
			if (!$row instanceof stdClass || !isset($row->part, $row->reason) || !is_string($row->part) || !is_string($row->reason) ||
			    !isset(PFB_DNS_PROXY_DEGRADED[$row->part]) || isset($degraded[$row->part]) || $row->reason === '' ||
			    strlen($row->reason) > 300 || preg_match('/\p{C}/u', $row->reason) !== 0) {
				return NULL;
			}
			$degraded[$row->part] = ['part' => $row->part, 'reason' => $row->reason];
		}
	}
	$data->degraded = array_values($degraded);
	if (property_exists($data, 'cache')) {
		if (!$data->cache instanceof stdClass || !isset($data->cache->entries, $data->cache->max) ||
		    !is_int($data->cache->entries) || !is_int($data->cache->max) ||
		    $data->cache->entries < 0 || $data->cache->max < 0) {
			return NULL;
		}
		$data->cache = ['entries' => $data->cache->entries, 'max' => $data->cache->max];
	}
	$seen = $locals = $names = [];
	foreach ($data->listeners as $index => $row) {
		if (!$row instanceof stdClass || !isset($row->kind, $row->address, $row->state, $row->reason) ||
		    !in_array($row->kind, ['udp+tcp', 'dot', 'doh', 'doq'], TRUE) || ($at = pfb_dns_proxy_endpoint($row->address)) === NULL ||
		    !in_array($row->state, ['listening', 'refused'], TRUE) || !is_string($row->reason) ||
		    preg_match('/\p{C}/u', $row->reason) !== 0 || ($row->state === 'listening' && $row->reason !== '')) {
			return NULL;
		}
		$key = "{$row->kind} {$at}";
		if (isset($seen[$key])) {
			return NULL;
		}
		$seen[$key] = TRUE;
		if ($row->state === 'listening') {
			$locals[trim(substr($at, 0, (int) strrpos($at, ':')), '[]')] = TRUE;
		}
		$row->address = $at;
		$data->listeners[$index] = get_object_vars($row);
	}
	foreach ($data->name_answers as $name => $answers) {
		if (($local = $ip($name)) === NULL || isset($names[$local]) || !$answers instanceof stdClass || !isset($answers->a, $answers->aaaa)) {
			return NULL;
		}
		$owned = get_object_vars($answers);
		foreach (['a' => 4, 'aaaa' => 16] as $family => $length) {
			$values = $answers->$family;
			if (!is_array($values) || !array_is_list($values) || count($values) > 1 ||
			    ($values !== [] && (($values[0] = $ip($values[0])) === NULL || strlen((string) inet_pton($values[0])) !== $length))) {
				return NULL;
			}
			$owned[$family] = $values;
		}
		$locals[$local] = TRUE;
		$names[$local] = $owned;
	}
	$advertisements = [];
	foreach (get_object_vars($data->advertisements) as $name => $advertisement) {
		if (($local = $ip($name)) === NULL || isset($advertisements[$local]) || !$advertisement instanceof stdClass ||
		    !isset($advertisement->records, $advertisement->additional) ||
		    !is_array($advertisement->records) || !array_is_list($advertisement->records) ||
		    !is_array($advertisement->additional) || !array_is_list($advertisement->additional) ||
		    (!$data->ddr && ($advertisement->records !== [] || $advertisement->additional !== [])) ||
		    ($advertisement->records === [] && $advertisement->additional !== [])) {
			return NULL;
		}
		$records = [];
		foreach ($advertisement->records as $index => $record) {
			if (!$record instanceof stdClass || !isset($record->priority, $record->target, $record->alpn, $record->port, $record->hint, $record->path) ||
			    !is_int($record->priority) || $record->priority < 1 || $record->priority > 65535 ||
			    !is_string($record->target) || $record->target === '' || pfb_dns_proxy_name_normalized($record->target) !== $record->target ||
			    !in_array($record->alpn, ['h2', 'dot', 'doq'], TRUE) ||
			    !is_int($record->port) || $record->port < 1 || $record->port > 65535 || $ip($record->hint) !== $local ||
			    !is_string($record->path) || $record->path !== ($record->alpn === 'h2' ? '/dns-query{?dns}' : '')) {
				return NULL;
			}
			$record->hint = $local;
			$duplicate = json_encode($record);
			if (isset($records[$duplicate])) {
				return NULL;
			}
			$records[$duplicate] = TRUE;
			$advertisement->records[$index] = get_object_vars($record);
		}
		$additional = [];
		foreach ($advertisement->additional as $address) {
			if (($address = $ip($address)) === NULL || isset($additional[$address])) {
				return NULL;
			}
			$additional[$address] = TRUE;
		}
		$advertisement->additional = array_keys($additional);
		$advertisements[$local] = get_object_vars($advertisement);
	}
	if (array_diff_key($locals, $advertisements) !== [] || array_diff_key($advertisements, $locals) !== []) {
		return NULL;
	}
	$data->name_answers = $names;
	$data->advertisements = $advertisements;
	return get_object_vars($data);
}

/** Project validated applied inventory into the listener-sync/list diagnostic shape; NULL stays unknown. */
function pfb_dns_proxy_applied_listeners(?array $status): ?array {
	if ($status === NULL) {
		return NULL;
	}
	$list = ['listening' => [], 'refused' => []];
	foreach ($status['listeners'] as $row) {
		$list[$row['state']][$row['kind']][$row['address']] = $row['state'] === 'listening' ? TRUE : $row['reason'];
	}
	return $list;
}

/**
 * What a degraded row of the applied status says is lost and why: the one sentence the status panel, the widget and the startup notice share.
 *
 * @param array{part:string,reason:string} $row
 */
function pfb_dns_proxy_degraded_text(array $row): string {
	return PFB_DNS_PROXY_DEGRADED[$row['part']] . ": {$row['reason']}";
}

/** Unbound runs: its pidfile names a live process (issue #4352: who holds its ports is never looked at). What the gateway forwards to P needs. */
function pfb_dns_proxy_upstream_ready(): bool {
	return pfb_dns_proxy_unbound_pid() !== NULL;
}

/** The live Unbound's pid: its pidfile names a live process and holds a clean decimal pid; NULL otherwise. */
function pfb_dns_proxy_unbound_pid(): ?int {
	global $g;

	$pidfile = "{$g['varrun_path']}/unbound.pid";
	if (!isvalidpid($pidfile)) {
		return NULL;
	}
	$pid = rtrim((string) @file_get_contents($pidfile), "\n");
	return (ctype_digit($pid) && (int) $pid >= 1 && (string) (int) $pid === $pid) ? (int) $pid : NULL;
}

/** The PROXYv2 port P of Unbound's loopback backend pair, where the plain port is P+1 (issue #3848): the clause pfB-DNS moves the Resolver with (issue #4303). */
function pfb_dns_proxy_backend_port(): string {
	return '5353';
}

/**
 * Why a READY gateway's Unbound backend does not serve it, as the Service line and the startup notice both say it (issue #3848): the Resolver is
 * disabled (nothing starts it), the gateway forwards to a pair the clause in the moved Resolver no longer names (its loopback address changed;
 * Core follows it once the Outpost reads the platform again, within five minutes), or Unbound is not running (pfb_dns_proxy_upstream_ready()):
 * pfB-DNS then forwards to the fallback servers itself until Unbound is back (issue #4298). Standalone mode has no Unbound backend.
 *
 * @param array<string,mixed>|null $applied the gateway's validated applied status (pfb_dns_proxy_applied_status())
 * @return string|null NULL when Unbound serves the gateway or pfB-DNS is Standalone, and with no status: without it there is no upstream to name
 */
function pfb_dns_proxy_backend_problem(?array $applied): ?string {
	if ($applied === NULL || pfb_dns_proxy_standalone_serves()) {
		return NULL;
	}
	$running = pfb_dns_proxy_upstream_ready();
	if (!$running && !config_path_enabled('unbound')) {
		return 'the DNS Resolver is disabled';
	}
	if (pfb_dns_proxy_upstream_stale($applied)) {
		return 'the DNS Resolver moved to another local address; pfB-DNS follows it within five minutes';
	}
	return $running ? NULL : 'the DNS Resolver is not running, so pfB-DNS forwards to the fallback DNS servers';
}

/**
 * Is the DNS proxy READY: Core reports pfB-DNS serving (GetDNSStatus, issue #4459), its listeners bound and its decider booted. A Core
 * that does not answer, a gateway still starting, stopped or whose start failed are all NOT ready. This is also whether pfB-DNS runs
 * (pfb_dns_proxy_running()). The serving predicate pfb_dns_proxy_serving_ready() adds the Unbound backend the gateway forwards to, and
 * is what an activation waits for.
 */
function pfb_dns_proxy_ready(): bool {
	$status = pfb_dns_core_status();
	return ($status['outcome']['state'] ?? NULL) === 'serving' && ($status['status']['ready'] ?? NULL) === TRUE;
}

/**
 * The proxy serves its clients: the gateway is READY and, in Unbound mode, its actual upstream is owned by the live Unbound
 * (pfb_dns_proxy_upstream_ready()); in Standalone mode it has none. What an activation waits for, and what the status panel's Service reads as Running.
 * Core's status is read once: the applied status is NULL unless the gateway serves and is ready.
 */
function pfb_dns_proxy_serving_ready(): bool {
	$applied = pfb_dns_proxy_applied_status();
	if ($applied === NULL) {
		return FALSE;
	}
	return pfb_dns_proxy_standalone_serves() || (pfb_dns_proxy_upstream_ready() && !pfb_dns_proxy_upstream_stale($applied));
}

/**
 * Wait (bounded, PFB_DNS_PROXY_START_WAIT: 60 s) for the proxy to serve (pfb_dns_proxy_serving_ready()): start_service() and
 * restart_service() return before the new proxy has bound anything.
 */
function pfb_dns_proxy_await_ready(): bool {
	$deadline = hrtime(TRUE) + PFB_DNS_PROXY_START_WAIT * 1000000000;
	while (!pfb_dns_proxy_serving_ready()) {
		if (hrtime(TRUE) >= $deadline) {
			return FALSE;
		}
		usleep(100000);
	}
	return TRUE;
}

/**
 * Does the gateway's applied upstream differ from the pair the clause in the moved Resolver names now (its loopback address changed)? NULL
 * status is no evidence: not stale.
 *
 * @param array<string,mixed>|null $applied pfb_dns_proxy_applied_status()
 */
function pfb_dns_proxy_upstream_stale(?array $applied): bool {
	return isset($applied['upstream']) &&
	    $applied['upstream'] !== pfb_dns_proxy_host_port(pfb_dns_proxy_upstream_address(), pfb_dns_proxy_backend_port());
}

/**
 * Must a data update restart Core's gateway: does its applied status list `dnsbl` as degraded for any reason but the decider's own two,
 * no snapshot loaded yet or no settings read, which an Update's snapshot or a settings notice ends without a restart (issue #4303)? A
 * gateway that booted without its module cannot load one, and an unknown reason restarts too: a restart always converges. No readable
 * status is no evidence.
 */
function pfb_dns_proxy_dnsbl_restart_wanted(): bool {
	foreach (pfb_dns_proxy_applied_status()['degraded'] ?? [] as $row) {
		$reason = (string) ($row['reason'] ?? '');
		if (($row['part'] ?? NULL) === 'dnsbl' && !str_starts_with($reason, 'No DNSBL snapshot -- ') &&
		    !str_starts_with($reason, 'No DNSBL settings from Core -- ')) {
			return TRUE;
		}
	}
	return FALSE;
}

/**
 * After a requested start or restart, including the boot check or a tick's own restart (issue #3556): wait for it to become ready,
 * outside any lock, then check what the start left (pfb_dns_proxy_startup_check(): one notice for every problem). One that does not
 * become ready within the budget is checked the same way and stays: the Resolver stays moved, pfB-DNS keeps trying to serve, and only
 * the admin's own switches give the Resolver back (issue #3848).
 *
 * @return bool TRUE iff the proxy serves (the gateway is ready and its Unbound upstream too)
 */
function pfb_dns_proxy_confirm_ready(): bool {
	if (pfb_dns_proxy_await_ready()) {
		pfb_dns_proxy_startup_check(TRUE);
		return TRUE;
	}
	pfb_dns_proxy_startup_check(pfb_dns_proxy_ready());
	return FALSE;
}

/** A start or restart this pass made waits for serving readiness; an existing gateway keeps its diagnostics. */
function pfb_dns_proxy_confirm_started(bool $started): bool {
	if ($started) {
		return pfb_dns_proxy_confirm_ready();
	}
	$ready = pfb_dns_proxy_ready();
	pfb_dns_proxy_startup_check($ready);
	return $ready;
}

/**
 * A DNS proxy condition: logged, and filed as a notice unless the newest notice with this id already says the same: an unchanged
 * row stands until it is dismissed or another text follows it, so a returning condition is filed again only then (a success clears
 * nothing). pfSense stores the id and text htmlentities()-encoded, so both are compared in that form. $local_only sends it nowhere.
 */
function pfb_dns_proxy_notify(string $id, string $text, string $url, bool $local_only = FALSE): void {
	$standing = NULL;
	foreach (get_notices() ?: [] as $row) {
		if (($row['id'] ?? NULL) === htmlentities($id)) {
			$standing = $row['notice'] ?? NULL;
		}
	}
	// Logged when filed, not on every pass that finds the condition again
	if ($standing !== htmlentities($text)) {
		pfb_logger("\n{$text}", 2);
		file_notice($id, $text, 'pfBlockerNG', $url, 2, $local_only);
	}
}

/**
 * host:port the way the gateway prints it (Go's netip, which unmaps): IPv6 compressed and bracketed, an IPv4-mapped one as its IPv4
 * address. Only IP characters reach inet_pton().
 */
function pfb_dns_proxy_host_port(string $host, string $port): string {
	$host = pfb_ipv4_from_mapped($host) ?? $host;
	$packed = @inet_pton($host);
	$host = ($packed === FALSE) ? $host : (string) inet_ntop($packed);
	return (str_contains($host, ':') ? "[{$host}]" : $host) . ":{$port}";
}

/**
 * A host:port the gateway sent, parsed once (issue #3849) and spelled as pfb_dns_proxy_host_port() spells it, so that one endpoint is
 * one string whatever its spelling: a numeric IP address, IPv6 (IPv4-mapped too) in brackets and IPv4 without, and a port of 1-65535
 * in at most five digits (pfb_dns_proxy_listener_port()); NULL for anything else (a hostname, a zone, a NUL byte, port 0).
 */
function pfb_dns_proxy_endpoint(mixed $value): ?string {
	if (!is_string($value) || preg_match('/\A(?:\[([0-9A-Fa-f.]*:[0-9A-Fa-f:.]*)\]|([0-9.]+)):([0-9]+)\z/', $value, $m) !== 1 ||
	    ($port = pfb_dns_proxy_listener_port($m[3])) === NULL || @inet_pton($m[1] . $m[2]) === FALSE) {
		return NULL;
	}
	return pfb_dns_proxy_host_port($m[1] . $m[2], $port);
}

/**
 * After a pfB-DNS activation from pfb_dns_proxy_confirm_ready(), and on a call that started nothing from pfb_dns_proxy_confirm_started(),
 * while the proxy is meant to serve: raise ONE notice, id `pfBlockerNG DNS Proxy startup`, that names every problem, or close that notice
 * when there is none. The notices `pfBlockerNG DNS Proxy` (the Resolver's) and `pfBlockerNG DNS Proxy certificate` are never closed or
 * replaced here. The problems, in this order, each one sentence that says what is not served and why:
 *   1. the proxy is not ready, with the error Core reports for its start when it has one (pfb_dns_core_status(), issue #4707);
 *      a start Core still reports `starting` with no error is slow, not failed (issue #4671): alone, the notice is a warning
 *      that pfB-DNS is still starting;
 *   2. a ready gateway whose Unbound backend does not serve it, with why (pfb_dns_proxy_backend_problem()); issue #3848;
 *   3. each listener Core asked for (issue #4303: Core derives them from its settings) that pfB-DNS could not bind, as its validated
 *      applied inventory reports (pfb_dns_proxy_applied_status()), with the reason it gave, plain DNS first, then DoT, DoH and DoQ. A
 *      gateway that gives no list (no socket, no answer in time, a reply that is not the list) cannot be judged: it gives no problem and
 *      closes nothing;
 *   4. each part the gateway reports `degraded`, in its own order, as the status panel words it (pfb_dns_proxy_degraded_text()), except a
 *      DNSBL snapshot not loaded, which is the Update's to bring (issue #4798);
 *   5. each warning that building the command line gives now (a stored setting skipped, an interface that adds no listener), asked of
 *      pfb_dns_proxy_plain_listen() and pfb_dns_proxy_tls_warnings(), except an interface that is down or
 *      disabled: its link coming back restores its listeners, so there is nothing to correct (issue #3627; the service still logs it).
 * A notice is closed only when the gateway's list was known and nothing was found, or by a serving Standalone proxy (whose only notice here
 * is the not-ready one); the still-starting warning (issue #4671) also goes at any ready check, at a refused Resolver move and when
 * another startup notice is filed, and filing it closes the others; file_notice() files a row for every changed text and
 * close_notice() removes one row per call, so every row of the id is closed, by its key.
 *
 * @param bool $ready whether the gateway is READY (pfb_dns_proxy_ready()): after an activation wait that ran out too, so that a ready gateway
 *        with a lost backend is judged by its status. Outside Unbound mode with the proxy ready, nothing is checked or waited for, and
 *        only a serving Standalone closes the notice
 */
function pfb_dns_proxy_startup_check(bool $ready): void {
	$unbound = pfb_dns_proxy_unbound_serves();
	$id = 'pfBlockerNG DNS Proxy startup';
	// issue #4671: the slow-start warning and the other rows of the id never stand together; closes the warning ($starting) or the others
	$closeRows = static function (bool $starting) use ($id): void {
		foreach (get_notices() ?: [] as $key => $row) {
			if (($row['id'] ?? NULL) === htmlentities($id) &&
			    str_starts_with($row['notice'] ?? '', htmlentities('pfB-DNS is still starting:')) === $starting) {
				close_notice($key);
			}
		}
	};
	if ($ready) {
		$closeRows(TRUE); // a ready proxy has finished its start
	}
	if (!$unbound && $ready) {
		// Standalone: this check files only a not-ready notice, which a ready proxy ends; nothing meant to serve closes nothing
		if (pfb_dns_proxy_standalone_serves()) {
			pfb_core_dns_notice('', $id);
		}
		return;
	}
	// a refused Resolver move fails the start, and its own notice says why and where to correct it
	if (!$ready && $unbound && in_array(htmlentities(PFB_DNS_MOVE_NOTICE), array_column(get_notices() ?: [], 'id'), TRUE)) {
		$closeRows(TRUE);
		return;
	}

	$problems = [];
	$judged = $starting = FALSE;
	if (!$ready) {
		$outcome = pfb_dns_core_status()['outcome'] ?? [];
		$error = $outcome['error'] ?? '';
		// issue #4671: a start Core still runs is slow, not failed, unless it is the retry of one that failed, whose error Core keeps
		$starting = ($error === '' && ($outcome['state'] ?? NULL) === 'starting');
		$problems[] = $starting ? 'pfB-DNS is still starting' :
		    'pfB-DNS is not serving: it did not become ready within ' . PFB_DNS_PROXY_START_WAIT . ' s' .
		    (($error === '') ? '' : " (last error: {$error})");
	} else {
		$applied = pfb_dns_proxy_applied_status();
		$listeners = pfb_dns_proxy_applied_listeners($applied);
		$judged = ($listeners !== NULL);
		if ($listeners !== NULL) {
			if (($backend = pfb_dns_proxy_backend_problem($applied)) !== NULL) {
				$problems[] = "the DNS Resolver backend does not answer: {$backend}";
			}
			$labels = ['udp+tcp' => 'Plain DNS', 'dot' => 'DoT', 'doh' => 'DoH', 'doq' => 'DoQ'];
			foreach ($labels as $kind => $label) {
				foreach ($listeners['refused'][$kind] ?? [] as $at => $why) {
					$problems[] = "{$label} is not served on {$at}: {$why}";
				}
			}
			foreach ($applied['degraded'] ?? [] as $row) {
				// issue #4798: a save that turns pfB-DNS on is checked before the Update it starts builds the snapshot, so a snapshot not
				// built yet (Go's ENOENT text) is that Update's to report; one that exists and does not load is a problem now
				if ($row['part'] !== 'dnsbl' || !str_starts_with($row['reason'], 'No DNSBL snapshot -- ') ||
				    !str_ends_with($row['reason'], ': no such file or directory')) {
					$problems[] = pfb_dns_proxy_degraded_text($row);
				}
			}
		}
	}
	if ($unbound) {
		$warnings = [];
		pfb_dns_proxy_plain_listen($warnings);
		array_push($warnings, ...pfb_dns_proxy_tls_warnings());
		foreach ($warnings as $warning) {
			if (!str_ends_with($warning, PFB_DNS_PROXY_DOWN_WARNING)) {
				$problems[] = (string) preg_replace('/^DNS proxy: /', '', $warning, 1);
			}
		}
	}

	if ($starting && count($problems) === 1) {
		// a later check closes this warning once the start completes, or names what failed; an earlier start's rows are over
		$closeRows(FALSE);
		pfb_dns_proxy_notify($id, 'pfB-DNS is still starting: loading a large DNSBL can take a while. ' .
		    'It serves once the start completes; a start that fails is reported here.', '/pfblockerng/pfblockerng_dns_general.php');
	} elseif ($problems !== []) {
		$closeRows(TRUE);
		pfb_dns_proxy_notify($id, 'pfB-DNS started with problems: ' .
		    implode(' ', array_map(static fn (string $problem): string => rtrim($problem, '.') . '.', $problems)) .
		    ' Correct the settings on "DNS" > "General" or the cause named, then save "DNS" > "General" again.', '/pfblockerng/pfblockerng_dns_general.php');
	} elseif ($judged) {
		pfb_core_dns_notice('', $id);
	}
}

/**
 * pfB-DNS's service step at a DNS > General save (issues #4798, #4303): Core's rc script is written (its pfB-DNS files only), and
 * Core is told to serve pfB-DNS as config.xml says now (pfb_dns_proxy_reconfigure()); Core reconfigures it in its own process, so
 * nothing is restarted from here.
 * The Outpost moves the Resolver (Unbound mode) or stops Unbound (Standalone, issue #4298) when the gateway takes over.
 *
 * A call that started nothing leaves the gateway running whatever its status or backend say. The shared pfb_dns_proxy_confirm_started()
 * files the startup notice and returns marker readiness for it; a start this call made waits for serving readiness
 * (pfb_dns_proxy_confirm_ready()). Neither gives the Resolver back: only the admin's own switches do.
 * While pfB-DNS serves, every call tells Core (pfb_core_call(): up to 30 s for a Core that takes the call and does not answer), then
 * waits up to PFB_DNS_PROXY_APPLIED_WAIT (20 s) for Core to apply it; a start it makes waits up to PFB_DNS_PROXY_START_WAIT (60 s) more
 * for readiness. Each status read takes up to PFB_DNS_STATUS_TIMEOUT (3 s), so a wait can end that much after its deadline, and the
 * startup check's own reads add up to 3 s each: about a minute in all for a save that starts nothing, about two for a start.
 *
 * @return bool TRUE iff pfB-DNS does not serve or the proxy is ready; FALSE while the proxy is not
 */
function pfb_dns_proxy_ensure_running(): bool {
	if (!pfb_dns_proxy_standalone_serves() && !pfb_dns_proxy_unbound_serves()) {
		return TRUE;
	}
	pfb_core_service();
	$acted = !pfb_dns_proxy_running();
	if ($acted) {
		pfb_logger("\nStarting the DNS proxy", 1);
	}
	pfb_dns_proxy_reconfigure($generation, $instance);
	pfb_dns_proxy_await_applied($generation, (string) $instance);
	$ready = pfb_dns_proxy_confirm_started($acted);
	if ($acted && $ready) {
		pfb_logger(' completed: the DNS proxy is ready', 1);
	}
	return $ready;
}

// pkg(8) abandons a package removal only when its DEINSTALL script exits 3 (libpkg pkg_script_run_child()); any other failed status is
// logged and the files are removed anyway, and pfSense's rc.packages discards the hook's return value: pfblockerng.xml exits with this.
const PFB_PKG_REMOVAL_ABORT = 3;

// The pfBlockerNG setup wizard on core's wizard.php; linked only through pfb_wizard_allowed().
const PFB_WIZARD_URL = '/wizard.php?xml=pfblockerng_wizard.xml';

/**
 * Package removal: the certificate the proxy served with goes, and Unbound gets its port back as config.xml has it (issue #4672). pfSense
 * stopped Core before the disable pass, with pfB-DNS still on, so that stop held Unbound aside; config.xml never records it moved.
 *
 * @return bool FALSE iff the disable pass could not remove Unbound's python settings ($pfb['python_removal_failed']): the scripts those
 *         settings name are kept (the pass's own staging follows config.xml, pfb_unbound_dnsbl()) until the teardown that follows this
 *         call, which the abort skips
 */
function pfb_dns_proxy_deinstall(): bool {
	global $pfb;

	if (!empty($pfb['python_removal_failed'])) {
		return FALSE;
	}
	pfb_dns_proxy_certificate_refresh(FALSE);
	if (!pfb_dns_on()) { // the disable pass ran: the removal calls this before it too
		pfb_dns_resolver_hook_write(); // a pass whose write failed left the hook named, and the regeneration would move Unbound again
		pfb_core_unbound('start');
	}
	return TRUE;
}

/**
 * Repeat install_package_xml()'s "services" block on this process's copy of config.xml: append each service the package XML
 * lists unless one of the same name is registered, so other packages' entries and any of ours already there are untouched and
 * none is added twice. The caller persists it. The installer needs it too (issue #3562): an upgrade runs the install command
 * after delete_package_xml() deleted the registrations and before install_package_xml() adds them back.
 *
 * @param array $listed the package XML's service entries
 * @return bool TRUE iff a service was added
 */
function pfb_package_services_register(array $listed): bool {
	$services = config_get_path('installedpackages/service', []);
	$added = FALSE;
	foreach ($listed as $service) {
		if (empty($service)) {
			continue;
		}
		foreach ($services as $aservice) {
			if (empty($aservice)) {
				continue;
			}
			if (trim((string) ($aservice['name'] ?? '')) == trim((string) ($service['name'] ?? ''))) {
				continue 2;
			}
		}
		$services[] = $service;
		$added = TRUE;
	}
	if ($added) {
		config_set_path('installedpackages/service', $services);
	}
	return $added;
}

/**
 * Register the package's menu entry and services again, after a removal that aborted.
 *
 * pfSense's delete_package_xml() runs before the package's pre-deinstall hook and persists what it does (pkg-utils.inc, pfSense
 * master 9363ac5b and RELENG_2_7_2 ec956d34): it stops each registered service, unlinks its rc script, deletes its registration and
 * the menu entry, and writes config.xml. A removal the hook then aborts keeps the package installed, so what pfSense took is put
 * back here, or nothing could start the proxy (start_service() and stop_service() act only on a registered service) and a retry
 * could never stop it. No narrow pfSense routine does it: install_package_xml() also runs the install and resync commands. This
 * repeats its two blocks ("sidebar items" and "services"): an entry is appended unless one of the same name is registered
 * (menu: same name and section), so other packages' entries and any of ours already there are untouched and none is added twice.
 *
 * @param string|null $xml_file the package XML to register from; NULL = PFB_PACKAGE_XML (a default of the constant itself would put the
 *        host's path into the function inventory golden: Reflection evaluates it)
 * @return string|null NULL once the registration is back and written; else why not (a refused or failed write counts as not written)
 */
function pfb_package_registration_restore(?string $xml_file = NULL): ?string {
	$xml_file ??= PFB_PACKAGE_XML;
	$pkg_config = parse_xml_config_pkg($xml_file, 'packagegui');
	$listed_menus = is_array($pkg_config['menu'] ?? NULL) ? $pkg_config['menu'] : [];
	$listed_services = is_array($pkg_config['service'] ?? NULL) ? $pkg_config['service'] : [];
	if ($listed_menus === [] && $listed_services === []) {
		return "{$xml_file} could not be read or lists no menu entry and no service";
	}
	pfb_config_own_copy();	// issue #5148: own copy and cached read, as pfb_global(); a removal's recovery runs this before pfb_global()
	config_read_file(FALSE, TRUE);

	if ($listed_menus !== []) {
		$menus = config_get_path('installedpackages/menu', []);
		foreach ($listed_menus as $menu) {
			foreach ($menus as $amenu) {
				if ((trim((string) ($amenu['name'] ?? '')) == trim((string) ($menu['name'] ?? ''))) &&
				    (($amenu['section'] ?? '') == ($menu['section'] ?? ''))) {
					continue 2;
				}
			}
			$menus[] = $menu;
		}
		config_set_path('installedpackages/menu', $menus);
	}
	if ($listed_services !== []) {
		pfb_package_services_register($listed_services);
	}
	// As delete_package_xml() persists its own half: config only, no package hooks or sync
	$failed = pfb_dns_config_write_failed(write_config('pfBlockerNG: registered the package menu and services again after an aborted removal', FALSE, TRUE));
	return $failed ? 'config.xml could not be written' : NULL;
}

/**
 * Recovery of a package removal that aborted (pfb_dns_proxy_deinstall() refused): put back what pfSense took before the hook ran,
 * so the proxy keeps serving and a later removal can finish. Everything comes from what
 * config.xml stores; none of it is an apply.
 *
 * 1. Forget the removal's masks. The hook turned pfBlockerNG off in this process ($pfb['install'], the lifecycle context) so
 *    its disable pass would disable; the proxy's rc script bakes in whether DNSBL is on (--no-module), and that must be what
 *    config.xml says, not the removal's view.
 * 2. Register the menu entry and services again (pfb_package_registration_restore(): the rest cannot work without it).
 * 3. Write Core's rc script, which pfSense unlinked.
 * 4. Start the proxy through its service, then wait for it (start_service() returns first): it keeps serving as it is when it
 *    survived. Start Core when it does not run. With DNSBL on, give the
 *    running Core the client-IP permission config.xml stores (pfb_metrics_client_apply()).
 *
 * Registration failed: the rc scripts are still written, nothing is started (a start through a service nothing
 * registers does nothing, and a proxy started past it could never be stopped by a retry), and the operator gets the command.
 *
 * Never throws: an error out of the hook would end pkg's DEINSTALL script with a status other than the abort's, and pkg
 * would then delete the files Unbound's python settings still name.
 *
 * @return list<string> what is not back; empty when everything is
 */
function pfb_package_removal_recover(): array {
	global $pfb;

	$failed = [];
	try {
		update_status("pfBlockerNG removal stopped: restoring the DNS proxy, the package's service entries and its menu entry.\n");

		$pfb['install'] = $pfb['save'] = FALSE;
		unset($pfb['hook_lifecycle']);

		$why = pfb_package_registration_restore();
		if ($why !== NULL) {
			$failed[] = "the package's service entries could not be registered again ({$why})";
		}

		// The stored settings, read after the registration
		pfb_global();
		pfb_core_service();

		if ($why === NULL) {
			if (pfb_dns_proxy_unbound_serves() || pfb_dns_proxy_standalone_serves()) {
				pfb_dns_proxy_reconfigure();
				if (!pfb_dns_proxy_await_ready()) {
					$failed[] = 'the DNS proxy did not become ready';
				}
			}
			// issue #3841: the Core API runs whatever the settings say
			if (!is_service_running('pfb_core')) {
				start_service('pfb_core');
			}
			// Core keeps the client-IP permission (issue #4449): only a running Core takes it
			if (pfb_dnsbl_active()) {
				pfb_metrics_client_apply();
			}
		}
	} catch (\Throwable $e) {
		$failed[] = 'the recovery stopped on an error: ' . $e->getMessage();
	}
	return $failed;
}

/**
 * The removal stops: config.xml did not take the removal of Unbound's python settings ($pfb['python_removal_failed']). Put back what
 * pfSense took, then say so. FALSE is the hook's answer, which keeps the package installed.
 */
function pfb_package_removal_stopped(): bool {
	pfb_stdout_close_line();
	// pfSense's own half of the removal has already stopped the proxy and deleted what registers it: put that back
	$failed = pfb_package_removal_recover();
	$tail = ($failed === [] ? ', and its service entries were registered again' : ', but the recovery did not complete: ' . implode('; ', $failed));
	$text = 'pfBlockerNG removal was stopped: config.xml could not be written, so the DNS Resolver still loads pfBlockerNG\'s Unbound python ' .
	    'script, which the removal would delete. pfBlockerNG\'s files and settings were left in place' .
	    "{$tail}. Once config.xml can be written, remove the package again.";
	pfb_logger("\n{$text}", 2);
	file_notice('pfBlockerNG DNS Proxy', $text, 'pfBlockerNG', '/services_unbound.php', 2);
	update_status("{$text}\n");
	return FALSE;
}


// Commandline arguments for daemons
if (isset($argv[1])) {

	// The certificate selected on the DNS General page (dns/pfb_dns_sslcertref) for the gateway's DoT, DoH and DoQ, written where the rc script's start finds it missing
	if ($argv[1] == 'dns_cert') {
			exit(pfb_dns_proxy_certificate_refresh(TRUE) ? 0 : 1);
	}

	// The settings adapter Core runs once per settings call (issue #3924, behind pfb_core_settings.sh): one JSON request on stdin, only the JSON reply on stdout
	elseif ($argv[1] == 'core_settings') {
			// The crowdsec projection (#4303): this branch exits before the includes at the end of this file
			require_once __DIR__ . '/pfblockerng_spoa.inc';
			require_once __DIR__ . '/pfblockerng_crowdsec.inc';
			require_once __DIR__ . '/pfblockerng_policies.inc';	// the aliases of the dns op (issue #1621)
			fwrite(STDOUT, pfb_core_settings_serve((string) stream_get_contents(STDIN, PFB_CORE_SETTINGS_MAX_REQUEST + 1)));
			exit(0);
	}

	// issue #4451: Core's crash-loop safe mode reset from the command line, as the General tab's button does
	elseif ($argv[1] == 'core_reset') {
			pfb_core_safe_mode_reset();
			exit(0);
	}

	// Core's rc stop, after the Outpost stopped: Unbound's return (issues #4298, #4303), or, after a stop of the admin's, the notice (#4672)
	elseif ($argv[1] == 'dns_unbound') {
			($argv[2] ?? '') === 'stopped' ? pfb_core_stopped() : pfb_core_unbound('start');
			exit(0);
	}

	// What the Resolver hook (pfb_core_include.inc) moves the Resolver with, as JSON (issue #4672)
	elseif ($argv[1] == 'resolver_takeover') {
			fwrite(STDOUT, pfb_dns_resolver_takeover_answer());
			exit(0);
	}

	// The pfb_core rc stop: write the aliastables archive a RAM-disk /var restores at boot when none exists (issue #3713)
	elseif ($argv[1] == 'aliastables') {
			pfb_aliastables('update');
			exit(0);
	}

}


// Function to convert string to lowercase (Not for comment line section)
function pfb_strtolower($line) {
	if (strpos($line, '#') === FALSE) {
		return trim(strtolower($line));
	}
	return trim($line);
}


/**
 * preg_replace() wrapper that fails open: pathological input can exhaust the
 * regex engine (JIT stack, pcre.backtrack_limit) and preg_replace() returns
 * NULL. Returning NULL up through a `: string` contract either wipes data
 * (an earlier NULL coerces to '' through a later preg_replace) or throws a
 * TypeError. This wrapper keeps $subject unchanged on NULL instead.
 */
function pfb_preg_replace_safe($pattern, $replacement, string $subject): string {
	return preg_replace($pattern, $replacement, $subject) ?? $subject;
}


/**
 * TRUE iff $value is absent, empty, or nothing but whitespace -- ASCII, Unicode
 * (\p{Z}), or the BOM. Unlike empty(), the row "0" is NOT blank: it is a valid
 * list entry (issue #1707). A pathological preg_replace() failure degrades
 * fail-open, reading as non-blank rather than blank.
 */
function pfb_is_blank(?string $value): bool {
	if ($value === NULL || trim($value) === '') {
		return TRUE;
	}
	return pfb_preg_replace_safe('/[\s\p{Z}\x{FEFF}]+/u', '', $value) === '';
}


/**
 * TRUE iff $value is absent or the empty string — the actual "is this an empty
 * string?" answer (issue #1787). Unlike empty(), the string "0" is NOT empty:
 * it is a real value. Whitespace is content here; use pfb_is_blank() for the
 * "nothing but whitespace" question.
 */
function pfb_is_empty(?string $value): bool {
	return $value === NULL || $value === '';
}


/**
 * Right-strip trailing whitespace — ASCII (rtrim()'s default set) plus Unicode
 * whitespace/separators (\s under /u, \p{Z}) and the BOM — the same character
 * class pfb_is_blank() calls blank (issue #1787). Leading whitespace and the
 * value "0" survive untouched. A pathological preg_replace() failure degrades
 * fail-open to the ASCII-rtrim'd value, so Unicode stripping may not apply for
 * that call.
 */
function pfb_rstrip(string $value): string {
	$value = rtrim($value);
	return pfb_preg_replace_safe('/[\s\p{Z}\x{FEFF}]+$/u', '', $value);
}


/**
 * Left-strip counterpart of pfb_rstrip() — same whitespace class (ASCII,
 * Unicode \s/\p{Z}, BOM), leading side only. Lets a caller ask what a line's
 * first NONBLANK character is (e.g. comment detection when '#' hides behind
 * indentation). Same fail-open degradation to the ASCII-ltrim'd value.
 */
function pfb_lstrip(string $value): string {
	$value = ltrim($value);
	return pfb_preg_replace_safe('/^[\s\p{Z}\x{FEFF}]+/u', '', $value);
}


/**
 * Double-sided pfb_lstrip()+pfb_rstrip(): trim() with the same Unicode
 * whitespace class the other issue-#1787 helpers use. The value "0" survives.
 * ASCII fast path: after trim(), ASCII bytes at both ends prove no Unicode
 * whitespace remains there (every \p{Z}/BOM codepoint is multi-byte), so the
 * hot per-line callers skip the two preg passes entirely.
 */
function pfb_strip(string $value): string {
	$value = trim($value);
	if ($value === '' ||
	    (ord($value[0]) < 0x80 && ord($value[strlen($value) - 1]) < 0x80)) {
		return $value;
	}
	return pfb_lstrip(pfb_rstrip($value));
}


/**
 * Split a comma-joined config scalar into its list, honestly (issue #1792).
 * Replaces the `explode(',', $x ?? '') ?: $default` idiom, whose elvis arm is
 * unreachable -- explode() on a string subject always returns a non-empty
 * (truthy) array, so an absent/empty scalar yielded [''] and the intended
 * $default NEVER applied. Absent/empty ('' exactly -- pfb_is_empty, so a
 * stored "0" is one real entry) now genuinely yields $default.
 */
function pfb_csv_list(?string $value, array $default = array()): array {
	return pfb_is_empty($value) ? $default : explode(',', $value);
}


/**
 * Decode a base64 config scalar for display/re-edit, honestly (issue #1792).
 * Replaces the `base64_decode($x ?? '') ?: ''` idiom, whose elvis arm ate a
 * stored "0" (base64_decode('MA==') === '0', falsy) along with the FALSE it
 * was guarding against. Only a FALSE decode (malformed input) degrades to '';
 * every decoded string -- "0" included -- survives verbatim.
 */
function pfb_b64_text(?string $value): string {
	$decoded = base64_decode((string) ($value ?? ''));
	return $decoded === FALSE ? '' : $decoded;
}


/**
 * Sanitize a single-line/scalar text field: replaces invalid UTF-8
 * with '?', strips every \p{C} character (Cc/Cf/Co/Cs/Cn -- includes CR/LF/TAB
 * and the BOM, since this contract is single-line), then trims (Unicode
 * whitespace \p{Z}/tab, then the ASCII trim() backstop). issue #1795: this
 * package has no use for Unicode format characters (ZWJ/ZWNJ/bidi marks)
 * either, so they no longer survive. A pathological preg_replace() failure
 * degrades to the unstripped input, never to NULL. Under a pathological
 * (~1M-char) whitespace run the guarded preg pass degrades fail-open the
 * same way, so Unicode-whitespace stripping may not apply for that call.
 */
function pfb_sanitize_text(string $text): string {
	// An embedded NUL is never typed text: the scalar is the item, so fail closed.
	if (str_contains($text, "\0")) {
		return '';
	}
	// issue #1797 (A6): browser-fed input is UTF-8 by construction; the old
	// mb_detect_encoding() recovery could never fail (every byte sequence is
	// valid ISO-8859-1) and only manufactured mojibake. Scrub deterministically
	// instead -- the valid-UTF-8 output invariant is load-bearing:
	// pfb_preg_replace_safe()'s /u patterns return the subject UNCHANGED on
	// invalid UTF-8, so without it the strips below silently degrade to trim().
	if (!mb_check_encoding($text, 'UTF-8')) {
		$text = mb_convert_encoding($text, 'UTF-8', 'UTF-8');
	}
	$text = pfb_preg_replace_safe('/\p{C}+/u', '', $text);
	$text = pfb_preg_replace_safe('/^[\p{Z}\t]+|[\p{Z}\t]+$/u', '', $text);
	return trim($text);
}


// The sanitizer drops a stored row holding a NUL on every read, and the stored text is not rewritten. Such a drop changes
// what the list enforces (a whitelist blocks more, a blocklist less), so each read that drops rows logs one line (count only).
function pfb_text_area_log_nul_rows(string $decoded): void {
	if (str_contains($decoded, "\0")) {
		$dropped = count(array_filter(preg_split('/\r\n|\r|\n/', $decoded), static fn (string $row): bool => str_contains($row, "\0")));
		pfb_logger(sprintf("\n[ pfB ] dropped %d stored list %s holding a NUL\n", $dropped, ($dropped === 1 ? 'row' : 'rows')), 2);
	}
}

/**
 * Sanitize a multi-line textarea blob: replaces invalid UTF-8 with '?',
 * normalizes CRLF/CR/LF line endings to LF, strips every \p{C} character
 * (Cc/Cf/Co/Cs/Cn, plus the BOM) except \n/\t -- so VT/FF/NEL/ZWJ/etc. never
 * become row separators or survive as data (issue #1795) -- then
 * right-strips trailing whitespace per line (pfb_rstrip). The right-strip is
 * Unicode-aware, so NBSP/ideographic
 * space/line-separator runs are stripped like ASCII space/tab, and a row of
 * only Unicode whitespace right-strips to '' same as an ASCII-blank row. Does
 * NOT drop blank lines; that is the caller's job (issue #1707). Rows containing a NUL byte are
 * dropped (never typed text; for a whitelist-style field that blocks more, for a blocklist-style
 * field less; the hook editor refuses the save instead). A
 * pathological preg_replace() failure degrades to the unstripped input (or,
 * per line, the ASCII-rtrim'd line) instead of wiping rows or fatal-ing.
 * Under a pathological (~1M-char) whitespace run the guarded preg pass
 * degrades fail-open the same way, so Unicode-whitespace stripping may not
 * apply for that call.
 */
function pfb_sanitize_text_area(string $text): string {
	// An embedded NUL is never typed text: drop that whole row (fail closed) instead of stripping
	// it. NUL/CR/LF are single bytes in UTF-8, so the byte-level split precedes the scrub below.
	if (str_contains($text, "\0")) {
		$text = implode("\n", array_filter(preg_split('/\r\n|\r|\n/', $text),
			static fn (string $row): bool => !str_contains($row, "\0")));
	}
	if (!mb_check_encoding($text, 'UTF-8')) {
		$text = mb_convert_encoding($text, 'UTF-8', 'UTF-8');
	}
	$text = str_replace(array("\r\n", "\r"), "\n", $text);
	$text = pfb_preg_replace_safe('/[^\P{C}\t\n]+/u', '', $text);

	$lines = explode("\n", $text);
	foreach ($lines as &$line) {
		$line = pfb_rstrip($line);
	}
	unset($line);
	return implode("\n", $lines);
}


// Function to decode alias custom entry box.
// Default (False, True): Return as string with comments
function pfb_text_area_decode($text, $mode=FALSE, $type=TRUE, $idn=FALSE) {

	// issue #1768: untyped $text feeds base64_decode() below; coerce NULL -> ''
	// so an absent/unset caller stops emitting the null-deprecation.
	$text = (string) ($text ?? '');

	if ($mode) {
		$custom = array();
	} else {
		$custom = '';	// string accumulator; '' (not undef) when no lines match
	}

	// issue #1710/#1707: split on any line ending, drop whitespace-only rows, keep '0'.
	$decoded = (string) base64_decode($text);
	pfb_text_area_log_nul_rows($decoded);
	$customlist = explode("\n", pfb_sanitize_text_area($decoded));
	if (!empty($customlist)) {
		foreach ($customlist as $line) {
			$trimmed_line = trim($line);
			if (!str_starts_with($trimmed_line, '#') && ($trimmed_line !== '')) {
				if ($idn && !ctype_print($line)) {
					$line_old = $line;
					if (strpos($line, '#') !== FALSE) {
						$tmpline = preg_split('/(?=#)/', $line);
						$tmpline[0] = pfb_idn_to_ascii_wildcard($tmpline[0]);
						if (pfb_is_blank($tmpline[0])) {
							$log = "\nError converting IDN line '{$line_old}'\n";
							pfb_logger($log, 2);
							continue;
						}
						$line = implode(' ', $tmpline);
					} else {
						$line = pfb_idn_to_ascii_wildcard($line);
						if (pfb_is_blank($line)) {
							$log = "\nError converting IDN line '{$line_old}'\n";
							pfb_logger($log, 2);
							continue;
						}
					}
				}
				// '#' commentline found
				if (strpos($line, '#') !== FALSE) {
					if ($mode) {
						if ($type) {
							// Split line into two elements (array)
							$custom[] = array_map('pfb_strtolower', preg_split('/(?=#)/', $line));
						} else {
							// Remove commentline
							$custom[] = trim(strtolower(strstr($line, '#', TRUE)));
						}
					} else {
						// Remove commentline
						$custom .= trim(strtolower(strstr($line, '#', TRUE))) . "\n";
					}
				}

				// No '#' commentline found
				else {
					$line = trim(strtolower($line));

					if ($mode) {
						if ($type) {
							$custom[][0] = $line;
						} else {
							$custom[] = $line;
						}
					} else {
						$custom .= "{$line}\n";
					}
				}
			}
		}
		return $custom;
	}
}


/**
 * Persist-boundary counterpart to pfb_text_area_decode(): sanitizes a raw
 * textarea blob (pfb_sanitize_text_area()) and base64-encodes it for config
 * storage. Every textarea save routes through it (issue #1723).
 */
function pfb_text_area_encode(string $raw): string {
	return base64_encode(pfb_sanitize_text_area($raw));
}


// Resolve a stored 'log_max_<type>' config value to the truncation limit pfb_log_mgmt() should
// apply. UI stores literal 'nolimit' for "No Limit"; PFB_FILTER_NUM accepts digits only, so
// filtering the raw value directly silently collapses 'nolimit' to the numeric default and the
// opt-out never takes effect (issue #713) — must run on the RAW value first. PURE.
//
// @param mixed $raw  Raw 'log_max_<type>' config value.
// @return int|string  'nolimit', or a positive int line count (numeric raw, else 20000 default).
function pfb_log_max_lines($raw) {
	if ($raw === 'nolimit') {
		return 'nolimit';
	}
	if (is_scalar($raw) && preg_match('/^[0-9]+$/', (string) $raw)) {
		return (int) $raw;
	}
	return 20000;
}

// Resolve a stored 'log_max_days_<type>' config value to an age-cutoff day count
// (ADR-60 S2.2). Mirrors pfb_log_max_lines()'s fallback shape: non-numeric/
// garbage/absent -> 0 (off), never a silent crash on an operator's typo. PURE.
function pfb_log_max_days($raw): int {
	if (is_scalar($raw) && preg_match('/^[0-9]+$/', (string) $raw)) {
		// Clamp so days*86400 (pfb_log_age_trim_temp()) can never overflow int into a
		// float -- an oversized-but-numeric operator typo must never crash pfb_log_mgmt().
		return min((int) $raw, 3650000);
	}
	return 0;
}

// Resolve a stored 'pfb_log_trim_margin_pct' config value to the hysteresis
// margin percent pfb_log_trim_needed() applies (issue #1109). Mirrors
// pfb_log_max_days()'s fallback shape: non-numeric/garbage/absent -> 0 (off). PURE.
function pfb_log_trim_margin_pct($raw): int {
	if (is_scalar($raw) && preg_match('/^[0-9]+$/', (string) $raw)) {
		// Clamp: 1000% keeps the age high-water arithmetic exact well under
		// PHP_INT_MAX even at pfb_log_max_days()'s own 3650000-day clamp.
		return min((int) $raw, 1000);
	}
	return 0;
}

// Extract + strictly validate the Y-m-d H:i:s timestamp a log line starts with (pfb_logger()). NULL for anything not an
// exact, real timestamp -- a truncated, garbled, or legacy pre-rework line is deliberately unparseable (ADR-60 S2.2
// "Unparseable line policy": treated as expired by the caller).
function pfb_log_line_timestamp(string $line): ?int {
	$candidate = substr($line, 0, 19);
	if (strlen($candidate) !== 19) {
		return NULL;
	}

	// createFromFormat() alone is too lenient (silently overflows an invalid
	// shape like '2026-13-45 99:99:99' into a different, valid date) -- the
	// round-trip + getLastErrors() checks together reject that class of input.
	$dt = DateTime::createFromFormat('Y-m-d H:i:s', $candidate);
	if ($dt === FALSE || $dt->format('Y-m-d H:i:s') !== $candidate) {
		return NULL;
	}
	$errors = DateTime::getLastErrors();
	if ($errors !== FALSE && ($errors['warning_count'] > 0 || $errors['error_count'] > 0)) {
		return NULL;
	}

	return $dt->getTimestamp();
}

// ADR-60 S2.2 age-cutoff scan: log lines are chronologically appended, so this
// walks from the top and stops at the first non-expired line -- everything from
// there on is kept without re-checking. An unparseable/corrupted timestamp
// counts as expired (safe: only ever runs on the already line-capped candidate --
// issue #1012 moved the 'nolimit' whole-file case off this array-based path). PURE.
function pfb_log_age_cutoff(array $lines, int $cutoff_ts): array {
	foreach ($lines as $i => $line) {
		$ts = pfb_log_line_timestamp($line);
		if ($ts !== NULL && $ts >= $cutoff_ts) {
			return array_slice($lines, $i);
		}
	}
	return array();
}

// Same leading-run drop as pfb_log_age_cutoff(), streamed line-by-line into a
// scratch file instead of an in-memory array -- issue #1012: a 'nolimit' log
// has no line-count cap, so the candidate can be the whole unbounded file.
function pfb_log_age_trim_temp_stream(string $temp, int $cutoff_ts): bool {
	$in = @fopen($temp, 'r');
	if ($in === FALSE) {
		return FALSE;
	}

	$scratch = @tempnam(dirname($temp), 'pfb_logtrim_');
	$out = ($scratch !== FALSE) ? @fopen($scratch, 'w') : FALSE;
	if ($out === FALSE) {
		fclose($in);
		if ($scratch !== FALSE) {
			unlink_if_exists($scratch);
		}
		return FALSE;
	}

	$kept = FALSE;
	$ok = TRUE;
	while (($line = fgets($in)) !== FALSE) {
		if (!$kept) {
			$ts = pfb_log_line_timestamp($line);
			if ($ts === NULL || $ts < $cutoff_ts) {
				continue;
			}
			$kept = TRUE;
		}
		$written = @fwrite($out, $line);
		if ($written === FALSE || $written !== strlen($line)) {
			$ok = FALSE;
			break;
		}
	}
	// issue #1036: NOT stream_copy_to_stream() + early break -- feof() doesn't
	// reliably flag EOF after a zero-byte bulk copy on Linux; this loop only
	// exits via a real past-EOF fgets() unless a write already failed above.
	if ($ok && !feof($in)) {
		$ok = FALSE;
	}
	fclose($in);
	fclose($out);

	if ($ok) {
		$ok = @rename($scratch, $temp);
	}
	if (!$ok) {
		unlink_if_exists($scratch);
		return FALSE;
	}
	return TRUE;
}

// Rewrite the truncation-candidate file $temp in place, keeping only lines
// within the last $days (ADR-60 S2.2). Returns
// FALSE on any read/write failure so the caller can gate its exec chain on it,
// exactly like the existing tail/cat steps -- a failed pass must never reach
// the final cat-over-the-live-log step with truncated/garbage content.
// $unbounded_candidate (issue #1012): route 'nolimit' through the streaming
// helper -- the array/@file() path below stays exact for the line-capped case.
function pfb_log_age_trim_temp(string $temp, int $days, bool $unbounded_candidate = FALSE): bool {
	$cutoff_ts = time() - ($days * 86400);

	if ($unbounded_candidate) {
		return pfb_log_age_trim_temp_stream($temp, $cutoff_ts);
	}

	$lines = @file($temp, FILE_IGNORE_NEW_LINES);
	if ($lines === FALSE) {
		return FALSE;
	}
	$kept = pfb_log_age_cutoff($lines, $cutoff_ts);
	$content = $kept ? implode("\n", $kept) . "\n" : '';
	return pfb_log_age_trim_write_ok(file_put_contents($temp, $content), $content);
}

// issue #1053: a short (partial, non-FALSE) write must count as failure -- else a
// disk-full write silently truncates the candidate that then gets cat-ed over the
// live log.
function pfb_log_age_trim_write_ok($written, string $content): bool {
	return $written !== FALSE && $written === strlen($content);
}

// issue #1052/#1109: probe-before-copy (both branches); unparseable/empty/
// unopenable fall through TRUE. issue #1258: parses $margin_raw HERE
// (self-defending) -- no caller can hand an unclamped margin.
function pfb_log_age_trim_needed(string $path, int $agedays, $margin_raw = 0): bool {
	$margin_pct = pfb_log_trim_margin_pct($margin_raw);
	$fh = @fopen($path, 'r');
	if ($fh === FALSE) {
		return TRUE;
	}
	$first = fgets($fh);
	fclose($fh);
	if ($first === FALSE) {
		return TRUE; // empty file -- let the existing pass handle it (no-op either way)
	}

	$ts = pfb_log_line_timestamp($first);
	if ($ts === NULL) {
		return TRUE; // unparseable/legacy first line -- must run the full pass
	}

	$window = (int) ($agedays * 86400 * (1 + $margin_pct / 100));
	return $ts < (time() - $window);
}

// issue #1257: ONE line-count primitive, replacing two counters that disagreed.
// Streamed, tail(1)/grep -c ^ semantics: an unterminated final line IS a line.
// NULL = could not count reliably -- the CALLER picks the safe fail direction.
function pfb_count_lines(string $path): ?int {
	$fh = @fopen($path, 'rb');
	if ($fh === FALSE) {
		return NULL;
	}

	$lines = 0;
	$last_byte = '';
	while (($chunk = @fread($fh, 1048576)) !== FALSE && $chunk !== '') {
		$lines += substr_count($chunk, "\n");
		$last_byte = $chunk[-1];
	}
	$read_failed = $chunk === FALSE;
	$ok = feof($fh);
	fclose($fh);

	if ($read_failed || !$ok) {
		return NULL;
	}

	return $lines + ($last_byte === '' || $last_byte === "\n" ? 0 : 1);
}

// issue #1263: per-file pfb_count_lines() sum over a '*.txt' glob, replacing
// `cat *.txt | grep -c ^` -- cat welds an unterminated file's last line onto
// the next file's first, undercounting; summing per-file counts cannot weld.
// Missing dir / empty glob -> 0, never a warning or TypeError.
function pfb_dnsbl_feed_count(string $dir): int {
	$total = 0;
	foreach ((glob("{$dir}/*.txt") ?: array()) as $file) {
		$total += pfb_count_lines($file) ?? 0;
	}
	return $total;
}

function pfb_update_unbound_feed_count(string $dir, ?callable $counter = NULL): int {
	$counter ??= 'pfb_dnsbl_feed_count';
	return $counter($dir);
}

function pfb_download_extraction_succeeded(int $retval): bool {
	return $retval === 0;
}

/**
 * Publish an extraction atomically. $extract writes to a staged path beside $target and
 * returns its exit code; $target is replaced only once that code reports success, so a
 * failed extraction leaves the publication already in service untouched.
 *
 * @param callable(string):int $extract
 */
function pfb_stage_publish(string $target, callable $extract): bool {
	$staged = @tempnam(dirname($target), '.pfbstage_');
	if ($staged === FALSE) {
		return FALSE;
	}
	// issue #4191: tempnam() falls back to the system temporary folder when it cannot create the stage beside the target (a
	// missing or inode-exhausted folder), and a rename from there would be a copy over the target.
	if (realpath(dirname($staged)) !== realpath(dirname($target))) {
		unlink_if_exists($staged);
		return FALSE;
	}
	// issue #2169: tempnam() creates at 0600, but published feeds have unprivileged readers.
	if (!pfb_download_extraction_succeeded((int) $extract($staged)) ||
	    !@chmod($staged, 0644) || !@rename($staged, $target)) {
		unlink_if_exists($staged);
		return FALSE;
	}
	return TRUE;
}

// issue #1109/#1258: ONE unified high-water guard for both pfb_log_mgmt()
// branches -- fires past a margin-widened high-water mark; $margin_raw is
// parsed HERE (self-defending). $logmax unclamped -- float math, not intdiv().
function pfb_log_trim_needed(int|string $logmax, int $agedays, string $path, $margin_raw): bool {
	$margin_pct = pfb_log_trim_margin_pct($margin_raw);
	if ($logmax !== 'nolimit') {
		$high_water = (float) $logmax * (1.0 + ($margin_pct / 100.0));
		// fail HIGH: a count failure must never silently skip a trim that IS needed.
		if ((float) (pfb_count_lines($path) ?? PHP_INT_MAX) > $high_water) {
			return TRUE;
		}
	}

	return $agedays > 0 && pfb_log_age_trim_needed($path, $agedays, $margin_pct);
}

// Manage log files line limit + age-based retention (ADR-60)
function pfb_log_mgmt() {
	global $g, $pfb;
	pfb_global();

	// The RAW value, never a parsed one: the guards clamp it themselves (#1258), so no
	// caller can hand them an out-of-range margin. Hoisting the read is fine; hoisting
	// the parse is what let an unclamped margin reach the window arithmetic.
	$margin_raw = PfbConfig::read('gen/pfb_log_trim_margin_pct');

	// issue #4450: the driver's own logs; Core trims its own (the DNS, the block, permit, match and unified and the parse-error logs) after its tick.
	// core.log, daemon(8)'s -o output of Core, has no Log Settings row: it gets the default line cap and no age cap. daemon(8) holds it open
	// for appending, which the in-place truncation below keeps.
	foreach (array('log', 'errlog', 'extraslog', 'debuglog', 'core_log') as $logtype) {
		$caps = ($logtype === 'core_log') ? array() : $pfb['config'];

		// Max lines in Log file
		$logmax = pfb_log_max_lines($caps['log_max_' . $logtype] ?? '');

		// ADR-60 S2.2/S2.3 item 3: age cap is independent of $logmax/'nolimit' --
		// 'nolimit' only opts this type out of the LINE-COUNT step below.
		$agedays = pfb_log_max_days($caps['log_max_days_' . $logtype] ?? '');

		// Neither cap active for this type: nothing to do (byte-identical to
		// pre-ADR-60 behaviour for every operator who has not opted in).
		if ($logmax === 'nolimit' && $agedays === 0) {
			continue;
		}

		if (file_exists($pfb[$logtype])) {
			$temp = tempnam("{$g['tmp_path']}/", 'pfb_log_');
			// issue #1109: skip this tick's whole pass unless an active cap is past its margin-widened high-water mark.
			if (!pfb_log_trim_needed($logmax, $agedays, $pfb[$logtype], $margin_raw)) {
				unlink_if_exists($temp);
				continue;
			}
			// Truncate in place to preserve the inode (#264): mv would replace it, and a remote syslog shipper keyed
			// on (inode, offset) would re-send the whole log. '>' truncates first, so gate on each exit code: a failed
			// tail/cat must not leave an empty or partial log.
			if ($logmax === 'nolimit') {
				// No line-count candidate exists (ADR-60 S2.2): age-cutoff scans the whole file.
				$ret = @copy($pfb[$logtype], $temp) ? 0 : 1;
			} else {
				exec("/usr/bin/tail -n " . escapeshellarg($logmax) . " {$pfb[$logtype]} > " . escapeshellarg($temp), $out, $ret);
			}
			if ($ret !== 0) {
				pfb_logger("\npfb_log_mgmt: failed to produce {$pfb[$logtype]}'s truncation candidate", 2);
			} elseif ($agedays > 0 && !pfb_log_age_trim_temp($temp, $agedays, $logmax === 'nolimit')) {
				pfb_logger("\npfb_log_mgmt: failed to age-trim {$pfb[$logtype]}'s truncation candidate", 2);
				$ret = 1;
			}
			if ($ret === 0) {
				exec("/bin/cat " . escapeshellarg($temp) . " > {$pfb[$logtype]}", $out, $ret);
				if ($ret !== 0) {
					pfb_logger("\npfb_log_mgmt: failed to overwrite {$pfb[$logtype]} during truncation", 2);
				}
			}
			unlink_if_exists($temp);
		}
	}
}


// TRUE when this run's progress should stream to the process's STDOUT. Only when STDOUT is a real
// watched surface: a package lifecycle callback (the pkg Software page's pipe to `tee`) OR an
// interactive terminal. NOT when STDOUT is redirected to a log file we already write (the cron
// tick's `>> log`, the detached Run-Now's `>> runlog`, a nested extras dispatch) -- printing there
// would double every line -- and NOT for a web in-process caller (the HTTP response). This is a
// widening of issue #690's lifecycle-only mirror to add the terminal case. Test-overridable.
function pfb_run_streams_to_stdout(): bool {
	global $pfb;
	// issue #3941: an Update Core runs (pfb_core_update_serve()) has Core's progress log as STDOUT, which nothing else writes through this process
	return !empty($pfb['core_update']) || ($pfb['run_stdout_override'] ?? (!empty($pfb['hook_lifecycle']) || pfb_stdout_is_terminal()));
}

// Whether this process's real STDOUT (fd 1) is an interactive terminal. FALSE when redirected to a
// file/pipe or under a non-CLI SAPI. Opened by URI (the bare STDOUT constant is undefined outside
// CLI); the fresh stream does not close fd 1 on fclose(). Cached -- fd 1 does not change mid-run.
function pfb_stdout_is_terminal(): bool {
	static $tty = NULL;
	if ($tty === NULL) {
		$h = @fopen('php://stdout', 'w');
		$tty = is_resource($h) && @stream_isatty($h);
		if (is_resource($h)) {
			@fclose($h);
		}
	}
	return (bool) $tty;
}

// ISO-8601 'YYYY-MM-DD HH:MM:SS' (unambiguous, locale-independent, sorts lexically) --
// shared timestamp helper for pfBlockerNG's log writers.
function pfb_log_iso_timestamp(): string {
	return date('Y-m-d H:i:s', time());
}

// issue #1054: TRUE when $path's NEXT pfb_logger() write starts a new physical
// line -- the file is absent/empty, or its last byte is "\n". Probed on EVERY
// write, never cached: other writers append to these same files in-process
// (hook-output persistence) and a
// short write can leave the file mid-line, so only the real last byte is safe.
function pfb_logger_target_starts_at_bol(string $path): bool {
	clearstatcache(FALSE, $path);
	if (!file_exists($path) || @filesize($path) === 0) {
		return TRUE;
	}
	$fh = @fopen($path, 'rb');
	if ($fh === FALSE) {
		return TRUE;
	}
	fseek($fh, -1, SEEK_END);
	$last = fread($fh, 1);
	fclose($fh);
	return $last === "\n";
}

// issue #1054 (ADR-60's stamped-unit contract: the physical LINE, not the
// write): decide + apply the ISO stamp for ONE target file, independently of
// every other sink pfb_logger() writes -- a sub-line progress fragment (e.g.
// pfb_logger('.', 1)) must not get a mid-line stamp just because a DIFFERENT
// target happens to be at BOL. $raw is the caller's unstamped message; a
// leading run of "\n" always forces BOL for what follows (it just ended the
// previous line), matching the existing leading-newline convention.
function pfb_logger_format_for_target(string $path, string $raw, int $lead, string $now): string {
	return ($lead > 0 || pfb_logger_target_starts_at_bol($path))
		? substr($raw, 0, $lead) . "{$now} " . substr($raw, $lead)
		: $raw;
}

// issue #2989: pad "[ {$header} ]" so the status text a caller writes after its own
// separating space starts in column 53, after pfb_logger()'s 20-character stamp. A
// header wider than the field pads to nothing and keeps just that one space.
function pfb_log_header_pad($header) {
	return str_repeat(' ', max(0, 28 - strlen($header)));
}

// issue #3216: pfb_logger()'s STDOUT mirror (below) carries the LOG-FILE convention -- a
// leading "\n" separates a message from the previous write, and a message may deliberately
// end mid-line so a later write appends to it (" done.", the progress dots). pfSense's own
// package framing (update_status(): "done.\n", "Menu items... ") is newline-TERMINATED
// instead, so a pkg lifecycle callback that returns with the console mid-line gets core's
// next line glued onto ours ("Restarting DNSBL Servicedone."). Record what the mirror last
// wrote -- $mirrored is that chunk, NULL queries -- so a boundary can close the line. Empty
// writes leave the state alone: they move no column.
function pfb_stdout_mid_line(?string $mirrored = NULL): bool {
	static $mid_line = FALSE;

	if ($mirrored !== NULL && $mirrored !== '') {
		$mid_line = !str_ends_with($mirrored, "\n");
	}

	return $mid_line;
}

// issue #3216: close a console line the mirror left open, so the status text that follows
// starts in column 0. Called where our lifecycle work hands back to pfSense's framing. A
// no-op when the mirror is silent (a cron/Run-Now pass) or already ended its line -- our own
// update_status(" done.") appends MUST stay on the line they continue.
function pfb_stdout_close_line(): void {
	if (pfb_stdout_mid_line()) {
		print "\n";
		pfb_stdout_mid_line("\n");
	}
}

function pfb_logger($log, $logtype) {
	global $g, $pfb;

	$now = pfb_log_iso_timestamp();

	// Insert the stamp AFTER any leading newlines -- ADR-48's pfb_validate_log_line()
	// (among other callers) uses a leading "\n" as a separator from the PREVIOUS
	// write, not this line's content.
	$lead = strspn($log, "\n");

	// Mirror the main-log lines into the per-run log while a run is active (set by
	// pfb_runlog_begin()). The live Update viewer tails this file; the cumulative log is
	// untouched. Only writes inside a run process (the dispatched daemon) -- a stray pfb_logger
	// call from a normal page never pollutes it.
	$runlog = (!empty($pfb['runlog']) && !empty($pfb['runlog_active'])) ? $pfb['runlog'] : '';

	// issue #1054: $log_out mirrors whatever was decided for $pfb['log'] (cases 1/2)
	// to the STDOUT copy below -- STDOUT isn't a probed target of its own, it only
	// ever echoes the SAME bytes already committed to the main log file.
	$log_out = $log;

	switch ($logtype) {

		// Print to pfBlockerNG log
		case 1:
			$log_out = pfb_logger_format_for_target($pfb['log'], $log, $lead, $now);
			@file_put_contents("{$pfb['log']}", "{$log_out}", FILE_APPEND);
			if ($runlog !== '') {
				@file_put_contents($runlog, pfb_logger_format_for_target($runlog, $log, $lead, $now), FILE_APPEND);
			}
			break;

		// Print to pfBlockerNG log and Error log
		case 2:
			$log_out = pfb_logger_format_for_target($pfb['log'], $log, $lead, $now);
			@file_put_contents("{$pfb['log']}", "{$log_out}", FILE_APPEND);
			@file_put_contents("{$pfb['errlog']}", pfb_logger_format_for_target($pfb['errlog'], $log, $lead, $now), FILE_APPEND);
			if ($runlog !== '') {
				@file_put_contents($runlog, pfb_logger_format_for_target($runlog, $log, $lead, $now), FILE_APPEND);
			}
			break;

		// Print to Extras log
		case 3:
			@file_put_contents("{$pfb['extraslog']}", pfb_logger_format_for_target($pfb['extraslog'], $log, $lead, $now), FILE_APPEND);
			break;

		// Print to screen and Extras log
		case 4:
			$extras_out = pfb_logger_format_for_target($pfb['extraslog'], $log, $lead, $now);
			if (empty($g['pfblockerng_install']) && empty($pfb['extras_update'])) {
				print "{$extras_out}";
			}
			@file_put_contents("{$pfb['extraslog']}", "{$extras_out}", FILE_APPEND);
			break;

		// Print to debugger
		case 5:
			@file_put_contents("{$pfb['debuglog']}", pfb_logger_format_for_target($pfb['debuglog'], $log, $lead, $now), FILE_APPEND);
			break;

		// Print to Error log
		case 6:
			@file_put_contents("{$pfb['errlog']}", pfb_logger_format_for_target($pfb['errlog'], $log, $lead, $now), FILE_APPEND);
			break;
		default:
			break;
	}

	// #690: a package install/upgrade/uninstall runs its work synchronously inside the pkg
	// lifecycle callbacks, but pfSense's native Software page (and the pkg CLI) show only what
	// reaches STDOUT. pfb_logger() otherwise writes the whole sync pass to the log FILE, so the
	// page sits silent through it -- worst case the ~30s pfb_stop_start_unbound() wait, which
	// emits its progress dots through this same function -- and looks like a frozen/lost pipe.
	// So mirror the main-log lines (cases 1 and 2) to STDOUT whenever STDOUT is a real watched
	// surface -- pfb_run_streams_to_stdout(): a lifecycle callback ($pfb['hook_lifecycle'], the pkg
	// pipe) OR an interactive terminal (ADR-58's addition, so a hand-run pass streams too). NOT when
	// STDOUT is redirected to a log FILE we already write above (the cron tick's `>> log`, the
	// detached Run-Now's `>> runlog`, a nested extras dispatch) -- that would double every line -- and
	// NOT for a web in-process caller (the HTTP response). This also closes the silent unbound-stop
	// gap with no separate keepalive, since that wait already logs via case 1. The redirected update
	// hooks and the detached rc.d daemons are untouched -- visibility only, not the process-safety.
	if (($logtype == 1 || $logtype == 2) && pfb_run_streams_to_stdout()) {
		print "{$log_out}";
		pfb_stdout_mid_line($log_out);
	}
}


/*
 * ADR-12: Pre/Post update hooks.
 *
 * At the start ('pre') and end ('post') of the pfBlockerNG update pass, the runner
 * executes admin-VETTED script files as root. The script is NOT typed into the GUI:
 * a shell-access admin authors it in the hook-script dir (PFB_HOOK_SCRIPT_DIR),
 * named hook_pre_* / hook_post_* (.sh/.py/.star), and the GUI only PICKS it from that folder
 * (mirrors the per-feed list pre/post-script picker). This is the security model:
 * a GUI-only user can never inject a shell command, only select a file an admin
 * already placed on the box. Each hook entry lives in the pfBlockerNG config under
 * the 'row' listtag at installedpackages/pfblockerng/config/0/hooks/row (see
 * pfb_get_hooks() for why 'row' and not a bare list under <hooks>) and has the shape:
 *
 *   array(
 *     'script'      => 'hook_<when>_<name>.sh', // basename in PFB_HOOK_SCRIPT_DIR
 *     'when'        => 'pre' | 'post',          // fire point (also the script prefix)
 *     'enabled'     => 'on' | '' ,              // pfSense checkbox convention
 *     'description' => '<free text>',           // optional, for logs/UI
 *     'timeout'     => '<seconds>',             // optional, per-hook override
 *   )
 *
 * Failure semantics (the ADR-12 contract): a hook's non-zero exit OR timeout is
 * logged and the update CONTINUES. A hook can never throw, abort, or stall the
 * update pass. No die()/exit() here (library code).
 */


/*
 * issue #2851: resolve a STORED or SUBMITTED nested-pass timeout to the seconds the seam
 * may use. Whole seconds inside [PFB_REENTRY_TIMEOUT_MIN, PFB_REENTRY_TIMEOUT_MAX] are
 * honoured; absent, empty, non-integral, signed, padded, zero, negative, out-of-range,
 * 64-bit-overflowing and non-scalar values ALL resolve to the finite
 * PFB_REENTRY_TIMEOUT -- never to no timeout, which is issue #2488's degradation class.
 * Both the General page's save and pfb_reentry_budget() below normalize through here, so
 * the stored value is always the effective one. The /D anchor is load-bearing: without it
 * a trailing newline would slip past $ and the shell seam (which rejects it) would
 * disagree. PURE.
 */
function pfb_reentry_timeout($raw): int {
	if (is_int($raw) || (is_string($raw) && preg_match('/^[0-9]+$/D', $raw) === 1)) {
		$secs = (int) $raw;
		if ($secs >= PFB_REENTRY_TIMEOUT_MIN && $secs <= PFB_REENTRY_TIMEOUT_MAX) {
			return $secs;
		}
	}
	return PFB_REENTRY_TIMEOUT;
}

// Save gate for the metrics export toggle: turning it 'on' needs node_exporter's textfile collector. A value already stored
// 'on' is let through: the enabled box re-posts it with every General save, and refusing it would block them all.
function pfb_metrics_export_allowed(?string $posted, bool $pkg_present, bool $stored_on): ?string {
	if ($posted === 'on' && !$pkg_present && !$stored_on) {
		return 'Metrics export requires the node_exporter package.';
	}
	return NULL;
}

// The box is disabled only when it could neither be ticked nor needs unticking: without node_exporter and not stored 'on'.
// A stored 'on' keeps it enabled so an operator can turn off an export whose package was removed.
function pfb_metrics_export_box_disabled(bool $pkg_present, bool $stored_on): bool {
	return !$pkg_present && !$stored_on;
}

// Update-pass timing for the metrics exporter. A last_start without a later last_end reads as an unfinished pass.
function pfb_pass_status_path(): string {
	global $pfb;
	return $pfb['pass_status'];
}

// [0, 0] when the file is absent, NULL when it is corrupt. A missing field reads as 0.
function pfb_pass_status_read(): ?array {
	if (!file_exists(pfb_pass_status_path())) {
		return array('last_start' => 0, 'last_end' => 0);
	}
	$data = pfb_sync_json_read(pfb_pass_status_path());
	if ($data === NULL) {
		return NULL;
	}
	return array(
		'last_start' => is_int($data['last_start'] ?? NULL) ? $data['last_start'] : 0,
		'last_end'   => is_int($data['last_end'] ?? NULL) ? $data['last_end'] : 0,
	);
}

// Staged in the same directory and renamed over the target. A corrupt file is replaced, not kept.
function pfb_pass_status_record(string $field, int $ts): bool {
	if (!in_array($field, array('last_start', 'last_end'), TRUE)) {
		return FALSE;
	}
	$state = pfb_pass_status_read() ?? array('last_start' => 0, 'last_end' => 0);
	$state[$field] = $ts;

	$path = pfb_pass_status_path();
	$tmp  = @tempnam(dirname($path), '.pfbpass_');
	if ($tmp === FALSE) {
		return FALSE;
	}
	if (@file_put_contents($tmp, json_encode($state)) === FALSE || !@chmod($tmp, 0644) || !@rename($tmp, $path)) {
		@unlink($tmp);
		return FALSE;
	}
	return TRUE;
}

/*
 * issue #2016/#2488: resolve a nested re-entry budget FAIL-SAFE BY CONSTRUCTION --
 * start at the configured value and take the caller's only once it is proven positive-
 * integral, so no input can leave timeout(1) an empty or non-numeric duration (which
 * is how a bound silently degrades back into an unbounded wait). The caller's budget is
 * the off-appliance injection point (ReentryBoundsTest's executed expiry rows); no
 * production call site names one, so the configured value (issue #2851) is what the
 * appliance actually runs.
 */
function pfb_reentry_budget($budget): int {
	if (is_int($budget) && $budget > 0) {
		return $budget;
	}
	if (is_string($budget) && ctype_digit($budget) && (int) $budget > 0) {
		return (int) $budget;
	}
	return (int) PfbConfig::read('gen/pfb_reentry_timeout');
}

/*
 * Setup-wizard decision helpers (pure; pinned by tests/php/WizardDecisionTest.php).
 * The pfblockerng_wizard.inc / pfblockerng_general.php controllers do the impure work
 * (read $_POST/$_GET/config, redirect, write_config, set $pfb_wizard); the branchy
 * decisions live here so the fast PHPUnit tier covers them (issue #88).
 */

/*
 * From a submitted Skip on the setup wizard, decide the exit action: 'disable' (also
 * stop future auto-launch) when the suppress checkbox is ticked, 'skip' (this session
 * only) otherwise, or NULL when Skip was not pressed.
 */
function pfb_wizard_skip_action(array $post): ?string {
	if (!isset($post['skip'])) {
		return null;
	}
	return !empty($post['pfb_wizard_disable']) ? 'disable' : 'skip';
}

/*
 * Normalise the ?wizard=<action> query parameter to the recognised set ('skip' |
 * 'disable'); NULL for anything else. Drives the auto-launch suppression only —
 * the GET is state-free; the 'disable' persist happens in the wizard's
 * csrf-magic-validated POST (pfb_wizard_persist_disable, issue #1651).
 */
function pfb_wizard_get_action(array $get): ?string {
	$action = $get['wizard'] ?? '';
	return in_array($action, array('skip', 'disable'), TRUE) ? $action : null;
}

/*
 * TRUE if the setup wizard must NOT auto-launch: an explicit ?wizard=skip this
 * request, the persisted disable flag ($wizard_skip_flag === 'on'), or the package
 * already configured ($config_zero non-empty). A fresh, unconfigured install with no
 * skip/disable returns FALSE (the wizard does auto-launch).
 */
function pfb_wizard_suppress_autolaunch(?string $get_action, $wizard_skip_flag, $config_zero): bool {
	return $get_action === 'skip'
		|| $wizard_skip_flag === 'on'
		|| !empty($config_zero);
}

/*
 * TRUE when the current user may open the setup wizard. It runs on core's wizard.php, which no
 * pfBlockerNG privilege authorises (see pfblockerng.priv.inc): an admin, or a user also granted
 * core's "WebCfg - Wizard Subsystem". Gates the General first-run redirect and the Wizard tabs, so a
 * scoped operator is neither bounced to a refused page nor shown a dead-end tab.
 */
function pfb_wizard_allowed(): bool {
	return isAllowedPage(PFB_WIZARD_URL);
}

/* Append the "Wizard" tab to a page's $tab_array when pfb_wizard_allowed(). */
function pfb_wizard_add_tab(array &$tab_array): void {
	if (pfb_wizard_allowed()) {
		$tab_array[] = array(gettext('Wizard'), FALSE, PFB_WIZARD_URL);
	}
}

/*

/*
 * ADR-19 software-update decision core (pure; pinned by tests/php/SoftwareUpdateDecisionTest.php).
 *
 * These are the branchy "do we have a newer build, and should we notify about it"
 * deciders behind the Software tab + the cron new-version notice. They take strings
 * (installed/latest version, the installed package name + the repo it came from, the
 * notify knob) and return decisions ONLY — no GUI, no cron, no `pkg` IO/file_notice
 * (the thin pfb_pkg_*() shellout wrapper + the cache/notice wiring live in later
 * phases). Keeping the risky logic pure lets the fast PHPUnit tier prove every branch
 * off-appliance.
 */

/*
 * Channel leftover from an installed package NAME suffix (issue #2395):
 *   pfSense-pkg-pfBlockerNG         -> NULL     (canonical name is not a channel)
 *   pfSense-pkg-pfBlockerNG-testing -> 'testing'
 *   pfSense-pkg-pfBlockerNG-edge    -> 'edge'
 *   pfSense-pkg-pfBlockerNG-devel   -> 'devel'   (retired port; installed boxes remain)
 *   pfSense-pkg-pfBlockerNG-NIGHTLY -> 'nightly' (ADR-18)
 * Anything unrecognised/empty -> NULL. Suffix match is case-insensitive so the
 * NIGHTLY/devel spellings are tolerant.
 *
 * issue #2166: the ports tree replaced the -devel recipe with -testing/-edge/-nightly, so
 * a build from the current CI channel reports one of those names. -devel stays mapped:
 * boxes installed before the rename still carry it, and dropping it here would read them
 * as an unknown channel — i.e. not our build.
 *
 * issue #2148 made channel catalogue placement: all four catalogues publish the canonical
 * 'pfSense-pkg-pfBlockerNG', so an empty suffix cannot mean 'stable'. pfb_channel_from_repo_name()
 * is authoritative; pfb_build_record.channel is next; this suffix map is leftovers only.
 * Identity (is this our package at all) lives in pfb_pkg_is_our_name().
 */
function pfb_channel_from_pkgname(?string $name): ?string {
	if (!is_string($name) || $name === '') {
		return null;
	}
	$lname = strtolower($name);
	if (!str_starts_with($lname, 'pfsense-pkg-pfblockerng')) {
		return null;
	}
	$suffix = substr($lname, strlen('pfsense-pkg-pfblockerng'));
	switch ($suffix) {
		case '':
			return null;
		case '-testing':
			return 'testing';
		case '-edge':
			return 'edge';
		case '-devel':
			return 'devel';
		case '-nightly':
			return 'nightly';
		default:
			return null;
	}
}

/*
 * TRUE when $name is a pfBlockerNG package identity: the canonical name or a recognised
 * leftover suffix. Used by pfb_pkg_installed_name() so dropping the empty-suffix -> stable
 * lie (#2395) does not hide pfSense-pkg-pfBlockerNG from the install probe.
 */
function pfb_pkg_is_our_name(?string $name): bool {
	if (!is_string($name) || $name === '') {
		return FALSE;
	}
	$lname = strtolower($name);
	if (!str_starts_with($lname, 'pfsense-pkg-pfblockerng')) {
		return FALSE;
	}
	$suffix = substr($lname, strlen('pfsense-pkg-pfblockerng'));
	return $suffix === '' || pfb_channel_from_pkgname($name) !== null;
}

/*
 * Channel a build is on, from the pkg REPOSITORY it was installed from (`pkg query '%R'`):
 *   pfblockerng-stable  -> 'stable'
 *   pfblockerng-testing -> 'testing'
 *   pfblockerng-edge    -> 'edge'
 *   pfblockerng-nightly -> 'nightly'
 * Anything else -> NULL.
 *
 * issue #2148 (four-channel cutover): every channel catalogue publishes the ONE canonical
 * package identity 'pfSense-pkg-pfBlockerNG' — channel is catalogue placement, never a
 * package-name suffix — so the installed NAME can no longer say which channel a box is on.
 * A box subscribes to exactly one project repository at a time, so the recorded repo is both
 * the only repo the package can upgrade within and the authoritative channel signal.
 *
 * The LEGACY shared repo 'pfblockerng' returns NULL deliberately: it carries BOTH
 * pfSense-pkg-pfBlockerNG and pfSense-pkg-pfBlockerNG-devel, so there the NAME still
 * discriminates and callers fall back to pfb_channel_from_pkgname(). Matching is EXACT
 * (unlike the name mapper's case-insensitive suffixes): we author every one of these conf
 * names ourselves, so a case variant is a repo we never created, not a spelling of ours.
 */
function pfb_channel_from_repo_name(?string $repo): ?string {
	if (!is_string($repo) || $repo === '') {
		return null;
	}
	switch ($repo) {
		case 'pfblockerng-stable':
			return 'stable';
		case 'pfblockerng-testing':
			return 'testing';
		case 'pfblockerng-edge':
			return 'edge';
		case 'pfblockerng-nightly':
			return 'nightly';
		default:
			return null;
	}
}

/*
 * A recognised software channel token, or NULL. Used for pfb_build_record.channel and any
 * other already-decoded annotation so a junk/foreign string cannot become a channel label.
 */
function pfb_channel_recognized(?string $channel): ?string {
	if (!is_string($channel) || $channel === '') {
		return null;
	}
	switch (strtolower($channel)) {
		case 'stable':
		case 'testing':
		case 'edge':
		case 'devel':
		case 'nightly':
			return strtolower($channel);
		default:
			return null;
	}
}

/*
 * Channel from a pfb_build_record JSON blob (the package annotation), or NULL when the
 * blob is missing/unparseable/has no recognised channel. Sideloaded GitHub Release
 * assets carry this even when %R is empty (issue #2395).
 */
function pfb_channel_from_build_record(?string $json): ?string {
	if (!is_string($json) || $json === '') {
		return null;
	}
	$data = json_decode($json, TRUE);
	if (!is_array($data) || !array_key_exists('channel', $data) || !is_string($data['channel'])) {
		return null;
	}
	return pfb_channel_recognized($data['channel']);
}

/*
 * The channel an install is on (issue #2148 / #2395).
 *
 * Precedence:
 *   1. pfb_channel_from_repo_name($repo) when the %R is a pfblockerng-* catalogue;
 *   2. a recognised $record_channel (pfb_build_record.channel from the installed .pkg);
 *   3. a non-empty recognised name suffix (legacy leftovers);
 *   4. NULL — callers render 'unknown'. Never invent 'stable' from the canonical name.
 *
 * $record_channel is the already-decoded annotation so this stays hermetic: live callers
 * pass pfb_channel_from_build_record(pfb_pkg_annotation(...)); tests pass a literal.
 */
function pfb_channel_for_install(?string $repo, ?string $pkgname, ?string $record_channel = null): ?string {
	return pfb_channel_from_repo_name($repo)
		?? pfb_channel_recognized($record_channel)
		?? pfb_channel_from_pkgname($pkgname);
}

/*
 * Does a software-update cache describe the install currently on this box? (issue #2148)
 *
 * An install is identified by BOTH halves, because either can change alone:
 *   - the REPO, since all four catalogues publish the one canonical identity, so the name
 *     cannot tell two catalogues apart — a channel switch changes only this;
 *   - the NAME, since the legacy shared 'pfblockerng' catalogue carries both
 *     pfSense-pkg-pfBlockerNG and ...-devel — an in-repo identity swap changes only this.
 *
 * Both consumers of the cache ask this one question, and must ask the WHOLE of it: the
 * cron orchestrator, deciding whether cached latest/last_notified may be reused, and the
 * Software page, deciding whether cached latest/last-checked/status may be DISPLAYED. The
 * orchestrator's reset lands only on the next tick, so a page asking a looser question
 * shows the new install's label beside the previous one's version and verdict until then.
 *
 * A cache with NO 'repo' key predates #2148. That is not a catalogue change — it is every
 * existing box, once — so that half is adopted rather than discarded; discarding it would
 * re-announce an already-notified version and blank the last-known latest.
 */
function pfb_software_cache_matches_install(array $cache, string $pkgname, string $repo): bool {
	// The cache is a JSON file on disk, so a non-scalar can reach either half; casting one
	// to string emits "Array to string conversion" on every call before returning the same
	// FALSE (issue #2367). A half that is present but not scalar names nothing, so it is
	// refused before the cast -- including JSON null, which would otherwise coalesce to ''
	// and match an install whose own name is empty. Both live callers reach this through
	// pfb_software_read_cache(), which drops the same values a layer earlier; this stays for
	// a caller that hands over a cache array from anywhere else.
	if (array_key_exists('pkgname', $cache) && !is_scalar($cache['pkgname'])) {
		return FALSE;
	}
	if ((string) ($cache['pkgname'] ?? '') !== $pkgname) {
		return FALSE;
	}
	if (!array_key_exists('repo', $cache)) {
		return TRUE;
	}
	return is_scalar($cache['repo']) && (string) $cache['repo'] === $repo;
}

/*
 * Provenance gate (2026-06-15 amendment; widened by issue #2148): TRUE only when the build
 * was installed FROM one of OUR repos — the legacy shared 'pfblockerng' (stable + the
 * retired -devel identity) or one of the four per-channel catalogues
 * 'pfblockerng-stable' / '-testing' / '-edge' / '-nightly'. The repo is read from
 * `pkg query '%R' <pkgname>`. A Netgate-installed add-on (repo 'pfSense'), an empty/'unknown'
 * origin, or anything else -> FALSE: the Software tab, the page, the priv match[] line, AND
 * the cron notice all gate on this so a stock build shows none of them. Before #2148 only the
 * first and last were listed, so a box moved onto a -stable/-testing/-edge catalogue read as
 * not-our-build and silently lost the whole feature.
 */
function pfb_software_is_our_build(?string $installed_repo): bool {
	return in_array(
		$installed_repo,
		array('pfblockerng', 'pfblockerng-stable', 'pfblockerng-testing', 'pfblockerng-edge', 'pfblockerng-nightly'),
		TRUE
	);
}

/*
 * Update-now / Uninstall hrefs into pfSense's Package Manager, for every origin.
 *
 * The deep link carries the package NAME and pkg_mgr_install.php acts on that name: it
 * validates pkg_valid_name() and runs pfSense-upgrade with -i <pkg> -f (reinstall) or
 * -r <pkg> (delete). The %R filter that keeps a channel install out of the Package
 * Manager tables lives in get_pkg_info(), which drives the LISTING pages only. So the
 * origin decides whether Package Manager can show or announce the package -- it does not
 * decide whether these two operations work (issue #2653; #2380 gated them on
 * %R === 'pfSense' and disabled both controls on every channel install).
 *
 * Which repository the reinstall then resolves against is a repository-priority
 * question: the generated conf sets priority 100 above the Netgate repo for exactly
 * that reason (ADR-17, ADR-39).
 *
 * Neither function takes the origin, so #2380's gate is not merely off here: it cannot
 * be expressed without re-adding a parameter and every call site that feeds it.
 */
function pfb_software_update_href(string $pkgname, bool $update_available): string {
	if (!$update_available || $pkgname === '') {
		return '#';
	}
	return '/pkg_mgr_install.php?mode=reinstallpkg&pkg=' . rawurlencode($pkgname);
}

function pfb_software_uninstall_href(string $pkgname): string {
	if ($pkgname === '') {
		return '#';
	}
	return '/pkg_mgr_install.php?mode=delete&pkg=' . rawurlencode($pkgname);
}

/*
 * WHEN the most recent version check failed, or 0 when the page must show nothing (issue
 * #2674). The Software page pairs this with "Last checked" — the last SUCCESSFUL read — so an
 * admin can tell "checked, and you are up to date" from "the check failed and you are looking
 * at a cached answer".
 *
 * $cache_current is the page's own pfb_software_cache_matches_install() verdict, so a failure
 * recorded against a previous install is never shown against the current one. The cache is a
 * JSON file on disk, so only a value this box could actually have RECORDED is accepted: an
 * int, or its plain decimal string (json_decode hands back either). Everything else names no
 * time and shows nothing. That exclusion is load-bearing, not defensive: a JSON integer too
 * large for a PHP int decodes to a FLOAT, and casting one emits "not representable as an int"
 * into php_error.log on every page load -- noise the UI tiers read as a page defect (issue
 * #2367) -- while PHP_INT_MAX would render a year-292277 date in the Status section.
 */
function pfb_software_failed_at(array $cache, bool $cache_current): int {
	if (!$cache_current || !isset($cache['last_failed'])) {
		return 0;
	}
	$raw = $cache['last_failed'];
	if (!is_int($raw) && !(is_string($raw) && ctype_digit($raw))) {
		return 0;
	}
	// An oversized decimal string saturates to PHP_INT_MAX rather than warning, so the range
	// check below is what refuses it. The day of slack absorbs a clock stepped backwards by
	// NTP without letting a hand-edited or overflowed value through.
	$at = (int) $raw;
	return ($at > 0 && $at <= time() + 86400) ? $at : 0;
}

/*
 * Where "Check now" redirects after the check it forced (issue #2674).
 *
 * The handler POSTs, checks, and redirects, so before #2674 an admin who explicitly asked for
 * a fresh answer was silently re-served the old page. A failed forced check carries a query
 * token the page's render arm turns into a warning box; a successful one redirects clean, so a
 * benign load never raises it.
 */
function pfb_software_check_redirect(
	bool $check_ok,
	string $failure_redirect = '/pfblockerng/pfblockerng_software.php?check=failed'
): string {
	return $check_ok ? '/pfblockerng/pfblockerng_software.php' : $failure_redirect;
}

/*
 * TRUE when $latest is strictly newer than $installed, via pfSense pkg_version_compare()
 * (never a string compare — it returns '<' | '=' | '>'). Empty/invalid inputs -> FALSE
 * (no update): a missing installed or latest version is never "an update is available".
 * Nightly's dated versions are only ever compared nightly-to-nightly (ADR-18 §1.5).
 */
function pfb_update_available(?string $installed, ?string $latest): bool {
	if (!is_string($installed) || $installed === '' || !is_string($latest) || $latest === '') {
		return FALSE;
	}
	return pkg_version_compare($installed, $latest) === '<';
}

/*
 * Whether the "Check for new versions" setting (pfb_software_check) is enabled. Default
 * ENABLED: an our-repo install checks for and notifies of new versions out of the box. An
 * absent value receives that default; case-insensitive 'on' enables it, and every other
 * present token disables it. The Software page persists unchecked as canonical empty Off.
 */
function pfb_software_check_enabled(): bool {
	// issue #1887: the ON default lives in the registry now; the accessor just asks.
	return PfbConfig::read('gen/pfb_software_check') === PfbToggle::On;
}

/*
 * Persist the "Check for new versions" token from a Software-page Save POST, and return the
 * token that was stored. A checkbox is absent from the POST when unticked, and
 * PFB_FILTER_ON_OFF accepts only 'on' and '' -- so every other token, pfSense's Form_Checkbox
 * default 'yes' included, canonicalises to the owner-ruled empty Off. The caller flushes
 * config.xml.
 *
 * issue #2525: named, so the persistence a test executes is the persistence the page runs.
 */
function pfb_software_check_save(array $post): string {
	$token = pfb_filter($post['pfb_software_check'] ?? '', PFB_FILTER_ON_OFF, 'software') ?: '';
	PfbConfig::write('gen/pfb_software_check', $token);
	return $token;
}

/*
 * The notify state machine: TRUE iff a `file_notice` should fire THIS tick.
 *
 * The single "Check for new versions" boolean ($enabled) gates notifications equally on every
 * channel: a notice fires ONLY when checking is enabled AND an update is available (latest >
 * installed) AND we have not already notified for this exact latest ($latest !== $last_notified).
 * The last clause is the per-version de-dupe (ADR-19 §2 "persist last-notified"): a daily cron at
 * the same latest does NOT renotify; a newer latest does.
 */
function pfb_should_notify(?string $installed, ?string $latest, ?string $last_notified, bool $enabled): bool {
	if (!$enabled) {
		return FALSE;
	}
	if (!pfb_update_available($installed, $latest)) {
		return FALSE;
	}
	return $latest !== $last_notified;
}

/*
 * ADR-19 — pkg IO wrapper + cron-driven update check (consumes the pure core).
 *
 * The pfb_pkg_*() functions below are the ONLY new code that shells to `pkg`; isolating
 * the shellout in thin wrappers keeps pfb_software_update_check() unit-testable (the
 * tests inject the installed/latest/installed-repo via its $io override rather than run
 * `pkg`). The pkg(8) port binary (libpkg) lives at /usr/local/sbin/pkg on every supported
 * target — the same binary pfSense itself and our install.sh/build-repo.sh invoke.
 * The base /usr/sbin/pkg bootstrap stub does NOT report the repository origin ('%R') the
 * same way, so the provenance gate read FALSE on a genuine our-repo install when it was
 * used; the port binary returns the recorded repo name (issue #2148: the legacy shared
 * 'pfblockerng' or one of the per-channel 'pfblockerng-<channel>' catalogues), which is
 * now the authoritative channel signal AND the repo latest is read from.
 */

/*
 * Regenerate this box's pkg repo conf (and install the catalogue signing key's trusted
 * fingerprint) by running the installed rc.d hook's start verb, bounded by timeout(1).
 *
 * Called from the package's POST-INSTALL path: the hook ships with the package, so an
 * upgrade is the moment a box carrying a conf written before issue #2675 -- plain
 * `signature_type: none` over HTTPS -- gets corrected, rather than at the next boot.
 * An absent or non-executable hook is FALSE, not a failure to install: a box whose
 * previous package predates hook delivery simply has none yet.
 */
function pfb_repo_conf_regenerate(
	string $hook = PFB_REPO_GENERATE_HOOK,
	string $timeout = PFB_PKG_TIMEOUT
): bool {
	if (!is_executable($hook)) {
		return FALSE;
	}
	$out = [];
	$ret = -1;
	exec($timeout . ' ' . escapeshellarg($hook) . ' onestart 2>/dev/null', $out, $ret);
	return $ret === 0;
}

/*
 * Run a pkg(8) shell command directly.
 */
function pfb_pkg_exec(string $command, array &$out = [], int &$ret = -1): void {
	$out = [];
	$ret = -1;
	exec($command, $out, $ret);
}

/*
 * The installed pfBlockerNG package NAME (e.g. 'pfSense-pkg-pfBlockerNG-devel'), read
 * from `pkg query '%n'` filtered to our prefix; '' when not installed via pkg or the
 * query fails. Feeds pfb_pkg_is_our_name() so the canonical identity still matches
 * after empty-suffix stopped meaning 'stable' (issue #2395).
 */
function pfb_pkg_installed_name(): string {
	$out = array();
	$ret = -1;
	// -g: match the trailing '*' as a glob. pkg query treats the pattern as an EXACT
	// pkg-name without it, so 'pfSense-pkg-pfBlockerNG*' would match nothing and the
	// provenance gate would wrongly read the package as not-our-build on every install.
	pfb_pkg_exec(escapeshellarg(PFB_PKG_BIN) . " query -g '%n' " . escapeshellarg('pfSense-pkg-pfBlockerNG*') . ' 2>/dev/null', $out, $ret);
	if ($ret !== 0) {
		return '';
	}
	foreach ($out as $line) {
		$line = trim($line);
		if (pfb_pkg_is_our_name($line)) {
			return $line;
		}
	}
	return '';
}

/*
 * The installed version of $pkgname via `pkg query '%v'`; '' when absent/failed.
 */
function pfb_pkg_installed_version(string $pkgname): string {
	if ($pkgname === '') {
		return '';
	}
	$out = array();
	$ret = -1;
	pfb_pkg_exec(escapeshellarg(PFB_PKG_BIN) . " query '%v' " . escapeshellarg($pkgname) . ' 2>/dev/null', $out, $ret);
	return ($ret === 0 && isset($out[0])) ? trim($out[0]) : '';
}

/*
 * The repo $pkgname was installed FROM via `pkg query '%R'` (the provenance signal the
 * 2026-06-15 gate keys on); '' when absent/failed. Fed to pfb_software_is_our_build().
 *
 * issue #2148 made this the single authoritative signal: under one-repository-at-a-time
 * subscription the recorded repo is the ONLY repo the package can upgrade within, so it is
 * also the repo pfb_software_update_check() reads latest from and (via
 * pfb_channel_from_repo_name()) the channel it reports.
 *
 * A channel is two repositories, 'pfblockerng-<channel>' and 'pfblockerng-<channel>-arch'
 * (issue #4836). Which of them served the package is the publisher's business, so both
 * read as the first.
 */
function pfb_pkg_installed_repo(string $pkgname): string {
	if ($pkgname === '') {
		return '';
	}
	$out = array();
	$ret = -1;
	pfb_pkg_exec(escapeshellarg(PFB_PKG_BIN) . " query '%R' " . escapeshellarg($pkgname) . ' 2>/dev/null', $out, $ret);
	$repo = ($ret === 0 && isset($out[0])) ? trim($out[0]) : '';
	return preg_replace('/^(pfblockerng-(?:stable|testing|edge|nightly))-arch$/D', '$1', $repo);
}

/*
 * One installed-package annotation value (`pkg query '%At %Av'`), or '' when absent/failed.
 * Used to read pfb_build_record off the live .pkg (issue #2395).
 */
function pfb_pkg_annotation(string $pkgname, string $key): string {
	if ($pkgname === '' || $key === '') {
		return '';
	}
	$out = array();
	$ret = -1;
	pfb_pkg_exec(escapeshellarg(PFB_PKG_BIN) . " query '%At %Av' " . escapeshellarg($pkgname) . ' 2>/dev/null', $out, $ret);
	if ($ret !== 0) {
		return '';
	}
	foreach ($out as $line) {
		$line = trim((string) $line);
		$pos = strpos($line, ' ');
		if ($pos === FALSE) {
			continue;
		}
		if (substr($line, 0, $pos) === $key) {
			return trim(substr($line, $pos + 1));
		}
	}
	return '';
}

/*
 * Newest non-empty version in $versions via pkg_version_compare() (issue #2379).
 * Catalogues retain older builds; rquery lists them in catalog order, not version order.
 * Nightly is YYYYMMDDHHMMSS.<7hex> — never lexical / PHP version_compare at the call site.
 */
function pfb_pkg_newest_version(array $versions): string {
	$latest = '';
	foreach ($versions as $line) {
		if (!is_scalar($line)) {
			continue;
		}
		$ver = trim((string) $line);
		if ($ver === '') {
			continue;
		}
		if ($latest === '' || pkg_version_compare($latest, $ver) === '<') {
			$latest = $ver;
		}
	}
	return $latest;
}

/*
 * Did the live catalogue read just performed actually SUCCEED? (issue #2674)
 *
 * All three inputs matter, and the refresh one is the reason this rule exists. A non-zero
 * `pkg update -f` means the catalogue was NOT refreshed, so any version rquery then prints
 * came off the STALE local DB — reading it is a fallback, never a successful check. Before
 * #2674 the refresh's return value was discarded at the call site, so a stale answer was
 * indistinguishable from a fresh one and the page advanced "Last checked" for it.
 */
function pfb_pkg_read_ok(int $refresh_ret, int $rquery_ret, string $latest): bool {
	return $refresh_ret === 0 && $rquery_ret === 0 && $latest !== '';
}

/*
 * The pfBlockerNG repo's latest version of $pkgname: `pkg update -f -r <repo>` (forced
 * refresh of just that repo's catalog DB) then `pkg rquery -r <repo> '%v' <pkgname>`.
 * Reads ONLY the channel's repositories ($reponame, and its -arch when the conf lists it) —
 * never -r pfSense / get_pkg_info (ADR-19 §2 "Read latest"). Picks the newest rquery line
 * with pkg_version_compare(); $out[0] is catalog order, not newest (issue #2379). Returns ''
 * (the caller then serves cache) when:
 *   - $pkgname/$reponame is empty;
 *   - the pkg subsystem is locked (is_subsystem_dirty('pkg')) — never fight a base update;
 *   - DNS is unavailable (get_dnsavailable()) — never stall on a network read;
 *   - the rquery yields nothing (repo/conf absent).
 *
 * $read_ok reports the OUTCOME to the caller, which an empty return alone cannot (issue
 * #2674 — a failing check was indistinguishable from a successful one):
 *   TRUE   the catalogue was refreshed and named a version;
 *   FALSE  the read was attempted and FAILED (a refresh or every query exited non-zero,
 *          or no catalogue named a version) — the caller records that;
 *   NULL   no read was attempted, because a guard above deliberately deferred it. A
 *          deferral is not a failure: turning "pkg is busy" or "no DNS yet" into a failed
 *          check is exactly the scary page #2674 asks us not to produce.
 */
function pfb_pkg_latest(string $pkgname, string $reponame, ?bool &$read_ok = null, string $confdir = '/usr/local/etc/pkg/repos'): string {
	$read_ok = null;
	if ($pkgname === '' || $reponame === '') {
		return '';
	}
	if (is_subsystem_dirty('pkg')) {
		return '';
	}
	if (function_exists('get_dnsavailable') && !get_dnsavailable()) {
		return '';
	}
	$bin = escapeshellarg(PFB_PKG_BIN);
	// Bound both networked pkg calls with timeout(1) (same idiom as the hook runner) so a
	// hung mirror can never stall the cron pass or the page's forced "Check now".
	$tmo = '/usr/bin/timeout -s TERM -k 5 60 ';
	// Forced catalog refresh of the pfBlockerNG repo only. A failure is NOT fatal -- the
	// stale DB still reads, which is #2379's fallback -- but its return value is CAPTURED
	// and fed to pfb_pkg_read_ok() rather than discarded, so the caller can tell a refreshed
	// answer from a stale one (issue #2674). stderr stays redirected on both calls: what is
	// observable is a state, never a pkg diagnostic on the page.
	// -f is required: Pages/file:// catalogs can keep an unchanged mtime/etag (issue #2379).
	// Each repository the conf lists gets its own two calls: pkg 1.x uses only the last of
	// several -r (issue #4836). The package may be in one of them only, so one answering
	// rquery is enough, while any failed refresh leaves the answer unverified. A refresh that
	// timeout(1) ended (124, or 137 after its KILL) ends the read: both catalogues are on one
	// host, and "Check now" has to answer within pfSense's 180 s web server limit.
	// pfb_pkg_exec() clears its $out at entry, so the two calls share one buffer; only the
	// two return codes have to be kept apart.
	$refresh_ret = 0;
	$ret = -1;
	$versions = array();
	$names = array_keys(pfb_software_repo_urls($reponame, $confdir));
	foreach (array_unique([$reponame, ...$names]) as $name) {
		$repo = escapeshellarg($name);
		$out = array();
		$rc = -1;
		pfb_pkg_exec("{$tmo}{$bin} update -f -r {$repo} 2>/dev/null", $out, $rc);
		$refresh_ret = $refresh_ret ?: $rc;
		if ($rc >= 124) {
			break;
		}
		pfb_pkg_exec("{$tmo}{$bin} rquery -r {$repo} '%v' " . escapeshellarg($pkgname) . ' 2>/dev/null', $out, $rc);
		if ($rc === 0) {
			$ret = 0;
			$versions = array_merge($versions, $out);
		}
	}
	$latest = pfb_pkg_newest_version($versions);
	$read_ok = pfb_pkg_read_ok($refresh_ret, $ret, $latest);
	return $latest;
}

/*
 * Absolute path of the software-update cache (the page reads it; the cron writes it).
 */
function pfb_software_cache_file(): string {
	global $pfb;
	return ($pfb['outpostdir'] ?? '/var/db/pfb_outpost') . '/software_update.json';
}

/*
 * Read the cache file as an assoc array (channel, installed, latest, last_checked,
 * last_notified, last_failed); [] when absent/unreadable/corrupt. last_failed is present
 * only while the most recent check ATTEMPT failed (issue #2674); its absence is the ordinary
 * state and is what a successful check restores.
 */
function pfb_software_read_cache(): array {
	$file = pfb_software_cache_file();
	if (!is_file($file)) {
		return array();
	}
	$raw = @file_get_contents($file);
	if ($raw === FALSE || $raw === '') {
		return array();
	}
	$data = json_decode($raw, TRUE);
	if (!is_array($data)) {
		return array();
	}
	// Consumers read these values through a (string) cast -- the orchestrator's
	// latest/last_notified, the page's displayed fields, the install matcher -- or, for the
	// timestamps, through a validating accessor (pfb_software_failed_at()). A non-scalar
	// value (a hand-edit, a future writer) makes each of those casts emit "Array to string
	// conversion" once per call, so it is dropped HERE rather than guarded at each site,
	// where the next site added would be unguarded again (issue #2367). Every key the writer
	// stores is a scalar or NULL; a stored NULL drops too, which costs nothing because the
	// only nullable one ('channel') is recomputed live and never read back from here.
	return array_filter($data, static function ($value): bool {
		return is_scalar($value);
	});
}

/*
 * Persist the cache atomically (encode -> write). Best-effort; a write failure is
 * swallowed (the next tick retries) so it can never throw into the cron pass.
 */
function pfb_software_write_cache(array $cache): void {
	$json = json_encode($cache, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
	if ($json === FALSE) {
		return;
	}
	// Stage to a temp file then rename() into place: a concurrent reader (which takes no
	// shared lock) then sees either the old or the new complete file, never a truncated one
	// that would decode to [] and drop last_notified (re-emitting a notice).
	$file = pfb_software_cache_file();
	$tmp = @tempnam(dirname($file), '.pfbsw_');
	if ($tmp === FALSE) {
		return;
	}
	if (@file_put_contents($tmp, $json . "\n", LOCK_EX) === FALSE || !@rename($tmp, $file)) {
		@unlink($tmp);
	}
}

/*
 * The repositories a channel's conf lists, name => catalogue URL, read from <dir>/<repo>.conf
 * (the file pfblockerng_repo_generate.sh writes): the general one, then the architecture's on
 * a box that has one (issue #4836). [] unless $repo is one of our four channel repos AND the
 * conf has that shape. $dir is injectable so tests can point it at a temp directory.
 */
function pfb_software_repo_urls(string $repo, string $dir = '/usr/local/etc/pkg/repos'): array {
	if (preg_match('/^pfblockerng-(?:stable|testing|edge|nightly)$/D', $repo) !== 1) {
		return [];
	}
	$body = (string) @file_get_contents("{$dir}/{$repo}.conf");
	preg_match_all('/^(' . $repo . '(?:-arch)?):\s*\{[^}]*?\burl:\s*"([^"]*)"/m', $body, $m);
	return array_combine($m[1], $m[2]);
}

/*
 * The https notes.json beside a catalogue, from its http(s) repo URL. Only the published
 * pkg.pfblockerng.com/<channel>/<varver>[/<arch>] shape maps: staging prefixes, file:// and
 * other hosts publish no notes we trust, and '.'/'..' are not a varver.
 */
function pfb_software_notes_url(string $repo_url): string {
	if (preg_match('#^https?://pkg\.pfblockerng\.com/((?:stable|testing|edge|nightly)/([A-Za-z0-9._-]+)(?:/(?:amd64|aarch64))?)/?$#D', $repo_url, $m) !== 1
		|| in_array($m[2], ['.', '..'], TRUE)) {
		return '';
	}
	return "https://pkg.pfblockerng.com/{$m[1]}/notes.json";
}

/*
 * Fetch a notes.json within 15 s. Only an HTTP 200 of at most 64 KiB yields a body (an
 * announced larger size aborts early); anything else is NULL. Never logs the body.
 */
function pfb_software_fetch_notes(string $url): ?string {
	if ($url === '') {
		return null;
	}
	$ch = curl_init($url);
	if ($ch === FALSE) {
		return null;
	}
	curl_setopt_array($ch, [
		CURLOPT_RETURNTRANSFER  => TRUE,
		CURLOPT_PROTOCOLS       => CURLPROTO_HTTPS,
		CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
		CURLOPT_FOLLOWLOCATION  => TRUE,
		CURLOPT_MAXREDIRS       => 3,
		CURLOPT_SSL_VERIFYPEER  => TRUE,
		CURLOPT_SSL_VERIFYHOST  => 2,
		CURLOPT_CAPATH          => '/etc/ssl/certs/',
		CURLOPT_CONNECTTIMEOUT  => 5,
		CURLOPT_TIMEOUT         => 15,
		CURLOPT_MAXFILESIZE     => 65536,
	]);
	$body = curl_exec($ch);
	$status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
	if (!is_string($body) || $status !== 200 || strlen($body) > 65536) {
		return null;
	}
	return $body;
}

/*
 * The "update available" notice: the one-line base, plus notes only when they meet the whole
 * notes.json contract. Items become printable-ASCII lines (the GUI renders anything else as
 * an entity); the link is rebuilt from validated parts, never copied.
 */
function pfb_software_notice_text(string $latest, ?string $channel, ?string $notes_json): string {
	$base = "pfBlockerNG {$latest} available ({$channel})";
	if ($notes_json === null || strlen($notes_json) > 65536) {
		return $base;
	}
	$notes = json_decode($notes_json, TRUE);
	if (!is_array($notes) || ($notes['schema'] ?? null) !== 1 || ($notes['version'] ?? null) !== $latest) {
		return $base;
	}
	$items = $notes['items'] ?? null;
	$total = $notes['total'] ?? null;
	$link = $notes['link'] ?? null;
	if (!is_array($items) || !array_is_list($items) || !is_int($total) || !is_array($link)) {
		return $base;
	}
	foreach ($items as $item) {
		if (!is_string($item)) {
			return $base;
		}
	}
	if ($total < count($items)) {
		return $base;
	}

	$kind = $link['kind'] ?? null;
	$tag = $link['tag'] ?? null;
	$from = $link['from'] ?? null;
	$to = $link['to'] ?? null;
	$hex = '/^[0-9a-f]{7,40}$/D';
	if ($kind === 'release' && is_string($tag) && preg_match('/^v?[0-9][0-9A-Za-z._-]{0,63}$/D', $tag) === 1) {
		$url = "https://github.com/pfBlockerNG/pfBlockerNG/releases/tag/{$tag}";
		$header = "What's new:";
		$footer = "Full notes: {$url}";
	} elseif ($kind === 'compare' && is_string($from) && is_string($to) && preg_match($hex, $from) === 1 && preg_match($hex, $to) === 1) {
		$url = "https://github.com/pfBlockerNG/pfBlockerNG/compare/{$from}...{$to}";
		$commits = $total === 1 ? 'commit' : 'commits';
		$header = "What's new ({$total} {$commits} since " . substr($from, 0, 7) . '):';
		$footer = "Full changes: {$url}";
	} else {
		return $base;
	}

	$shown = [];
	foreach ($items as $item) {
		// One pass: any run of bytes outside the printable, non-space range becomes one space.
		$line = trim(preg_replace('/[^\x21-\x7E]+/', ' ', $item));
		if ($line === '') {
			continue;
		}
		$shown[] = strlen($line) > 100 ? substr($line, 0, 97) . '...' : $line;
		if (count($shown) === 5) {
			break;
		}
	}
	if ($shown === []) {
		return $base;
	}
	$more = $total - count($shown);

	$lines = [$base, $header];
	foreach ($shown as $entry) {
		$lines[] = "- {$entry}";
	}
	if ($more > 0) {
		$lines[] = "- ...and {$more} more";
	}
	$lines[] = $footer;
	return implode("\n", $lines);
}

/*
 * The cron-driven software-update check (ADR-19 §2 "Background check").
 *
 * Order is deliberate:
 *   1. Resolve installed name + version. These can be injected for unit tests via
 *      $io ['installed_name','installed','installed_repo','latest','notes','fetch_notes','confdir'];
 *      absent keys fall through to the live pfb_pkg_*() shellout.
 *   2. PROVENANCE GATE FIRST: gate on pfb_software_provenance_ok() — the SAME predicate
 *      that decides whether the Software PAGE is displayable (our-repo install, honouring
 *      the hidden CI/support override) — so a build that cannot show the page never runs
 *      the background check or raises an update notice, even if "Check for new versions"
 *      remains enabled from a prior our-repo install. Injectable via $io['provenance_ok']
 *      for off-box tests.
 *   3. Read latest from the repo the package was INSTALLED from (guarded inside
 *      pfb_pkg_latest()). A live read that did not SUCCEED preserves the cached latest so
 *      the page keeps showing the last-known value rather than regressing to '', and does
 *      NOT advance last_checked (issue #2379). "Succeeded" is pfb_pkg_latest()'s reported
 *      outcome, not merely a non-empty return: a version rquery printed off a catalogue
 *      whose refresh failed is a fallback, so promoting it would let the notice in step 4
 *      announce an update nothing verified (issue #2674).
 *   4. Refresh the cache (pkgname/repo/channel/installed/latest; last_checked only on a
 *      successful live read, last_failed only while the last attempt failed) and, when
 *      pfb_should_notify() says so, raise a DE-DUPED file_notice (notes.json-enriched when valid)
 *      and persist last_notified = latest (so repeated ticks at the same latest do not renotify).
 *
 * $read_ok reports THIS call's read outcome to the caller, with pfb_pkg_latest()'s meanings:
 * TRUE succeeded, FALSE attempted and failed, NULL not attempted (a gate above returned
 * early, or a guard deferred the read). The page's "Check now" keys its feedback on this
 * rather than on the cache, because the cache deliberately KEEPS a failure across a later
 * deferral — reading it there made an identical deferral report "failed" or "fine" depending
 * only on what an earlier tick had recorded (issue #2674).
 *
 * Best-effort throughout: it returns the cache array and never throws, so wiring it into
 * the cron pass can never break a feed update. $force (the page's "Check now" button) bypasses
 * the "Check for new versions" enable-gate so a manual check always runs; it never bypasses the
 * provenance gate, and notifications still require the setting enabled.
 */
function pfb_software_update_check(bool $force = FALSE, ?array $io = null, ?bool &$read_ok = null): array {
	$read_ok = null;
	$io = is_array($io) ? $io : array();

	$pkgname = array_key_exists('installed_name', $io)
		? (string) $io['installed_name']
		: pfb_pkg_installed_name();
	$installed = array_key_exists('installed', $io)
		? (string) $io['installed']
		: pfb_pkg_installed_version($pkgname);

	// 2. Provenance gate FIRST — gate on the SAME predicate that decides whether the Software
	// PAGE is displayable (pfb_software_provenance_ok(): our-repo install, honouring the
	// hidden CI/support override), so a build that cannot show the page never runs the
	// background check or notifies — even if "Check for new versions" is still enabled from a
	// prior our-repo install. Injectable via $io['provenance_ok'] for off-box tests.
	$provenance_ok = array_key_exists('provenance_ok', $io)
		? (bool) $io['provenance_ok']
		: pfb_software_provenance_ok();
	if (!$provenance_ok) {
		return pfb_software_read_cache();
	}

	// The single "Check for new versions" setting (default ENABLED) gates the BACKGROUND
	// (cron) check + notifications. A manual "Check now" ($force) always runs, so a user can
	// do a one-off check without leaving background checking enabled.
	$enabled = pfb_software_check_enabled();
	if (!$enabled && !$force) {
		return pfb_software_read_cache();
	}

	// issue #2148: the INSTALLED REPOSITORY is authoritative — never a channel->repo mapping.
	// All four catalogues publish the ONE canonical identity 'pfSense-pkg-pfBlockerNG', and a
	// box subscribes to exactly one project repo at a time (all at priority 100, so pkg would
	// not order across them anyway), which makes the recorded '%R' both the only repo this
	// install can upgrade within and the channel it is on. Correct for legacy 'pfblockerng'
	// installs too: that is exactly where their upgrades come from.
	$repo = array_key_exists('installed_repo', $io)
		? (string) $io['installed_repo']
		: pfb_pkg_installed_repo($pkgname);
	// Repo, then build-record, then leftover name suffix — the ONE shared accessor so the
	// cached channel, the notice text and the Software page label can never disagree.
	// Tests inject $io['record_channel'] (or omit it to mean "no annotation"); the live
	// path ($io empty) reads pfb_build_record off the installed package (issue #2395).
	if (array_key_exists('record_channel', $io)) {
		$record_channel = is_string($io['record_channel']) ? $io['record_channel'] : null;
	} elseif ($io === array() && $pkgname !== '') {
		$record_channel = pfb_channel_from_build_record(pfb_pkg_annotation($pkgname, 'pfb_build_record'));
	} else {
		$record_channel = null;
	}
	$channel = pfb_channel_for_install($repo, $pkgname, $record_channel);

	$cache = pfb_software_read_cache();

	// 3. Read latest from the installed repo; keep the cached value when the live read did
	// not succeed. $read_ok — not merely a non-empty version — is what "successful" means
	// (issue #2674): a version rquery printed off a catalogue whose refresh failed came from
	// a stale DB, so it is neither promoted nor notified from. The cache keeps the last
	// version a SUCCESSFUL read produced (issue #2379's fallback), and last_checked keeps
	// naming that read.
	if (array_key_exists('latest', $io)) {
		$live_latest = (string) $io['latest'];
		// An explicitly injected outcome wins. A non-bool states none, and fails CLOSED:
		// nothing is promoted, timestamped or notified on an outcome nobody named. Absent,
		// an injected latest means what it means on the live path.
		$read_ok = array_key_exists('read_ok', $io)
			? (is_bool($io['read_ok']) ? $io['read_ok'] : null)
			: ($live_latest !== '');
	} else {
		$live_latest = pfb_pkg_latest($pkgname, $repo, $read_ok);
	}
	// pfb_pkg_read_ok() already requires a non-empty version for TRUE on the live path; the
	// second half closes the $io seam against a contradictory outcome/value pair.
	$read_succeeded = ($read_ok === TRUE && $live_latest !== '');
	// Only reuse cached latest/last_notified when the cache belongs to the SAME install.
	// pfb_software_cache_matches_install() is the whole question — name AND repo — and the
	// Software page gates its DISPLAYED values on the identical call, so the two can never
	// disagree about which cache is current.
	$cache_matches_install = pfb_software_cache_matches_install($cache, $pkgname, $repo);
	if ($read_succeeded) {
		$latest = $live_latest;
	} elseif ($cache_matches_install) {
		$latest = (string) ($cache['latest'] ?? '');
	} else {
		$latest = '';
	}

	$last_notified = $cache_matches_install ? (string) ($cache['last_notified'] ?? '') : '';
	$kept_checked = ($cache_matches_install && array_key_exists('last_checked', $cache))
		? $cache['last_checked']
		: null;
	$kept_failed = ($cache_matches_install && array_key_exists('last_failed', $cache))
		? $cache['last_failed']
		: null;

	// 4. Refresh the cache. last_notified is written from the scoped value so a cache left
	// by a different install (a different package name OR a different catalogue) is reset
	// rather than carried forward. last_checked stays put when the live catalog read failed.
	$cache['pkgname']       = $pkgname;
	$cache['repo']          = $repo;
	$cache['channel']       = $channel;
	$cache['installed']     = $installed;
	$cache['latest']        = $latest;
	$cache['last_notified'] = $last_notified;
	if ($read_succeeded) {
		$cache['last_checked'] = time();
	} elseif ($kept_checked !== null) {
		$cache['last_checked'] = $kept_checked;
	} else {
		unset($cache['last_checked']);
	}
	// last_failed is the record #2674 was missing: WHEN the most recent attempt failed, or
	// absent when the last thing that happened was not a failure. Scoped exactly like
	// last_checked, so a failure from a previous install is never shown against this one.
	// A successful read supersedes it; a deliberate deferral leaves the failure that stands.
	if ($read_ok === FALSE) {
		$cache['last_failed'] = time();
	} elseif (!$read_succeeded && $kept_failed !== null) {
		$cache['last_failed'] = $kept_failed;
	} else {
		unset($cache['last_failed']);
	}

	if (pfb_should_notify($installed, $latest, $last_notified, $enabled)) {
		if (array_key_exists('notes', $io)) {
			$notes = is_string($io['notes']) ? $io['notes'] : null;
		} elseif ($io === array() || isset($io['fetch_notes'])) {
			// The last catalogue of the conf: the publisher keeps the notes beside the architecture's
			// whichever of the two has the package (issue #4836).
			$urls = pfb_software_repo_urls($repo, $io['confdir'] ?? '/usr/local/etc/pkg/repos');
			$fetch = $io['fetch_notes'] ?? 'pfb_software_fetch_notes';
			$fetched = $fetch(pfb_software_notes_url(end($urls) ?: ''));
			$notes = is_string($fetched) ? $fetched : null;
		} else {
			$notes = null;
		}
		file_notice('pfBlockerNG', pfb_software_notice_text($latest, $channel, $notes), 'pfBlockerNG', '/pfblockerng/pfblockerng_software.php', 1);
		$cache['last_notified'] = $latest;
	}

	pfb_software_write_cache($cache);
	return $cache;
}

/*
 * ADR-19 — provenance gate for the shipped GUI surfaces.
 *
 * Live wrapper over the pure pfb_software_is_our_build() (ADR-19 2026-06-15
 * amendment): reads the installed package's provenance from `pkg query '%R'`
 * and returns true ONLY when pfBlockerNG was installed from one of OUR repos —
 * the legacy shared `pfblockerng` or one of the four per-channel catalogues
 * `pfblockerng-stable|-testing|-edge|-nightly` (issue #2148). A Netgate-ports
 * install (repo 'pfSense'/unknown/'') returns false.
 *
 * The Software tab append, the pfblockerng_software.php top-of-file guard, and
 * the priv match line all gate on this single predicate so a Netgate-installed
 * add-on shows no Software page anywhere.
 */

/*
 * The forced Software-gate state, or NULL when not forced. Reads the hidden override sentinel
 * (PFB_SOFTWARE_PANEL_OVERRIDE; $path is injectable for off-box tests): 'on' => true,
 * 'off' => false, absent / any other content => NULL (the auto-detect applies).
 */
function pfb_software_panel_override(?string $path = null): ?bool {
	$path = $path ?? PFB_SOFTWARE_PANEL_OVERRIDE;
	if (!is_file($path)) {
		return null;
	}
	$v = strtolower(trim((string) @file_get_contents($path)));
	if ($v === 'on') {
		return TRUE;
	}
	if ($v === 'off') {
		return FALSE;
	}
	return null;
}

function pfb_software_provenance_ok(): bool {
	// A hidden override (CI / support) wins; otherwise auto-detect from the install's repo (%R).
	$forced = pfb_software_panel_override();
	if ($forced !== null) {
		return $forced;
	}
	return pfb_software_is_our_build(pfb_pkg_installed_repo(pfb_pkg_installed_name()));
}

// issue #1204: hidden sentinel in the driver's folder suppressing Core's scheduled work (issue #4599) without
// touching config.xml (house pattern: PFB_SOFTWARE_PANEL_OVERRIDE above). Presence-only
// -- the file's content is never read. $path/$dbdir are injectable for off-box tests.
function pfb_cron_disable_path(?string $dbdir = NULL): string {
	global $pfb;
	return ($dbdir ?? $pfb['outpostdir']) . '/.pfb_cron_disable';
}

function pfb_cron_disabled(?string $path = NULL): bool {
	return is_file($path ?? pfb_cron_disable_path());
}

/*
 * Pending-changes flag. A save on a DEFERRED settings page (DNSBL/IP/Feeds) writes config.xml
 * but does NOT apply — only a real Update/cron pass applies it. The flag drives a GUI banner
 * ("applies on the next Update") that stays up until a real Update runs.
 *
 * It is a PERSISTED marker file ($pfb['pending_marker'], in /usr/local/etc), NOT pfSense's
 * mark_subsystem_dirty() (which stores the flag in /var/run, wiped on every reboot) and NOT
 * $pfb['dbdir'] (/var/db, RAM-disked on use_mfs_tmpvar): pfBlockerNG only RESTORES its cache on
 * boot (it does not re-apply config), so a reboot must NOT silently drop a still-unapplied change.
 * /usr/local/etc survives a RAM-disk-/var reboot (only /var + /tmp are volatile), so "pending"
 * stays true across a reboot until a genuine Update clears it.
 *
 * A General save ($pfb['save']=TRUE) applies nothing. Every mark writes a fresh version into the
 * marker; an apply with !$pfb['save'] (pfb_apply_settle()) records the version it saw at its start as
 * applied (#3481), and changes are pending while the marker holds any other version. The pass never
 * deletes the marker, so a save during the pass cannot be lost. A torn read only looks like another
 * version: at worst one extra pass, never a lost mark.
 */
function pfb_pending_changes_marker(): string {
	global $pfb;
	return $pfb['pending_marker'] ?? '/usr/local/etc/pfb_pending_changes';
}
function pfb_mark_pending_changes(): void {
	@file_put_contents(pfb_pending_changes_marker(), bin2hex(random_bytes(8)));
}
// The version a pass applies, NULL without a marker. A pre-upgrade or touched empty marker is
// versioned first; any mark this overwrites saved its config before marking, so the pass applies it.
function pfb_pending_changes_token(): ?string {
	$token = @file_get_contents(pfb_pending_changes_marker());
	if ($token === '') {
		pfb_mark_pending_changes();
		$token = @file_get_contents(pfb_pending_changes_marker());
	}
	return $token === FALSE ? NULL : $token;
}
// Whether $token is a pending-changes token the version 2 apply takes: 1 to 64 printable ASCII characters other than the space.
function pfb_pending_token_valid(mixed $token): bool {
	return is_string($token) && preg_match('/^[\x21-\x7e]{1,64}\z/', $token) === 1;
}
// Writes only a new version: a routine pass with nothing pending leaves persistent storage alone.
function pfb_settle_pending_changes(?string $seen): void {
	$applied = pfb_pending_changes_marker() . '.applied';
	if ($seen !== NULL && @file_get_contents($applied) !== $seen) {
		@file_put_contents($applied, $seen);
	}
}
function pfb_clear_pending_changes(): void {
	@unlink(pfb_pending_changes_marker());
	@unlink(pfb_pending_changes_marker() . '.applied');
}
// An empty (unversioned) marker is always pending: a pass versions it before applying it.
function pfb_pending_changes(): bool {
	$version = @file_get_contents(pfb_pending_changes_marker());
	return $version === '' || $version !== FALSE && $version !== @file_get_contents(pfb_pending_changes_marker() . '.applied');
}

/*
 * #738 F7: the deinstall-side counterpart of the settle above. The update-end settle
 * (pfb_settle_pending_changes(), just above) is gated on `!$pfb['save']`, and the pre-deinstall
 * disable pass (pfb_outpost_disable_pass()) does not settle at all -- nothing else removed the pending state, so it survived `pkg delete`
 * into any later reinstall and re-showed the banner before the first real Update. A thin,
 * separately named wrapper (rather than inlining pfb_clear_pending_changes() at the deinstall
 * call site) so the deinstall path stays a CLIENT of this module, not a second owner of the
 * marker files.
 */
function pfb_deinstall_clear_pending_changes(): void {
	pfb_clear_pending_changes();
}

/*
 * Print the "saved changes are pending" info banner when there are pending
 * changes; no-op otherwise. Call immediately after display_top_tabs() on each pfBlockerNG page.
 * $on_update_page drops the redundant cross-link when already on the Update page.
 */
function pfb_print_pending_changes_box(bool $on_update_page = FALSE): void {
	if (!pfb_pending_changes()) {
		return;
	}
	$msg = gettext('Saved changes are applied automatically at a schedule check, normally within 15 minutes while pfBlockerNG is enabled. '
		. 'If an <strong>Automatic Apply Window</strong> is set on <strong>General</strong>, changes wait for that window.');
	if ($on_update_page) {
		$msg .= ' ' . gettext('To apply them now, use <strong>Run Now</strong> below.');
	} else {
		$msg .= ' ' . sprintf(
			gettext('To apply them now, open %s and use <strong>Run Now</strong>.'),
			'<a href="/pfblockerng/pfblockerng_update.php">' . gettext('Update') . '</a>'
		);
	}
	print_info_box($msg, 'warning');
}

/*
 * Append the "Software" tab to a page's $tab_array — ONLY when BOTH hold: an our-repo build
 * (pfb_software_provenance_ok()) AND the viewer holds the Package Manager "Installed" privilege
 * (isAllowedPage('pkg_mgr_installed.php')) — the SAME secondary gate pfblockerng_software.php
 * itself enforces (issue #485), so a user without that priv never sees a tab that dead-ends at
 * /index.php. $provenance_ok is injectable for off-box unit tests (the real predicate reads
 * on-appliance state); NULL (the production default) reads it. Shared by every pfBlockerNG page
 * so the tab is consistently present or absent across the GUI. Call immediately before
 * display_top_tabs(); $active marks it the current tab.
 */
function pfb_software_add_tab(array &$tab_array, bool $active = FALSE, ?bool $provenance_ok = null): void {
	$provenance_ok = $provenance_ok ?? pfb_software_provenance_ok();
	if ($provenance_ok && isAllowedPage('pkg_mgr_installed.php')) {
		$tab_array[] = array(gettext('Software'), $active, '/pfblockerng/pfblockerng_software.php');
	}
}

/*
 * The stored hook rows of the pfBlockerNG config array (config/0) as a list, whatever
 * shape they are stored in; array() when there are none. Shared by pfb_get_hooks() and
 * Core's `hooks` projection (pfb_core_hooks_settings()).
 */
function pfb_hook_rows($pfbconfig) {
	if (!is_array($pfbconfig) || !isset($pfbconfig['hooks']) || !is_array($pfbconfig['hooks'])) {
		return array();
	}

	// Hook entries are stored under the 'row' listtag: config/0/hooks/row. This
	// matters because 'hooks' is NOT a pfSense listtag (verified in
	// xmlparse.inc::listtags() on RELENG_2_7_2 -- == min-CE-2.8 behaviour, the
	// frozen stub source -- and master: the array carries 'row'/'hosts'/'rule'/
	// 'item' but no 'hooks'). A list stored DIRECTLY under <hooks> serializes via
	// dump_xml_config_sub() to numeric child tags -- <hooks><0>...</0></hooks> --
	// which is INVALID XML (a name cannot start with a digit, XML_ERR_NAME_REQUIRED
	// on read), so it never round-trips for ANY count, one hook or many. Nesting
	// the rows under the 'row' listtag instead emits a proper repeated element --
	// <hooks><row>...</row><row>...</row></hooks> -- that parses back as a list for
	// 1..N rows (a lone <row> stays a 1-element list because 'row' is a listtag),
	// matching how every other pfBlockerNG rowhelper list (IP/DNSBL) is stored.
	//
	// Be tolerant of the shape: prefer hooks/row; fall back to a bare list under
	// 'hooks'; and wrap a lone assoc (a flat single-hook collapse) back into a list.
	if (isset($pfbconfig['hooks']['row']) && is_array($pfbconfig['hooks']['row'])) {
		$list = $pfbconfig['hooks']['row'];
	} else {
		$list = $pfbconfig['hooks'];
	}
	if (isset($list['script']) || isset($list['when']) || isset($list['enabled'])) {
		$list = array($list);
	}
	return is_array($list) ? $list : array();
}

/**
 * The credential sets a stored hook row chooses (issue #5490): `credential_sets`, ids separated by commas, each a valid set name once,
 * in the stored order; none for anything but such a text.
 *
 * @return list<string>
 */
function pfb_hook_credential_sets(mixed $stored): array {
	if (!is_string($stored)) {
		return [];
	}
	$ids = array_filter(array_map('trim', explode(',', $stored)), static fn(string $id): bool => preg_match('/^[A-Za-z0-9_-]{1,64}$/D', $id) === 1);
	return array_values(array_unique($ids));
}

/*
 * Resolve a hook's timeout (seconds) to a sane positive integer, falling back to
 * PFB_HOOK_TIMEOUT_DEFAULT when unset/invalid.
 */
function pfb_hook_timeout($hook) {
	$timeout = (int) ($hook['timeout'] ?? 0);
	if ($timeout <= 0) {
		$timeout = PFB_HOOK_TIMEOUT_DEFAULT;
	}
	return $timeout;
}

/*
 * Enumerate the admin-authored hook scripts available for $when ('pre'|'post'):
 * the basenames of hook_<when>_*.{sh,py,star} in the hook-script dir, keyed by basename
 * (sorted), shape { basename => basename } for direct use as Form_Select options.
 *
 * These are the ONLY values the hook picker offers, the save handler accepts, and
 * the runner executes (ADR-12 security model: a hook runs a vetted on-box script
 * file authored by a shell-access admin, never a command typed into the GUI). $dir
 * is overridable so the off-appliance unit tests can point at a fixture directory.
 */
function pfb_hook_scripts($when, $dir = null) {
	if ($when !== 'pre' && $when !== 'post') {
		return array();
	}
	return pfb_script_files("hook_{$when}", $dir ?? PFB_HOOK_SCRIPT_DIR);
}

/*
 * The <prefix>_*.{sh,py,star} regular files whose real path sits directly in $dir, keyed and valued by basename: the
 * hook scripts (pfb_hook_scripts()) and the list scripts the Edit List Scripts page offers.
 */
function pfb_script_files(string $prefix, string $dir): array {
	// Resolve the allowed directory once. realpath() returns FALSE when the
	// directory does not exist or is unresolvable — bail early.
	$real_dir = realpath($dir);
	if ($real_dir === FALSE) {
		return array();
	}
	$out = array();
	foreach (glob("{$dir}/{$prefix}_*.{sh,py,star}", GLOB_BRACE) ?: array() as $path) {
		// Canonicalize the candidate. realpath() follows symlinks and resolves
		// '..'; FALSE means dangling symlink or unresolvable — skip.
		// Parity with pfb_filter() LOCALFILE containment: dirname($real) must
		// equal $real_dir so a symlink pointing outside the hook dir is excluded.
		// is_file($real) rejects symlinks-to-directories.
		// Executable bit is intentionally NOT gated here: presence as a regular
		// file in the allowed dir is the authorization. Python hooks run through
		// the dependency-derived interpreter even when non-executable; a shell hook
		// without its executable bit fails at run time and is logged by Core's hook runner (go/pfb_core/hooks).
		$real = realpath($path);
		if ($real === FALSE || dirname($real) !== $real_dir || !is_file($real)) {
			continue;
		}
		// a name holding a format or control character (or invalid UTF-8) is one Core's settings drop (pfb_core_hooks_settings())
		if (preg_match('/^[^\/\p{C}]+$/Du', basename($path)) !== 1) {
			continue;
		}
		// Key by the name as it appears in the dir (the symlink's own basename,
		// not the target's), matching what the picker stores in config and what
		// Core's hook runner (go/pfb_core/hooks) rebuilds the path from.
		$base = basename($path);
		$out[$base] = $base;
	}
	ksort($out);
	return $out;
}

/*
 * TRUE if $script is a hook script the box will actually run for $when: a bare
 * basename (no path separator / traversal), named hook_<when>_*.{sh,py,star}, that
 * EXISTS in the hook-script dir. This is the allow-list gate shared by the save
 * handler (reject on POST) and the runner (skip at run time): the picker can only
 * offer these, and a crafted or stale config value that is not one of them never
 * executes. $dir matches pfb_hook_scripts() for testing.
 */
function pfb_hook_script_valid($script, $when, $dir = null) {
	$script = (string) $script;
	// Reject anything that is not a plain basename BEFORE touching the filesystem
	// (defence against ../ traversal and absolute paths in a hand-edited config).
	if ($script === '' || basename($script) !== $script) {
		return FALSE;
	}
	return array_key_exists($script, pfb_hook_scripts($when, $dir));
}


/*
 * #697: from a pkg/pkg-static argv ($argv[0] = the binary), return the mapped subcommand:
 * 'delete' (delete/remove/autoremove), 'upgrade', 'reinstall' (install with -f/--force), 'install'
 * (bare install), or '' (anything else).
 *
 * pkg's grammar is `pkg [GLOBAL opts] <command> [command flags]`, and several GLOBAL options come
 * BEFORE the subcommand and CONSUME the following token as their value (-o -j -c -r -C -R and the
 * long forms). Those are skipped WITH their value before the subcommand is read -- pfSense passes
 * -c <chroot> / -r <rootdir> during an OS upgrade, so a naive "first non-dash token" read would
 * misfire exactly then.
 */
function pfb_pkg_argv_subcommand(array $argv): string {
	// Global options that consume the FOLLOWING token as their value (separated form).
	$arg_taking_long  = array('--option', '--jail', '--chroot', '--rootdir', '--config', '--repo-conf-dir');
	$arg_taking_short = array('-o', '-j', '-c', '-r', '-C', '-R');

	$n = count($argv);
	$i = 1;	// $argv[0] is the binary
	while ($i < $n) {
		$tok = (string) $argv[$i];
		if ($tok === '' || $tok[0] !== '-') {
			break;	// first non-option token => the subcommand
		}
		// Attached value (`--rootdir=/x`, `-r/x`) consumes no extra token.
		if (str_contains($tok, '=')) {
			$i++;
			continue;
		}
		if (in_array($tok, $arg_taking_short, TRUE) || in_array($tok, $arg_taking_long, TRUE)) {
			$i += 2;	// skip the flag AND its value
			continue;
		}
		// Short arg-taking flag with the value glued on (`-r/root`, `-jname`): consume only this token.
		if (strlen($tok) > 2 && in_array(substr($tok, 0, 2), $arg_taking_short, TRUE)) {
			$i++;
			continue;
		}
		// No-arg global flag (-v -d -l -N -4 -6, bundles), or an unrecognised bare flag: skip just it.
		$i++;
	}
	if ($i >= $n) {
		return '';
	}

	switch (strtolower((string) $argv[$i])) {
		case 'delete':
		case 'remove':
		case 'autoremove':
			return 'delete';
		case 'upgrade':
			return 'upgrade';
		case 'install':
			// -f/--force among the COMMAND flags => a forced reinstall.
			for ($j = $i + 1; $j < $n; $j++) {
				$f = (string) $argv[$j];
				if ($f === '-f' || $f === '--force') {
					return 'reinstall';
				}
				if (strlen($f) > 1 && $f[0] === '-' && $f[1] !== '-' && str_contains($f, 'f')) {
					return 'reinstall';	// bundled short flags, e.g. -fy
				}
			}
			return 'install';
		default:
			return '';
	}
}


/*
 * #697: classify the current package-manager operation by reading the pkg/pkg-static ANCESTOR's
 * argv. Pure (no I/O) so it is unit-testable: $ps_lines is `ps -o pid,ppid,command` output (one
 * process per line, "PID PPID COMMAND ..."), $start_pid is the pid to walk up from. Walks the ppid
 * chain and, at the first ancestor that is pkg/pkg-static, parses + maps the subcommand. Returns ''
 * when there is no pkg ancestor (a normal cron/manual update, or the GUI) or the subcommand is
 * unrecognised.
 *
 * KEY limitation (the reason the pre-deinstall no longer branches on this): a real uninstall and a
 * pfSense OS-upgrade removal are the SAME `pkg delete` -- indistinguishable here. The op's
 * discriminating value is in the post-install (fresh 'install' vs 'upgrade' vs forced 'reinstall');
 * it rides to update hooks as PFB_PKG_OP for context only, never a teardown decision.
 */
function pfb_parse_pkg_operation(array $ps_lines, int $start_pid): string {
	$procs = array();	// pid => array(ppid, argv[])
	foreach ($ps_lines as $line) {
		$parts = preg_split('/\s+/', trim((string) $line));
		if (!is_array($parts) || count($parts) < 3 || !ctype_digit($parts[0]) || !ctype_digit($parts[1])) {
			continue;	// header row / malformed
		}
		$procs[(int) $parts[0]] = array((int) $parts[1], array_slice($parts, 2));
	}

	$pid  = $start_pid;
	$seen = array();
	for ($hops = 0; $hops < 64; $hops++) {
		if (!isset($procs[$pid]) || isset($seen[$pid])) {
			break;
		}
		$seen[$pid] = TRUE;
		list($ppid, $argv) = $procs[$pid];

		// $argv always has >= 1 element (the count()<3 guard above skips shorter rows).
		$bin = basename((string) $argv[0]);
		if ($bin === 'pkg' || $bin === 'pkg-static') {
			$op = pfb_pkg_argv_subcommand($argv);
			if ($op !== '') {
				return $op;
			}
		}

		if ($ppid <= 1 || $ppid === $pid) {
			break;
		}
		$pid = $ppid;
	}
	return '';
}


/*
 * #697: thin, cached wrapper around pfb_parse_pkg_operation() that reads the live process table.
 * Returns the current pkg operation ('install'/'upgrade'/'reinstall'/'delete') or '' when not run
 * under pkg. Cached per-process: hooks call it once per fire point and it must not re-ps each time.
 */
function pfb_pkg_operation(): string {
	static $cached = NULL;
	if ($cached !== NULL) {
		return $cached;
	}
	$out = array();
	$rc  = 0;
	exec('/bin/ps -axww -o pid,ppid,command 2>/dev/null', $out, $rc);
	$cached = ($rc === 0) ? pfb_parse_pkg_operation($out, (int) getmypid()) : '';
	return $cached;
}


/*
 * #697: does a pre-deinstall pass that saw pkg operation $op perform a FULL teardown (turn
 * pfBlockerNG OFF + remove live objects), or SKIP it to keep pfBlockerNG live? Pure decision.
 *
 * pfSense reaches our pre-deinstall for BOTH a genuine removal and an in-place package
 * reinstall/upgrade, but with a DIFFERENT pkg operation: a real uninstall (and a major OS upgrade's
 * mass-removal) is `pkg delete` -> 'delete'; the GUI Update / a `pkg upgrade` / a forced reinstall
 * is `pkg install -f` / `pkg upgrade` -> 'install'|'reinstall'|'upgrade'. So tear down ONLY on a
 * delete; keep pfBlockerNG live across a package upgrade/reinstall (its resync re-applies). An
 * unrecognised/undetectable op ('') FAILS SAFE to teardown -- a real uninstall is always a
 * detectable `pkg delete`, so '' can only be an odd case, and tearing down (rebuilt by any following
 * resync, config kept by keep=on) never orphans live objects the way a wrong skip would.
 */
function pfb_pkg_op_tears_down(string $op): bool {
	return $op === 'delete' || $op === '';
}


/*
 * Return the deprecation warning string for a legacy verb string, or '' if not deprecated.
 *
 * ADR-43: the CLI verbs 'update', 'updateip', 'updatednsbl' are DEPRECATED in favour of an explicit
 * {scope, force, trigger} request. Removal is scheduled for a future major release.
 *
 * Called through pfb_cli_deprecation_warning() when pfblockerng.php's update verbs start a Core Update.
 */
function pfb_verb_deprecation_warning($verb) {
	static $map = [
		'update'      => 'scope=both force=false trigger=manual',
		'updateip'    => 'scope=ip force=true trigger=force',
		'updatednsbl' => 'scope=dnsbl force=true trigger=force',
	];
	$v = (string) $verb;
	if (!isset($map[$v])) {
		return '';
	}
	return "DEPRECATED: pfblockerng verb '{$v}' — use explicit request ({$map[$v]}); removal scheduled";
}


// Determine 'list' details
function pfb_determine_list_detail($list='', $header='', $confconfig='', $key='') {
	global $pfb, $pfbarr;
	$pfbarr = array();

	switch($list) {
		case 'Deny_Both':
		case 'Deny_Inbound':
		case 'Deny_Outbound':
		case 'Alias_Deny':
			$pfbarr = array('adv' => TRUE, 'folder' => "{$pfb['denydir']}", 'orig' => "{$pfb['origdir']}");
			break;
		case 'unbound':
			$pfbarr = array('adv' => FALSE, 'folder' => "{$pfb['dnsdir']}", 'orig' => "{$pfb['dnsorigdir']}");
			break;
		case 'Permit_Both':
		case 'Permit_Inbound':
		case 'Permit_Outbound':
		case 'Alias_Permit':
			$pfbarr = array('adv' => FALSE, 'folder' => "{$pfb['permitdir']}", 'orig' => "{$pfb['origdir']}");
			break;
		case 'Match_Both':
		case 'Match_Inbound':
		case 'Match_Outbound':
		case 'Alias_Match':
			$pfbarr = array('adv' => FALSE, 'folder' => "{$pfb['matchdir']}", 'orig' => "{$pfb['origdir']}");
			break;
		case 'Alias_Native':
			$pfbarr = array('adv' => FALSE, 'folder' => "{$pfb['nativedir']}", 'orig' => "{$pfb['origdir']}");
			break;
	}

	// Collect proper alias table description (alias only vs autorules)
	if (strpos($list, 'Alias') !== FALSE) {
		$pfbarr['descr'] = '';
	} else {
		$pfbarr['descr'] = ' Auto ';
	}

	// issue #2989: fixed spaces keep status columns aligned after the 20-character ISO timestamp.
	$pfbarr['logtab'] = pfb_log_header_pad($header);

	// Configure autoports/protocol and auto destination if required.
	$conf_path = "installedpackages/{$confconfig}/config/{$key}";
	if (!empty($confconfig) && is_array(config_get_path($conf_path))) {

		$conf_config	= config_get_path($conf_path);
		$registered	= $confconfig === 'pfblockerngdnsblsettings' && (string) $key === '0';
		$toggle_enabled = static function (string $field) use ($conf_config, $registered): bool {
			if ($registered) {
				return PfbConfig::read("dnsbl/{$field}") === PfbToggle::On;
			}
			return pfb_dnsbl_toggle_enabled($conf_config[$field] ?? '');
		};
		$conf_value	= static function (string $field) use ($conf_config, $registered): mixed {
			return $registered ? PfbConfig::read("dnsbl/{$field}") : ($conf_config[$field] ?? '');
		};
		$autotype	= array( 'autoports' => 'aliasports', 'autoaddr' => 'aliasaddr');

		foreach (array('_out', '_in') as $dir) {

			$pfbarr['aproto' . $dir]	= $conf_value('autoproto' . $dir);
			$pfbarr['anot' . $dir]		= $toggle_enabled('autonot' . $dir) ? 'on' : '';
			$pfbarr['aaddrnot' . $dir]	= $toggle_enabled('autoaddrnot' . $dir) ? 'on' : '';
			$pfbarr['agateway' . $dir]	= $conf_value('agateway' . $dir);
			$pfbarr['aports' . $dir]	= $pfbarr['aaddr' . $dir] = '';	// no alias selected, or it is empty: no port/destination match

			foreach ($autotype as $akey => $atype) {
				if ($toggle_enabled($akey . $dir)) {
					$alias_name = $conf_value($atype . $dir);
					foreach (config_get_path('aliases/alias', []) as $palias) {
						if ($palias['name'] == $alias_name) {
							if (!empty($palias['address'])) {
								switch($akey) {
									case 'autoports':
										$pfbarr["aports{$dir}"] = $alias_name;
										break;
									case 'autoaddr':
										$pfbarr["aaddr{$dir}"] = $alias_name;
										break;
								}
							}
						}
					}
				}
			}
		}
	}

	// Force 'Alias Native' setting to any Alias with 'Advanced Inbound/Outbound -Invert src/dst' settings.
	// This will bypass Deduplication and Reputation features.
	if (($pfbarr['aaddrnot_in'] ?? '') === 'on' || ($pfbarr['aaddrnot_out'] ?? '') === 'on') {
		$pfbarr['adv'] = FALSE;
		$pfbarr['folder'] = "{$pfb['nativedir']}";
	}

	return $pfbarr;
}


// ADR-11: the aggregate types a stored CSV selects, in PFB_AGGREGATE_TYPES order, each once. Core's policy/ip.aggregates is this.
function pfb_agg_types(string $csv): array {
	return array_values(array_intersect(PFB_AGGREGATE_TYPES, array_filter(explode(',', $csv))));
}


// TRUE iff every non-blank, non-comment line of $path equals $placeholder -- i.e. the file
// is an empty-feed placeholder ($pfb['ip_ph']) that holds no real address. An empty placeholder,
// or an unreadable/empty file, is NOT placeholder-only; a comment-only file is (it holds no
// address either).
function pfb_member_file_is_placeholder_only($path, $placeholder) {
	if ($placeholder === '') {
		return FALSE;
	}
	$bare = str_starts_with($placeholder, '::') ? substr($placeholder, 2) : $placeholder;
	$tokens = array($placeholder);
	if ($bare !== '' && $bare !== $placeholder) {
		$tokens[] = $bare;
	} elseif ($bare !== '') {
		$tokens[] = '::' . $bare;
	}
	$lines = @file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
	if ($lines === FALSE || empty($lines)) {
		return FALSE;
	}
	foreach ($lines as $line) {
		$line = trim($line);
		if ($line === '' || $line[0] === '#') {
			continue;
		}
		if (!in_array($line, $tokens, TRUE)) {
			return FALSE;
		}
	}
	return TRUE;
}


// Widget requests do not run apply.inc, so $pfb['ip_ph'] is unset —
// read the IP-tab value through the gateway (default 127.1.7.7) and filter it.
function pfb_ip_placeholder(): string {
	$raw = PfbConfig::read('ip/ip_placeholder');
	$filtered = pfb_filter($raw, PFB_FILTER_IPV4, 'Placeholder IP Address', '127.1.7.7');
	if (!is_string($filtered) || $filtered === '') {
		return '127.1.7.7';
	}
	return $filtered;
}


// v6 alias files are padded as ::<ip_ph>; v4 as the bare IPv4.
function pfb_placeholder_for_family(string $ip_ph, string $family): string {
	return ($family === 'v6') ? "::{$ip_ph}" : $ip_ph;
}


// Widget/IP-table display count (issue #2645). Kernel Addresses includes
// the placeholder when pf loaded the padded file. A placeholder-only file
// with Addresses==1 is an empty feed — show 0. Addresses>1 skips the file
// slurp (deny lists can be 10^5–10^6 lines). Mixed files keep Addresses.
function pfb_widget_alias_display_count(int $addresses, string $alias_file, string $placeholder): int {
	if ($addresses > 1) {
		return $addresses;
	}
	if ($addresses < 1) {
		return 0;
	}
	if (pfb_member_file_is_placeholder_only($alias_file, $placeholder)) {
		return 0;
	}
	return $addresses;
}


// Decide whether a pfB alias must be hidden from the dashboard widget.
//
//   - pfB_DNSBL_VIPs       : the DNSBL sinkhole VIP table, not a feed list.
//   - pfB_<Type>_Aggregated_v4/v6 : the ADR-11 aggregate ("Uber") aliases. They are
//     internal Native reference IP-sets (deduped unions, no firewall rule of their own)
//     consumed by the aggregate feature / HAProxy input, not user-facing block/permit
//     lists -- listing them clutters the widget and double-counts entries already shown
//     by their source lists. <Type> is exactly Deny|Permit|Match|Native; GeoIP folds into
//     those action types, so there is no separate pfB_Geo_Aggregated alias to match.
//
// The aggregate aliases are revealed when $show_agg is TRUE (the widget's
// "Show Aggregated Aliases" setting); pfB_DNSBL_VIPs and empty names stay hidden
// regardless. Hides from display only -- the aliases / pf tables stay wired and
// functional.
function pfb_widget_alias_hidden($pfb_alias, $show_agg = FALSE) {
	if (empty($pfb_alias) || $pfb_alias == 'pfB_DNSBL_VIPs') {
		return TRUE;
	}
	if (preg_match('/^pfB_(Deny|Permit|Match|Native)_Aggregated_v[46]$/', $pfb_alias) === 1) {
		return $show_agg !== TRUE;
	}
	return FALSE;
}


// Per-alias rule and packet totals for the widget. Entries are created in the order the
// widget always used (enabled rule matches, then tracker packets), so row order is unchanged.
// The CrowdSec bouncer's tables count like pfB aliases, through its own rules alone (#4161, pfb_crowdsec_widget_rules()).
function pfb_rule_alias_packets(array $filter_rules, array $pf_rules): array {
	$agg = array();
	$tracked_rules = array();
	$crowdsec_trackers = pfb_crowdsec_tracker_ids();

	foreach ($filter_rules as $rule) {
		if (strpos($rule['descr'], 'pfB_DNSBL_Ping') !== FALSE || strpos($rule['descr'], 'pfB_DNSBL_Permit') !== FALSE) {
			continue;
		}

		$tracked_rules[$rule['tracker']] = array('packets' => 0);

		foreach (array('source', 'destination') as $side) {
			if (isset($rule[$side]['address']) && (stripos($rule[$side]['address'], 'pfb_') !== FALSE
			    || (in_array($rule[$side]['address'], PFB_CROWDSEC_TABLES, TRUE)
			    && in_array((int) $rule['tracker'], $crowdsec_trackers, TRUE)))) {
				$alias = $rule[$side]['address'];
				$tracked_rules[$rule['tracker']][$side] = $alias;
				if (!isset($rule['disabled'])) {
					$agg[$alias] ??= array('rule' => 0, 'packets' => 0, 'type' => '');
					$agg[$alias]['rule'] += 1;
					$agg[$alias]['type'] = ucfirst($rule['type']) ?: 'unknown';
				}
			}
		}
	}

	foreach ($pf_rules as $prule) {
		// prule may be an error string if pftcl_get_rule() returned an error
		if (!is_array($prule) || !isset($prule['tracker'], $tracked_rules[$prule['tracker']])) {
			continue;
		}
		if (isset($prule['packets']) && $prule['packets'] > 0) {
			foreach (array('source', 'destination') as $side) {
				if (isset($tracked_rules[$prule['tracker']][$side])) {
					$alias = $tracked_rules[$prule['tracker']][$side];
					$agg[$alias] ??= array('rule' => 0, 'packets' => 0, 'type' => '');
					$agg[$alias]['packets'] += $prule['packets'];
				}
			}
		}
	}

	return $agg;
}


// Prometheus text exposition 0.0.4 for pfblockerng.prom (node_exporter textfile collector).
// Pure: renders already-collected source data; a NULL input family emits no series.
function pfb_metrics_render(array $s): string {
	$out = '';
	$family = static function (string $name, string $help, array $rows) use (&$out): void {
		if ($rows === array()) {
			return;
		}
		$type = substr($name, -6) === '_total' ? 'counter' : 'gauge';
		$out .= "# HELP {$name} {$help}\n# TYPE {$name} {$type}\n";
		foreach ($rows as [$labels, $value]) {
			$pairs = array();
			foreach ($labels as $key => $val) {
				// Invalid UTF-8 makes the textfile collector drop the whole file.
				$pairs[] = $key . '="' . str_replace(array('\\', '"', "\n"), array('\\\\', '\\"', '\\n'), mb_scrub((string) $val, 'UTF-8')) . '"';
			}
			$out .= $name . ($pairs ? '{' . implode(',', $pairs) . '}' : '') . " {$value}\n";
		}
	};

	$family('pfblockerng_info', 'pfBlockerNG package version.', array(array(array('version' => $s['version']), 1)));

	$rows = array();
	foreach ($s['ip_tables'] ?? array() as $table => $entries) {
		$rows[] = array(array('table' => $table), $entries);
	}
	$family('pfblockerng_ip_table_entries', 'Addresses in each pfB alias table.', $rows);

	$rows = array();
	foreach ($s['ip_rule_packets'] ?? array() as $table => $packets) {
		$rows[] = array(array('table' => $table), $packets);
	}
	$family('pfblockerng_ip_rule_packets_total', 'Packets matched by pfB firewall rules, per alias.', $rows);

	$owned = $breakdown = array();
	foreach ($s['dnsbl_totals'] ?? array() as $row) {
		$owned[$row['group']][$row['origin']] = ($owned[$row['group']][$row['origin']] ?? 0) + $row['count'];
	}
	foreach ($s['dnsbl_detail'] ?? array() as $row) {
		$key = serialize(array($row['origin'], $row['qtype'], $row['transport'], $row['listener_ip'] ?? '', $row['listener_interface'] ?? '', $row['client_ip'] ?? ''));
		$breakdown[$row['group']][$key] ??= $row + array('count' => 0);
		$breakdown[$row['group']][$key]['count'] = ($breakdown[$row['group']][$key]['_sum'] ?? 0) + $row['count'];
		$breakdown[$row['group']][$key]['_sum'] = $breakdown[$row['group']][$key]['count'];
	}
	$blocked = array();
	$group_entries = array();
	foreach ($s['dnsbl_groups'] ?? array() as $g) {
		$origins = $owned[$g['group']] ?? array();
		$blocked[] = array(array('group' => $g['group']), $g['counter'] - array_sum($origins));
		foreach ($breakdown[$g['group']] ?? array() as $row) {
			$origins[$row['origin']] -= $row['count'];
		}
		foreach ($origins as $origin => $count) {
			if ($count > 0) {
				$blocked[] = array(array('group' => $g['group'], 'origin' => $origin), $count);
			}
		}
		foreach ($breakdown[$g['group']] ?? array() as $row) {
			$labels = array('group' => $g['group'], 'origin' => $row['origin'], 'qtype' => $row['qtype']);
			if ($row['transport'] !== '') {
				$labels['transport'] = $row['transport'];
			}
			foreach (array('listener_ip', 'listener_interface', 'client_ip') as $dimension) {
				if (($row[$dimension] ?? '') !== '') {
					$labels[$dimension] = $row[$dimension];
				}
			}
			$blocked[] = array($labels, $row['count']);
		}
		if ($g['entries'] !== NULL) {
			$group_entries[] = array(array('group' => $g['group']), $g['entries']);
		}
	}
	$family('pfblockerng_dnsbl_blocked_queries_total', 'DNS queries blocked, per DNSBL group.', $blocked);
	$family('pfblockerng_dnsbl_group_entries', 'Entries in each enabled DNSBL group.', $group_entries);

	$rq = $s['resolver_queries'] ?? NULL;
	$details = $s['resolver_detail'] ?? array();
	$rows = $rq === NULL ? array() : array(array(array(), $rq - array_sum(array_column($details, 'count'))));
	if ($rq !== NULL) {
		foreach ($details as $row) {
			$labels = array('qtype' => $row['qtype']);
			if ($row['transport'] !== '') {
				$labels['transport'] = $row['transport'];
			}
			foreach (array('listener_ip', 'listener_interface', 'client_ip') as $dimension) {
				if (($row[$dimension] ?? '') !== '') {
					$labels[$dimension] = $row[$dimension];
				}
			}
			$rows[] = array($labels, $row['count']);
		}
	}
	$family('pfblockerng_dnsbl_resolver_queries_total', 'DNS queries handled by the pfB resolver.', $rows);

	$rows = array();
	foreach ($s['feed_success'] ?? array() as $feed => $ts) {
		$rows[] = array(array('feed' => $feed), $ts);
	}
	$family('pfblockerng_feed_last_success_timestamp_seconds', 'Unix time of the last successful check, per feed.', $rows);

	$rows = array();
	foreach ($s['feed_failing'] as $f) {
		$rows[] = array(array('facility' => $f['facility'], 'feed' => $f['feed'], 'stage' => $f['stage']), 1);
	}
	$family('pfblockerng_feed_failing', '1 while a feed failure is open, by facility and stage.', $rows);

	$pass = $s['pass'] ?? NULL;
	$family('pfblockerng_update_last_start_timestamp_seconds', 'Unix time the latest update pass started.', $pass === NULL ? array() : array(array(array(), $pass['last_start'])));
	$family('pfblockerng_update_last_end_timestamp_seconds', 'Unix time the latest update pass ended.', $pass === NULL ? array() : array(array(array(), $pass['last_end'])));

	// The CrowdSec bouncer (crowdsec-integration.md D6): the fw_bouncer_* families keep the official bouncer's names, for its dashboards
	$cs = $s['crowdsec'] ?? NULL;
	$packets = $bytes = $banned = array();
	foreach ($cs['dropped'] ?? array() as $type => $dropped) {
		$packets[] = array(array('ip_type' => $type), $dropped['packets']);
		$bytes[] = array(array('ip_type' => $type), $dropped['bytes']);
	}
	foreach ($cs['banned'] ?? array() as $type => $bans) {
		foreach ($bans['origins'] as $origin => $count) {
			$banned[] = array(array('origin' => $origin, 'ip_type' => $type), $count);
		}
	}
	$one = static fn (string $field): array => $cs === NULL ? array() : array(array(array(), $cs[$field]));
	$family('fw_bouncer_dropped_packets', "Packets dropped by the CrowdSec bouncer's rules, per address family.", $packets);
	$family('fw_bouncer_dropped_bytes', "Bytes dropped by the CrowdSec bouncer's rules, per address family.", $bytes);
	$family('fw_bouncer_banned_ips', 'Values the CrowdSec bouncer bans, per origin and address family.', $banned);
	$family('pfblockerng_crowdsec_lapi_requests_total', 'LAPI requests the CrowdSec bouncer completed since it started.', $one('lapi_requests'));
	$family('pfblockerng_crowdsec_lapi_errors_total', 'Completed LAPI requests of the CrowdSec bouncer that failed, since it started.', $one('lapi_errors'));
	$family('pfblockerng_crowdsec_last_pull_timestamp_seconds', "Unix time of the CrowdSec bouncer's last successful pull.", $one('last_pull'));
	$family('pfblockerng_crowdsec_last_error_timestamp_seconds', "Unix time of the CrowdSec bouncer's last error, 0 for none.", $one('last_error_time'));

	// issue #4309: HAProxy SPOA metrics of CrowdSec's check and of Core's one listener (#4303)
	$csSpoa = is_array($cs['spoa'] ?? NULL) ? $cs['spoa'] : NULL;
	$oneCsSpoa = static fn (string $field): array => ($csSpoa !== NULL && isset($csSpoa[$field])) ? array(array(array(), $csSpoa[$field])) : array();
	$family('pfblockerng_crowdsec_spoa_lookups_total', "HAProxy SPOA lookups answered by CrowdSec's check.", $oneCsSpoa('lookups'));
	$family('pfblockerng_crowdsec_spoa_blocked_total', "HAProxy SPOA requests CrowdSec's check blocked.", $oneCsSpoa('blocked'));
	$family('pfblockerng_crowdsec_spoa_appsec_lookups_total', 'HAProxy SPOA requests forwarded to CrowdSec AppSec.', $oneCsSpoa('appsec_lookups'));
	$family('pfblockerng_crowdsec_spoa_appsec_blocked_total', 'HAProxy SPOA requests blocked by CrowdSec AppSec.', $oneCsSpoa('appsec_blocked'));
	$family('pfblockerng_crowdsec_spoa_appsec_errors_total', 'CrowdSec AppSec evaluation errors or timeouts.', $oneCsSpoa('appsec_errors'));
	$family('pfblockerng_crowdsec_spoa_captcha_served_total', 'HAProxy SPOA requests answered with the captcha page (#4767).', $oneCsSpoa('captcha_served'));
	$family('pfblockerng_crowdsec_spoa_captcha_solved_total', 'Captchas solved through HAProxy SPOA (#4767).', $oneCsSpoa('captcha_solved'));

	// Core's one listener, also while only CrowdSec uses it; the prefix count only with pfBlockerNG's lists on
	$coreSpoa = is_array($s['spoa'] ?? NULL) ? $s['spoa'] : NULL;
	$oneCoreSpoa = static fn (string $field): array => ($coreSpoa !== NULL && isset($coreSpoa[$field])) ? array(array(array(), $coreSpoa[$field])) : array();
	$family('pfblockerng_spoa_lookups_total', "HAProxy SPOA lookups handled by pfb-core's listener.", $oneCoreSpoa('lookups'));
	$family('pfblockerng_spoa_blocked_total', "HAProxy SPOA requests pfb-core's listener blocked (IP lists or CrowdSec).", $oneCoreSpoa('blocked'));
	$family('pfblockerng_spoa_errors_total', "HAProxy SPOA protocol or handler errors in pfb-core's listener.", $oneCoreSpoa('errors'));
	$coreSpoaEntries = array();
	if ($coreSpoa !== NULL && !empty($coreSpoa['enabled'])) {
		$coreSpoaEntries[] = array(array('ip_type' => 'ipv4'), (int) ($coreSpoa['entriesV4'] ?? 0));
		$coreSpoaEntries[] = array(array('ip_type' => 'ipv6'), (int) ($coreSpoa['entriesV6'] ?? 0));
	}
	$family('pfblockerng_spoa_entries', 'IP prefixes loaded in the pfb-core SPOA radix tree, per address family.', $coreSpoaEntries);

	$rows = array();
	foreach ($s['source_up'] as $source => $up) {
		$rows[] = array(array('source' => $source), $up ? 1 : 0);
	}
	$family('pfblockerng_metrics_source_up', '1 when the metrics source was collected, 0 when it failed.', $rows);

	return $out;
}

// Collects the renderer's input. Each source is independent: a failed or throwing one clears its source_up and drops only its own families.
// $core_call is the test seam of the call to Core (NULL: pfb_core_call()).
function pfb_metrics_collect(?callable $core_call = NULL): array {
	global $pfb;
	$core_call ??= 'pfb_core_call';
	$up = array();
	$client_policy_epochs = array();
	$client_on = PfbConfig::read('gen/pfb_metrics_client_ip') === PfbToggle::On;
	// Client addresses are exported only while the setting is on and the database grants them, under the opaque epoch Core named
	$permission = static function (array $snapshot, string $database) use ($client_on, &$client_policy_epochs): bool {
		$epoch = $snapshot['clientEpoch'] ?? '';
		if ($client_on && is_string($epoch) && $epoch !== '') {
			$client_policy_epochs[$database] = $epoch;
			return TRUE;
		}
		return FALSE;
	};
	// One snapshot of a database with its detail tables, from Core (GetDNSBLStats, GetResolverStats, issue #4449); NULL while Core
	// does not answer
	$stats = static function (string $method) use ($core_call): ?array {
		$answer = $core_call($method, array('detail' => TRUE));
		return pfb_update_core_failure($answer) === NULL ? $answer['body'] : NULL;
	};
	$num = static fn ($v): int => is_numeric($v) ? (int) $v : 0;
	$counter = static function ($value): int {
		if ((!is_int($value) && !is_string($value))
		    || filter_var($value, FILTER_VALIDATE_INT, array('options' => array('min_range' => 0))) === FALSE) {
			throw new UnexpectedValueException('Invalid DNS metric counter');
		}
		return (int) $value;
	};
	$details = static function (array $rows, array $totals, bool $clients = FALSE) use ($counter): array {
		$seen = $out = array();
		foreach ($rows as $row) {
			$group = $row['group'] ?? '';
			if (!isset($totals[$group]) || !is_string($row['qtype']) || !preg_match('/^(?:[A-Z][A-Z0-9-]{0,15}|TYPE[0-9]{1,5})$/D', $row['qtype']) || !in_array($row['transport'], array('', 'UDP', 'TCP', 'DoT', 'DoH', 'DoQ'), TRUE)
			    || (str_starts_with($row['qtype'], 'TYPE') && (!ctype_digit(substr($row['qtype'], 4)) || (int) substr($row['qtype'], 4) > 65535))) {
				throw new UnexpectedValueException('Invalid DNS metric labels');
			}
			foreach (array('listener_ip', 'client_ip') as $label) {
				$row[$label] ??= '';
				if ($row[$label] !== '') {
					$row[$label] = pfb_dns_canonical_ip($row[$label]) ?? throw new UnexpectedValueException('Invalid DNS metric address');
				}
			}
			$row['listener_interface'] ??= '';
			if (!pfb_dns_listener_label_valid($row['listener_interface']) || ($row['listener_ip'] === '' && $row['listener_interface'] !== '')) {
				throw new UnexpectedValueException('Invalid DNS metric interface');
			}
			$key = serialize(array($group, $row['qtype'], $row['transport'], $row['listener_ip'], $row['listener_interface'], $row['client_ip']));
			$row['count'] = $counter($row['count']);
			if (isset($seen[$key]) || $row['count'] > $totals[$group]) {
				throw new UnexpectedValueException('Inconsistent DNS metric detail');
			}
			$seen[$key] = TRUE;
			$totals[$group] -= $row['count'];
			if (!$clients) {
				$row['client_ip'] = '';
			}
			$public = serialize(array($group, $row['qtype'], $row['transport'], $row['listener_ip'], $row['listener_interface'], $row['client_ip']));
			if (isset($out[$public])) {
				$out[$public]['count'] += $row['count'];
			} else {
				$out[$public] = $row;
			}
		}
		return array_values($out);
	};
	$guard = static function (string $source, callable $read) use (&$up): mixed {
		try {
			return $read();
		} catch (Throwable) {
			$up[$source] = FALSE;
			return NULL;
		}
	};

	// Aggregated aliases are never exported (FALSE below): a dashboard checkbox must not add or drop series.
	$ip_tables = $guard('pfctl', function () use (&$up, $pfb): ?array {
		// A non-zero exit is a failed read even if pfctl printed some tables first; a zero exit with no output is an empty set.
		$rc = NULL;
		$raw = pfb_pfctl_tables_raw('', $rc);
		$up['pfctl'] = $rc === 0;
		if (!$up['pfctl']) {
			return NULL;
		}
		$ip_ph = pfb_ip_placeholder();
		$tables = array();
		foreach (pfb_pfctl_tables_parse($raw) as $alias => $info) {
			if (!str_starts_with($alias, 'pfB_') || pfb_widget_alias_hidden($alias, FALSE)) {
				continue;
			}
			$placeholder = pfb_placeholder_for_family($ip_ph, str_ends_with($alias, '_v6') ? 'v6' : 'v4');
			$tables[$alias] = pfb_widget_alias_display_count($info['addresses'], "{$pfb['aliasdir']}/{$alias}.txt", $placeholder);
		}
		return $tables;
	});

	$ip_rule_packets = $guard('pf_rules', function () use (&$up): ?array {
		$pf_rules = pfSense_get_pf_rules();
		$up['pf_rules'] = is_array($pf_rules);
		if (!$up['pf_rules']) {
			return NULL;
		}
		$packets = array();
		foreach (pfb_rule_alias_packets(config_get_path('filter/rule', []), $pf_rules) as $alias => $agg) {
			if (!pfb_widget_alias_hidden($alias, FALSE)) {
				$packets[$alias] = $agg['packets'];
			}
		}
		return $packets;
	});

	// With DNSBL not running (DNSBL, pfB-DNS or the package off) the databases hold nothing to export (the widget shows none either): both sources are up with no series.
	$dnsbl_groups = $dnsbl_detail = $dnsbl_totals = NULL;
	$resolver_queries = $resolver_detail = NULL;
	if (pfb_dnsbl_active()) {
		$dnsbl_snapshot = $guard('dnsbl_db', function () use (&$up, $stats, $num, $counter, $details, $permission): ?array {
			$snapshot = $stats('GetDNSBLStats');
			$up['dnsbl_db'] = $snapshot !== NULL;
			if ($snapshot === NULL) {
				return NULL;
			}
			$clients = $permission($snapshot, 'dnsbl');
			// Legacy databases can have repeated groups; the last aggregate row wins.
			$out = $totals = array();
			foreach ($snapshot['groups'] as $row) {
				$group = (string) $row['groupname'];
				$totals[$group] = $counter($row['counter']);
				$out[$group] = array(
					'group'   => $group,
					'entries' => $row['entries'] === 'disabled' ? NULL : $num($row['entries']),
					'counter' => $totals[$group],
				);
			}
			$epochs = $owned = array();
			foreach ($snapshot['owners'] as $row) {
				if (!is_string($row['owner']) || $row['owner'] === '' || !in_array($row['origin'], array('custom', 'builtin'), TRUE)
				    || !is_string($row['epoch']) || !preg_match('/^[0-9a-f]{32}$/D', $row['epoch'])) {
					throw new UnexpectedValueException('Invalid DNS metric owner');
				}
				$key = serialize(array($row['owner'], $row['origin']));
				if (isset($epochs[$key])) {
					throw new UnexpectedValueException('Duplicate DNS metric owner');
				}
				$epochs[$key] = TRUE;
			}
			foreach ($snapshot['totals'] as &$row) {
				$row['group'] = $row['groupname'];
				$key = serialize(array($row['owner'], $row['origin'], $row['group']));
				if (!isset($epochs[serialize(array($row['owner'], $row['origin']))], $totals[$row['group']]) || isset($owned[$key])) {
					throw new UnexpectedValueException('Orphan DNS metric total');
				}
				$row['count'] = $counter($row['count']);
				if ($row['count'] > $totals[$row['group']]) {
					throw new UnexpectedValueException('DNS metric total exceeds aggregate');
				}
				$totals[$row['group']] -= $row['count'];
				$owned[$key] = $row['count'];
			}
			unset($row);
			$seen = array();
			foreach ($snapshot['detail'] as &$row) {
				$row['group'] = $row['groupname'];
				$key = serialize(array($row['owner'], $row['origin'], $row['group']));
				$detail_key = serialize(array($key, $row['qtype'], $row['transport'], $row['listener_ip'] ?? '', $row['listener_interface'] ?? '', $row['client_ip'] ?? ''));
				if (!isset($owned[$key]) || isset($seen[$detail_key])) {
					throw new UnexpectedValueException('Orphan or duplicate DNS metric detail');
				}
				$validated = $details(array($row), array($row['group'] => $owned[$key]), $clients);
				$row = $validated[0];
				$owned[$key] -= $row['count'];
				$seen[$detail_key] = TRUE;
			}
			unset($row);
			return array(array_values($out), $snapshot['detail'], $snapshot['totals']);
		});
		if ($dnsbl_snapshot !== NULL) {
			[$dnsbl_groups, $dnsbl_detail, $dnsbl_totals] = $dnsbl_snapshot;
		}

		$resolver_snapshot = $guard('resolver_db', function () use (&$up, $stats, $counter, $details, $permission): ?array {
			$snapshot = $stats('GetResolverStats');
			$up['resolver_db'] = $snapshot !== NULL;
			if ($snapshot === NULL) {
				return NULL;
			}
			if ($snapshot['resolver'] === array()) {
				if ($snapshot['detail'] !== array()) {
					throw new UnexpectedValueException('DNS details without resolver aggregate');
				}
				return array(NULL, array());
			}
			if (count($snapshot['resolver']) !== 1) {
				throw new UnexpectedValueException('Duplicate resolver aggregate');
			}
			$row = $snapshot['resolver'][0];
			$total = $counter($row['totalqueries']) + $counter($row['queries']);
			return array($counter($total), $details($snapshot['detail'], array('' => $total), $permission($snapshot, 'resolver')));
		});
		if ($resolver_snapshot !== NULL) {
			[$resolver_queries, $resolver_detail] = $resolver_snapshot;
		}
	} else {
		$up['dnsbl_db'] = $up['resolver_db'] = TRUE;
	}

	// issue #3941: the per-feed last success is Core's (GetSchedule); Core not answering, or an answer without the map, is a source down
	$feed_success = $guard('schedule_state', function () use (&$up, $core_call): ?array {
		$answer = $core_call('GetSchedule', []);
		$success = pfb_update_core_failure($answer) === NULL ? ($answer['body']['lastSuccessfulCheck'] ?? NULL) : NULL;
		$up['schedule_state'] = is_array($success);
		if (!is_array($success)) {
			return NULL;
		}
		return array_filter($success, static fn ($time): bool => is_int($time));
	});

	// One snapshot gives both health and rows. A lock timeout or a damaged file is a failed read, not an empty ledger.
	$sync_rows = $guard('sync_status', function () use (&$up, $pfb): array {
		$unavailable = FALSE;
		$corrupt = FALSE;
		$data = pfb_sync_status_read_all($pfb['outpostdir'], 5.0, $unavailable, $corrupt);
		$up['sync_status'] = !$unavailable && !$corrupt;
		return $up['sync_status'] ? pfb_sync_status_flatten($data) : array();
	});

	// The decider's ledger, from Core (GetDNSStatus, issue #4459): a Core that does not answer is a failed read; pfB-DNS that does
	// not serve the DNSBL has no open entries.
	$py_rows = $guard('py_sync_status', function () use (&$up): array {
		$status = pfb_dns_core_status();
		$up['py_sync_status'] = $status !== NULL;
		return pfb_py_sync_status_list_open($status['dnsbl']['ledger'] ?? array());
	});

	// Keyed by the label set: a repeat across the two ledgers would make the whole file invalid. First wins; the order is kept.
	$feed_failing = array();
	foreach (array_merge($sync_rows ?? array(), $py_rows ?? array()) as $row) {
		$feed_failing["{$row['facility']}\0{$row['item']}\0{$row['stage']}"] ??= array('facility' => $row['facility'], 'feed' => $row['item'], 'stage' => $row['stage']);
	}
	$feed_failing = array_values($feed_failing);

	$pass = $guard('pass_status', function () use (&$up): ?array {
		$pass = pfb_pass_status_read();
		$up['pass_status'] = $pass !== NULL;
		return $pass;
	});

	// The CrowdSec bouncer's status (crowdsec-integration.md D6), from Core: no source while the bouncer should not run; down while none
	// runs, Core does not answer, or its status is garbled or stale
	$crowdsec = NULL;
	if (pfb_crowdsec_should_run()) {
		$crowdsec = $guard('crowdsec', function () use (&$up, $core_call): ?array {
			$status = pfb_crowdsec_status($core_call);
			$up['crowdsec'] = $status !== NULL && pfb_crowdsec_status_fresh($status, time());
			return $up['crowdsec'] ? $status : NULL;
		});
	}

	$spoa = NULL;
	if (PfbConfig::read('ip/spoa_enable') === PfbToggle::On && function_exists('pfb_core_call')) {
		$spoa = $guard('spoa', function () use (&$up): ?array {
			$reply = pfb_core_call('GetSPOAStatus', array());
			$ok = ($reply['status'] ?? 0) === 200 && is_array($reply['body'] ?? NULL) && is_string($reply['body']['listen'] ?? NULL)
			    && $reply['body']['listen'] !== '';
			$up['spoa'] = $ok;
			return $ok ? $reply['body'] : NULL;
		});
	}

	return array(
		'version'          => pfb_pkg_ver(),
		'ip_tables'        => $ip_tables,
		'ip_rule_packets'  => $ip_rule_packets,
		'dnsbl_groups'     => $dnsbl_groups,
		'resolver_queries' => $resolver_queries,
		'dnsbl_detail'     => $dnsbl_detail,
		'dnsbl_totals'     => $dnsbl_totals,
		'resolver_detail'  => $resolver_detail,
		'client_policy_epochs' => $client_policy_epochs,
		'feed_success'     => $feed_success,
		'feed_failing'     => $feed_failing,
		'pass'             => $pass,
		'crowdsec'         => $crowdsec,
		'spoa'             => $spoa,
		'source_up'        => $up,
	);
}

// Exclusive lock that orders a publish against an enable or disable; the handle, or FALSE when it is not free within $wait_s
// or cannot be taken at all. Closing the handle releases it.
function pfb_metrics_lock(float $wait_s) {
	global $pfb;
	$lock = @fopen($pfb['metrics_lock'], 'c');
	if ($lock === FALSE) {
		return FALSE;
	}
	if (!pfb_flock_bounded($lock, LOCK_EX, $wait_s)) {
		fclose($lock);
		return FALSE;
	}
	return $lock;
}

// Core's half of the client-IP setting (MetricsClientReconcile, issue #4449): on, every statistics database grants client
// addresses (one that already grants keeps its epoch); off, each purges them and revokes. Each database commits on its own, so a
// failed call may leave one reconciled. NULL once Core acknowledged it; otherwise why not. $busy_ms caps each database's wait, and
// both waits bound the call: the settings adapter's path fits Core's write deadline (CoreSettingsAdapterDeadlineTest).
function pfb_metrics_client_reconcile(bool $enabled, int $busy_ms = 5000): ?string {
	return pfb_update_core_failure(pfb_core_call('MetricsClientReconcile', ['requestId' => bin2hex(random_bytes(16)), 'on' => $enabled,
	    'waitMs' => $busy_ms], NULL, max(1, (int) ceil(2 * $busy_ms / 1000))));
}

// Apply may initialize optional accounting, but a failure never prevents DNS from starting.
function pfb_metrics_client_apply(): void {
	global $pfb;
	if ($pfb['dnsbl'] !== PfbToggle::On || PfbConfig::read('gen/pfb_metrics_client_ip') !== PfbToggle::On) {
		return;
	}
	$lock = pfb_metrics_lock(10.0);
	if ($lock === FALSE) {
		pfb_logger("\nClient IP metrics permission could not be applied: metrics publication is busy.", 2);
		return;
	}
	try {
		if (config_read_file(FALSE, pfb_config_own_copy()) !== TRUE || PfbConfig::read('gen/pfb_metrics_client_ip') !== PfbToggle::On) {
			return;
		}
		$error = pfb_metrics_client_reconcile(TRUE);
		if ($error !== NULL) {
			pfb_logger("\nClient IP metrics permission could not be applied: {$error}", 2);
		}
	} finally {
		fclose($lock);
	}
}

// Each statistics database's client-IP policy, as Core reports it, read back after a reconcile that stopped part way (each database
// commits on its own). The policy only permits collection (Core's setting and a matching epoch decide the rest); one Core cannot
// report is unknown, so collection is not ruled out there. $busy_ms bounds each read.
function pfb_metrics_client_collecting(int $busy_ms = 5000): string {
	$on = $unknown = array();
	foreach (array('GetDNSBLStats' => 'the DNSBL statistics', 'GetResolverStats' => 'the Resolver statistics') as $method => $name) {
		$answer = pfb_core_call($method, array(), NULL, max(1, (int) ceil($busy_ms / 1000)));
		$epoch = pfb_update_core_failure($answer) === NULL ? ($answer['body']['clientEpoch'] ?? NULL) : NULL;
		if (!is_string($epoch)) {
			$unknown[] = $name;
		} elseif ($epoch !== '') {
			$on[] = $name;
		}
	}
	$unread = implode(', ', $unknown);
	if (!$on) {
		return $unknown ? "client-IP collection could not be ruled out in: {$unread} (policy unreadable)" : 'no metrics database permits client-IP collection';
	}
	$state = 'client-IP collection is permitted in: ' . implode(', ', $on);
	return $unknown ? "{$state}; unknown (policy unreadable) in: {$unread}" : $state;
}

// Save-time privacy is serialized with publication and config persistence, not with DNS service availability. $persist writes
// config.xml and answers TRUE when it was written; a refused write puts the databases back to the stored preference, so they
// never keep a policy that config.xml does not say. $lock_wait_s bounds the wait for the metrics lock, $busy_ms each database's.
function pfb_metrics_client_save(PfbToggle $desired, callable $persist, string $dir = '/var/tmp/node_exporter', float $lock_wait_s = 10.0, int $busy_ms = 5000): ?string {
	$previous = PfbConfig::read('gen/pfb_metrics_client_ip');
	if ($previous === $desired) {
		return $persist() ? NULL : 'pfSense refused the configuration write.';
	}
	$lock = pfb_metrics_lock($lock_wait_s);
	if ($lock === FALSE) {
		return "Client IP metrics could not be changed: metrics publication stayed busy for {$lock_wait_s} s. " . ($previous === PfbToggle::On ? 'Client IP metrics are still enabled.' : 'Client IP metrics remain disabled.');
	}
	try {
		if ($desired === PfbToggle::On) {
			// config.xml says on before any database collects client IPs: a refused write leaves the databases as they were
			if (!$persist()) {
				return 'Client IP metrics could not be changed: pfSense refused the configuration write. Client IP metrics remain disabled; retry Save.';
			}
			$error = pfb_metrics_client_reconcile(TRUE, $busy_ms);
			if ($error !== NULL) {
				pfb_logger("\nClient IP metrics are saved as enabled, but {$error}: " . pfb_metrics_client_collecting($busy_ms) . '; the next Update applies the rest.', 2);
			}
			return NULL;
		}
		// Off purges before config.xml says so: client identities never outlive the request to drop them. A failed purge may have
		// reconciled a database already, or Core may finish it after this stopped waiting (a mutating call runs to its end)
		$error = pfb_metrics_client_reconcile(FALSE, $busy_ms);
		if ($error !== NULL) {
			return 'Client IP metrics could not be changed: ' . $error . '. Client IP metrics are still enabled in the configuration, but pfBlockerNG '
			    . 'may already have dropped client addresses from its statistics; retry Save.';
		}
		if (!is_link($dir)) {
			unlink_if_exists("{$dir}/pfblockerng.prom");
		}
		if (!$persist()) {
			$undo = pfb_metrics_client_reconcile(TRUE, $busy_ms);
			return 'Client IP metrics could not be changed: pfSense refused the configuration write. '
			    . ($undo === NULL ? 'Client IP metrics are still enabled; retry Save.'
			        : "Turning client IP collection back on failed too ({$undo}), so " . pfb_metrics_client_collecting($busy_ms) . ' until the next Update applies the stored setting; retry Save.');
		}
		return NULL;
	} finally {
		fclose($lock);
	}
}

// One log line per outage: $marker stays until a publish succeeds or the export is turned off.
function pfb_metrics_log_once(string $marker, string $message): void {
	if (!file_exists($marker)) {
		pfb_logger($message, 2);
		@touch($marker);
	}
}

// Publishes a rendered body atomically for node_exporter's textfile collector, only while the export is both enabled (the
// sentinel) and still wanted (the settings this process loaded). A disable removes the sentinel under the same lock, so it
// cannot be undone by a run already underway; the settings check covers a disable whose sync returned before it got there.
function pfb_metrics_publish(string $body, string $dir, float $lock_wait_s = 10.0, array $client_policy_epochs = array()): bool {
	global $pfb;
	$lock = pfb_metrics_lock($lock_wait_s);
	if ($lock === FALSE) {
		return FALSE;
	}
	$cwd = getcwd() ?: '/';
	try {
		$policy_refused = FALSE;
		if (preg_match('/[{,]client_ip="/', $body) === 1) {
			// Core validates the epochs the addresses were collected under (ValidateClientEpochs, issue #4449): an owner who turned
			// client-IP reporting off since then, even off and on again, gets nothing published
			$valid = config_read_file(FALSE, pfb_config_own_copy()) === TRUE
			    && PfbConfig::read('gen/pfb_metrics_client_ip') === PfbToggle::On
			    && $client_policy_epochs !== array();
			if ($valid) {
				$answer = pfb_core_call('ValidateClientEpochs', array('epochs' => $client_policy_epochs), NULL, PFB_CORE_PAGE_TIMEOUT);
				$valid = pfb_update_core_failure($answer) === NULL && ($answer['body']['valid'] ?? FALSE) === TRUE;
			}
			$policy_refused = !$valid;
		}
		if (!$policy_refused) {
			$wanted = $pfb['enable'] === PfbToggle::On && PfbConfig::read('gen/pfb_metrics_export') === PfbToggle::On;
			if (!file_exists($pfb['metrics_enabled'])) {
				// Never recreated here: a disable removes it under this lock, and recreating it would undo the disable.
				if ($wanted) {
					pfb_metrics_log_once($pfb['metrics_sentinel_missing'], "Metrics export: {$pfb['metrics_enabled']} is missing, so nothing is published; use 'Run Now' on 'Update' to restore it.\n");
				}
				return FALSE;
			}
			if (!$wanted) {
				// Removed, so this logs once and not on every run until the sync that was cut short comes back to finish the disable.
				unlink_if_exists($pfb['metrics_enabled']);
				pfb_logger("Metrics export: the settings turn it off, so the leftover enabled marker {$pfb['metrics_enabled']} was removed and nothing is published.\n", 2);
				return FALSE;
			}
		}
		// The folder can change between the check and the use: only the file operations below run inside the real directory
		// at that path (the include path starts with the working directory), by relative names.
		$parent = realpath(dirname($dir));
		if ($parent === FALSE || !@chdir($dir) || getcwd() !== rtrim($parent, '/') . '/' . basename($dir)) {
			return FALSE;
		}
		if ($policy_refused) {
			unlink_if_exists('pfblockerng.prom');
			return FALSE;
		}
		// A run killed between create and rename() leaves its temp file behind; the lock is held, so only an old one is stale.
		foreach (glob('.pfbmetrics_*') ?: array() as $stale) {
			if (time() - (int) @filemtime($stale) > 300) {
				@unlink($stale);
			}
		}
		// Exclusive create (never through an existing name or link) with the final mode, written through this one handle.
		$tmp = '.pfbmetrics_' . bin2hex(random_bytes(6));
		$umask = umask(0022);
		$handle = @fopen($tmp, 'x');
		umask($umask);
		if ($handle === FALSE) {
			return FALSE;
		}
		$written = @fwrite($handle, $body);
		if (!@fclose($handle) || $written !== strlen($body) || !@rename($tmp, 'pfblockerng.prom')) {
			@unlink($tmp);
			return FALSE;
		}
		@unlink($pfb['metrics_dir_missing']);
		@unlink($pfb['metrics_sentinel_missing']);
		return TRUE;
	} finally {
		@chdir($cwd);
		fclose($lock);
	}
}

// Collects, renders and publishes pfblockerng.prom; the body of the `pfblockerng.php metrics` verb.
function pfb_metrics_write(string $dir = '/var/tmp/node_exporter'): bool {
	global $pfb;
	// /var/tmp is world-writable: a link planted there would send root's writes and the disable-time unlink elsewhere.
	if (is_link($dir)) {
		pfb_metrics_log_once($pfb['metrics_dir_missing'], "Metrics export: {$dir} is a symbolic link; not publishing through it.\n");
		return FALSE;
	}
	if (!is_dir($dir)) {
		pfb_metrics_log_once($pfb['metrics_dir_missing'], "Metrics export: {$dir} is missing; is the node_exporter service running?\n");
		return FALSE;
	}
	// Collected and rendered before the lock: collection can take seconds and must not hold up an enable or disable.
	$snapshot = pfb_metrics_collect();
	return pfb_metrics_publish(pfb_metrics_render($snapshot), $dir, 10.0, $snapshot['client_policy_epochs']);
}

// The sentinel is what makes Core's every-minute lane (pfb_core_metrics.sh) run the verb: an enable creates it, a disable removes it and the published file.
// The lock covers the sentinel and the published files only, and is released on return: the cron retirement that follows (install_cron_job()
// can start cron, which would inherit the lock fd and block every publish) must run after it.
// $lock_wait_s bounds only an enable: an enable that cannot get the lock goes ahead, as touching the sentinel races with nothing.
// A disable waits past the lane's KILL at 55 s: it must not run past a publisher that already passed its sentinel check, which
// would rename its file in after the removal, and no live metrics run can still hold the lock once that wait has run out.
function pfb_metrics_configure_export(bool $enabled, string $dir = '/var/tmp/node_exporter', float $lock_wait_s = 10.0): void {
	global $pfb;
	$sentinel = $pfb['metrics_enabled'];
	$lock = pfb_metrics_lock($enabled ? $lock_wait_s : 60.0);
	try {
		if ($enabled) {
			@touch($sentinel);
		} else {
			unlink_if_exists($sentinel);
			if (!is_link($dir)) {
				unlink_if_exists("{$dir}/pfblockerng.prom");
			}
			// Re-enabling must log the next outage, not inherit this one's markers.
			unlink_if_exists($pfb['metrics_dir_missing']);
			unlink_if_exists($pfb['metrics_sentinel_missing']);
		}
	} finally {
		if ($lock !== FALSE) {
			fclose($lock);
		}
	}

}


// issue #1084: batch IP dedup/reputation recompute -- caller-side helpers. pfb_recompute()
// (pfblockerng.sh) replaces duplicate()/dmax/pmax's incremental masterfile surgery with one
// deterministic pass per family over pristine per-feed snapshots; these functions decide WHEN
// to invoke it and build its inputs.


// Format a single log line for a failed pfctl table operation.  Pure function:
// no side-effects, fully unit-testable without a live pfctl binary.
// Callers: pfb_pfctl_table_op() (below) and pfb_live_punch_apply()
// (pfblockerng_extra.inc; also reached via pfb_pfctl_checked_op()) — the exec()
// routes for pfctl -T mutation ops.  The message names every field so "Table does not exist"
// floods carry table/op attribution in the log.
function pfb_pfctl_error_message(string $table, string $op, int $rc, string $stderr): string {
	$msg = trim(str_replace(["\r\n", "\r", "\n"], ' ', $stderr));
	if ($msg === '') {
		// No stderr: end at the rc -- never a dangling ": " (#723).
		return "[pfctl] op={$op} table={$table} failed (rc={$rc})";
	}
	return "[pfctl] op={$op} table={$table} failed (rc={$rc}): {$msg}";
}


// Should a completed pfctl mutation op be logged as an attributed failure?  Pure predicate:
// no side-effects, unit-testable without a live pfctl (sibling of pfb_pfctl_error_message()).
// A `kill` that reports "Table does not exist" is the IDEMPOTENT SUCCESS case for kill (goal:
// table gone — it already is): the unguarded kill sites (an enabled alias with no
// URL/customlist; an empty aggregate union) call it every sync/cron tick, so treating an
// absent-table kill as a failure would flood the log with a benign no-op forever.  Any OTHER
// kill error (permissions, syntax), and every non-kill op with a non-zero rc / pfctl error,
// stays a real failure.
function pfb_pfctl_op_failed(string $op, int $rc, string $stderr): bool {
	if ($op === 'kill' && stripos($stderr, 'Table does not exist') !== FALSE) {
		return FALSE;
	}
	return $rc !== 0 || stripos($stderr, 'pfctl:') !== FALSE || stripos($stderr, 'Table does not exist') !== FALSE;
}


// Thin wrapper around `pfctl -t <table> -T <op>` for mutation ops (kill/replace/add/delete).
// Owns the escapeshellarg() for the table; $args must already be fully escaped by
// the caller (e.g. "-f " . escapeshellarg($path)).  $op is a fixed verb literal
// (kill|replace|add|delete), interpolated UNescaped — never pass a caller-supplied value.
// On failure (non-zero rc or pfctl error output) logs one attributed line via pfb_logger().
// $pfctl_bin defaults to $pfb['pfctl']; pass explicitly when the binary is a
// per-call parameter (e.g. pfb_apply_alias_delta, which accepts a mock binary in tests).
// $close_on_success FALSE leaves an open ip/<table>/apply entry open on success: a delta passes it on every batch, since only a
// replace from the mirror leaves the table equal to its mirror (issue #4189).
function pfb_pfctl_table_op(string $table, string $op, string $args = '', string $pfctl_bin = '', bool $close_on_success = TRUE): array {
	global $pfb;
	if ($pfctl_bin === '') {
		$pfctl_bin = $pfb['pfctl'];
	}
	$table_esc = escapeshellarg($table);
	$args_part = $args !== '' ? " {$args}" : '';
	$out       = [];
	$rc        = 0;
	exec("{$pfctl_bin} -t {$table_esc} -T {$op}{$args_part} 2>&1", $out, $rc);
	$stderr    = implode(' ', $out);
	$failed    = pfb_pfctl_op_failed($op, $rc, $stderr);
	if ($failed) {
		pfb_logger(pfb_pfctl_error_message($table, $op, $rc, $stderr) . "\n", 2);
		// ADR-61: sync-status ledger -- every $table here is a pfB_* IP alias table.
		pfb_sync_status_open('ip', $table, 'apply', pfb_pfctl_error_message($table, $op, $rc, $stderr), $pfb['outpostdir']);
	} elseif ($close_on_success) {
		pfb_sync_status_close('ip', $table, 'apply', $pfb['outpostdir']);
	}
	return ['out' => $out, 'rc' => $rc, 'failed' => $failed];
}


/**
 * After a failed update, load a table's last generation back whole, from the mirror the Outpost apply kept as <mirror>.old, which takes
 * its place again (issue #5132). The open ip/<table>/apply entry stays, so the next apply starts with a replace. A first mirror has no
 * older one and stays, with what pf took of it, until that replace.
 */
function pfb_table_last_generation(string $table, string $mirror): void {
	if (!@rename("{$mirror}.old", $mirror)) {
		return;
	}
	pfb_logger(" Updating [ {$table} ]: the update failed, so the table goes back to its last generation\n", 1);
	pfb_pfctl_table_op($table, 'replace', '-f ' . escapeshellarg($mirror), '', FALSE);
}


// Whether pf table $table holds no entry (a table that does not exist holds none), as pfb_pfctl_table_count() reads it but from
// the first line of `pfctl -T show` only: the listing of a large table never reaches PHP.
function pfb_pfctl_table_empty(string $table): bool {
	global $pfb;
	$fh = @popen("{$pfb['pfctl']} -t " . escapeshellarg($table) . " -T show 2>/dev/null", 'r');
	if ($fh === FALSE) {
		return TRUE;
	}
	$line = fgets($fh, 128);
	pclose($fh);
	return $line === FALSE;
}


// Parse `pfctl -t <table> -T test -v -f <file> 2>&1` output. FreeBSD pfctl prints one
// "M  <address>" line per matched address, then the "N/M addresses match." summary;
// an entry matched only by a negated table entry prints nothing. Returns the matched
// addresses as keys.
//
// PURE -- no I/O, no globals, no side effects.
function pfb_pfctl_test_verbose_matches(array $output): array {
	$matched = [];
	foreach ($output as $line) {
		if (preg_match('/^M\s+([0-9A-Fa-f.:]+)$/', trim($line), $match) === 1) {
			$matched[$match[1]] = TRUE;
		}
	}
	return $matched;
}

// Test $addrs against pf table $table with one `pfctl -T test -v -f` per $chunk
// addresses, so the fork count no longer grows with the address count. $tmpfile holds
// each chunk and is removed before returning. 'error' is the first line of pfctl's
// output when a chunk did not report its "addresses match" summary (the test did not
// run); the remaining chunks are then skipped.
function pfb_pfctl_table_test(string $table, array $addrs, string $pfctl_bin, string $tmpfile, int $chunk = 4096): array {
	$matched	= [];
	$error		= '';
	$table_esc	= escapeshellarg($table);
	$file_esc	= escapeshellarg($tmpfile);

	foreach (array_chunk(array_values($addrs), max(1, $chunk)) as $batch) {
		if (@file_put_contents($tmpfile, implode("\n", $batch) . "\n") === FALSE) {
			$error = "could not write {$tmpfile}";
			break;
		}
		$output = [];
		exec("{$pfctl_bin} -t {$table_esc} -T test -v -f {$file_esc} 2>&1", $output);
		$output = array_map('trim', $output);
		if (preg_grep('/^[0-9]+\/[0-9]+ addresses match\.$/', $output) === []) {
			$lines = array_values(array_filter($output, static fn (string $l): bool => $l !== ''));
			$error = $lines[0] ?? 'no output';
			break;
		}
		$matched += pfb_pfctl_test_verbose_matches($output);
	}
	unlink_if_exists($tmpfile);
	return ['matched' => $matched, 'error' => $error];
}

// Addresses the firewall owns through enabled NAT rules without a VIP ("Do not NAT" / "Do not BINAT"
// rules translate nothing; the caller passes outbound rules only in a mode pfSense loads them in): outbound NAT targets
// (a single address, a routed pool of address and subnet bits, an "other subnet" pool, or an
// alias, nested aliases and ranges included) and 1:1 NAT external addresses (a subnet when the
// internal side is one: a network, or an interface net whose prefix length $if_bits gives as
// [interface => [4 => bits, 6 => bits]]). Host addresses come back in canonical form, as pfctl
// prints them. Returns ['hosts' => [address, ...], 'subnets' => [cidr, ...]].
//
// PURE -- no I/O, no globals, no side effects.
function pfb_nat_owned_addresses(array $outbound_rules, array $onetoone, array $aliases, array $if_bits = []): array {
	$alias_addrs = [];
	foreach ($aliases as $alias) {
		if (is_array($alias) && isset($alias['name'])) {
			$alias_addrs[$alias['name']] = (string) ($alias['address'] ?? '');
		}
	}

	$entries = [];
	foreach ($outbound_rules as $rule) {
		if (!is_array($rule) || isset($rule['disabled']) || isset($rule['nonat'])) {
			continue;
		}
		$target = (string) ($rule['target'] ?? '');
		$bits = (string) ($rule['target_subnet'] ?? '');
		if ($target === 'other-subnet') {
			$entries[] = (string) ($rule['targetip'] ?? '') . '/' . (string) ($rule['targetip_subnet'] ?? '');
		} elseif (array_key_exists($target, $alias_addrs)) {
			$entries[] = $target;
		} elseif ($target !== '') {
			$entries[] = ($bits !== '' && is_subnet("{$target}/{$bits}")) ? "{$target}/{$bits}" : $target;
		}
	}

	foreach ($onetoone as $rule) {
		if (!is_array($rule) || isset($rule['disabled']) || isset($rule['nobinat'])) {
			continue;
		}
		$external = (string) ($rule['external'] ?? '');
		$internal = (string) ($rule['source']['address'] ?? '');
		$network = (string) ($rule['source']['network'] ?? '');
		$bits = '';
		if (strpos($internal, '/') !== FALSE) {
			$bits = substr(strstr($internal, '/'), 1);
		} elseif ($network !== '') {
			$bits = (string) ($if_bits[$network][is_ipaddrv6($external) ? 6 : 4] ?? '');
		}
		$entries[] = ($bits !== '' && is_subnet("{$external}/{$bits}")) ? "{$external}/{$bits}" : $external;
	}

	$hosts = $subnets = [];
	foreach ($entries as $entry) {
		$found = array_key_exists($entry, $alias_addrs) ? pfb_alias_members($entry, $alias_addrs)
		    : ['hosts' => [], 'subnets' => [], 'other' => [$entry]];
		foreach ($found['other'] as $member) {
			if (is_ipaddr($member)) {
				$found['hosts'][] = $member;
			} elseif (is_subnet($member)) {
				$found['subnets'][] = $member;
			} elseif (is_iprange($member)) {
				[$first, $last] = explode('-', $member, 2);
				$found['subnets'] = array_merge($found['subnets'], ip_range_to_subnet_array($first, $last));
			}
		}
		foreach ($found['hosts'] as $host) {
			$packed = @inet_pton($host);
			$hosts[] = ($packed === FALSE) ? $host : inet_ntop($packed);
		}
		$subnets = array_merge($subnets, $found['subnets']);
	}
	return ['hosts' => $hosts, 'subnets' => $subnets];
}

/**
 * The states read from $pfctl (`pfctl -vv -s state`), each as [its line, its interface]: the indented lines after a state's line
 * detail it. A floating state prints "all" for its interface, and the one it was made on, when pf knows it, as "origif".
 * @param resource $pfctl
 * @return Generator<int, array{string, string}>
 */
function pfb_read_states($pfctl): Generator {
	$state = $if = '';
	do {
		$line = @fgets($pfctl);
		if ($line !== FALSE && preg_match('/^\s/', $line) === 1) {
			if (preg_match('/^\s+origif: (\S+)/', $line, $m) === 1) {
				$if = $m[1];
			}
			continue;
		}
		if ($state !== '') {
			yield [$state, $if];
		}
		$state = rtrim((string) $line, "\x00..\x1F");
		$if = (string) strtok($state, " \t");
	} while ($line !== FALSE);
}


// Split one `pfctl -s state` line into its interface and every address on it, ports
// removed. pfctl prints 6 fields for an un-translated state (`if proto A -> B state`,
// or `<-`), 7 when one side was translated (`A (A') -> B` or `A <- B (B')`) and 8 when
// both were (`A (A') <- B (B')`). Returns NULL for any other shape.
//
// PURE -- no I/O, no globals, no side effects.
function pfb_state_line_addresses(string $line): ?array {
	$detail	= preg_split('/\s+/', trim($line), -1, PREG_SPLIT_NO_EMPTY);
	$count	= count($detail);
	if ($count < 6 || $count > 8) {
		return NULL;
	}

	$addrs = [];
	$arrows = 0;
	$prev_bare = FALSE;
	foreach (array_slice($detail, 2, $count - 3) as $field) {
		if ($field === '->' || $field === '<-') {
			$arrows++;
			$prev_bare = FALSE;
			continue;
		}
		$translated = (strlen($field) > 2 && $field[0] === '(' && substr($field, -1) === ')');
		if ($translated) {
			if (!$prev_bare) {
				return NULL;
			}
			$field = substr($field, 1, -1);
		}
		$prev_bare = !$translated;

		if (strpos($field, '[') !== FALSE) {
			$field = strstr($field, '[', TRUE);
		} elseif (substr_count($field, ':') == 1) {
			$field = strstr($field, ':', TRUE);
		}
		if (filter_var($field, FILTER_VALIDATE_IP) === FALSE) {
			return NULL;
		}
		$addrs[] = $field;
	}
	// Every field but the arrow is an address, so one arrow fixes the address count.
	if ($arrows != 1) {
		return NULL;
	}
	return ['if' => $detail[0], 'addrs' => $addrs];
}

// Each pfctl kill emits one summary. Return its canonical nonnegative count;
// missing, malformed, or overflowing output means zero (issue #3406).
function pfb_pfctl_killed_count(array $output): int {
	foreach ($output as $line) {
		$line = trim($line);
		if (preg_match('/^killed ([0-9]+) states?\b/', $line, $match) === 1) {
			$count = filter_var($match[1], FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]);
			return $count === FALSE ? 0 : $count;
		}
	}
	return 0;
}

// ONE `pfctl -vvsTables` exec. Full dump — do not pipe through grep -A4 (that
// truncation drops the In/Out packet lines the parser is meant to read).
// Returns the line array exec() collected; never throws. $rc, when given, receives pfctl's exit status.
function pfb_pfctl_tables_raw(string $pfctl_bin = '', ?int &$rc = NULL): array {
	global $pfb;
	if ($pfctl_bin === '') {
		$pfctl_bin = $pfb['pfctl'] ?? '/sbin/pfctl';
	}
	$out = [];
	exec(escapeshellarg($pfctl_bin) . ' -vvsTables 2>/dev/null', $out, $rc);
	return $out;
}


// Parse `pfctl -vvsTables` lines into per-table stats. PURE — no I/O, no
// globals. Missing packet/eval fields default to 0 so callers never isset().
//
// Header is flags, then a tab (pfctl 8), then the table name. Body lines are
// tab-indented `Key: value` / `In/Block: [ Packets: N Bytes: N ]`.
function pfb_pfctl_tables_parse(array $lines): array {
	$tables = [];
	$current = '';

	$empty = static function (string $flags = ''): array {
		return [
			'flags' => $flags,
			'addresses' => 0,
			'cleared' => '',
			'references_anchors' => 0,
			'references_rules' => 0,
			'evaluations_nomatch' => 0,
			'evaluations_match' => 0,
			'in_block_packets' => 0,
			'in_block_bytes' => 0,
			'in_pass_packets' => 0,
			'in_pass_bytes' => 0,
			'in_xpass_packets' => 0,
			'in_xpass_bytes' => 0,
			'out_block_packets' => 0,
			'out_block_bytes' => 0,
			'out_pass_packets' => 0,
			'out_pass_bytes' => 0,
			'out_xpass_packets' => 0,
			'out_xpass_bytes' => 0,
		];
	};

	foreach ($lines as $line) {
		if ($line === '') {
			continue;
		}
		// Flags then name. Leading '-' misses const tables (`c…`) and
		// would apply the next Addresses line to the previous table.
		if (preg_match('/^([c-][p-][ai-][\w-]*)\s+(\S+)\s*$/', $line, $hm)) {
			// Duplicate names last-win; pfctl does not emit them.
			$current = $hm[2];
			$tables[$current] = $empty($hm[1]);
			continue;
		}
		if ($line[0] !== "\t") {
			$current = '';
			continue;
		}
		if ($current === '') {
			continue;
		}

		$stripped = trim(str_replace(['[', ']'], '', $line));
		if (str_starts_with($stripped, 'Addresses:')) {
			$tables[$current]['addresses'] = (int) trim(substr($stripped, strlen('Addresses:')));
			continue;
		}
		if (str_starts_with($stripped, 'Cleared:')) {
			$tables[$current]['cleared'] = trim(substr($stripped, strlen('Cleared:')));
			continue;
		}
		if (str_starts_with($stripped, 'References:')) {
			if (preg_match('/Anchors:\s*(\d+)/', $stripped, $m)) {
				$tables[$current]['references_anchors'] = (int) $m[1];
			}
			if (preg_match('/Rules:\s*(\d+)/', $stripped, $m)) {
				$tables[$current]['references_rules'] = (int) $m[1];
			}
			continue;
		}
		if (str_starts_with($stripped, 'Evaluations:')) {
			// '/Match:/' also matches inside 'NoMatch:' — capture both in order.
			if (preg_match('/NoMatch:\s*(\d+).*Match:\s*(\d+)/', $stripped, $m)) {
				$tables[$current]['evaluations_nomatch'] = (int) $m[1];
				$tables[$current]['evaluations_match'] = (int) $m[2];
			}
			continue;
		}

		$dir_key = '';
		if (str_starts_with($stripped, 'In/Block:')) {
			$dir_key = 'in_block';
		} elseif (str_starts_with($stripped, 'In/Pass:')) {
			$dir_key = 'in_pass';
		} elseif (str_starts_with($stripped, 'In/XPass:')) {
			$dir_key = 'in_xpass';
		} elseif (str_starts_with($stripped, 'Out/Block:')) {
			$dir_key = 'out_block';
		} elseif (str_starts_with($stripped, 'Out/Pass:')) {
			$dir_key = 'out_pass';
		} elseif (str_starts_with($stripped, 'Out/XPass:')) {
			$dir_key = 'out_xpass';
		}
		if ($dir_key === '') {
			continue;
		}
		$packets = 0;
		$bytes = 0;
		if (preg_match('/Packets:\s*(\d+)/', $stripped, $m)) {
			$packets = (int) $m[1];
		}
		if (preg_match('/Bytes:\s*(\d+)/', $stripped, $m)) {
			$bytes = (int) $m[1];
		}
		$tables[$current][$dir_key . '_packets'] = $packets;
		$tables[$current][$dir_key . '_bytes'] = $bytes;
	}

	return $tables;
}


// ADR-11: the disable pass's teardown of the opt-in per-type aggregate ("Uber") aliases. Core's
// Updater builds and publishes them (ip-aggregate/<class>/<family>); this pass only removes what a
// box built before: each aggregate's file, the scratch the retired shell builder left beside it,
// and its pf table. A box that never built an aggregate is left untouched. The alias entries
// themselves go with pfb_apply_objects()'s orphan prune, as the pass registers none.
function pfb_teardown_aggregate_aliases(): void {
	global $pfb;

	foreach (PFB_AGGREGATE_TYPES as $type) {
		foreach (array('v4', 'v6') as $family) {
			$aliasname	= "pfB_{$type}_Aggregated_{$family}";
			$aggout		= "{$pfb['aliasdir']}/{$aliasname}.txt";

			if (file_exists($aggout)) {
				unlink_if_exists($aggout);
				unlink_if_exists("{$aggout}.members");
				unlink_if_exists("{$aggout}.tmp");
				pfb_pfctl_table_op($aliasname, 'kill');
			}
		}
	}
}


// ---------------------------------------------------------------------------
// ADR-40 — alias reload-scope helpers (the Outpost apply's)
// ---------------------------------------------------------------------------

/**
 * Return the currently registered aggregate aliases that rule-change cleanup must keep alive.
 *
 * Aggregate aliases are registered urltables without firewall rules; unrelated orphan tables
 * remain removable and rule-referenced aliases stay in the caller's active set.
 */
function pfb_rule_change_keep_aliases(array $registered_aliases): array {
	$aggregate_aliases = array();
	foreach (PFB_AGGREGATE_TYPES as $type) {
		foreach (array('v4', 'v6') as $family) {
			$aggregate_aliases[] = "pfB_{$type}_Aggregated_{$family}";
		}
	}

	return array_values(array_intersect($registered_aliases, $aggregate_aliases));
}


/**
 * Build the canonical membership set for an alias.
 *
 * Applies LC_ALL=C sort -u (ADR-26) to the concatenated member content, returning
 * an array of unique, C-sorted IP/CIDR strings with blank lines and comments stripped.
 * Used as the content-addressed gate input and the delta last_set source (ADR-40).
 *
 * @param string $member_content Raw concatenated member content.
 * @return string[] Sorted, unique, non-empty lines. Empty array for empty/blank input.
 */
function pfb_canonical_alias_set(string $member_content): array {
	if ($member_content === '') {
		return array();
	}
	// Split on newlines, strip blank lines and comment lines, dedup, then C-locale sort.
	$lines = array_filter(
		explode("\n", $member_content),
		static fn(string $l): bool => $l !== '' && $l[0] !== '#'
	);
	$unique = array_unique(array_values($lines));
	// LC_ALL=C sort: strcmp gives the byte-level C-locale order.
	usort($unique, 'strcmp');
	return $unique;
}

/**
 * Write the canonical alias set to its last-applied mirror file (the aliasdir .txt).
 *
 * The file written here becomes the reference for pfb_alias_set_different() on
 * the next pass. Format: one entry per line, trailing newline, no comments or blanks.
 *
 * @param string   $path          Absolute path to the aliasdir .txt file.
 * @param string[] $canonical_set Sorted, unique entries (output of pfb_canonical_alias_set).
 * @return bool Whether the whole file was written.
 */
function pfb_write_canonical_alias(string $path, array $canonical_set): bool {
	$content = empty($canonical_set) ? '' : implode("\n", $canonical_set) . "\n";
	// issue #4191: replaced whole -- pfctl -T replace -f and the alias URL read the mirror without a lock
	if (!pfb_stage_publish($path, static fn (string $staged): int => @file_put_contents($staged, $content) === strlen($content) ? 0 : 1)) {
		return FALSE;
	}
	return TRUE;
}

// ---------------------------------------------------------------------------
// ADR-40 — forward-delta alias-table apply
// ---------------------------------------------------------------------------

/**
 * Clamp an integer batch-size value to the valid range [64, 4096].
 *
 * @param int|string $raw  Raw value (numeric string or int).
 * @return int             Clamped batch size.
 */
function pfb_alias_delta_batch_clamp(int|string $raw): int {
	$v = (int) $raw;
	if ($v < 64)   { return 64; }
	if ($v > 4096) { return 4096; }
	return $v;
}

/**
 * Resolve a raw POST batch-size field to its clamped stored value.
 *
 * An empty field (user cleared it in the UI) means "use the default 512" —
 * it must NOT cast to (int) '' == 0 and clamp down to the 64 floor.
 *
 * @param string $raw  Trimmed raw POST value (may be '').
 * @return int          Clamped batch size, ready for PfbConfig::write().
 */
function pfb_alias_delta_batch_resolve(string $raw): int {
	return pfb_alias_delta_batch_clamp($raw === '' ? 512 : (int) $raw);
}

/**
 * Apply an alias-table change via forward delta (-T add / -T delete) or full replace.
 *
 * Decision (when $force_replace is FALSE):
 *   - an open ip/<table>/apply ledger entry → -T replace, whatever the mode (issue #4189).
 *   - 'replace' mode → always -T replace.
 *   - 'delta' / 'auto' → compute add/del sets; if churn_ratio < threshold (auto) OR
 *     mode is 'delta', apply delta in batches of $batch_size.  Fall back to -T replace
 *     when churn_ratio >= threshold and mode is 'auto' (large-churn escape hatch).
 *
 * ADR-40 contract items satisfied:
 *   (1) End-state == replace: after delta apply, table membership equals $desired_set.
 *   (5) Empty-table: full replace handles initial population (mirrors the content-addressed gate).
 *   (8) Idempotence: identical $desired_set and $last_set → empty delta → zero pfctl calls, when no ip/<table>/apply
 *       ledger entry is open.
 *
 * Failures: a pfctl error is logged; the caller can still verify the table state.
 *
 * @param string   $pfctl_bin    Absolute path to pfctl (e.g. $pfb['pfctl']).
 * @param string   $table        pf table name (e.g. 'pfB_Deny_v4').
 * @param string   $table_file   Absolute path to the aliasdir .txt file.
 * @param string[] $desired_set  Canonical sorted-unique desired membership (pfb_canonical_alias_set output).
 * @param string[] $last_set     Canonical sorted-unique last-applied set (from pfb_canonical_alias_set on mirror).
 * @param string   $mode         PfbAliasDeltaMode stored value ('auto'|'delta'|'replace').
 * @param int      $batch_size   Max entries per pfctl call (clamped to [64,4096]).
 * @param bool     $force_replace Force -T replace regardless of mode (boot/enable-disable path).
 * @return bool TRUE = delta path taken; FALSE = replace path taken.
 */
function pfb_apply_alias_delta(
	string $pfctl_bin,
	string $table,
	string $table_file,
	array  $desired_set,
	array  $last_set,
	string $mode,
	int    $batch_size,
	bool   $force_replace = FALSE
): bool {
	// the replace path needs no diff: the arrays are compared only when a delta is possible
	$add_set = $del_set = [];
	if (!$force_replace && $mode !== 'replace') {
		// LC_ALL=C byte-order; arrays are already canonical
		$add_set = array_diff($desired_set, $last_set);
		$del_set = array_diff($last_set, $desired_set);
	}
	return pfb_apply_alias_delta_members($pfctl_bin, $table, $table_file, static fn (): array => [$add_set, $del_set],
	    count($add_set), count($del_set), count($desired_set), count($last_set), $mode, $batch_size, $force_replace, '')['delta'];
}

/**
 * pfb_apply_alias_delta() for members held in files (the Outpost apply, issue #4037): the members to add and to remove are
 * files of one member per line, each line ending in a newline, as pfb_outpost_fetch() leaves a delta's parts once
 * pfb_outpost_part_check() passed them. A line is sent as it is, its newline dropped; the files are read a line at a time,
 * never whole.
 *
 * Each line must be a member of the table's family (pfb_outpost_ip_member_valid()): one address or one prefix of it, so pf never
 * reads a line as an interface or a host name. It is checked on both passes. A $family other than 'ipv4' or 'ipv6' refuses the call.
 *
 * A run that finds the ip/<table>/apply ledger entry open replaces the table from its mirror, whatever the mode and the counts
 * say, and logs why: a delta is computed against a mirror the table did not reach. A ledger that
 * cannot be read or is corrupt reads as no open entry, as everywhere the ledger is read. On the delta and auto paths a
 * negative count (any of the four) is refused: nothing is sent; a replace uses no count and goes ahead, logging the four
 * counts. Then the decision is pfb_apply_alias_delta()'s, from counts: replace when
 * $force_replace, in mode 'replace', or in mode 'auto' when ($add_entries + $remove_entries) / max($entries, $previous_entries)
 * reaches PFB_DELTA_CHURN_THRESHOLD; otherwise a delta. Counts of zero and zero are nothing to do: no call, and no file is
 * read, so a file is not checked against a count of zero then. Any other delta first reads both files through: a file that
 * cannot be opened, holds a line that is not a member of the family (an empty line and a CRLF line included), holds a
 * line longer than an IP set member, or holds another number of lines than its count sends nothing. Then the adds and the
 * deletes go to pfctl in batches of $batch_size (clamped to [64, 4096]), each in a batch file of mode 0600 that pfctl reads
 * with -f, so a member is never an argument. The first failed or skipped batch is the last one sent. The second pass, which feeds
 * pfctl, checks each line again and the count at the end, against a file that changes between the two passes: on a bad line the
 * sending stops, on a wrong count it ends, and ok is FALSE. After a result
 * that is not ok the caller puts the table's last generation back (pfb_table_last_generation()). A delta never closes the
 * ip/<table>/apply ledger entry, only a replace does. A failed or skipped batch opens it, naming that failure. A run that
 * sent a batch and then stopped on a bad line or ended on a wrong count opens it naming the reason, unless a pfctl call or a
 * batch of the run failed: then the entry keeps naming that failure, and the reason is only logged. An exception after a
 * batch went out (from the member source, the batch file's name or the ledger) escapes with its own type, after opening the
 * entry when no failure of the run had. A run refused before anything was sent leaves the ledger alone: no entry is written, so
 * its caller must not treat the run as applied. A final
 * line without a newline is accepted; that a file is complete is pfb_outpost_part_check()'s and the digest's job, not this
 * function's.
 *
 * @param string $family 'ipv4' or 'ipv6': the family of the table's members
 * @param string $table_file the table's mirror, what a replace loads
 * @param int    $entries          the members of the table after the change
 * @param int    $previous_entries the members of the table before it
 * @param string $tmpdir where each batch file is written; '' for the system's temporary directory
 * @return array{delta: bool, ok: bool} delta TRUE on the delta path (refused files included), FALSE on a replace, for a refused negative count and for a refused family (which also
 *   makes no call, on a replace too); ok FALSE when anything was refused, a batch file could not be written or any pfctl
 *   call failed
 */
function pfb_apply_alias_delta_files(string $pfctl_bin, string $table, string $family, string $table_file, string $add_file,
    int $add_entries, string $remove_file, int $remove_entries, int $entries, int $previous_entries, string $mode, int $batch_size,
    bool $force_replace = FALSE, string $tmpdir = ''): array {
	if ($family !== 'ipv4' && $family !== 'ipv6') {
		pfb_logger(" Updating [ {$table} ]: refused, the family is neither ipv4 nor ipv6\n", 1);
		return ['delta' => FALSE, 'ok' => FALSE];
	}
	$max = pfb_outpost_member_max($family);
	$members = static function () use ($add_file, $remove_file, $add_entries, $remove_entries, $table, $family, $max): ?array {
		// the second pass: a file rewritten since the first is checked again as it is sent
		$lines = static function ($fh, string $side) use ($table, $family, $max): Generator {
			$n = 0;
			while (($line = fgets($fh, $max + 2)) !== FALSE) {
				$member = rtrim($line, "\n");
				if (!pfb_outpost_ip_member_valid($member, $family)) {
					fclose($fh);
					pfb_logger(" Updating [ {$table} ]: the {$side} file line " . ($n + 1) . " is not a member\n", 1);
					yield NULL;
					return;
				}
				$n++;
				yield $member;
			}
			fclose($fh);
		};
		$sides = [];
		foreach (['add' => [$add_file, $add_entries], 'remove' => [$remove_file, $remove_entries]] as $side => [$path, $count]) {
			// is_file: a directory opens for reading but yields no line
			$fh = is_file($path) ? @fopen($path, 'rb') : FALSE;
			if ($fh === FALSE) {
				pfb_logger(" Updating [ {$table} ]: cannot read {$path}\n", 1);
				return NULL;
			}
			$sides[] = [$fh, $side];
			$read = 0;
			while (($line = fgets($fh, $max + 2)) !== FALSE && strlen($member = rtrim($line, "\n")) <= $max) {
				$read++;
				// a line pf would read as anything but an address or a prefix of the family (an interface or a host name, a CRLF line) is refused
				if (!pfb_outpost_ip_member_valid($member, $family)) {
					pfb_logger(" Updating [ {$table} ]: the {$side} file line {$read} is not a member\n", 1);
					return NULL;
				}
			}
			if ($line !== FALSE) {
				pfb_logger(" Updating [ {$table} ]: the {$side} file holds a line over {$max} bytes\n", 1);
			} elseif ($read !== $count) {
				pfb_logger(" Updating [ {$table} ]: the {$side} file holds {$read} members, not {$count}\n", 1);
			}
			if ($line !== FALSE || $read !== $count) {
				return NULL;
			}
			if (!rewind($fh)) {
				pfb_logger(" Updating [ {$table} ]: cannot rewind the {$side} file {$path}\n", 1);
				return NULL;
			}
		}
		return [$lines(...$sides[0]), $lines(...$sides[1])];
	};
	return pfb_apply_alias_delta_members($pfctl_bin, $table, $table_file, $members, $add_entries, $remove_entries, $entries,
	    $previous_entries, $mode, $batch_size, $force_replace, $tmpdir);
}

/**
 * The apply pfb_apply_alias_delta() and pfb_apply_alias_delta_files() share. $members is called only on a delta path with
 * something to apply, and returns the members to add and to remove as two iterables of lines, or NULL when they cannot be
 * read. Contract: pfb_apply_alias_delta_files().
 *
 * @param callable(): ?array{0: iterable<?string>, 1: iterable<?string>} $members the member source; it reports a line it
 *   refuses as it is read by logging it and yielding NULL, on which the sending stops and ok is FALSE
 * @return array{delta: bool, ok: bool}
 */
function pfb_apply_alias_delta_members(string $pfctl_bin, string $table, string $table_file, callable $members, int $add_entries,
    int $remove_entries, int $entries, int $previous_entries, string $mode, int $batch_size, bool $force_replace,
    string $tmpdir): array {
	global $pfb;
	$batch_size = pfb_alias_delta_batch_clamp($batch_size);
	$churn      = $add_entries + $remove_entries;
	$table_size = max($entries, $previous_entries);
	$replace    = $force_replace || $mode === 'replace';
	$auto       = $mode === 'auto' && $table_size > 0 && ($churn / $table_size) >= PFB_DELTA_CHURN_THRESHOLD;

	// a delta is computed against the mirror: once an earlier run left the table behind it, only a replace brings the table to it
	if (!$replace && isset(pfb_sync_status_read_all($pfb['outpostdir'])['ip'][$table]['apply'])) {
		pfb_logger(" Updating [ {$table} ]: the ip/{$table}/apply ledger entry is open, so the table is replaced from its mirror\n", 1);
		$replace = TRUE;
	}

	// a replace reloads the table from its file and uses no count; a delta trusts all four
	if (min($add_entries, $remove_entries, $entries, $previous_entries) < 0) {
		$counts = "add {$add_entries}, remove {$remove_entries}, entries {$entries}, previous {$previous_entries}";
		if (!$replace) {
			pfb_logger(" Updating [ {$table} ]: refused, a negative count ({$counts})\n", 1);
			return ['delta' => FALSE, 'ok' => FALSE];
		}
		pfb_logger(" Updating [ {$table} ]: a negative count ({$counts}) does not stop the replace\n", 1);
	}

	if ($replace || $auto) {
		// issue #722: nothing else on a live box distinguishes the delta path from a
		// replace (pfb_pfctl_table_op logs only on error) — this line is the sole apply-path
		// oracle the smoke suite (and a human reading the log) can grep for.
		pfb_logger(" Updating [ {$table} ]: replace\n", 1);
		$op = pfb_pfctl_table_op($table, 'replace', '-f ' . escapeshellarg($table_file), $pfctl_bin);
		return ['delta' => FALSE, 'ok' => !$op['failed']];
	}

	// issue #722: log the delta decision (incl. the zero-churn idempotent no-op below) so the
	// delta path is just as observable on a live box as the replace path logged above.
	pfb_logger(" Updating [ {$table} ]: delta +{$add_entries}/-{$remove_entries}\n", 1);

	// Idempotence: empty delta → zero pfctl calls.
	if ($churn === 0) {
		return ['delta' => TRUE, 'ok' => TRUE];
	}
	$sides = $members();
	if ($sides === NULL) {
		return ['delta' => TRUE, 'ok' => FALSE];
	}

	$tmpdir = $tmpdir === '' ? sys_get_temp_dir() : $tmpdir;
	// a batch never closes the entry, only a replace does: the table may be behind its mirror from an earlier run
	// set before pfb_pfctl_table_op() is entered, so a throw before pfctl runs counts too: this errs towards opening the entry
	$pushed = FALSE;
	$failed = FALSE;	// a batch failed or was skipped: the entry is open and names it, and no other batch is sent
	$push   = static function (string $op, array $chunk) use ($table, $pfctl_bin, $tmpdir, &$pushed, &$failed): bool {
		global $pfb;
		$data = implode("\n", $chunk) . "\n";
		// 'x': a fresh file of this run's own, never one that is already there
		// the names tempnam() gave these files before: pfb_add_* and pfb_del_*
		$path = "{$tmpdir}/pfb_" . ($op === 'delete' ? 'del' : $op) . '_' . bin2hex(random_bytes(8));
		$umask = umask(0077);
		try {
			$fh = @fopen($path, 'xb');
		} finally {
			umask($umask);
		}
		$written = FALSE;
		if ($fh !== FALSE) {
			try {
				$written = fwrite($fh, $data) === strlen($data);
				$written = fclose($fh) && $written;
				if ($written) {
					// a batch went out once pfctl is called, whatever the call then does
					$pushed = TRUE;
					$failed = pfb_pfctl_table_op($table, $op, '-f ' . escapeshellarg($path), $pfctl_bin, FALSE)['failed'];
					return !$failed;
				}
			} finally {
				@unlink($path);
			}
		}
		$message = " pfb_apply_alias_delta: temporary file failed — dropped {$op} chunk ({$table})";
		pfb_logger("{$message}\n", 1);
		// open the entry pfb_pfctl_table_op() opens, so the next run replaces the table
		pfb_sync_status_open('ip', $table, 'apply', trim($message) . ': the batch file failed', $pfb['outpostdir']);
		$failed = TRUE;
		return FALSE;
	};

	$reason = '';
	try {
		foreach (['add' => [$sides[0], $add_entries], 'delete' => [$sides[1], $remove_entries]] as $op => [$lines, $count]) {
			$chunk = [];
			$read  = 0;
			foreach ($lines as $line) {
				if ($line === NULL) {
					// the source refused a line and logged it: the sending stops
					$reason = "Updating [ {$table} ]: the " . ($op === 'delete' ? 'remove' : 'add') . ' file line ' . ($read + 1)
					    . ' is not a member';
					break 2;
				}
				if ($read === $count) {
					// a file that grew since the count was taken: the line beyond it is not sent, nor any after it
					$reason = "Updating [ {$table} ]: the {$op} file holds more than {$count} members";
					pfb_logger(" {$reason}\n", 1);
					break;
				}
				$chunk[] = $line;
				$read++;
				if (count($chunk) === $batch_size) {
					if (!$push($op, $chunk)) {
						break 2;
					}
					$chunk = [];
				}
			}
			if ($chunk !== [] && !$push($op, $chunk)) {
				break;
			}
			if ($read !== $count) {
				$reason = "Updating [ {$table} ]: {$op} read {$read} members, not {$count}";
				pfb_logger(" {$reason}\n", 1);
			}
		}
	} catch (Throwable $e) {
		if ($pushed) {
			try {
				pfb_sync_status_open('ip', $table, 'apply', "Updating [ {$table} ]: stopped by " . $e::class . ' after a batch went out',
				    $pfb['outpostdir']);
			} catch (Throwable) {
				// the ledger write failing too must not hide the exception that stopped the run
			}
		}
		throw $e;
	}
	// a pfctl failure the entry already names is what the next run and the Sync Status page need, not the later reason
	if ($pushed && !$failed && $reason !== '') {
		// batches went out against a source that turned out wrong: the table is not the wanted set
		pfb_sync_status_open('ip', $table, 'apply', $reason, $pfb['outpostdir']);
	}
	return ['delta' => TRUE, 'ok' => !$failed && $reason === ''];
}

// ---------------------------------------------------------------------------

// Core runs every pfBlockerNG schedule (issue #3996): install, upgrade, every sync and the removal retire what earlier versions put in the crontab, and install nothing.
function pfblockerng_retire_cron_jobs(): void {
	foreach (PFB_LEGACY_CRON_NEEDLES as $needle) {
		// install_cron_job() removes only the first entry holding the needle; a daily and a weekly clear entry may both exist
		for ($entries = count(config_get_path('cron/item', [])); $entries > 0; $entries--) { // foreign key — out of ADR-29 gateway scope
			$found = FALSE;
			foreach (config_get_path('cron/item', []) as $item) { // foreign key — out of ADR-29 gateway scope
				if (strpos((string) ($item['command'] ?? ''), $needle) !== FALSE) {
					$found = TRUE;
					break;
				}
			}
			if (!$found) {
				break;
			}
			install_cron_job($needle, FALSE);
		}
	}
}


// Collect 'gateway(s)' and 'gateway group(s)' for Adv. In/Outbound customizations
function pfb_get_gateways() {
	$gateway = array();
	$gateway['default'] = 'default';

	foreach (config_get_path('gateways/gateway_item', []) as $item) {
		$gateway[$item['name']] = $item['name'];
	}
	foreach (config_get_path('gateways/gateway_group', []) as $item) {
		$gateway[$item['name']] = $item['name'];
	}

	return $gateway;
}


// Collect all Interfaces for General Tab and DNSBL Firewall Permit Rule
function pfb_build_if_list($show_wan=FALSE, $show_groups=FALSE) {
	$pfb_interfaces = array();

	foreach (get_configured_interface_with_descr() as $ifent => $ifdesc) {
		if ($show_wan || $ifent != 'wan') {
			$pfb_interfaces[$ifent] = $ifdesc;
		}
	}

	if ($show_groups) {
		foreach (config_get_path('ifgroups/ifgroupentry', []) as $ifgen) {
			$pfb_interfaces[$ifgen['ifname']] = $ifgen['ifname'];
		}
	}

	if (ipsec_enabled()) {
		$pfb_interfaces['enc0'] = 'IPsec';
	}

	if (config_get_path('openvpn/openvpn-server') || config_get_path('openvpn/openvpn-client')) {
		$pfb_interfaces['openvpn'] = 'OpenVPN';
	}

	if (config_get_path('l2tp/mode') == 'server') {
		$pfb_interfaces['l2tp'] = 'L2TP VPN';
	}

	if (function_exists('is_wg_enabled') && is_wg_enabled()) {
		$pfb_interfaces['wireguard'] = 'WireGuard';
	}

	return $pfb_interfaces;
}


// Save the DNSBL group statistics through Core (SaveDNSBLStats, issue #4449): the groups counted, the active ones, and the
// configured ones (NULL when the configuration could not be read, which proves no deletion). TRUE once Core acknowledged them.
function dnsbl_save_stats(): bool {
	global $pfb;

	pfb_logger("\nSaving DNSBL statistics...", 1);
	$configured = $pfb['alias_dnsbl_configured'] ?? NULL;
	$failure = pfb_update_core_failure(pfb_core_call('SaveDNSBLStats', [
		'requestId' => bin2hex(random_bytes(16)),
		'groups' => array_map(static fn (array $group): array => ['name' => (string) $group['groupname'],
			'timestamp' => (string) $group['timestamp'], 'entries' => (string) $group['entries']], array_values($pfb['dnsbl_info_stats'] ?? [])),
		'active' => array_values($pfb['alias_dnsbl_all'] ?? []),
		'configured' => is_array($configured) ? array_values($configured) : NULL,
	], NULL, 3 * PFB_CORE_PAGE_TIMEOUT));
	if ($failure !== NULL) {
		pfb_logger("\nSaving DNSBL statistics failed: {$failure}", 2);
		return FALSE;
	}
	pfb_logger(" completed", 1);
	return TRUE;
}


/**
 * Issue #4454: the list scripts Core keeps, name => built-in, or NULL when Core did not answer. With $sleep, a Core that is not
 * answering yet (still starting) is asked again, PFB_RESYNC_START_TRIES times in all, as an install's package resync asks for its Update.
 */
function pfb_list_scripts_core(?callable $call = NULL, ?callable $sleep = NULL): ?array {
	$call ??= 'pfb_core_call';
	for ($try = 1; ; $try++) {
		$answer = $call('ListListScripts', [], NULL, PFB_CORE_PAGE_TIMEOUT);
		$failure = pfb_update_core_failure($answer);
		if ($failure === NULL) {
			$scripts = [];
			foreach ((array) ($answer['body']['scripts'] ?? []) as $script) {
				$scripts[(string) ($script['name'] ?? '')] = (bool) ($script['builtin'] ?? FALSE);
			}
			return $scripts;
		}
		if ($sleep === NULL || $answer['status'] !== 0 || $try >= PFB_RESYNC_START_TRIES) {
			pfb_logger("\n[ pfB List Script ] pfBlockerNG Core could not list the list scripts: {$failure}\n", 1);
			return NULL;
		}
		$sleep();
	}
}

/** Issue #4454: Core's answer to saving list script $name; with $create, a conflict when the admin already has that name. */
function pfb_list_script_save(callable $call, string $name, string $content, bool $create): array
{
	return $call('SaveListScript', ['requestId' => bin2hex(random_bytes(16)), 'name' => $name, 'content' => $content,
		'create' => $create], NULL, PFB_CORE_PAGE_TIMEOUT);
}

/**
 * Issue #4454: the pre- and post-scripts a list of kind $prefix (ip, dnsbl) may name, as select options: the ones Core lists
 * ($scripts; NULL: it did not answer) and the ones the list $row already names, so saving it keeps them. Issue #5136: when Core did
 * not answer, also the pre-script $selected in the form, if its name is a built-in's: a feed added from the Feeds page needs it.
 */
function pfb_list_script_options(string $prefix, ?array $scripts, array $row, mixed $selected = ''): array
{
	$names = [...array_keys($scripts ?? []), (string) ($row['script_pre'] ?? ''), (string) ($row['script_post'] ?? '')];
	if ($scripts === NULL && is_string($selected) && preg_match("/^{$prefix}_pre_pfB_\w+\.star\$/D", $selected) === 1) {
		$names[] = $selected;
	}
	$options = ['pre' => [], 'post' => []];
	foreach ($names as $name) {
		foreach (['pre', 'post'] as $when) {
			if (str_starts_with($name, "{$prefix}_{$when}_")) {
				$options[$when][$name] = $name;
			}
		}
	}
	return $options;
}

/**
 * Issue #4454: 4.0 kept the admin's list scripts in $dirs; the package resync (and the quarter-hour maintenance, for a Core that
 * answered late) sends each to Core (SaveListScript) and removes it, with every copy 4.0 shadowed, so it moves once. A name Core
 * already keeps is never sent again: the files go only when Core's copy has the content of the one 4.0 ran; one saved meanwhile is
 * a conflict, left to the next run. A file with other content, or one Core does not take (no UTF-8, a reserved name), stays,
 * logged by an install's resync (a $sleep given) and retried quietly by the maintenance.
 */
function pfb_list_scripts_import(?callable $call = NULL, ?callable $sleep = NULL, array $dirs = PFB_LIST_SCRIPT_IMPORT_DIRS): void {
	$call ??= 'pfb_core_call';
	$files = [];
	foreach ($dirs as $dir) {
		foreach (glob("{$dir}/{ip,dnsbl}_{pre,post}_*.{sh,py,star}", GLOB_BRACE) ?: [] as $path) {
			if (is_file($path)) {
				$files[basename($path)][] = $path;	// the first is the one 4.0 ran
			}
		}
	}
	// nothing to send: Core is not even asked, so a boot never waits for it
	$kept = $files === [] ? NULL : pfb_list_scripts_core($call, $sleep);
	if ($kept === NULL) {
		return;
	}
	foreach ($files as $name => $paths) {
		$content = @file_get_contents($paths[0]);
		if (($kept[$name] ?? TRUE) === FALSE) {	// Core already keeps an admin script of that name; a failed read is no match
			$answer = $call('ReadListScript', ['name' => $name], NULL, PFB_CORE_PAGE_TIMEOUT);
			$failure = is_string($content) && ($answer['body']['content'] ?? NULL) === $content ? NULL
			    : 'the name is taken there with different content';
			$done = 'is already in pfBlockerNG Core: removed the 4.0 copy';
		} else {
			$failure = is_string($content) && mb_check_encoding($content, 'UTF-8') ? pfb_update_core_failure(pfb_list_script_save($call, $name, $content, TRUE))
			    : 'it cannot be read, or is not UTF-8';
			$done = 'moved into pfBlockerNG Core';
		}
		$logged = str_replace(["\r", "\n"], ' ', $name);
		if ($failure === NULL) {
			array_map(static fn (string $path): bool => @unlink($path), $paths);
			pfb_logger("\n[ pfB List Script ] '{$logged}' {$done}\n", 1);
		} elseif ($sleep !== NULL) {	// an install's resync says so; the quarter-hour retry stays quiet
			$path = str_replace(["\r", "\n"], ' ', $paths[0]);
			pfb_logger("\n[ pfB List Script ] '{$logged}' stays at {$path}: pfBlockerNG Core did not take it ({$failure})\n", 2);
		}
	}
}

// Issue #4365: a list whose pre-script is one of the retired shipped names (ip_pre_AWS_EU.sh) is pointed at the .star script that
// replaced it (ip_pre_pfB_AWS_EU.star). NULL: no change.
function pfb_list_scripts_star_migrate(array $sections): ?array {
	$changed = FALSE;
	foreach ($sections as $section => $rows) {
		foreach (is_array($rows) ? $rows : [] as $id => $row) {
			$script = is_array($row) && is_string($row['script_pre'] ?? NULL) ? $row['script_pre'] : '';
			if (preg_match('/^ip_pre_AWS_(.+)\.sh$/D', $script, $m) === 1 && in_array($m[1], PFB_LIST_SCRIPTS_RETIRED_AWS, TRUE)) {
				$sections[$section][$id]['script_pre'] = "ip_pre_pfB_AWS_{$m[1]}.star";
				$changed = TRUE;
			}
		}
	}
	return $changed ? $sections : NULL;
}

// Issue #5173: at an install or upgrade, the retired shipped scripts are package files like any other, edited or not: this removes
// the copies 4.0 left in $dirs, before the import would send them to Core, and sets the stored lists that name one to the .star
// script the package installs (pfb_list_scripts_star_migrate()). It asks Core nothing, and writes config.xml only for a change.
function pfb_list_scripts_star_retire(array $dirs = PFB_LIST_SCRIPT_IMPORT_DIRS): void {
	foreach ($dirs as $dir) {
		foreach (PFB_LIST_SCRIPTS_RETIRED_AWS as $region) {
			@unlink("{$dir}/ip_pre_AWS_{$region}.sh");
		}
	}
	$sections = [];
	foreach (['installedpackages/pfblockernglistsv4/config', 'installedpackages/pfblockernglistsv6/config'] as $path) {
		$sections[$path] = config_get_path($path, []);
	}
	$migrated = pfb_list_scripts_star_migrate($sections);
	if ($migrated === NULL) {
		return;
	}
	foreach ($migrated as $path => $rows) {
		if ($rows !== $sections[$path]) {
			config_set_path($path, $rows);
		}
	}
	write_config('pfBlockerNG: pointed lists at the Starlark pre-scripts that replaced their shell scripts (issue #4365)');
}

/**
 * Issue #4725: Core logs the firewall events. Stops the filterlog daemon of an earlier install by its own rc script, then removes the
 * script, the daemon's program links and caches, and its service entry. $root is a test's.
 */
function pfb_filter_service_retire(string $root = ''): void {
	global $pfb;

	$rcfile = "{$root}/usr/local/etc/rc.d/pfb_filter.sh";
	if (is_file($rcfile)) {
		pfb_logger("Stop Service firewall filter\n", 1);
		mwexec(escapeshellarg($rcfile) . ' stop');
	}
	$files = [$rcfile, "{$root}/usr/local/bin/php_pfb", "{$root}/usr/local/sbin/clog_pfb", "{$root}/usr/bin/tail_pfb"];
	foreach (['ip_cache.sqlite', 'asn_cache.sqlite'] as $cache) {
		foreach (['', '-wal', '-shm', '.invalid'] as $suffix) {
			$files[] = "{$pfb['outpostdir']}/{$cache}{$suffix}";
		}
	}
	foreach ($files as $file) {
		unlink_if_exists($file);
	}
	$services = config_get_path('installedpackages/service', []);
	$kept = array_values(array_filter(is_array($services) ? $services : [], static fn ($row): bool => ($row['name'] ?? '') !== 'pfb_filter'));
	if (is_array($services) && count($kept) !== count($services)) {
		config_set_path('installedpackages/service', $kept);
		write_config('pfBlockerNG: removed the firewall filter service (issue #4725)');
	}
}

// Issue #4053: the DNSBL web server (lighttpd), its NAT redirect, certificate and auto-created VIP are removed. This strips
// whatever an earlier version left: the exact pfB DNSBL NAT rows, the lighttpd conf and certificate, the running service and
// the marked auto-VIP (pfb_dnsbl_vip_retire()). Idempotent, so a restored old backup is cleaned by the next apply.
function pfb_dnsbl_webserver_retire(): void {
	global $pfb;

	// Stop the server while its rc script still exists.
	if (is_service_running('pfb_dnsbl')) {
		pfb_logger("Stop Service DNSBL\n", 1);
		stop_service('pfb_dnsbl');
	}
	$changed = pfb_dnsbl_vip_retire();
	$dnsbl_ex_nat = pfb_managed_obj_rows('nat/rule', PFB_MANAGED_NAT_DESCR);
	pfb_sync_copied_check('dnsbl_nat', $dnsbl_ex_nat, [], $pfb['outpostdir']);
	$firewall = pfb_remove_managed_obj('nat/rule', PFB_MANAGED_NAT_DESCR);
	foreach (['pfB_DNSBL_Ping', 'pfB_DNSBL_Permit'] as $marker) {
		$firewall = pfb_remove_managed_obj('filter/rule', $marker) || $firewall;
	}
	// The block-page aliases go unless an operator's rule still names them (a missing alias fails the whole ruleset).
	$rules = json_encode([config_get_path('filter/rule', []), config_get_path('nat/rule', [])]);
	$aliases = config_get_path('aliases/alias', []);
	$kept_aliases = array_values(array_filter(is_array($aliases) ? $aliases : [], static fn ($alias): bool =>
		!in_array($alias['name'] ?? '', ['pfB_DNSBL_Ports', 'pfB_DNSBL_VIPs'], TRUE) || str_contains($rules, '"' . $alias['name'] . '"')));
	if (is_array($aliases) && count($kept_aliases) !== count($aliases)) {
		config_set_path('aliases/alias', $kept_aliases);
		$firewall = TRUE;
	}
	$services = config_get_path('installedpackages/service', []);
	$kept_services = array_values(array_filter(is_array($services) ? $services : [], static fn ($row): bool => ($row['name'] ?? '') !== 'pfb_dnsbl'));
	if (is_array($services) && count($kept_services) !== count($services)) {
		config_set_path('installedpackages/service', $kept_services);
		$changed = TRUE;
	}
	if ($changed || $firewall) {
		write_config('pfBlockerNG: removed the DNSBL web server, its firewall objects and VIP (issue #4053)');
	}
	if ($firewall) {
		$pfb['filter_configure'] = TRUE;
	}
	unlink_if_exists($pfb['dnsbl_conf']);
	unlink_if_exists($pfb['dnsbl_cert']);
	unlink_if_exists($pfb['unbound_py_vip']);
	unlink_if_exists($pfb['unbound_py_hsts']);
	unlink_if_exists('/usr/local/sbin/lighttpd_pfb');
	unlink_if_exists('/usr/local/etc/rc.d/pfb_dnsbl.sh');
}


// #740 install/upgrade migration: the shipped DoH-block conf's dead 'yandex.dns' local-zone
// token (never a real hostname) is now 'dns.yandex'; an install with 'yandex.dns' still
// selected in its 'safesearch_doh_list' CSV would silently lose that selection. Migrates the
// CSV in place: replaces 'yandex.dns' with 'dns.yandex' (preserving order, de-duplicating
// against an existing 'dns.yandex'). $stored is the raw CSV string; returns the rewritten CSV,
// or NULL when nothing to migrate (absent/empty/non-string input, or token not present).
function pfb_ss_doh_list_yandex_migrate($stored) {

	if (!is_string($stored) || $stored === '') {
		return NULL;
	}

	$tokens = explode(',', $stored);
	if (!in_array('yandex.dns', $tokens, TRUE)) {
		return NULL;
	}

	$migrated = array();
	foreach ($tokens as $token) {
		if ($token === 'yandex.dns') {
			$token = 'dns.yandex';
		}
		if (!in_array($token, $migrated, TRUE)) {
			$migrated[] = $token;
		}
	}

	return implode(',', $migrated);
}

/**
 * Make the staged unbound.tmp the live unbound.conf, keeping the conf it replaces as unbound.bk for the failed-start rollback
 * (issue #4201). The backup is a whole copy of its own (pfSense rewrites unbound.conf in place, so never a hard link), and the
 * patch goes live only once that backup is in place. TRUE when there is no patch; FALSE when the patch could not go live: it
 * is then dropped, so it does not hold the pass on the restart path, with any backup (a failed start must not roll one over
 * the conf it left alone), and the next pass builds it again from the unchanged conf.
 */
function pfb_unbound_conf_publish(string $dir): bool {
	if (!file_exists("{$dir}/unbound.tmp")) {
		return TRUE;
	}
	if (!pfb_stage_publish("{$dir}/unbound.bk", static fn (string $staged): int => @copy("{$dir}/unbound.conf", $staged) ? 0 : 1)
	    || !@rename("{$dir}/unbound.tmp", "{$dir}/unbound.conf")) {
		unlink_if_exists("{$dir}/unbound.tmp");
		unlink_if_exists("{$dir}/unbound.bk");
		return FALSE;
	}
	return TRUE;
}

// Define DNSBL Unbound include settings (config.xml)
function pfb_unbound_dnsbl($mode) {
	global $g, $pfb;
	pfb_global();
	// issue #4201: this pass decides the patch afresh; one an earlier pass left before its rename is not published by this one
	unlink_if_exists("{$pfb['dnsbldir']}/unbound.tmp");

	// Reload config.xml to get any recent changes
	config_read_file(FALSE, TRUE);

	$pfbupdate = FALSE;
	$log = '';

	// issue #3770: Unbound never loads the DNSBL module (Core's pfB-DNS hosts it), and issue #4303 removed the upstream observer:
	// Unbound loads no pfBlockerNG python script. pfb_unbound_python() decides the same way.
	$script = NULL;
	// config.xml still names our script when its removal was refused (pfb_unbound_python()): unbound.conf and the staged files keep it,
	// while the script is in the chroot. Unbound does not start from a conf whose python-script is missing (a RAM-disk reboot loses
	// pfb_unbound.py, which no package stages any more), and pfSense leaves such a script out of the conf it generates too.
	$stored = config_get_path('unbound/python_script', '');
	if ($script === NULL && !empty($pfb['python_removal_failed']) && in_array($stored, ['pfb_unbound', PFB_DNS_PROXY_OBSERVER], TRUE) &&
	    file_exists("{$pfb['dnsbldir']}/{$stored}.py")) {
		$script = "{$stored}.py";
	}

	// Collect Unbound custom option pfSense conf line
	$pfb['unboundconfig']	= config_get_path('unbound/custom_options');

	if (!empty($pfb['unboundconfig'])) {
		$unbound_custom = base64_decode($pfb['unboundconfig']);
	} else {
		$unbound_custom = '';
	}

	// The legacy SafeSearch CNAME include (server:include: pfb_dnsbl.*conf) is no
	// longer produced -- the CNAME redirect is done in Python (issue #149). Strip it
	// from the Resolver custom options so an upgraded box drops the orphaned
	// native-mode include; it is never re-added.
	if (!empty($unbound_custom) && strstr($unbound_custom, 'pfb_dnsbl.*conf')) {
		$custom = explode("\n", $unbound_custom);
		foreach ($custom as $key => $line) {
			if (strpos($line, 'pfb_dnsbl.*conf') !== FALSE) {
				unset($custom[$key]);
				$pfbupdate = TRUE;
			}
		}
		$unbound_custom = implode("\n", $custom);
		$log = "\nRemoving orphaned DNSBL SafeSearch CNAME include (Resolver adv. setting)";
	}

	// Remove the previous include line, see Bug #6603
	$custom = explode ("\n", $unbound_custom);
	foreach ($custom as $key => $line) {
		if (strpos($line, 'pfb_dnsbl.conf') !== FALSE) {
			$pfbupdate = TRUE;
			$log .= "\nDNSBL - Removing previous DNSBL Unbound custom option\n";
			unset($custom[$key]);
		}
	}
	$unbound_custom = implode("\n", $custom);

	// Update config.xml, if changes required
	if ($pfbupdate) {
		pfb_logger("{$log}", 1);
		$unbound_custom = pfb_text_area_encode($unbound_custom);
		$pfb['unboundconfig'] = "{$unbound_custom}";
		config_set_path('unbound/custom_options', $pfb['unboundconfig']);
		write_config('pfBlockerNG: saving Unbound custom options');
	}

	// Modify unbound.conf file as required
	if (file_exists("{$pfb['dnsbldir']}/unbound.conf")) {
		$conf = file("{$pfb['dnsbldir']}/unbound.conf");
		if (empty($conf)) {
			pfb_logger("\nDNS Resolver configuration file missing or empty, Exiting!", 1);
		}

		$unbound_py_script = FALSE;	// the wanted 'python:' script block is present

		$u_update = FALSE;
		$u_msg = '';
		foreach ($conf as $key => $line) {

			if (empty($line)) {
				continue;
			}

			elseif (strpos($line, 'pfb_dnsbl.*conf') !== FALSE) {
				// Orphaned native SafeSearch CNAME include (issue #149) -- always drop;
				// the CNAME redirect is now done by the pfB-DNS gateway.
				$u_update = TRUE;
				$u_msg .= "  Removed orphaned DNSBL SafeSearch CNAME include\n";
				unset($conf[$key]);
			}

			elseif (strpos($line, 'module-config:') !== FALSE) {
				if ($script !== NULL) {
					// Ensure the python module is loaded. The python-script
					// block is tracked separately ($unbound_py_script) and ensured
					// after the loop, so do NOT infer its presence from this line.
					if (strpos($line, 'module-config: "python') === FALSE) {
						$u_update = TRUE;
						$u_msg .= "  Added Unbound python module\n";
						$conf[$key] = str_replace('module-config: "', 'module-config: "python ', $line);
					}
				}
				else {
					// Only remove python module if the script is ours ('pfb_unbound' or the upstream observer)
					if (strpos($line, 'module-config: "python') !== FALSE &&
					    (in_array("python-script: pfb_unbound.py\n", $conf) ||
					    in_array('python-script: ' . PFB_DNS_PROXY_OBSERVER . ".py\n", $conf))) {
						$u_update = TRUE;
						$u_msg .= "  Removed Unbound python module\n";
						$conf[$key] = str_replace('module-config: "python ', 'module-config: "', $line);
					}
				}
			}


			elseif (strpos($line, 'python-script: pfb_unbound.py') !== FALSE ||
			    strpos($line, 'python-script: ' . PFB_DNS_PROXY_OBSERVER . '.py') !== FALSE) {
				if ($script !== NULL && strpos($line, "python-script: {$script}") !== FALSE) {
					$unbound_py_script = TRUE;
				} else {
					$u_update = TRUE;
					$u_msg .= "  Removed Unbound python script\n";
					unset($conf[$key-1]); // remove 'python:' line above
					unset($conf[$key]);
				}
			}
		}

		// Add python script line
		if (!$unbound_py_script && $script !== NULL) {
			$u_update = TRUE;
			$u_msg .= "  Added Unbound python script\n";
			$conf[] = "\npython:\npython-script: {$script}\n";
		}

		if ($mode == 'enabled' || $script !== NULL) {
			// #468: 'dnsbl_cache stage' mkdirs the chroot + nullfs mount-point dirs, puts the Resolver hook there and drops the retired chroot files.
			// It stays staged while Unbound is given any python script.
			exec('/usr/local/pkg/pfblockerng/pfblockerng.sh dnsbl_cache stage >/dev/null 2>&1');
		} else {
			exec('/usr/local/pkg/pfblockerng/pfblockerng.sh dnsbl_cache teardown >/dev/null 2>&1');
		}

		// Save changes to unbound.conf
		if ($u_update) {
			pfb_logger("\nDNS Resolver ( {$mode} ) unbound.conf modifications:\n{$u_msg}", 1);
			// issue #4201: unbound.tmp only ever exists whole, as unbound's: the pass renames it over unbound.conf
			return pfb_unbound_py_atomic_write("{$pfb['dnsbldir']}/unbound.tmp", implode('', $conf));
		}
	}
	else {
		pfb_logger("\n\n*** [ Unbound.conf file missing. Exiting! ] ***\n\n", 1);
	}

	return FALSE;
}




// The IPv4 address inside an IPv4-mapped IPv6 literal (::ffff:0:0/96), else NULL. A client
// connecting to one sends an IPv4 packet, which no v6 table entry matches.
function pfb_ipv4_from_mapped(string $ip): ?string {
	// inet_pton() throws ValueError on a NUL byte (feed lines can carry one); '@' does not stop it.
	if (str_contains($ip, "\0")) {
		return NULL;
	}
	$bin = @inet_pton($ip);
	if ($bin === FALSE || !str_starts_with($bin, str_repeat("\x00", 10) . "\xff\xff")) {
		return NULL;
	}
	return inet_ntop(substr($bin, 12));
}


// ADR-10: atomically publish a file to the chroot (/var/unbound). The same-directory
// rename is the runtime visibility commit; crash durability needs the #1357 FreeBSD
// parent-directory fsync probe and is not claimed by this helper.
// Returns TRUE on success. No die()/exit(): a failure is logged + returned FALSE so
// the caller can fall back to the restart path.
function pfb_unbound_py_stream_sync($fh, string $content, $write_fn=NULL, $flush_fn=NULL, $fsync_fn=NULL): bool {
	$write_fn = $write_fn ?? static fn($stream, $bytes) => @fwrite($stream, $bytes);
	$flush_fn = $flush_fn ?? static fn($stream) => @fflush($stream);
	$fsync_fn = $fsync_fn ?? static fn($stream) => @fsync($stream);
	$written = $write_fn($fh, $content);
	return $written !== FALSE && $written === strlen($content) && $flush_fn($fh) && $fsync_fn($fh);
}

function pfb_unbound_py_atomic_write($path, $content, array $stream_ops=array()) {
	$dir = dirname($path);
	$tmp = @tempnam($dir, '.pfbpub_');
	// tempnam() falls back to the system temporary folder; a rename from there would be a copy over the target
	if ($tmp === FALSE || realpath(dirname($tmp)) !== realpath($dir)) {
		if ($tmp !== FALSE) {
			@unlink($tmp);
		}
		pfb_logger("\nADR-10: failed to stage atomic write for [ {$path} ]", 2);
		return FALSE;
	}

	$fh = @fopen($tmp, 'wb');
	if ($fh === FALSE) {
		@unlink($tmp);
		pfb_logger("\nADR-10: failed to open staging file [ {$tmp} ]", 2);
		return FALSE;
	}

	$ok = pfb_unbound_py_stream_sync($fh, $content,
		$stream_ops['write'] ?? NULL, $stream_ops['flush'] ?? NULL, $stream_ops['fsync'] ?? NULL);
	$ok = @fclose($fh) && $ok;

	if (!$ok) {
		@unlink($tmp);
		pfb_logger("\nADR-10: failed to write staging file [ {$tmp} ]", 2);
		return FALSE;
	}

	// Preserve the helper's existing best-effort ownership semantics: test/dev hosts
	// need not have an unbound account, while appliance writes still request it.
	@chown($tmp, 'unbound');
	@chgrp($tmp, 'unbound');

	$rename_fn = $stream_ops['rename'] ?? static fn($from, $to) => @rename($from, $to);
	if (!$rename_fn($tmp, $path)) {
		@unlink($tmp);
		pfb_logger("\nADR-10: failed to publish [ {$path} ]", 2);
		return FALSE;
	}

	return TRUE;
}

// Strictly enumerate only #1357 generation/stage siblings; never broaden this prefix.
function pfb_unbound_py_raw_artifacts(array $pfb): array {
	$rawdir = $pfb['unbound_py_rawdir'] ?? '';
	if ($rawdir === '' || $rawdir[0] !== '/') {
		return array();
	}
	$parent = realpath(dirname($rawdir)) ?: dirname($rawdir);
	$rawdir = "{$parent}/" . basename($rawdir);
	$base = basename($rawdir);
	$entries = @scandir($parent);
	if ($entries === FALSE) {
		return array();
	}
	$pattern = '/^' . preg_quote($base, '/') . '\.(?:[0-9a-f]{32}|stage\.[0-9a-f]{32})$/D';
	$paths = (file_exists($rawdir) || is_link($rawdir)) ? array($rawdir) : array();
	foreach ($entries as $entry) {
		if (preg_match($pattern, $entry) === 1) {
			$paths[] = "{$parent}/{$entry}";
		}
	}
	sort($paths, SORT_STRING);
	return $paths;
}

function pfb_unbound_py_remove_raw_artifact(string $path): bool {
	if (is_dir($path) && !is_link($path)) {
		rmdir_recursive($path);
	} else {
		@unlink($path);
	}
	return !file_exists($path) && !is_link($path);
}

function pfb_unbound_py_teardown_raw_set(): bool {
	global $pfb;

	pfb_unbound_py_remove_raw_artifact($pfb['unbound_py_rawdir']);
	$ok = TRUE;
	foreach (pfb_unbound_py_raw_artifacts($pfb) as $artifact) {
		$ok = pfb_unbound_py_remove_raw_artifact($artifact) && $ok;
	}
	// The Resolver's TOP1M files; the TOP1M download's validators and staging files in Core's folder are Core's (#4450)
	$top1m = $pfb['unbound_py_top1m'] ?? '/var/unbound/pfb_py_top1m.txt';
	if (file_exists($top1m) || is_link($top1m)) {
		$ok = unlink_if_exists($top1m) && $ok;
	}
	foreach (glob(dirname($top1m) . '/.pfbtop1m_*') ?: array() as $artifact) {
		$ok = pfb_unbound_py_remove_raw_artifact($artifact) && $ok;
	}
	return $ok;
}


function pfb_top1m_teardown_call(?callable $teardown = NULL): bool {
	$teardown ??= 'pfb_unbound_py_teardown_raw_set';
	return (bool) $teardown();
}


// Atomically publish a root-owned file to the chroot. Mirrors pfb_unbound_py_atomic_write
// (stage -> fwrite -> fflush -> fsync -> rename) but uses a root-only permission model
// rather than the data model: the published file keeps owner ROOT, group unbound, mode
// 0640 -- root WRITES, unbound READS via its group, no write for group/other, no access
// for other. This is why the data publisher (which chowns to owner unbound) is NOT reused
// here. Returns TRUE on success;
// no die()/exit() -- a failure is logged + returned FALSE.
function pfb_unbound_py_atomic_write_root($path, $content) {
	$dir = dirname($path);
	$tmp = @tempnam($dir, '.pfbctl_');
	if ($tmp === FALSE) {
		pfb_logger("\nPFBL-03: failed to stage control write for [ {$path} ]", 2);
		return FALSE;
	}

	$fh = @fopen($tmp, 'wb');
	if ($fh === FALSE) {
		@unlink($tmp);
		pfb_logger("\nPFBL-03: failed to open control staging file [ {$tmp} ]", 2);
		return FALSE;
	}

	// Require the FULL content to land (fwrite returns the byte count, not just
	// TRUE/FALSE) and that the durability barrier itself succeeds, so a truncated or
	// unflushed command record is never published as success.
	$written = @fwrite($fh, $content);
	$ok = ($written === strlen($content));
	if ($ok) {
		// Durably persist the staged bytes before the rename so a crash cannot
		// expose a half-written command record.
		$ok = (@fflush($fh) && @fsync($fh));
	}
	@fclose($fh);

	if (!$ok) {
		@unlink($tmp);
		pfb_logger("\nPFBL-03: failed to write control staging file [ {$tmp} ]", 2);
		return FALSE;
	}

	// Command-channel permission model: owner root, group unbound, mode 0640. Set it on
	// the staging inode so the rename publishes the correctly-owned/permissioned file
	// atomically. root is the staging file's owner already (the package runs as root);
	// set the group explicitly so the consuming (chrooted) unbound user can READ it, and
	// the mode so only the owner may write.
	@chown($tmp, 'root');
	@chgrp($tmp, 'unbound');
	@chmod($tmp, 0640);

	if (!@rename($tmp, $path)) {
		@unlink($tmp);
		pfb_logger("\nPFBL-03: failed to publish control channel [ {$path} ]", 2);
		return FALSE;
	}

	return TRUE;
}


// PFBL-03: root-only DNSBL Control (issue #4459). Validates the command and its argument (the bypass IP via PFB_FILTER_IP, the
// lifetime via PFB_FILTER_NUM, 1-3600 s) and asks Core (DNSBLDisable, DNSBLEnable, AddBypass, RemoveBypass), which validates them
// again and applies the change, or holds it until pfB-DNS starts ('live' FALSE, issue #4584). $cmd: disable|enable|addbypass|removebypass; $ip for add/removebypass;
// $duration optional for disable and addbypass. Returns whether it was applied, and Core's message or why not.
function pfb_dnsbl_control(string $cmd, string $ip = '', string $duration = ''): array {
	$methods = ['disable' => 'DNSBLDisable', 'enable' => 'DNSBLEnable', 'addbypass' => 'AddBypass', 'removebypass' => 'RemoveBypass'];
	if (!isset($methods[$cmd])) {
		return ['ok' => FALSE, 'message' => 'PFBL-03: control command not authorized [ ' . htmlspecialchars($cmd) . ' ]'];
	}
	$params = ['requestId' => bin2hex(random_bytes(16))];
	if ($cmd === 'addbypass' || $cmd === 'removebypass') {
		$params['ip'] = pfb_filter($ip, PFB_FILTER_IP, 'pfb_dnsbl_control');
		if (empty($params['ip'])) {
			return ['ok' => FALSE, 'message' => "PFBL-03: control command [ {$cmd} ] rejected: invalid IP"];
		}
	}
	if (($cmd === 'disable' || $cmd === 'addbypass') && $duration !== '') {
		$clean = pfb_filter($duration, PFB_FILTER_NUM, 'pfb_dnsbl_control');
		if (empty($clean) || !ctype_digit((string) $clean) || (int) $clean < 1 || (int) $clean > 3600) {
			return ['ok' => FALSE, 'message' => "PFBL-03: control command [ {$cmd} ] rejected: duration out of range (1-3600)"];
		}
		$params['seconds'] = (int) $clean;
	}
	$reply = pfb_core_call($methods[$cmd], $params, NULL, 10);
	if ($reply['status'] === 200 && ($reply['body']['applied'] ?? NULL) === TRUE) {
		$held = ($reply['body']['live'] ?? TRUE) === FALSE ? ' (held until pfB-DNS starts)' : '';
		return ['ok' => TRUE, 'message' => (string) ($reply['body']['message'] ?? '') . $held];
	}
	return ['ok' => FALSE, 'message' => (string) ($reply['body']['error']['message'] ?? $reply['error'] ?? "Core answered {$reply['status']}")];
}






/**
 * The temporary DNSBL unlocks Core holds (#3977, owner 2026-11-27: Core's set is the Alerts page's source of truth), as
 * domain => ['type' => type, 'expires' => Unix seconds], plus 'lock' => TRUE for a temporary lock (issue #1508); an entry
 * that is no domain, whose type is no word or
 * that has no expiry or one already past (it has ended) is left out. A Core that does not answer gives none, and
 * $error says why, as one line; it is NULL otherwise. The call is bounded by PFB_CORE_PAGE_TIMEOUT.
 *
 * @param callable(string, array, ?string, int): array{status: int, body: ?array, error: ?string} $call pfb_core_call()
 * @return array<string, array{type: string, expires: int, lock?: true}>
 */
function pfb_dnsbl_unlocks(callable $call, ?string &$error = NULL): array {
	$answer = $call('GetTemporaryUnlocks', [], NULL, PFB_CORE_PAGE_TIMEOUT);
	if (($error = pfb_update_core_failure($answer)) !== NULL) {
		return [];
	}
	$set = [];
	$now = time();
	foreach ((array) ($answer['body']['unlocks'] ?? []) as $u) {
		$domain = is_array($u) && is_string($u['domain'] ?? NULL) ? $u['domain'] : '';
		$type = is_array($u) && is_string($u['type'] ?? NULL) ? $u['type'] : '';
		$expires = is_array($u) && is_int($u['expires'] ?? NULL) ? $u['expires'] : 0;
		if ($domain !== '' && $type !== '' && $expires > $now && preg_match('/^\w{1,64}$/', $type) === 1 &&
		    !empty(pfb_filter($domain, PFB_FILTER_DOMAIN, 'pfb_dnsbl_unlocks'))) {
			$set[$domain] = ['type' => $type, 'expires' => $expires] + (($u['lock'] ?? FALSE) === TRUE ? ['lock' => TRUE] : []);
		}
	}
	return $set;
}

/**
 * Hand Core the whole set of temporary DNSBL unlocks and locks, domain => ['type', 'expires', 'lock'?]
 * (SetTemporaryUnlocks, issues #4264, #1508): NULL once Core took it,
 * otherwise why not, as one line to show. The call is bounded by PFB_CORE_PAGE_TIMEOUT.
 *
 * @param callable(string, array, ?string, int): array{status: int, body: ?array, error: ?string} $call pfb_core_call()
 * @param array<string, array{type: string, expires: int, lock?: true}> $set
 */
function pfb_dnsbl_unlocks_set(callable $call, array $set): ?string {
	$unlocks = [];
	foreach ($set as $domain => $u) {
		$unlocks[] = ['domain' => (string) $domain] + $u;
	}
	return pfb_update_core_failure($call('SetTemporaryUnlocks', ['requestId' => bin2hex(random_bytes(16)), 'unlocks' => $unlocks],
		NULL, PFB_CORE_PAGE_TIMEOUT));
}

/**
 * The posted Unlock duration in seconds when it is one of PFB_UNLOCK_DURATIONS, otherwise the default.
 */
function pfb_unlock_duration(mixed $posted): int {
	$seconds = is_string($posted) && ctype_digit($posted) ? (int) $posted : 0;
	return isset(PFB_UNLOCK_DURATIONS[$seconds]) ? $seconds : PFB_UNLOCK_DURATION_DEFAULT;
}

/**
 * The Alerts page's Lock ('lock') or Unlock ('unlock') of one domain, or Relock ('relock') of a whitelisted one: Core's set is
 * read, the domain added as an unlock or a temporary lock (until $expires, in Unix seconds, also when it has an entry already)
 * or removed, and the set sent back. NULL once Core holds the change (or the domain already was locked), otherwise why not, as one line to show
 * the person: a Core that cannot give its set is sent nothing, since a set sent without it would drop every other unlock.
 *
 * @param callable(string, array, ?string, int): array{status: int, body: ?array, error: ?string} $call pfb_core_call()
 */
function pfb_dnsbl_unlock_toggle(callable $call, string $mode, string $domain, string $type, int $expires = 0): ?string {
	if (pfb_alerts_user_config_readonly()) {	// no config.xml write refuses it: Core is not asked
		return PFB_ALERTS_CONFIG_READONLY;
	}
	$error = NULL;
	$set = pfb_dnsbl_unlocks($call, $error);
	if ($error !== NULL) {
		return $error;
	}
	$add = $mode === 'unlock' || $mode === 'relock';
	if (!$add && !isset($set[$domain])) {
		return NULL;
	}
	if ($add) { // issue #1508: the entry gets the newly chosen expiry and kind
		$set[$domain] = ['type' => $type, 'expires' => $expires] + ($mode === 'relock' ? ['lock' => TRUE] : []);
	} else {
		unset($set[$domain]);
	}
	return pfb_dnsbl_unlocks_set($call, $set);
}



// ADR-06 (#51): map a per-alert DNSBL Lock/Unlock action (dnsbl_remove POST value) to its
// temporary-unlock STORE operation + status message: unlock ADDS an unlock ('unlock'), relock of a
// whitelisted domain ADDS a temporary lock ('relock', issue #1508), lock/reunlock REMOVE the entry ('lock').
// An UNKNOWN action returns an empty mode so the handler does NOTHING — a crafted POST cannot
// mutate the store. 'msg' carries a single %s for the domain (sprintf in the handler); empty
// for an unknown action so the redirect shows no status.
function pfb_dnsbl_unlock_action($action) {
	switch ($action) {
		case 'unlock':
			return array('mode' => 'unlock', 'msg' => 'The Domain [ %s ] has been temporarily Unlocked from DNSBL!');
		case 'lock':
			return array('mode' => 'lock',   'msg' => 'The Domain [ %s ] has been Locked into DNSBL!');
		case 'relock':
			return array('mode' => 'relock', 'msg' => 'The Domain [ %s ] has been temporarily Re-Locked into DNSBL!');
		case 'reunlock':
			return array('mode' => 'lock',   'msg' => 'The Domain [ %s ] has been Unlocked from DNSBL!');
		default:
			return array('mode' => '', 'msg' => '');
	}
}


/**
 * TRUE iff Core serves pfB-DNS (issue #4303): Core reports it serving (pfb_dns_proxy_ready()). Core is the truth, not its rc script: the
 * apply writes the script before Core serves it. One that does not serve counts as not running, so the apply starts it.
 */
function pfb_dns_proxy_running(): bool {
	return pfb_dns_proxy_ready();
}

/**
 * TRUE iff Core runs and serves pfB-DNS as Core decides it (issue #4303, dnsConfigOf()): Unbound mode or Standalone mode while
 * pfBlockerNG and pfB-DNS are on. What Status shows as a gateway that is starting or that
 * ended its latest start with an error, while pfb_dns_proxy_running() (Core serving it) says whether the apply must start it.
 */
function pfb_dns_proxy_launched(): bool {
	return isvalidpid(PFB_DNS_PROXY_PIDFILE) && (pfb_dns_proxy_unbound_serves() || pfb_dns_proxy_standalone_serves());
}

/**
 * Core serves pfB-DNS in Unbound mode (issue #4303, dnsConfigOf()): pfBlockerNG and pfB-DNS on and the Resolver enabled, which runs on
 * loopback while config.xml keeps it on its port; Standalone too, while it has no server to forward to (issue #4672).
 */
function pfb_dns_proxy_unbound_serves(): bool {
	return pfb_dns_wanted() && !pfb_dns_proxy_standalone_serves();
}

/**
 * Core serves pfB-DNS in Standalone mode (issue #4298, dnsConfigOf()): pfBlockerNG and pfB-DNS on, and a server to forward to (a custom
 * one, or a usable System one). It forwards itself, with no Unbound behind it.
 */
function pfb_dns_proxy_standalone_serves(): bool {
	return pfb_dns_on() && pfb_dns_standalone() && (PfbConfig::read('dns/pfb_dns_servers') === 'custom'
	    ? pfb_dns_custom_rows((string) PfbConfig::read('dns/pfb_dns_custom_servers')) !== [] : pfb_dns_system_server_usable((string) PfbConfig::read('dns/pfb_dns_transport')));
}

/**
 * Is DNSBL on as far as the DNS proxy is concerned: pfBlockerNG and pfB-DNS enabled, and DNSBL enabled (the runtime $pfb, so a VIP
 * that forced DNSBL off counts as off)? Then the proxy hosts the DNSBL module; otherwise it only forwards.
 */
function pfb_dnsbl_active(): bool {
	global $pfb;

	return ($pfb['enable'] ?? NULL) === PfbToggle::On && ($pfb['pfb_dns'] ?? NULL) === PfbToggle::On && ($pfb['dnsbl'] ?? NULL) === PfbToggle::On;
}

/** Is pfB-DNS in Standalone mode (issue #4298): it forwards itself, and Core keeps Unbound stopped while it serves. */
function pfb_dns_standalone(): bool {
	return PfbConfig::read('dns/pfb_dns_mode') === 'standalone';
}

/** pfBlockerNG and pfB-DNS are on. A process that never ran pfb_global() (the settings job, the Resolver hook's) reads config.xml. */
function pfb_dns_on(): bool {
	global $pfb;

	return ($pfb['enable'] ?? PfbConfig::read('gen/enable_cb')) === PfbToggle::On && ($pfb['pfb_dns'] ?? PfbConfig::read('dns/pfb_dns')) === PfbToggle::On;
}

/** pfB-DNS is wanted in front of the Resolver: pfb_dns_on(), and the Resolver enabled, with DNSBL on or off. */
function pfb_dns_wanted(): bool {
	global $pfb;

	return pfb_dns_on() && ($pfb['unbound_state'] ?? (config_path_enabled('unbound') ? PfbToggle::On : PfbToggle::Off)) === PfbToggle::On;
}

/**
 * Does the DNS Reply log get filled, as far as Reports' reply controls are concerned: DNSBL stored On (the DNS proxy hosts its
 * module, which logs; with a parent switch off the controls still show, as they filter the log already written), or pfB-DNS on
 * with the stored reply-logging preference on (the proxy's --reply-log). The preference alone is not enough: it defaults to on,
 * and without pfB-DNS nothing logs.
 */
function pfb_dns_reply_log_active(): bool {
	global $pfb;

	return ($pfb['dnsbl'] ?? NULL) === PfbToggle::On
	    || (($pfb['pfb_dns'] ?? NULL) === PfbToggle::On && ($pfb['dnsbl_py_reply'] ?? NULL) === PfbToggle::On);
}

/**
 * Does the DNS proxy host the DNSBL module: it serves Unbound mode or Standalone mode, and
 * DNSBL is on? With DNSBL off it hosts nothing and only forwards, so nothing about DNSBL's runtime applies to it.
 */
function pfb_dns_proxy_hosts_module(): bool {
	return (pfb_dns_proxy_unbound_serves() || pfb_dns_proxy_standalone_serves()) && pfb_dnsbl_active();
}

/** The port the proxy serves clients on: the Resolver's Listen Port when it is a port, else 53. */
function pfb_dns_proxy_port(): string {
	$port = config_get_path('unbound/port', '');
	return (is_string($port) && ctype_digit($port) && (int) $port >= 1 && (int) $port <= 65535) ? (string) (int) $port : '53';
}

/**
 * The Service line of the status panel (issue #3848): `Running` while the gateway's applied status is readable and Unbound serves it; with
 * the gateway ready and Unbound not, why (pfb_dns_proxy_backend_problem()); with the gateway running and not ready, the error Core
 * reports its start failed with (issue #4707), else `Starting`; `Stopped` when it is not running. A ready gateway that gives no status is
 * `Starting`: there is no upstream to name.
 *
 * @param array<string,mixed>|null $applied pfb_dns_proxy_applied_status()
 */
function pfb_dns_status_service(?array $applied, bool $ready): string {
	if ($applied !== NULL) {
		$backend = pfb_dns_proxy_backend_problem($applied);
		return ($backend === NULL) ? 'Running' : "Resolver backend not answering: {$backend}";
	}
	if (!pfb_dns_proxy_launched()) {
		return 'Stopped';
	}
	$outcome = $ready ? [] : (pfb_dns_core_status()['outcome'] ?? []);
	$error = (($outcome['state'] ?? NULL) === 'failed') ? ($outcome['error'] ?? '') : '';
	return ($error === '') ? 'Starting' : "Not serving: {$error}";
}

/**
 * What the DNS General page's status panel (pfb_dns_status_panel()) shows: the service, the mode as text, and for each transport (plain DNS,
 * DoT, DoH, DoQ) its state. pfB-DNS that does not serve (pfb_dns_proxy_unbound_serves(), pfb_dns_proxy_standalone_serves()) is said not
 * to be active, with the reason (pfB-DNS off, or pfBlockerNG or the Resolver disabled), and claims
 * no transport (`transports` is NULL).
 * Applied listeners, the DNS Name and DDR rows share one validated control snapshot. An unavailable snapshot never supplies an applied
 * value; command addresses may still be labelled configured/not confirmed. Backend readiness is Unbound running (pfb_dns_proxy_upstream_ready()).
 * A serving box also lists what the gateway reports `degraded`; DNSBL not blocking is said by the mode, and no usable certificate makes every
 * listening DoT, DoH and DoQ row `not_served`.
 *
 * `serving` is whether the gateway is ready: a switch that is on while it is not shows as a warning, not green.
 *
 * @return array{service:string,mode:string,transports:?array<string,array<string,mixed>>,active:bool,dnsbl:bool,serving?:bool,name:?string,cache:?array{entries:int,max:int},ddr?:array,degraded?:list<array{part:string,reason:string}>}
 */
function pfb_dns_status(): array {
	global $pfb;

	$applied = pfb_dns_proxy_applied_status();
	$ready = pfb_dns_proxy_ready();
	$service = pfb_dns_status_service($applied, $ready);
	$dnsbl = pfb_dnsbl_active();
	$off = ['active' => FALSE, 'dnsbl' => $dnsbl, 'name' => '', 'cache' => NULL];
	if (!pfb_dns_proxy_unbound_serves() && !pfb_dns_proxy_standalone_serves()) {
		if (($pfb['pfb_dns'] ?? NULL) !== PfbToggle::On) {
			$mode = 'Off: the DNS Resolver serves clients itself';
		} elseif (($pfb['enable'] ?? NULL) !== PfbToggle::On) {
			$mode = 'On, but not active: pfBlockerNG is disabled';
		} else {
			$mode = 'On, but not active: the DNS Resolver is disabled';
		}
		return [
			'service'    => 'Not in use',
			'mode'       => $mode,
			'transports' => NULL,
		] + $off;
	}

	$degraded = $applied['degraded'] ?? [];
	$reasons = array_column($degraded, 'reason', 'part');
	if (pfb_dnsbl_active()) {
		$mode = isset($reasons['dnsbl'])
		    ? 'On, with DNSBL: ' . pfb_dns_proxy_degraded_text(['part' => 'dnsbl', 'reason' => $reasons['dnsbl']]) . '; pfB-DNS forwards every query'
		    : 'On, with DNSBL: pfB-DNS answers blocked names and forwards everything else';
	} else {
		$mode = 'On, without DNSBL: pfB-DNS forwards every query';
	}
	if (pfb_dns_standalone() && pfb_dns_proxy_unbound_serves()) {
		$mode .= '. Standalone mode has no usable DNS server, so the DNS Resolver resolves until there is one';
	}

	$listeners = pfb_dns_proxy_applied_listeners($applied);
	$certificate = isset($reasons['tls_certificate']) ? "no usable certificate: {$reasons['tls_certificate']}" : NULL;
	$labels = pfb_dns_proxy_address_interfaces();
	$entry = static fn (string $at, string $state, string $reason = ''): array => ['address' => $at, 'state' => $state, 'reason' => $reason];
	// Core derives the listeners from its settings (issue #4303): only its applied state says what they are, so without it none is claimed
	$transports = ($listeners === NULL) ? NULL : [];
	foreach ($listeners === NULL ? [] : ['plain' => 'udp+tcp', 'dot' => 'dot', 'doh' => 'doh', 'doq' => 'doq'] as $row => $kind) {
		$bound = array_keys($listeners['listening'][$kind] ?? []);
		$refused = $listeners['refused'][$kind] ?? [];
		if ($bound === [] && $refused === []) {
			$transports[$row] = ($kind !== 'udp+tcp' && pfb_dns_proxy_setting("pfb_dns_{$kind}") !== PfbToggle::On) ? ['state' => 'off']
			    : ['state' => 'no_listener', 'notice' => 'On, but the service has no listener for it: see the notices, or run an Update'];
			continue;
		}
		$entries = [
			...array_map(static fn (string $at): array => ($certificate !== NULL && $kind !== 'udp+tcp') ? $entry($at, 'not_served', $certificate) : $entry($at, 'listening'), $bound),
			...array_map(static fn (string $at, string $why): array => $entry($at, 'not_listening', $why), array_keys($refused), $refused),
		];
		$transports[$row] = ['state' => 'rows', 'rows' => pfb_dns_status_rows($entries, $labels)];
	}
	$on = ($pfb['pfb_dns'] ?? NULL) === PfbToggle::On && ($pfb['enable'] ?? NULL) === PfbToggle::On;
	// A valid applied snapshot names the gateway. Without one: NULL (Unavailable) where it is expected to run (on) or its child is alive, else ''.
	return ['service' => $service, 'mode' => $mode, 'transports' => $transports, 'active' => $on, 'dnsbl' => $dnsbl, 'serving' => $ready,
	    'name' => $applied['dns_name'] ?? (($on || pfb_dns_proxy_launched()) ? NULL : ''),
	    'cache' => $applied['cache'] ?? NULL,
	    'ddr' => pfb_dns_ddr_status($applied), 'degraded' => $degraded];
}

/**
 * One transport's addresses grouped into the rows of its status table: a row per interface and outcome (state and reason), so the
 * addresses of one interface that fared differently are separate rows. Rows are ordered Localhost, then the interfaces in
 * pfSense's order (the order of $labels), then each address that maps to no interface on a row of its own, labelled
 * with the address; an interface with no address has no row. Within a row the addresses keep the order given.
 *
 * @param list<array{address:string,state:string,reason:string}> $entries address as host:port, IPv6 bracketed (pfb_dns_proxy_host_port()),
 *        state `listening`, `not_listening` or `not_served` (listening, but with no usable certificate),
 *        reason '' unless `not_listening` or `not_served`
 * @param array<string,string> $labels pfb_dns_proxy_address_interfaces(), asked once per page by the caller
 * @return list<array{interface:string,addresses:list<string>,state:string,reason:string}>
 */
function pfb_dns_status_rows(array $entries, array $labels): array {
	$rank = array_flip(array_values(array_unique($labels)));
	$rows = [];
	foreach ($entries as $entry) {
		$host = trim(substr($entry['address'], 0, (int) strrpos($entry['address'], ':')), '[]');
		$label = $labels[$host] ?? $host;
		$key = implode("\0", [$label, $entry['state'], $entry['reason']]);
		$rows[$key] ??= ['interface' => $label, 'addresses' => [], 'state' => $entry['state'], 'reason' => $entry['reason']];
		$rows[$key]['addresses'][] = $entry['address'];
	}
	// uasort is stable (PHP 8): rows of one interface, and of no interface, stay in the order their first address came
	uasort($rows, static fn (array $a, array $b): int => ($rank[$a['interface']] ?? PHP_INT_MAX) <=> ($rank[$b['interface']] ?? PHP_INT_MAX));
	return array_values($rows);
}

/**
 * Applied DDR advertisements and name-answer ownership at each bound plain listener; no DNS query or saved-setting reconstruction.
 *
 * @return array{notice:string,queried:?string,rows:list<array<string,string>>}
 */
function pfb_dns_ddr_status(?array $applied = NULL): array {
	if (func_num_args() === 0) {
		$applied = pfb_dns_proxy_applied_status();
	}
	$status = ['notice' => '', 'queried' => NULL, 'rows' => []];
	if ($applied === NULL) {
		$status['notice'] = 'The pfB-DNS status is not available.';
		return $status;
	}
	$status['queried'] = gmdate('Y-m-d H:i:s') . ' UTC';
	$labels = pfb_dns_proxy_address_interfaces();
	$interfaces = (array) get_configured_interface_with_descr();
	$vips = [];
	foreach (config_get_path('virtualip/vip', []) as $vip) {
		$subnet = (string) ($vip['subnet'] ?? '');
		$packed = @inet_pton(pfb_ipv4_from_mapped($subnet) ?? $subnet);
		if ($packed === FALSE) {
			continue;
		}
		$managed = pfb_managed_obj_match($vip, 'pfB_DNS_LISTEN_VIP_v4') || pfb_managed_obj_match($vip, 'pfB_DNS_LISTEN_VIP_v6');
		$interface = pfb_vip_interface($vip);
		$vips[(string) inet_ntop($packed)] = [
			'interface' => (string) ($interfaces[$interface] ?? $interface),
			'identity' => $managed ? 'Managed Resolver VIP' : 'Manual VIP: ' . (string) ($vip['descr'] ?? $vip['uniqid'] ?? ''),
		];
	}
	foreach ($applied['listeners'] as $listener) {
		if ($listener['kind'] !== 'udp+tcp' || $listener['state'] !== 'listening') {
			continue;
		}
		$address = $listener['address'];
		$host = trim(substr($address, 0, (int) strrpos($address, ':')), '[]');
		$row = $vips[$host] ?? ['interface' => $labels[$host] ?? $host, 'identity' => 'Interface'];
		$row['address'] = $address;
		$owned = $applied['name_answers'][$host] ?? NULL;
		$name = $owned === NULL ? 'DNS Name queries are forwarded'
		    : ($owned['a'] === [] && $owned['aaaa'] === [] ? 'DNS Name: answered without an address'
		        : 'DNS Name: ' . implode(', ', [...$owned['a'], ...$owned['aaaa']]));
		$records = $applied['advertisements'][$host]['records'];
		if (!$applied['ddr']) {
			$result = ['state' => 'off', 'reason' => "DDR is disabled; {$name}"];
		} elseif ($records === []) {
			$result = ['state' => 'no_transport', 'reason' => "Not advertised (no encrypted listener or certificate that qualifies); {$name}"];
		} else {
			$description = array_map(static fn (array $record): string => $record['alpn'] . ' ' . $record['target'] . ':' . $record['port']
			    . ' (' . $record['hint'] . ')' . ($record['path'] === '' ? '' : ' ' . $record['path']), $records);
			$result = ['state' => 'matched', 'reason' => implode('; ', $description) . "; {$name}"];
		}
		$status['rows'][] = array_merge($row, $result);
	}
	if ($status['rows'] === []) {
		$status['notice'] = 'pfB-DNS reports no bound plain DNS listeners.';
	}
	return $status;
}

/**
 * The page-only applied DDR table; endpoint health and certificate acceptance are not checked.
 *
 * @param array{notice:string,queried:?string,rows:list<array<string,string>>} $status
 */
function pfb_dns_ddr_status_panel(array $status): string {
	$body = '<p>DDR advertisements and DNS Name answers applied by pfB-DNS. '
	    . 'This does not check certificates or encrypted endpoint connectivity.</p>';
	if ($status['queried'] !== NULL) {
		$body .= '<p>Snapshot: ' . htmlspecialchars($status['queried']) . '</p>';
	}
	if ($status['notice'] !== '') {
		$body .= '<p>' . htmlspecialchars($status['notice']) . '</p>';
	}
	$rows = '';
	foreach ($status['rows'] as $row) {
		$address = htmlspecialchars($row['address']);
		$cells = '<td>' . htmlspecialchars($row['interface']) . '</td><td>' . $address . '</td>';
		$matched = $row['state'] === 'matched';
		$meaning = match ($row['state']) {
			'matched' => 'Advertised',
			'mismatch' => 'Mismatch',
			'error' => 'Query error',
			'timeout' => 'Query timed out',
			'budget' => 'Request deadline reached',
			'off' => 'DDR disabled',
			'no_transport' => 'No advertisement',
			default => 'Not verified',
		};
		$icon = $matched ? 'fa-check-circle text-success' : 'fa-times-circle text-danger';
		$details = htmlspecialchars($meaning . ($row['reason'] === '' ? '' : ': ' . $row['reason']));
		$rows .= '<tr data-address="' . $address . '" data-state="' . htmlspecialchars($row['state']) . '">' . $cells
		    . '<td><i class="fa-solid ' . $icon . '" title="' . $details . '" aria-hidden="true"></i><span class="sr-only">' . $details . '</span>'
		    . ($matched || $row['reason'] === '' ? '' : ' ' . htmlspecialchars($row['reason'])) . '</td></tr>';
	}
	if ($rows !== '') {
		$body .= '<div class="table-responsive"><table class="table table-striped table-hover table-condensed">'
		    . '<thead><tr><th>Interface</th><th>Address</th><th>State</th></tr></thead><tbody>'
		    . $rows . '</tbody></table></div>';
	}
	return '<div class="panel panel-default" id="pfb-dns-status-ddr"><div class="panel-heading"><h2 class="panel-title">DDR Advertisements'
	    . '<span class="widget-heading-icon"><a data-toggle="collapse" href="#pfb-dns-status-ddr_panel-body" aria-label="Toggle DDR Advertisements">'
	    . '<i class="fa-solid fa-plus-circle"></i></a></span></h2></div><div id="pfb-dns-status-ddr_panel-body" class="panel-body collapse in">'
	    . $body . '</div></div>';
}

/**
 * DNS > Status's pfB-DNS status panel for a pfb_dns_status() result: a section for the service and the mode, with a row under Service for
 * each degraded part (issue #3848), then a section per transport
 * holding a table of Interface | Address | State rows (header only when the transport is off) or, when it is on with no listener, the
 * notice; no transport section when the status claims no transport. Each section is the markup of an open COLLAPSIBLE Form_Section,
 * and a transport's table sits in a table-responsive container, so on a phone it scrolls inside its section instead of widening the
 * page. A state is an icon that carries its meaning in its hover title and, for screen readers, as text, so colour or shape never says
 * it alone; a refusal also shows its reason. Every value is escaped here, once. $cache_action sits in the Cache row after the count:
 * DNS > Status's Clear cache form (issue #4410).
 *
 * @param array{service:string,mode:string,transports:?array<string,array<string,mixed>>,active?:bool,dnsbl?:bool,serving?:bool,name?:?string,cache?:?array{entries:int,max:int},ddr?:array,degraded?:list<array{part:string,reason:string}>} $status
 */
function pfb_dns_status_panel(array $status, string $cache_action = ''): string {
	$section = static fn (string $id, string $title, string $body): string => "<div class=\"panel panel-default\" id=\"{$id}\"><div class=\"panel-heading\">"
	    . "<h2 class=\"panel-title\">{$title}<span class=\"widget-heading-icon\"><a data-toggle=\"collapse\" href=\"#{$id}_panel-body\" aria-label=\"Toggle {$title}\"><i class=\"fa-solid fa-plus-circle\"></i></a></span></h2>"
	    . "</div><div id=\"{$id}_panel-body\" class=\"panel-body collapse in\">{$body}</div></div>";
	$serving = $status['serving'] ?? TRUE;
	$toggle = static fn (string $id, string $label, bool $on): string => "<tr id=\"pfb-dns-status-{$id}\"><th>{$label}</th><td>"
	    . (!$on ? '<i class="fa-solid fa-times-circle text-danger" title="Off" aria-hidden="true"></i><span class="sr-only">Off</span>'
	        : ($serving ? '<i class="fa-solid fa-check-circle text-success" title="On" aria-hidden="true"></i><span class="sr-only">On</span>'
	            : '<i class="fa-solid fa-exclamation-circle text-warning" title="On, but not serving" aria-hidden="true"></i><span class="sr-only">On, but not serving</span>')) . '</td></tr>';
	$degraded = '';
	foreach ($status['degraded'] ?? [] as $row) {
		$degraded .= '<tr id="pfb-dns-status-degraded-' . htmlspecialchars($row['part']) . '"><th>Degraded</th><td>' . htmlspecialchars(pfb_dns_proxy_degraded_text($row)) . '</td></tr>';
	}
	$cache = $status['cache'] ?? NULL;
	if (is_array($cache)) {
		$cache_text = $cache['max'] > 0 ? number_format($cache['entries']) . ' / ' . number_format($cache['max']) : 'Disabled';
	} else {
		$cache_text = !empty($status['active']) ? 'Unavailable' : 'Not in use';
	}
	$html = $section('pfb-dns-status-overview', 'pfB-DNS Status', '<table class="table table-condensed"><tr id="pfb-dns-status-service"><th>Service</th><td>'
	    . htmlspecialchars($status['service']) . '</td></tr>' . $degraded . $toggle('pfbdns', 'pfB-DNS', $status['active']) . $toggle('dnsbl', 'DNSBL', $status['dnsbl'])
	    . '<tr id="pfb-dns-status-name"><th>DNS Name</th><td>' . htmlspecialchars($status['name'] === NULL ? 'Unavailable' : ($status['name'] === '' ? 'None' : $status['name'])) . '</td></tr>'
	    . '<tr id="pfb-dns-status-cache"><th>Cache</th><td>' . htmlspecialchars($cache_text) . ($cache_action !== '' ? ' ' . $cache_action : '') . '</td></tr></table>');
	foreach (['plain' => 'Plain DNS', 'dot' => 'DNS over TLS', 'doh' => 'DNS over HTTPS', 'doq' => 'DNS over QUIC'] as $key => $title) {
		$transport = $status['transports'][$key] ?? NULL;
		if ($transport === NULL) {
			continue;
		}
		if ($transport['state'] === 'no_listener') {
			$html .= $section("pfb-dns-status-{$key}", "{$title} Listeners", '<p>' . htmlspecialchars($transport['notice']) . '</p>');
			continue;
		}
		$rows = '';
		foreach ($transport['rows'] ?? [] as $row) {
			[$icon, $meaning] = match ($row['state']) {
				'listening'              => ['fa-check-circle text-success', 'Listening'],
				'not_listening'          => ['fa-times-circle text-danger', 'Not listening'],
				'not_served'             => ['fa-times-circle text-danger', 'Not served'],
			};
			// a reason follows the state's visible label; a state alone is said to a screen reader
			$rows .= '<tr><td>' . htmlspecialchars($row['interface']) . '</td><td>' . implode('<br />', array_map('htmlspecialchars', $row['addresses'])) . '</td><td>'
			    . "<i class=\"fa-solid {$icon}\" title=\"{$meaning}\" aria-hidden=\"true\"></i>"
			    . ($row['reason'] === '' ? "<span class=\"sr-only\">{$meaning}</span>" : " <strong>{$meaning}:</strong> " . htmlspecialchars($row['reason'])) . '</td></tr>';
		}
		// No <tbody> without a row: pfSenseHelpers.js fills every empty one with a blank row
		$html .= $section("pfb-dns-status-{$key}", "{$title} Listeners", '<div class="table-responsive"><table class="table table-striped table-hover table-condensed">'
		    . '<thead><tr><th>Interface</th><th>Address</th><th>State</th></tr></thead>' . ($rows === '' ? '' : "<tbody>{$rows}</tbody>") . '</table></div>');
	}
	if (isset($status['ddr'])) {
		$html .= pfb_dns_ddr_status_panel($status['ddr']);
	}
	return "<div id=\"pfb-dns-status\">{$html}<p id=\"pfb-dns-ddr-refresh-status\" role=\"status\" hidden=\"hidden\"></p></div>";
}

/** A transport's name as DNS General shows it (issue #4410): DoH names its HTTP version, or both for a forced DoH that failed. */
function pfb_dns_transport_label(string $transport): string {
	return ['udp' => 'Plain DNS', 'tcp' => 'Plain DNS (TCP)', 'auto' => 'Encrypted (Auto)', 'doq' => 'DoQ', 'doh3' => 'DoH3 (HTTP/3)', 'doh2' => 'DoH2 (HTTP/2)',
		'doh' => 'DoH (HTTP/3 and HTTP/2)', 'dot' => 'DoT'][$transport] ?? $transport;
}

/**
 * DNS > Status's upstream servers panel (issue #4410) for Core's GetUpstreamState reply (NULL: Core did not answer): per route, each
 * server, the transport it keeps, up or down until when, and its last error. Every value is escaped here, once.
 *
 * @param array<string, mixed>|null $state
 */
function pfb_dns_upstream_panel(?array $state, ?int $now = NULL): string {
	$now ??= time();
	$h = static fn (mixed $text): string => htmlspecialchars((string) $text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
	$body = '';
	if ($state === NULL) {
		$body = '<div class="alert alert-warning" id="pfb-dns-upstreams-unavailable">' . gettext('The state of the upstream servers is unknown: the pfBlockerNG service did not answer.') . '</div>';
	} elseif (($state['serving'] ?? FALSE) !== TRUE || ($state['routes'] ?? []) === []) {
		$body = '<p id="pfb-dns-upstreams-none">' . gettext('pfB-DNS sends no queries to upstream servers itself at the moment.') . '</p>';
	}
	foreach ($body === '' ? $state['routes'] : [] as $route) {
		$name = (string) ($route['route'] ?? '');
		$title = match (TRUE) {
			$name === 'default'               => gettext('DNS servers'),
			$name === 'fallback'              => ($state['fallbackActive'] ?? FALSE) === TRUE ? gettext('Fallback (in use)') : gettext('Fallback (standing by)'),
			str_starts_with($name, 'domain:') => sprintf(gettext('Domain override %s'), substr($name, 7)),
			default                           => $name,
		};
		$rows = '';
		foreach ($route['servers'] ?? [] as $server) {
			$up = ($server['up'] ?? FALSE) === TRUE;
			if ($up) {
				$health = '<i class="fa-solid fa-check-circle text-success" title="Up" aria-hidden="true"></i><span class="sr-only">Up</span>';
			} else {
				$downUntil = (string) ($server['downUntil'] ?? '');
				$t = strtotime($downUntil);
				$left = $t === FALSE ? 0 : $t - $now;
				$health = '<i class="fa-solid fa-times-circle text-danger" title="Down" aria-hidden="true"></i> <time datetime="'
				    . $h($downUntil) . '" title="' . $h($t === FALSE ? $downUntil : date('Y-m-d H:i:s T', $t)) . '">' . $h($left > 0
				    ? sprintf(gettext('Down (%1$ds left, until %2$s)'), $left, date('H:i:s', (int) $t)) : gettext('Down (retrying soon)')) . '</time>';
			}
			$error = $h($server['lastError'] ?? '');
			$errorAt = (string) ($server['lastErrorAt'] ?? '');
			if ($error !== '' && ($at = strtotime($errorAt)) !== FALSE) {
				$error .= ' <small>(<time datetime="' . $h($errorAt) . '" title="' . date('Y-m-d H:i:s T', $at) . '">' . date('H:i:s', $at) . '</time>)</small>';
			}
			if ($error !== '' && $up) {	// a server that is up again: its last error is history
				$error = "<span class=\"text-muted\">{$error}</span>";
			}
			$transport = (string) ($server['transport'] ?? '');
			$addresses = implode(', ', $server['addresses'] ?? []);
			$rows .= '<tr><td>' . $h($server['server'] ?? '') . ($addresses === '' ? '' : '<br /><small>' . $h($addresses) . '</small>') . '</td><td>'
			    . ($transport === '' ? '<span aria-hidden="true" title="Not yet used">—</span><span class="sr-only">Not yet used</span>'
			        : $h(pfb_dns_transport_label($transport))) . "</td><td>{$health}</td><td>{$error}</td></tr>";
		}
		$body .= '<h3>' . $h($title) . '</h3><div class="table-responsive pfb-dns-upstreams-table"><table class="table table-striped table-hover table-condensed">'
		    . '<thead><tr><th scope="col">'
		    . gettext('Server') . '</th><th scope="col">' . gettext('Transport') . '</th><th scope="col">' . gettext('Health') . '</th><th scope="col">'
		    . gettext('Last error') . '</th></tr></thead>' . ($rows === '' ? '' : "<tbody>{$rows}</tbody>") . '</table></div>';
	}
	return '<div class="panel panel-default" id="pfb-dns-upstreams"><div class="panel-heading"><h2 class="panel-title">' . gettext('Upstream Servers')
	    . "</h2></div><div class=\"panel-body\">{$body}</div></div>";
}

/**
 * The server check's table (issue #4410, owner 2026-12-04) for Core's CheckUpstreamServers servers, the same on DNS > Status and
 * under a custom server row on DNS General: a row per address a server was asked at, the transport that answered (or the server's
 * own, which did not), a green check or a red cross, and why not (or the RCODE of an answer other than NOERROR). A host the bootstrap
 * did not resolve is one row, not checked. Every cell is escaped here, once.
 *
 * @param list<array<string, mixed>> $servers
 */
function pfb_dns_server_check_table(array $servers): string {
	$h = static fn (mixed $text): string => htmlspecialchars((string) $text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
	$works = '<i class="fa-solid fa-check-circle text-success" title="Works" aria-hidden="true"></i><span class="sr-only">Works</span>';
	$fails = '<i class="fa-solid fa-times-circle text-danger" title="Does not work" aria-hidden="true"></i><span class="sr-only">Does not work</span>';
	$reason = static fn (mixed $text): string => str_replace("\n", '<br>', $h($text));	// a line per transport
	$rows = '';
	foreach ($servers as $s) {
		$host = (string) ($s['host'] ?? '');	// an IP-only server is named by its IP
		foreach ($s['addresses'] ?? [] as $a) {
			$ok = ($a['works'] ?? FALSE) === TRUE;
			$rows .= '<tr><td>' . $h($host !== '' ? $host : ($a['address'] ?? '')) . '</td><td>' . $h($a['address'] ?? '') . '</td><td>'
			    . $h(pfb_dns_transport_label((string) ($a['transport'] ?? ''))) . '</td><td>' . ($ok ? $works : $fails) . '</td><td>'
			    . $reason($ok ? ($a['rcode'] ?? '') : ($a['reason'] ?? '')) . '</td></tr>';
		}
		if (($s['addresses'] ?? []) === []) {	// a host the bootstrap did not resolve will not work
			$rows .= '<tr><td>' . $h($host) . '</td><td>—</td><td>' . $h(pfb_dns_transport_label((string) strstr((string) ($s['server'] ?? ''), '://', TRUE)))
			    . "</td><td>{$fails}</td><td>" . $reason($s['reason'] ?? '') . '</td></tr>';
		}
	}
	return '<div class="table-responsive pfb-dns-check"><table class="table table-striped table-hover table-condensed"><caption class="sr-only">'
	    . gettext('Server check') . '</caption><thead><tr><th scope="col">' . gettext('Server') . '</th><th scope="col">' . gettext('Address')
	    . '</th><th scope="col">' . gettext('Transport') . '</th><th scope="col" class="text-center">' . gettext('Works') . '</th><th scope="col">'
	    . gettext('Reason') . '</th></tr></thead>' . ($rows === '' ? '' : "<tbody>{$rows}</tbody>") . '</table></div>';
}

/**
 * The style of the server check's table and of the upstream servers' tables (issue #4410), printed once by each page that shows them.
 */
function pfb_dns_server_check_style(): string {
	return '<style>.pfb-dns-check table{margin-bottom:0;font-size:90%}.pfb-dns-check td:nth-child(-n+3){white-space:nowrap}'
	    . '.pfb-dns-check td:nth-child(4){text-align:center}.pfb-dns-check td:nth-child(5){overflow-wrap:anywhere}'
	    . '.pfb-dns-upstreams-table td:nth-child(-n+3){white-space:nowrap}.pfb-dns-upstreams-table td:nth-child(4){overflow-wrap:anywhere}'
	    . '.pfb-dns-row-check{margin-top:6px}.pfb-dns-servercheck-toolbar .btn{margin-right:8px}'
	    . '#pfb-dns-clear-cache{display:inline-block;margin-left:10px}</style>';
}

/**
 * The server check's answer for a pfb_core_call() reply of CheckUpstreamServers (issue #4410): its table, or why there is none. A
 * custom server row's ($row) speaks of its one server and carries no page id, since a page has several rows.
 *
 * @param array{status: int, body: mixed, error: ?string} $reply
 */
function pfb_dns_server_check(array $reply, bool $row = FALSE): string {
	$servers = $reply['status'] === 200 ? ($reply['body']['servers'] ?? NULL) : NULL;
	if (!is_array($servers)) {
		return $row ? '<div class="alert alert-warning">' . gettext('The server was not checked: the pfBlockerNG service did not answer.') . '</div>'
		    : '<div class="alert alert-warning" id="pfb-dns-servercheck-unavailable">' . gettext('The servers were not checked: the pfBlockerNG service did not answer.') . '</div>';
	}
	if ($servers === []) {
		return $row ? '<p>' . gettext('Not checked: pfB-DNS does not send queries to this server itself.') . '</p>'
		    : '<p id="pfb-dns-servercheck-none">' . gettext('Nothing to check: pfB-DNS sends no queries to upstream servers itself at the moment.') . '</p>';
	}
	return pfb_dns_server_check_table($servers);
}

/** What DNS > Status's server check shows while pfB-DNS is off (issue #4410): nothing is checked. */
function pfb_dns_server_check_off(): string {
	return '<p id="pfb-dns-servercheck-off">' . sprintf(gettext('pfB-DNS is off, so no server is checked. Turn it on in %1$sDNS &gt; General%2$s.'),
	    '<a href="/pfblockerng/pfblockerng_dns_general.php">', '</a>') . '</p>';
}

/**
 * DNS > Status's server check (issue #4410) as its page asks for it: whether Core checked (ok; FALSE keeps the page's previous table),
 * the HTML, and the box's time of the check. With pfB-DNS off nothing is checked and Core is not asked.
 *
 * @return array{ok: bool, html: string, checkedAt: string}
 */
function pfb_dns_server_check_answer(bool $pfb_dns_on): array {
	if (!$pfb_dns_on) {
		return ['ok' => TRUE, 'html' => pfb_dns_server_check_off(), 'checkedAt' => ''];
	}
	$reply = pfb_core_call('CheckUpstreamServers', [], NULL, 15);
	return ['ok' => $reply['status'] === 200 && is_array($reply['body']['servers'] ?? NULL), 'html' => pfb_dns_server_check($reply),
	    'checkedAt' => date('H:i:s')];
}

/** DNS > Status's upstream servers panel (issue #4410) as Core states them now: on the page and in its 30 s refresh. */
function pfb_dns_upstream_state_panel(): string {
	$reply = pfb_core_call('GetUpstreamState', [], NULL, 5);
	return pfb_dns_upstream_panel($reply['status'] === 200 && is_array($reply['body']) ? $reply['body'] : NULL);
}

/**
 * The dashboard widget's pfB-DNS status row for a pfb_dns_status() result: the service, then DNS, DoT, DoH and DoQ, each a cell of
 * anchor (the class its icon is polled by), label, icon classes and a hover title that says why. Green: on and working; yellow: on with a
 * fault, which a degraded part is (issue #3848: the service title then names it, unless the mode already does); red: off, or pfBlockerNG
 * disabled (nothing is served). A status that claims no transport is yellow for every transport whose
 * toggle is on (plain DNS always is). A title is one line of plain text with no `||`, which the widget's AJAX payload cannot carry.
 *
 * @param array{service:string,mode:string,transports:?array<string,array<string,mixed>>,degraded?:list<array{part:string,reason:string}>} $status
 * @return list<array{anchor:string,label:string,icon:string,title:string}>
 */
function pfb_dns_widget_status(array $status): array {
	global $pfb;

	$green = 'fa-solid fa-check-circle text-success';
	$yellow = 'fa-solid fa-exclamation-circle text-warning';
	$red = 'fa-solid fa-times-circle text-danger';
	$line = static fn (string $text): string => trim((string) preg_replace('/\s*(?:[\r\n]+|\|{2,})\s*/', ' ', $text));

	$enabled = ($pfb['enable'] ?? NULL) === PfbToggle::On;
	$serviceTitle = "{$status['service']}: {$status['mode']}";
	foreach ($status['degraded'] ?? [] as $row) {
		if (!str_contains($serviceTitle, $text = pfb_dns_proxy_degraded_text($row))) {
			$serviceTitle .= "; {$text}";
		}
	}
	$cells = [[
	    'anchor' => 'PFBDNSSTATUS_service',
	    'label'  => 'pfB-DNS',
	    'icon'   => !$enabled ? $red : (($status['service'] === 'Running' && $status['transports'] !== NULL && ($status['degraded'] ?? []) === []) ? $green : $yellow),
	    'title'  => $line($serviceTitle),
	]];
	foreach (['plain' => 'DNS', 'dot' => 'DoT', 'doh' => 'DoH', 'doq' => 'DoQ'] as $key => $label) {
		$transport = $status['transports'][$key] ?? NULL;
		if ($transport === NULL) {
			$on = $key === 'plain' || pfb_dns_proxy_setting("pfb_dns_{$key}") === PfbToggle::On;
			[$icon, $title] = $on ? [$yellow, "{$label} is on, but pfB-DNS is not active"] : [$red, "{$label} is off"];
		} elseif ($transport['state'] === 'off') {
			[$icon, $title] = [$red, "{$label} is off"];
		} elseif ($transport['state'] === 'no_listener') {
			[$icon, $title] = [$yellow, "{$label}: {$transport['notice']}"];
		} else {
			$rows = $transport['rows'];
			$faulty = count(array_filter($rows, static fn (array $row): bool => $row['state'] !== 'listening'));
			[$icon, $title] = $faulty === 0
			    ? [$green, "{$label} is listening on " . implode(', ', array_unique(array_column($rows, 'interface')))]
			    : [$yellow, "{$label}: {$faulty} of " . count($rows) . ' listener rows are not confirmed listening; see the DNS General tab'];
		}
		// pfBlockerNG disabled is off whatever a proxy still listening for the pending Resolver restore says; the title says why first
		if (!$enabled) {
			[$icon, $title] = [$red, "pfBlockerNG is disabled; {$title}"];
		}
		$cells[] = ['anchor' => "PFBDNSSTATUS_{$key}", 'label' => $label, 'icon' => $icon, 'title' => $line($title)];
	}
	return $cells;
}

/**
 * The widget header's pfB-DNS row for pfb_dns_widget_status() cells: one `<tr>` of the five status cells (each icon carries its anchor
 * class, the service label in <strong>, the rest in <small>, like the IP and DNSBL rows) and a link to the DNS General tab. Titles escaped here, once.
 *
 * @param list<array{anchor:string,label:string,icon:string,title:string}> $cells
 */
function pfb_dns_widget_row(array $cells): string {
	$html = "<tr>\n";
	foreach ($cells as $i => $cell) {
		$label = $i === 0 ? "<strong>{$cell['label']}</strong>" : "<small>{$cell['label']}</small>";
		$html .= '<td style="text-align: left;" title="' . htmlspecialchars($cell['title']) . "\"><i class=\"{$cell['anchor']} {$cell['icon']}\"></i>&nbsp;&nbsp;{$label}</td>\n";
	}
	return $html . "<td><a target='_blank' rel='noopener noreferrer' href='pfblockerng/pfblockerng_dns_general.php' title='Click to open the DNS General tab'>"
	    . "<i class='fa-regular fa-rectangle-list'></i></a></td>\n</tr>\n";
}

/** The port of Unbound's loopback backend pair (P or P+1, pfb_dns_proxy_backend_port()) that the Resolver's Listen Port takes, or NULL when it takes neither. */
function pfb_dns_proxy_listen_port_conflict(): ?string {
	$listen_port = (int) config_get_path('unbound/port', 0);
	$backend = (int) pfb_dns_proxy_backend_port();
	foreach ([$backend, $backend + 1] as $own_port) {
		if ($listen_port === $own_port) {
			return (string) $own_port;
		}
	}
	return NULL;
}

/**
 * Keep what this process sets in its own copy of the configuration until write_config() stores it. Before pfSense 26.10 that is how
 * every process works. Since 26.10 a value that is set is live for every process at once, and no read takes it back (issue #5148),
 * unless the process asks for this. Call it before the first set. It is never undone: that would make what is set and not written live.
 *
 * The answer is config_read_file()'s $use_cache for a read of what is stored now: config_read_file(FALSE, pfb_config_own_copy()).
 * Before 26.10 that is a read of config.xml, as the cache may be older. On 26.10 the cache is what every process reads: a read of
 * config.xml would put that back too, and with it a change another process, such as a pfSense page, has set and is about to write.
 *
 * @return bool TRUE iff this is pfSense 26.10 or later
 */
function pfb_config_own_copy(): bool {
	if (!function_exists('config_provider_force_local')) {
		return FALSE;
	}
	config_provider_force_local(TRUE);
	return TRUE;
}

/**
 * Did config.xml fail to take the write the caller just made?
 * pfSense's write_config() answers FALSE when a rule forbids the write and -1 when config.xml could not be written. Either way
 * what this process changed in its copy is not what is stored, so the copy is read again (pfb_config_own_copy()): nothing
 * written next puts that half state into config.xml, and nothing that reads the copy (the ownership predicates, the restore's callers) takes the change
 * for made.
 *
 * @param mixed $written write_config()'s answer
 * @return bool TRUE iff the write failed (the copy is the stored state again)
 */
function pfb_dns_config_write_failed(mixed $written): bool {
	if ($written !== FALSE && $written !== -1) {
		return FALSE;
	}
	// shortcut: a re-read that fails leaves the unwritten change in this copy; the request's own read succeeded, so it is a second fault
	config_read_file(FALSE, pfb_config_own_copy());
	return TRUE;
}

/**
 * Why the DNS Resolver cannot be moved aside for pfB-DNS's Unbound mode (issue #4303), NULL when it can. The Resolver hook
 * (pfb_core_include.inc) regenerates Unbound with the Resolver on loopback and a marked clause last in Custom Options:
 * pfSense writes Custom Options after its forward-zone block, so the clause opens its own `server:`, and it sets `port: P+1` (a later
 * `port:` overrides the earlier one for every interface line without its own port, so Unbound leaves the Listen Port to pfB-DNS, which
 * also serves it on loopback), has Unbound listen on loopback port P for pfB-DNS's PROXYv2 stream (P = pfb_dns_proxy_backend_port())
 * and includes the grants pfSense writes for the interfaces pfB-DNS serves, then repeats the admin's own access-control* rows, which
 * therefore still win. An include: here is refused below: rows in an included file would escape that repeat.
 *
 * A move that cannot be made safely is refused with its reason, and Unbound keeps its port: a disabled Resolver; its Python Module on
 * (pfSense then loads that script's hook, never pfB-DNS's); a Listen Port on P or
 * P+1 (issue #4352); a directive of the admin's own in Custom Options that could take a listener, a second port or another file (any
 * `interface`, `port` or `include` line, comments aside: see pfb_dns_proxy_directive_text()); a quote or backslash left open at a
 * line's end, which Unbound rejects.
 */
function pfb_dns_proxy_move_refusal(): ?string {
	if (!is_array(config_get_path('unbound', [])) || !config_path_enabled('unbound')) {
		return 'the DNS Resolver is disabled';
	}
	if (config_path_enabled('unbound', 'python')) {
		return "the DNS Resolver's Python Module is on, and pfSense then runs its script's hook instead of pfB-DNS's; turn the Python Module off";
	}
	if (str_contains((string) base64_decode((string) config_get_path('unbound/custom_options', '')), PFB_DNS_PROXY_MARKER)) {
		return 'the DNS Resolver\'s Custom Options contain the line "' . PFB_DNS_PROXY_MARKER . '", which marks the options pfB-DNS adds itself; remove that line';
	}
	$backend = pfb_dns_proxy_backend_port();
	$own_port = pfb_dns_proxy_listen_port_conflict();
	if ($own_port !== NULL) {
		return "the DNS Resolver's Listen Port is {$own_port}, a loopback port pfB-DNS gives Unbound; set the Listen Port to another port (the default is 53)";
	}
	$custom = str_replace("\r\n", "\n", (string) base64_decode((string) config_get_path('unbound/custom_options', '')));
	[$code, $open] = pfb_dns_proxy_directive_text($custom);
	if ($open) {
		return 'a quote or a backslash in the DNS Resolver\'s Custom Options is not closed on its line, and Unbound rejects such a line: ' .
		    'close the quote or remove the backslash';
	}
	$found = pfb_dns_proxy_listener_directive($code);
	if ($found !== NULL) {
		[$class, $name] = $found;
		return "the DNS Resolver's Custom Options contain \"{$name}:\", and " . [
		    'include'   => 'every include: and include-toplevel: line is refused: pfB-DNS cannot read the file an include names, which can hold a listener; remove the line',
		    'interface' => 'every interface: line is refused (its addresses come from Network Interfaces, and a line of the admin\'s can take a reserved or LAN address): ' .
		                   'remove the line and choose the addresses in Network Interfaces',
		    'port'      => 'every port: line is refused, since pfB-DNS sets Unbound\'s port to ' . ((int) $backend + 1) . ', and the Listen Port field sets the port clients use; remove that line',
		][$class];
	}
	return NULL;
}

/**
 * The admin's Custom Options text as Unbound's lexer reads it for directive names: every comment cut out, quoted words
 * kept. Checked against unbound-checkconf 1.26.1 (`-o port`, `-o interface`, `-o include`): a `#` starts a comment only
 * outside quotes and only after a space, a tab or the start of a line (`a#b` and `a\ #x` are not comments); a quote is
 * `"` or `'`, and each is ignored inside the other; a backslash escapes the next character, inside quotes and out; a LF
 * ends a comment and a quote (a quote cannot span lines). A `#` that is not a comment stays in the text, so the scan
 * errs toward refusing.
 *
 * @return array{0:string,1:bool} the text without comments, and TRUE when a quote or a trailing backslash is left open
 *                                 on its line, which Unbound rejects
 */
function pfb_dns_proxy_directive_text(string $text): array {
	$code = '';
	$quote = '';
	$escaped = FALSE;
	$comment = FALSE;
	$token_start = TRUE;
	$open = FALSE;
	for ($i = 0, $n = strlen($text); $i < $n; $i++) {
		$c = $text[$i];
		if ($c === "\n") {
			$open = $open || (!$comment && ($quote !== '' || $escaped));
			$code .= $c;
			$quote = '';
			$escaped = FALSE;
			$comment = FALSE;
			$token_start = TRUE;
			continue;
		}
		if ($comment) {
			continue;
		}
		if ($escaped) {
			$code .= $c;
			$escaped = FALSE;
			$token_start = FALSE;
			continue;
		}
		if ($c === '\\') {
			$code .= $c;
			$escaped = TRUE;
			$token_start = FALSE;
			continue;
		}
		if ($quote !== '') {
			$code .= $c;
			if ($c === $quote) {
				$quote = '';
			}
			$token_start = FALSE;
			continue;
		}
		if ($c === '#' && $token_start) {
			$comment = TRUE;
			continue;
		}
		if ($c === '"' || $c === "'") {
			$quote = $c;
		}
		$code .= $c;
		$token_start = ($c === ' ' || $c === "\t");
	}
	return [$code, $open || (!$comment && ($quote !== '' || $escaped))];
}

/**
 * The first directive in comment-free Custom Options text that could take a listener, a second port or another file, as
 * [class, name]; NULL when there is none. A name counts when one of its hyphen-separated words is `include`, `interface`
 * or `port`: that covers `include-toplevel`, `interface-automatic`, `control-interface`, `outgoing-interface` (refused
 * too: a conservative choice, it binds nothing), `tls-port`, `https-port` and `control-port`. Only `proxy-protocol-port`
 * is left alone. Quoted words count as well, so the scan errs toward refusing.
 *
 * @return array{0:string,1:string}|null
 */
function pfb_dns_proxy_listener_directive(string $code): ?array {
	preg_match_all('/(?<![a-z0-9_-])([a-z0-9_-]+)[[:space:]]*:/i', $code, $names);
	foreach ($names[1] as $name) {
		$word = strtolower($name);
		if (preg_match('/(^|-)include(-|$)/', $word) === 1) {
			return ['include', $name];
		}
		if ($word === 'proxy-protocol-port') {
			continue;
		}
		if (preg_match('/(^|-)interface(-|$)/', $word) === 1) {
			return ['interface', $name];
		}
		if (preg_match('/(^|-)port$/', $word) === 1) {
			return ['port', $name];
		}
	}
	return NULL;
}

/**
 * What the Resolver is moved off port 53 with while pfB-DNS is on (issue #4672), in either mode and whether or not the Outpost runs: the
 * interfaces pfB-DNS serves (pfSense grants them), Unbound's backend port and its loopback address. NULL leaves it on its port: pfB-DNS
 * is not wanted, or $why says why it cannot be moved (pfb_dns_proxy_move_refusal(), or the hook's slot names another script). The admin
 * gets a notice of the reason, closed once it no longer holds; a hook not named yet is the package's to name, and gets none.
 *
 * @return ?array{interfaces: list<string>, port: string, loopback: string}
 */
function pfb_dns_resolver_takeover(?string &$why = NULL): ?array {
	$why = NULL;
	if (!pfb_dns_wanted()) {
		pfb_core_dns_notice('', PFB_DNS_MOVE_NOTICE);
		return NULL;
	}
	$why = pfb_dns_proxy_move_refusal();
	$script = (string) config_get_path('unbound/python_script', '');
	if ($why === NULL && $script === '') {
		$why = PFB_DNS_HOOK_UNNAMED;
		return NULL;
	}
	if ($why === NULL && $script !== 'pfb_core') {
		$why = "the DNS Resolver's Python Module Script is {$script}, and pfSense then runs its hook instead of pfB-DNS's; select no script";
	}
	if ($why !== NULL) {
		pfb_dns_resolver_move_notice($why);
		return NULL;
	}
	pfb_core_dns_notice('', PFB_DNS_MOVE_NOTICE);
	$interfaces = pfb_dns_proxy_tokens((string) pfb_dns_proxy_setting('pfb_dns_interface'));
	foreach (['dot', 'doh', 'doq'] as $kind) {
		if (pfb_dns_proxy_setting("pfb_dns_{$kind}") === PfbToggle::On) {
			$interfaces = array_merge($interfaces, pfb_dns_proxy_tokens((string) pfb_dns_proxy_setting("pfb_dns_{$kind}_interface")));
		}
	}
	return ['interfaces' => array_values(array_unique($interfaces)), 'port' => pfb_dns_proxy_backend_port(), 'loopback' => pfb_dns_proxy_upstream_address()];
}

/** The Resolver hook's question answered: whether pfB-DNS is on (the boot then starts Core) and the takeover. */
function pfb_dns_resolver_takeover_answer(): string {
	return (string) json_encode(['wanted' => pfb_dns_wanted(), 'takeover' => pfb_dns_resolver_takeover()]);
}

/** The notice that the Resolver keeps port 53, and why. At boot it is not sent on: nothing answers the mail server's name yet. */
function pfb_dns_resolver_move_notice(string $why): void {
	$dnsbl = PfbConfig::read('dnsbl/pfb_dnsbl') === PfbToggle::On; // the settings job never runs pfb_global(): DNSBL as config.xml stores it
	$text = pfb_dns_proxy_standalone_serves()
	    ? "pfB-DNS: {$why}. Unbound therefore answers on its port at each boot, until pfB-DNS starts" . ($dnsbl ? ', and DNSBL does not block until then' : '') .
	      '. Correct it in Services > DNS Resolver, or disable the DNS Resolver.'
	    : "pfB-DNS: {$why}. Unbound keeps its port, so pfB-DNS does not serve" . ($dnsbl ? ' and DNSBL does not block' : '') .
	      '. Correct it in Services > DNS Resolver, or turn pfB-DNS off or set it to Standalone in Firewall > pfBlockerNG > DNS > General.';
	// one row: a reason or a mode that changed replaces the standing text
	$standing = array_filter(get_notices() ?: [], static fn(array $row): bool => ($row['id'] ?? NULL) === htmlentities(PFB_DNS_MOVE_NOTICE));
	if (!in_array(htmlentities($text), array_column($standing, 'notice'), TRUE)) {
		pfb_core_dns_notice('', PFB_DNS_MOVE_NOTICE);
	}
	pfb_dns_proxy_notify(PFB_DNS_MOVE_NOTICE, $text, '/services_unbound.php', is_platform_booting());
}

/**
 * Name the Resolver hook (issue #4303) in this process's copy of config.xml: pfSense's regeneration runs
 * /var/unbound/<python_script>_include.inc with python off too, so while pfB-DNS is on, in either mode and with DNSBL on or off, the
 * script slot names it, the package's copy is staged there and each boot stages it again, and no regeneration, the boot's included, gives
 * Unbound port 53. With the Resolver disabled too: enabling it in pfSense runs nothing else of the package's. Core is refused the port
 * without it, so it is named before Core is told (issue #4798). An administrator's own script stays. Judged by $pfb (pfb_global()).
 *
 * @return bool TRUE iff config.xml's copy changed: the caller writes it
 */
function pfb_dns_resolver_hook_set(): bool {
	global $pfb;

	$hook = pfb_dns_on() ? 'pfb_core' : '';
	$stored = (string) config_get_path('unbound/python_script', '');
	$ours = !config_path_enabled('unbound', 'python') && in_array($stored, ['', 'pfb_core'], TRUE);
	$changed = pfb_dns_resolver_hook_boot($ours && $hook !== '');
	if (!$ours) {
		return $changed;
	}
	if ($hook !== '') {
		pfb_dns_resolver_hook_stage();
	} else {
		unlink_if_exists("{$pfb['dnsbldir']}/pfb_core_include.inc");
	}
	if ($stored === $hook) {
		return $changed;
	}
	config_set_path('unbound/python_script', $hook);
	return TRUE;
}

/**
 * Register, in this process's copy of config.xml, the command that stages the Resolver hook before rc.bootup starts Unbound, or drop it. A
 * RAM-disk /var boots with an empty /var/unbound, at the very boot that turns the RAM disk on, so it is registered whatever /var is now.
 *
 * @return bool TRUE iff something changed
 */
function pfb_dns_resolver_hook_boot(bool $want): bool {
	$command = '/usr/local/pkg/pfblockerng/pfblockerng.sh dnsbl_cache restore';
	$ours = static fn($row): bool => str_contains((string) (is_array($row) ? ($row['cmd'] ?? '') : $row), 'pfblockerng.sh dnsbl_cache restore');
	$changed = FALSE;
	// the command pfSense runs, and its row in the Shellcmd package's list
	foreach (['system/earlyshellcmd' => $command, 'installedpackages/shellcmdsettings/config' => ['cmd' => $command,
	    'cmdtype' => 'earlyshellcmd', 'description' => 'pfBlockerNG DNS Resolver hook earlyshellcmd. DO NOT EDIT/DELETE!']] as $path => $entry) {
		$rows = (array) (config_get_path($path) ?: []);
		$found = array_filter($rows, $ours);
		if ($want !== ($found !== [])) {
			config_set_path($path, $want ? [...$rows, $entry] : array_values(array_diff_key($rows, $found)));
			$changed = TRUE;
		}
	}
	return $changed;
}

/** Stage the package's Resolver hook where pfSense loads it, whole: pfSense lints it and then require_once's it. */
function pfb_dns_resolver_hook_stage(): void {
	global $pfb;

	$source = (string) @file_get_contents(__DIR__ . '/pfb_core_include.inc');
	$staged = "{$pfb['dnsbldir']}/pfb_core_include.inc";
	if ($source === '' || @file_get_contents($staged) === $source) {
		return;
	}
	$new = "{$staged}." . getmypid();
	if (@file_put_contents($new, $source) !== strlen($source) || !@rename($new, $staged)) {
		@unlink($new);
		pfb_logger("\npfB-DNS's Resolver hook could not be written to {$staged}", 2);
	}
}

/** pfb_dns_resolver_hook_set(), written: for the Update, the install and the HA receive (the pages' saves have their own write). */
function pfb_dns_resolver_hook_write(): void {
	if (pfb_dns_resolver_hook_set()) {
		pfb_dns_config_write_failed(write_config('pfBlockerNG: the Resolver hook follows pfB-DNS'));
	}
}

/**
 * Name the Resolver hook again while pfB-DNS is on and nothing is named: each save of pfSense's DNS Resolver page with its Python Module off
 * deletes python_script. Its Apply then regenerates Unbound without the hook, which the Outpost sees (listeners.recheck) and asks about
 * (pfb_core_unbound()); the maintenance finds a save that was not applied. A write that fails is tried again by the next of these.
 *
 * @param ?callable(): bool $skip asked only when there is something to name: TRUE leaves it to the next run (an Update names it itself)
 */
function pfb_dns_resolver_hook_keep(?callable $skip = NULL): void {
	if (!pfb_dns_on() || (string) config_get_path('unbound/python_script', '') !== '' || ($skip !== NULL && $skip())) {
		return;
	}
	pfb_config_own_copy();	// issue #5148: own copy and cached read, as pfb_global(); Core's dns_unbound verb runs no pfb_global()
	config_read_file(FALSE, TRUE);
	pfb_dns_resolver_hook_write();
}

// Unbound python configuration file. issue #3770: Unbound never loads the DNSBL module (Core's pfB-DNS hosts it), and #4303 removed
// the upstream observer: Unbound runs no pfBlockerNG python at all, and the script an earlier version stored ('pfb_unbound' or the
// observer) is removed below. pfB-DNS moves the Resolver at runtime (pfb_core_unbound()), never in config.xml; the python_script slot
// names the Resolver hook (python off) while pfB-DNS is on.
function pfb_unbound_python($mode) {
	global $pfb;
	pfb_global();

	// Reload config.xml to get any recent changes
	config_read_file(FALSE, TRUE);

	$pfb['python_removal_failed'] = FALSE;

	// Remove python settings from DNS Resolver configuration (only ours: the observer or the module an earlier version stored)
	if (config_path_enabled('unbound', 'python') &&
	    in_array(config_get_path('unbound/python_script'), ['pfb_unbound', PFB_DNS_PROXY_OBSERVER], TRUE)) {
		config_del_path('unbound/python');
		config_set_path('unbound/python_order', '');
		config_set_path('unbound/python_script', '');

		$log = 'Removing pfBlockerNG Unbound python script settings';
		pfb_logger("\n{$log}", 1);
		if (pfb_dns_config_write_failed(write_config("pfBlockerNG: {$log}"))) {
			// Stored and loaded as before: Unbound keeps its script, so nothing below unmounts its libraries and a package removal stops
			$pfb['python_removal_failed'] = TRUE;
			pfb_logger("\nNot completed: config.xml could not be written, so the DNS Resolver still loads the pfBlockerNG Unbound python script; the next apply retries", 2);
		}
	}

	if (!pfb_dns_wanted()) {
		// a refused move stands only while pfB-DNS is on
		pfb_core_dns_notice('', PFB_DNS_MOVE_NOTICE);
	}
	pfb_dns_resolver_hook_write();

	if ($mode == 'enabled') {
		// DNSBL on: pfB-DNS takes its settings and data from Core (#3977); the client metrics permission stays local
		pfb_metrics_client_apply();
	}

	else {
		$mode = 'disabled';
	}

	// Set flag to unmount python folders after the next reboot is completed to avoid crashing Unbound
	if ($mode == 'disabled' && empty($pfb['python_removal_failed'])) {
		$pfb['dnsbl_python_unmount'] = TRUE;
	}
	return FALSE;
}


// Unbound python unmount
function pfb_unbound_python_unmount() {
	global $pfb;

	// Unmount lib and bin folders
	$base_py = '/usr/local';

	$log = '';
	foreach (array('/bin', '/lib') as $dir) {
		$validate = exec("/sbin/mount 2>/dev/null | {$pfb['grep']} " . escapeshellarg("{$pfb['dnsbldir']}{$base_py}{$dir}") . " 2>&1");
		if (!empty($validate)) {
			$log .= "\n  Unmounting: /usr/local{$dir}";
			exec("/sbin/umount -t nullfs " . escapeshellarg("{$pfb['dnsbldir']}{$base_py}{$dir}") . " 2>&1", $output, $retval);
			if ($retval != 0) {
				$log .= "\n  Failed to unmount [ {$pfb['dnsbldir']}{$base_py}{$dir} ]!";
			}
		}

		foreach (array( "/usr/local{$dir}", '/usr/local', '/usr') as $folder) {
			if (is_dir("{$pfb['dnsbldir']}{$folder}")) {
				$log .= "\n  Removing: {$pfb['dnsbldir']}{$folder}";
				@rmdir("{$pfb['dnsbldir']}{$folder}");
			}

			// Delete remaining subfolders on next loop
			if ($dir == '/bin') {
				break;
			}
		}
	}

	if (!empty($log)) {
		pfb_logger("\nRemoving Unbound python mounts:{$log}\n", 1);
	}
}


function pfb_dnsbl_accounting_failure(?bool $retry_recorded = NULL): void {
	global $pfb;

	$pfb['dnsbl_publish_failed'] = TRUE;
	$pfb['dnsbl_accounting_failed'] = TRUE;
	$retry = "{$pfb['dnsbl_file']}.reload";
	$retry_recorded ??= (@file_get_contents($retry) === 'accounting' || pfb_unbound_py_atomic_write_root($retry, 'accounting'));
	if (!$retry_recorded) {
		$notice = "DNSBL accounting retry could not be recorded [ {$retry} ]. Repair the marker or storage, then run Force Parse.";
		pfb_logger("\n{$notice}", 2);
		file_notice('pfBlockerNG DNSBL', $notice, 'pfBlockerNG', '/pfblockerng/pfblockerng_dnsbl.php', 2);
	}
	// issue #4598: no pending mark: the apply fails, and Core owes it
}


// Function to Start Unbound
function pfb_stop_start_unbound() {
	global $g, $pfb;

	// TRUE only after the supervisor's completion record has been validated. Pre-start,
	// supervision, and expiry failures leave it FALSE.
	$final = array('start_completed' => FALSE);
	$pidfile = "{$g['varrun_path']}/unbound.pid";
	$term_by_name = !isvalidpid($pidfile);
	if (!$term_by_name) {
		pfb_logger("\nStopping Unbound Resolver", 1);
		sigkillbypid($pidfile, 'TERM');
	}

	// If unbound is still running, wait up to PFB_UNBOUND_STOP_WAIT seconds for it to terminate.
	for ($i=1; $i <= PFB_UNBOUND_STOP_WAIT; $i++) {
		if (is_process_running('unbound')) {
			if ($term_by_name) {
				pfb_logger("\nStopping Unbound Resolver", 1);
				sigkillbyname('unbound', 'TERM');
				$term_by_name = FALSE;
			}
			pfb_logger('.', 1);
			sleep(1);
		} else {
			pfb_logger("\nUnbound stopped in {$i} sec.", 1);
			break;
		}
	}

	// issue #3055: the bounded wait above can expire with Unbound still up (a large DNSBL
	// keeps it inside pythonmod init); starting anyway double-binds :53.
	if (is_process_running('unbound')) {
		pfb_logger("\nUnbound did not stop in " . PFB_UNBOUND_STOP_WAIT .
			" sec; escalating to KILL", 2);
		sigkillbyname('unbound', 'KILL');
		for ($i=1; $i <= PFB_UNBOUND_KILL_WAIT; $i++) {
			if (!is_process_running('unbound')) {
				pfb_logger("\nUnbound killed after {$i} sec.", 2);
				break;
			}
			sleep(1);
		}
		// ponytail: process-liveness only. 'bind' is really about :53 and a socket can
		// outlive the pid -- add a `sockstat -46l` check here if the double-bind is ever
		// seen with no surviving unbound process.
		if (is_process_running('unbound')) {
			$final['result'] = array('Unbound could not be stopped; Resolver not restarted');
			$final['retval'] = PFB_UNBOUND_STOP_FAILED;
			pfb_logger("\nUnbound still running after TERM and KILL; not starting a " .
				"second instance. Resolver NOT restarted", 2);
			return $final;
		}
	}

	// Remove Unbound python mounts
	if ($pfb['dnsbl_python_unmount']) {
		pfb_unbound_python_unmount();
	}

	// issue #3515: this restart only reloads the Resolver's configuration; a Resolver the admin disabled stays stopped
	if (config_get_path('unbound') !== NULL && !config_path_enabled('unbound')) {
		pfb_logger("\nThe DNS Resolver is disabled: Unbound is not started", 1);
		return array('start_completed' => TRUE, 'retval' => 0, 'result' => array());
	}

	pfb_logger("\nStarting Unbound Resolver", 1);
	$outfile = @tempnam(sys_get_temp_dir(), 'pfbus');
	if ($outfile === FALSE) {
		$final['result'] = array('could not stage Unbound start output');
		$final['retval'] = -1;
		pfb_logger("\nUnbound Resolver start could not stage output; not run", 2);
		return $final;
	}

	$ready = "{$outfile}.ready";
	$release = "{$outfile}.release";
	$command_started = "{$outfile}.started";
	$done = "{$outfile}.done";
	$proc = NULL;
	$pid = 0;
	$group_ready = FALSE;
	$retval = NULL;
	$failure = '';
	$expired = FALSE;
	$start_ack_deadline = NULL;
	$deadline = NULL;

	// issue #3663: KILL only queues the signal; wait (one more grace at most) until the
	// killed members have exited and been reaped, and log any that outlast it.
	$await_group_gone = static function (int $pid): void {
		$deadline = hrtime(TRUE) + (PFB_HOOK_KILL_GRACE * 1000000000);
		while (@posix_kill(-$pid, 0)) {
			if (hrtime(TRUE) >= $deadline) {
				pfb_logger("\nUnbound start process group {$pid} still present " .
					PFB_HOOK_KILL_GRACE . 's after KILL', 2);
				return;
			}
			usleep(10000);
		}
	};

	// A successful Unbound daemon creates its own session and leaves this group.
	// Any ordinary helper stays with the launcher, so expiry can reap the whole tree.
	$stop_group = static function (&$proc, int $pid, bool $group_ready) use ($await_group_gone): void {
		if (!is_resource($proc) || $pid <= 0) {
			return;
		}
		if ($group_ready) {
			@posix_kill(-$pid, 15);
		} else {
			@proc_terminate($proc, 15);
		}

		$grace_deadline = hrtime(TRUE) + (PFB_HOOK_KILL_GRACE * 1000000000);
		while (is_resource($proc) && hrtime(TRUE) < $grace_deadline) {
			$status = @proc_get_status($proc);
			if (!is_array($status) || !$status['running']) {
				@proc_close($proc);
				$proc = NULL;
				break;
			}
			usleep(10000);
		}
		if (is_resource($proc)) {
			if ($group_ready) {
				@posix_kill(-$pid, 9);
			}
			@proc_terminate($proc, 9);
			@proc_close($proc);
			$proc = NULL;
			$await_group_gone($pid);
			return;
		}

		// Once the group leader is reaped, a still-live group is made solely of
		// descendants; wait out their TERM grace, then kill any that ignored it.
		if (!$group_ready || !@posix_kill(-$pid, 0)) {
			return;
		}
		while (hrtime(TRUE) < $grace_deadline) {
			if (!@posix_kill(-$pid, 0)) {
				return;
			}
			usleep(10000);
		}
		@posix_kill(-$pid, 9);
		$await_group_gone($pid);
	};

	try {
		foreach (array('proc_open', 'proc_get_status', 'posix_setpgid', 'posix_getpgid', 'posix_kill') as $required) {
			if (!function_exists($required)) {
				throw new RuntimeException("{$required}() unavailable; Unbound start not run");
			}
		}

		// The child establishes its own process group, publishes readiness, then waits
		// for the parent to verify that group before executing the configured command.
		$launcher_code =
			'if (!posix_setpgid(0, 0)) { exit(126); } ' .
			'$pid = getmypid(); putenv("PFB_UNBOUND_START_PGID={$pid}"); ' .
			'$ready_tmp = $argv[1] . ".new"; ' .
			'if (@file_put_contents($ready_tmp, (string) $pid) === FALSE || ' .
			'!@rename($ready_tmp, $argv[1])) { exit(126); } ' .
			'$barrier_deadline = hrtime(TRUE) + ((int) $argv[4] * 1000000000); ' .
			'while (!file_exists($argv[2])) { ' .
			'if (hrtime(TRUE) >= $barrier_deadline) { exit(125); } usleep(1000); } ' .
			'$started_tmp = $argv[5] . ".new"; ' .
			'if (@file_put_contents($started_tmp, "1") === FALSE || ' .
			'!@rename($started_tmp, $argv[5])) { exit(126); } ' .
			'passthru($argv[3], $status); ' .
			'$done_tmp = $argv[6] . ".new"; ' .
			'if (@file_put_contents($done_tmp, (string) $status) === FALSE || ' .
			'!@rename($done_tmp, $argv[6])) { exit(126); } ' .
			'$linger_deadline = hrtime(TRUE) + ((int) $argv[4] * 1000000000); ' .
			'while (hrtime(TRUE) < $linger_deadline) { usleep(10000); } exit($status);';
		$descriptors = array(
			0 => array('file', '/dev/null', 'r'),
			1 => array('file', $outfile, 'a'),
			2 => array('file', $outfile, 'a'),
		);
		$pipes = array();
		$php_cli = (string) ($pfb['php'] ?? (PHP_BINDIR . '/php'));
		$setup_deadline = hrtime(TRUE) + (PFB_UNBOUND_START_SETUP_WAIT * 1000000000);
		$proc = @proc_open(array(
			$php_cli,
			'-r',
			$launcher_code,
			'--',
			$ready,
			$release,
			PFB_UNBOUND_START_CMD,
			(string) (PFB_UNBOUND_START_SETUP_WAIT + PFB_HOOK_KILL_GRACE),
			$command_started,
			$done,
		), $descriptors, $pipes);
		if (!is_resource($proc)) {
			throw new RuntimeException('could not launch supervised Unbound start');
		}

		$status = proc_get_status($proc);
		$pid = (int) $status['pid'];
		while (!file_exists($ready)) {
			$status = proc_get_status($proc);
			if (!$status['running']) {
				$retval = (int) $status['exitcode'];
				break;
			}
			if (hrtime(TRUE) >= $setup_deadline) {
				$failure = 'Unbound start process-group setup TIMED OUT after ' .
					PFB_UNBOUND_START_SETUP_WAIT . 's; not run';
				break;
			}
			usleep(1000);
		}

		if ($retval === NULL && $failure === '' && file_exists($ready)) {
			$published_pid = (int) trim((string) @file_get_contents($ready));
			$group_ready = @posix_getpgid($pid) === $pid;
			if ($published_pid !== $pid || !$group_ready) {
				$failure = 'Unbound start process-group barrier verification failed';
			} elseif (!@touch($release)) {
				$failure = 'Unbound start process-group barrier release failed';
			} else {
				$start_ack_deadline = hrtime(TRUE) + (PFB_UNBOUND_START_SETUP_WAIT * 1000000000);
			}
		}

		while ($retval === NULL && $failure === '' && !file_exists($command_started)) {
			if ($start_ack_deadline === NULL) {
				$failure = 'Unbound command-start acknowledgement deadline not armed';
				break;
			}
			$status = proc_get_status($proc);
			if (!$status['running']) {
				$retval = (int) $status['exitcode'];
				break;
			}
			if (hrtime(TRUE) >= $start_ack_deadline) {
				$failure = 'Unbound command-start acknowledgement TIMED OUT after ' .
					PFB_UNBOUND_START_SETUP_WAIT . 's; not run';
				break;
			}
			usleep(1000);
		}
		if ($retval === NULL && $failure === '' && file_exists($command_started)) {
			$deadline = hrtime(TRUE) + (PFB_UNBOUND_START_WAIT * 1000000000);
		}

		while ($retval === NULL && !$expired && $failure === '' && !file_exists($done)) {
			if ($deadline === NULL) {
				$failure = 'Unbound start deadline not armed';
				break;
			}
			$status = proc_get_status($proc);
			if (!$status['running']) {
				$retval = (int) $status['exitcode'];
				break;
			}
			if (hrtime(TRUE) >= $deadline) {
				$expired = TRUE;
				break;
			}
			usleep(10000);
		}
		if ($retval === NULL && !$expired && $failure === '' && file_exists($done)) {
			$done_status = trim((string) @file_get_contents($done));
			if (preg_match('/^[0-9]+$/D', $done_status) !== 1) {
				$failure = 'Unbound start completion status invalid';
			} else {
				$retval = (int) $done_status;
				$final['start_completed'] = TRUE;
			}
		}

		if (!$final['start_completed'] && $retval === 0 && $failure === '') {
			$failure = 'Unbound start supervisor exited without a valid completion status';
		}
		if ($expired) {
			$group_ready = $group_ready || @posix_getpgid($pid) === $pid;
			$stop_group($proc, $pid, $group_ready);
			$retval = 124;
		} elseif ($failure !== '') {
			$group_ready = $group_ready || @posix_getpgid($pid) === $pid;
			$stop_group($proc, $pid, $group_ready);
			$retval = -1;
		} elseif ($group_ready) {
			// Reap the supervisor and any completed command's non-daemon helpers.
			$stop_group($proc, $pid, TRUE);
		} elseif (is_resource($proc)) {
			@proc_close($proc);
			$proc = NULL;
		}
	} catch (Throwable $error) {
		$failure = $error->getMessage();
		$retval = -1;
	} finally {
		if (is_resource($proc)) {
			$group_ready = $group_ready || ($pid > 0 && @posix_getpgid($pid) === $pid);
			$stop_group($proc, $pid, $group_ready);
		}
		$raw = (string) @file_get_contents($outfile);
		@unlink("{$done}.new");
		@unlink($done);
		@unlink($release);
		@unlink("{$command_started}.new");
		@unlink($command_started);
		@unlink("{$ready}.new");
		@unlink($ready);
		@unlink($outfile);
	}

	if ($failure !== '') {
		$raw .= ($raw !== '' && !str_ends_with($raw, "\n") ? "\n" : '') . "{$failure}\n";
		pfb_logger("\n{$failure}", 2);
	}
	$final['result'] = ($raw === '') ? array() : explode("\n", $raw);
	if (end($final['result']) === '') {
		array_pop($final['result']);
	}
	$final['retval'] = (int) ($retval ?? -1);

	if ($final['retval'] === 124 && !$final['start_completed']) {
		pfb_logger("\nUnbound Resolver start TIMED OUT after " . PFB_UNBOUND_START_WAIT .
			"s and was killed", 2);
	}
	return $final;
}


// issue #3770: liveness of the process hosting the DNSBL module. Only the DNS proxy hosts it, and only while it owns the
// Resolver with DNSBL on; Unbound never does, whatever its process, its unbound.conf or its python keys say. The dashboard
// widget shares it.
function pfb_unbound_py_host_running(): bool {
	return pfb_dns_proxy_hosts_module() && pfb_dns_proxy_launched();
}

/*
 * issue #2879: wrap one composed `unbound-control` command in the bounded-wait seam.
 * timeout(1) stays in its DEFAULT (reaper) mode: unbound-control is a transient
 * request/response helper spawned through chroot(8), so an expiry must kill the whole
 * tree -- --foreground would signal chroot alone and orphan a blocked unbound-control,
 * whose inherited stdio could even hold exec()'s capture pipe open
 * (docs/misc/external-process-waits.md "Choosing the mode"). SIGTERM first, SIGKILL after
 * PFB_HOOK_KILL_GRACE, so a TERM-ignoring child still leaves nothing behind. $cmd arrives
 * complete, redirections included, and is never re-quoted here; $budget clips the deadline
 * for a batch caller and is floored at one second so a degenerate value cannot disable the
 * bound. $pfb['timeout'] is the established off-appliance injection point.
 */
function pfb_unbound_control_cmd(string $cmd, ?int $budget = NULL): string {
	global $pfb;

	$timeout_esc = escapeshellarg($pfb['timeout'] ?? '/usr/bin/timeout');

	return "{$timeout_esc} -s TERM -k " . PFB_HOOK_KILL_GRACE . ' ' .
		max(1, $budget ?? PFB_UNBOUND_CONTROL_WAIT) . " {$cmd}";
}

/*
 * issue #2879: run one bounded control command and NAME what happened. Returns 124 when
 * the deadline expired (killed), -1 when the wrapper never launched, else the control
 * command's own exit status -- so an expiry is never conflated with a non-zero reply, and
 * neither is ever read as success. $label is the operator-facing name of the command.
 * $lines is handed straight to exec(), preserving its append-to-an-existing-array
 * contract. $log_nonzero is FALSE for a site that reports the command's own output itself.
 */
function pfb_unbound_control_exec(string $cmd, string $label, ?array &$lines = NULL,
    bool $log_nonzero = TRUE, ?int $budget = NULL): int {

	$secs   = max(1, $budget ?? PFB_UNBOUND_CONTROL_WAIT);
	$status = 0;
	if (exec(pfb_unbound_control_cmd($cmd, $secs), $lines, $status) === FALSE && $status === 0) {
		// exec() itself failed to launch (fork/pipe).
		$status = -1;
	}

	if ($status === 124) {
		pfb_logger("\nUnbound control [ {$label} ] TIMED OUT after {$secs}s and was killed", 2);
	}
	elseif ($status === -1) {
		pfb_logger("\nUnbound control [ {$label} ] could not be run", 2);
	}
	elseif ($status !== 0 && $log_nonzero) {
		pfb_logger("\nUnbound control [ {$label} ] FAILED (exit {$status})", 2);
	}

	return $status;
}



// ADR-61: is DNSBL caught up with what it was told to become? #3977: pfB-DNS takes the DNSBL data from Core on its own, so DNSBL
// is converged while pfB-DNS hosts the module and runs. Reused by pfb_reload_unbound()'s apply-stage writer/clearer and by the maintenance.
function pfb_dnsbl_converged(): bool {
	return pfb_unbound_py_host_running();
}

// ADR-61: the DNSBL apply-stage writer/clearer decision, shared by every point in
// pfb_reload_unbound() where convergence might settle (the data fast path's own
// success return, and the shared restart path's completion). Kept separate from
// pfb_dnsbl_converged() so it stays directly unit-testable.
function pfb_dnsbl_apply_ledger_update(): bool {
	global $pfb;

	$converged = pfb_dnsbl_converged();
	if ($converged) {
		pfb_sync_status_close('dnsbl', 'dnsbl', 'apply', $pfb['outpostdir']);
	} else {
		// issue #3770: DNSBL runs only through pfB-DNS, so while pfB-DNS is requested but not active nothing blocks
		pfb_sync_status_open('dnsbl', 'dnsbl', 'apply',
			pfb_dns_proxy_hosts_module()
			    ? 'DNSBL apply not converged -- the DNS proxy is not fully live; see error.log'
			    : 'DNSBL is not blocking: pfB-DNS is not active yet (see the pfB-DNS status and the notices)',
			$pfb['outpostdir']);
	}
	return $converged;
}

// ADR-65: surface a still-open DNSBL snapshot parse-stage ledger entry (the decider's
// ledger in Core's GetDNSStatus -- a snapshot file Core could not load, issue #4303) as a
// GUI file_notice, the same visibility the MaxMind/VIP credential notices get
// (issue #331 pattern). Read-only; never writes the ledger. Returns TRUE iff a
// notice fired.
function pfb_dnsbl_manifest_failure_notice(): bool {
	global $pfb;

	foreach (pfb_py_sync_status_list_open(pfb_dns_core_status()['dnsbl']['ledger'] ?? NULL) as $entry) {
		if ($entry['stage'] === 'parse' && basename($entry['item']) === basename($pfb['dnsbl_snapshot'])) {
			$manifest_notice = "DNSBL snapshot not loaded: {$entry['message']}";
			pfb_logger("\n{$manifest_notice}", 2);
			file_notice('pfBlockerNG DNSBL', $manifest_notice, 'pfBlockerNG', '/pfblockerng/pfblockerng_dnsbl.php', 2);
			return TRUE;
		}
	}

	return FALSE;
}

// Reload Resolver. $datapath signals a pure DNSBL-DATA update (feed/cron or a #51 custom-list edit). When the DNS proxy hosts the
// module (pfB-DNS) and runs and no config change is pending, pfB-DNS takes the data from Core itself (#3977) and this returns TRUE
// without a restart. Any other case restarts; FALSE = the restart failed (resolver broken).
function pfb_reload_unbound($mode, $pfbpython=FALSE, $datapath=FALSE, ?callable $apply_ledger = NULL) {
	global $g, $pfb;
	$apply_ledger ??= static function (): bool {
		return pfb_dnsbl_apply_ledger_update();
	};

	$final = array();
	$type = '';
	if ($mode == 'enabled') {
		$type = ' (DNSBL)';
	}

	// DATA FAST PATH (no restart). #3977: pfB-DNS polls Core for the DNSBL data, so a data-only update while the DNS proxy hosts
	// the module and is up, with NO config change staged (a pending unbound.tmp or an unmount-in-progress means the resolver config
	// changed -> restart), has nothing left to do here. Otherwise fall through to the restart path below.
	if ($datapath &&
	    $mode == 'enabled' &&
	    pfb_unbound_py_host_running() &&
	    !pfb_dns_proxy_dnsbl_restart_wanted() &&
	    empty($pfb['dnsbl_python_unmount']) &&
	    !file_exists("{$pfb['dnsbldir']}/unbound.tmp")) {
		pfb_logger("\nReloading Unbound Resolver{$type} [ pfB-DNS takes the data from Core ]", 1);
		$apply_ledger();
		return TRUE;
	}

	if ($mode == 'enabled' && is_process_running('unbound') && !$pfb['dnsbl_python_unmount'] && !$pfbpython) {

		$log = "\nReloading Unbound Resolver{$type}";
		pfb_logger($log, 1);
	}

	$final = pfb_stop_start_unbound();
	pfb_logger('.', 1);

	// issue #3094: a refused stop is not a config fault -- the quarantine/rollback/retry
	// below would trash a good config and retry a stop that already failed. The callee
	// has logged the reason and the shared else-arm logs it again, so say only what is new.
	if ($final['retval'] === PFB_UNBOUND_STOP_FAILED) {
		pfb_logger("\nDNSBL {$mode} FAIL  *** Resolver could not be stopped; " .
			"config left unchanged ***\n", 2);
	}
	elseif ($final['retval'] === 124) {
		pfb_logger("\nDNSBL {$mode} FAIL  *** Resolver start timed out or returned status 124; " .
			"config left unchanged ***\n", 2);
	}
	elseif (!$final['start_completed']) {
		pfb_logger("\nDNSBL {$mode} FAIL  *** Resolver start did not complete; " .
			"config left unchanged ***\n", 2);
	}
	elseif ($final['retval'] != 0) {

		@copy("{$pfb['dnsbldir']}/unbound.conf", "{$pfb['dnsbldir']}/unbound.conf.error");
		if ($mode == 'enabled') {
			$log = "\nDNSBL {$mode} FAIL  *** Fix error(s) and run an Update (Run Scope: DNSBL)! ***\n";
			if (file_exists("{$pfb['dnsbldir']}/unbound.bk")) {
				@rename("{$pfb['dnsbldir']}/unbound.bk", "{$pfb['dnsbldir']}/unbound.conf");
			}
			pfb_logger("{$log}", 2);
		}
		else {
			$log = "\nDNSBL {$mode} - Unbound conf update FAIL *** Fix error(s) and run an Update (Run Scope: DNSBL)! ***\n";
			pfb_logger("{$log}", 2);
		}

		$log = htmlspecialchars(implode("\n", $final['result']));
		pfb_logger("\n\n====================\n\n{$log}\n\n====================\n\n", 2);
		$final = pfb_stop_start_unbound();
	}

	// issue #3896: the pass staged the chroot before it rewrote unbound.conf; now that Unbound has started from its conf, or from
	// the one rolled back above, the retired module files go unless that conf still names the module.
	exec('/usr/local/pkg/pfblockerng/pfblockerng.sh dnsbl_cache retire >/dev/null 2>&1');

	// Only a completed successful command can own the daemon observed here. A failed or
	// incomplete start may race with an unrelated external restart (#3100).
	if ($final['start_completed'] && $final['retval'] === 0 && is_process_running('unbound')) {
		pfb_logger('.', 1);

		$status_result = array();
		$status_retval = pfb_unbound_control_exec("{$pfb['chroot_cmd']} status 2>&1 < /dev/null",
			'status', $status_result, log_nonzero: FALSE);
		pfb_logger('.', 1);
		if ($status_retval === 0 && preg_grep("/is running.../", $status_result)) {
			pfb_logger(" completed", 1);
		}
		else {
			$log = htmlspecialchars(implode("\n", $status_result));
			pfb_logger(" Not completed.\n{$log}\n", 1);
		}
	}
	else {
		$log = htmlspecialchars(implode("\n", $final['result']));
		pfb_logger(" Not completed.\n{$log}\n", 1);
	}

	// issue #4303: Core reconfigures pfB-DNS with the Resolver (the data fast path returns above and never gets here); the ledger below
	// depends on it serving, so wait for it to be READY. Its startup notice says why one is not (pfb_dns_proxy_confirm_ready()).
	if ($mode == 'enabled' && pfb_dns_proxy_unbound_serves()) {
		pfb_logger("\nReconfiguring the DNS proxy", 1);
		if (pfb_dns_proxy_restart()) {
			pfb_logger(' completed: the DNS proxy is ready', 1);
		}
	}

	// ADR-61: mode=='enabled' is the only state DNSBL's apply is meant to converge to --
	// a deliberate 'disabled' teardown clears any stale entry rather than flagging its
	// own (expected) non-convergence as a failure.
	if ($mode == 'enabled') {
		$apply_ledger();
	} else {
		pfb_sync_status_close('dnsbl', 'dnsbl', 'apply', $pfb['outpostdir']);
	}

	return FALSE;
}


// Function to clear Unbound/DNSBL work files
function pfb_unbound_clear_work_files() {
	global $pfb;

	foreach (array( $pfb['dnsbl_cache'],
			"{$pfb['dnsbl_cache']}-wal",
			"{$pfb['dnsbl_cache']}-shm",
			"{$pfb['dnsbldir']}/unbound.bk",
			"{$pfb['dnsbldir']}/unbound.tmp",
			"{$pfb['dnsbl_file']}.bk",
			"{$pfb['dnsbl_file']}.tsp",
			"{$pfb['dnsbl_file']}.sync",
			"/tmp/dnsbl_remove*",
			"/tmp/dnsbl_add*",
			"/tmp/dnsbl_tld*") as $remove) {
		unlink_if_exists($remove);
	}
}


// Load new DNSBL updates to Unbound Resolver
function pfb_update_unbound($mode, $pfbupdate, $pfbpython) {
	global $g, $pfb;

	if ($mode == 'enabled') {
		$ext = '.bk';
	} else {
		$ext = '.*';	// Remove all DNSBL Unbound files
	}

	// Create file marker to disable DNSBL Queries daemon to avoid unbound-control collisions
	touch("{$pfb['dnsbl_file']}.sync");

	// Marker file(s) to instruct Unbound to be reloaded
	// #3977: the temporary unlocks are Core's; an Update keeps each until its expiry (issue #1508).
	if (file_exists("{$pfb['dnsbl_file']}.reload")) {

		$pfbupdate = TRUE;
		if (@file_get_contents("{$pfb['dnsbl_file']}.reload") !== 'accounting') {
			unlink_if_exists("{$pfb['dnsbl_file']}.reload");
		}
	}

	// Backup existing unbound.conf and rename new unbound.conf file
	if (!pfb_unbound_conf_publish($pfb['dnsbldir'])) {
		pfb_logger("\nDNS Resolver unbound.conf could not be backed up and replaced; the next update applies its changes\n", 2);
		// the conf Unbound starts from may still load the python module: its folders stay mounted until a patch goes live
		$pfb['dnsbl_python_unmount'] = FALSE;
	}

	// When pfBlockerNG is disabled and 'keep blocklists' is disabled.
	// Runtime values are PfbToggle enums; anything other than On is disabled.
	if ($pfb['enable'] !== PfbToggle::On && $pfb['keep'] !== PfbToggle::On && !$pfb['install']) {
		unlink_if_exists("{$pfb['dnsbl_file']}{$ext}");
	}

	// Disable DNSBL
	if (!pfb_dnsbl_active() && !$pfb['install']) {

		pfb_reload_unbound('disabled', $pfbpython);
		pfb_unbound_clear_work_files();

		// Unmount Unbound python 'lib/bin' folders after Unbound has been reloaded with the python integration enabled
		if ($pfb['dnsbl_python_unmount']) {
			pfb_unbound_python_unmount();
			unset($pfb['dnsbl_python_unmount']);
		}
		pfb_logger("\nDNSBL is disabled\n", 1);
		return;
	}

	// Load new DNSBL updates
	if (is_service_running('unbound')) {

		// A feed/cron DNSBL-DATA update needs no restart when the reload introduces NO config change ($pfbpython FALSE ->
		// unbound.conf/ini/mounts unchanged): pfB-DNS takes the data from Core (#3977). A config change ($pfbpython TRUE) ->
		// $datapath FALSE -> the restart path. No resolver cache flush: pfB-DNS answers before Unbound and clears its own
		// decision cache on a new snapshot (#3977 owner decision, 2026-11-27).
		pfb_reload_unbound($mode, $pfbpython, !$pfbpython);
	}

	// Start Unbound Service with new DNSBL Updates
	else {
		// Unbound is down -> there is nothing to swap into; always (re)start.
		pfb_reload_unbound($mode, $pfbpython);
	}

	// issue #1263: per-file sum, not cat|grep -c ^ -- differs from the old count
	// when a stored feed lacks a trailing newline (the old command welded two
	// records into one and undercounted); the sum is the correct total.
	$dnsbl_cnt = pfb_update_unbound_feed_count($pfb['dnsdir']);

	// ADR-06: the LOADED entry total, as Core reports the decider loaded it (GetDNSStatus,
	// issue #4459). The lists are not dedup/collapse/whitelist/TOP1M-pruned at build time,
	// so this value legitimately differs from (and is typically >=) the raw '*.txt' feed
	// line count; both are reported for visibility. issue #2607: no count from Core means
	// nothing is loaded.
	$dnsbl_status = pfb_dns_core_status()['dnsbl'] ?? NULL;
	$loaded_cnt = (string) (is_int($dnsbl_status['entries'] ?? NULL) ? $dnsbl_status['entries'] : 0);
	$log = "\nDNSBL update [ feed lines: {$dnsbl_cnt} | loaded entries: {$loaded_cnt} ]... completed";
	pfb_logger("{$log}", 1);

	// ADR-65: the manifest is Python's sole DNSBL source now -- surface a fail-loud
	// parse-stage ledger entry (absent/unparseable/build-failed manifest) here, the
	// same per-update-pass cadence the MaxMind/VIP notices already use.
	if (pfb_dns_proxy_hosts_module()) {
		pfb_dnsbl_manifest_failure_notice();
	}

	// ADR-48 (issue #789): emit stage=entries reject lines for any feed
	// with a nonzero per-entry tally, BEFORE clearing work files.
	pfb_emit_entry_reject_stats(is_array($dnsbl_status['rejects'] ?? NULL) ? $dnsbl_status['rejects'] : []);

	// Clear work files
	pfb_unbound_clear_work_files();
	pfb_logger("\n------------------------------------------------------------------------", 1);
}


function pfb_top1m_active_provider(): array
{
	global $pfb;
	$source = $pfb['dnsbl_top1m_type'] ?? PfbTop1mSource::Tranco;
	$key = $source instanceof PfbTop1mSource ? $source->value : (string) $source;
	return pfb_top1m_providers()[$key] ?? pfb_top1m_providers()[PfbTop1mSource::Tranco->value];
}


// Validate IPv4 IP addresses
function validate_ipv4($ipaddr) {
	if (str_contains($ipaddr, "\0")) {
		return FALSE;
	}
	if (strpos($ipaddr, '/') !== FALSE) {
		return is_subnetv4($ipaddr);
	}
	return is_ipaddrv4($ipaddr);
}


// Validate IPv6 IP addresses
function validate_ipv6($ipaddr) {
	if (str_contains($ipaddr, "\0")) {
		return FALSE;
	}
	if (strpos($ipaddr, '/') !== FALSE) {
		return is_subnetv6($ipaddr);
	}
	return is_ipaddrv6($ipaddr);
}


// Explode IP for evaluations
function ip_explode($ip) {

	$ix1	= '';
	$ix	= explode('.', $ip);
	foreach ($ix as $key => $octet) {
		if ($key != 3) {
			$ix1 .= "{$octet}.";
		}
	}
	array_unshift($ix, $ip);
	$ix[] = "{$ix1}0/24";
	$ix[] = "{$ix1}";

	return $ix;
}


/**
 * What a row of the block, permit or match log says of the address its list held, for pfb_ip_render_attribution() and, as 'ask',
 * for Core's CheckListed. $fields is in convert_ip_log()'s order, the timestamp moved to [99]. field15 is the feed without the prefix of
 * an ET IQRisk one.
 *
 * @return array{host: string, hostname: array{src: string, dst: string}, pfb_geoip: bool, field15: string, ask: array<string, string>}
 */
function pfb_ip_render_query(array $fields): array {
	global $continents;

	$in = $fields[11] == 'in';
	$host = (string) $fields[$in ? 7 : 8];
	$feed = (string) $fields[15];
	return array(
		'host'		=> $host,
		'hostname'	=> array('src' => $fields[$in ? 16 : 17], 'dst' => $fields[$in ? 17 : 16]),
		'pfb_geoip'	=> isset($continents[substr($fields[13], 0, -3)]),
		'field15'	=> strpos($feed, ':') === FALSE ? $feed : explode(':', $feed)[1],
		'ask'		=> array('action' => array('pass' => 'permit', 'match' => 'match')[$fields[3]] ?? 'block', 'list' => (string) $fields[13],
			'feed' => $feed, 'entry' => (string) $fields[14], 'address' => $host),
	);
}


/**
 * Render-time attribution of one row: whether the feed and the entry the log names still hold its address, or which do now. The page
 * keeps filtering, counters, icons and HTML. A row Core cannot be asked about renders as it was logged. 'reputation' is the /24 that
 * Reputation blocked then, 'reputation_new' the one it blocks now; '' for none (issue #5134). 'custom' is beside
 * the latter whether the group's Custom List holds the address too, else NULL.
 */
function pfb_ip_render_attribution(array $fields): array {
	global $continents;

	$rq = pfb_ip_render_query($fields);
	$row = array('host' => $rq['host'], 'hostname' => $rq['hostname'], 'pfb_geoip' => $rq['pfb_geoip'], 'field15' => $rq['field15'],
		'mask' => '', 'feed_new' => '', 'eval_new' => '', 'alias_new' => '', 'pfb_matchtitle' => '', 'custom' => NULL);
	$row['reputation'] = $row['reputation_new'] = pfb_ip_reputation_network($fields[21] ?? NULL);	// a Unified row's duplicate mark else
	// A drop by the CrowdSec bouncer's rule (#4164): no feed list or alias table holds its tables' entries
	if (in_array($fields[13], PFB_CROWDSEC_TABLES, TRUE)) {
		$row['pfb_geoip'] = FALSE;
		return $row;
	}
	$mask = static fn (string $entry): string => $fields[4] == 4 ? (strstr($entry, '/') ?: '/32') : '';

	pfb_ip_prefetch(array($rq['ask']));	// nothing is asked for a row the page has asked for with the others
	$now = pfb_ip_render_memo()[pfb_ip_render_key($rq['ask'])] ?? NULL;
	if ($now !== NULL) {
		$row['reputation_new'] = $now['reputation'];
		$row['custom'] = $now['reputation'] !== '' ? $now['custom'] : NULL;
	}
	if ($now === NULL || $now['listed']) {
		$row['mask'] = $mask($fields[14]);
	} elseif ($now['feed'] === '') {
		$row['feed_new'] = $row['eval_new'] = 'Not listed!';
		$row['pfb_matchtitle'] = 'This IP is not currently listed!';
	} else {
		$row['feed_new'] = $now['feed'];
		$row['eval_new'] = $now['entry'];
		$row['mask'] = $mask($now['entry']);
		if ($now['alias'] !== '' && $now['alias'] !== $fields[13]) {
			$row['alias_new'] = $now['alias'];
			$row['pfb_geoip'] = isset($continents[substr($now['alias'], 0, -3)]);	// the icons act on that alias
		}
	}
	return $row;
}

/** What Core answered about each row this page load asked about (pfb_ip_render_key()); NULL: it did not. */
function &pfb_ip_render_memo(): array {
	static $memo = array();
	return $memo;
}

/** @param array<string, string> $ask */
function pfb_ip_render_key(array $ask): string {
	return implode('|', $ask);
}

/**
 * Ask Core about many rows at once, each the 'ask' of pfb_ip_render_query(): pfb_ip_render_attribution() then asks nothing for them. A
 * damaged row, without an address, is not asked about: Core would refuse the others with it. Once Core gave no answer (the memo's key ''),
 * it is asked nothing more: each call may wait for its whole timeout.
 *
 * @param list<array<string, string>> $asks
 */
function pfb_ip_prefetch(array $asks): void {
	$memo = &pfb_ip_render_memo();
	$new = array();
	foreach ($asks as $ask) {
		$key = pfb_ip_render_key($ask);
		if (!array_key_exists($key, $memo) && !isset($memo['']) && is_ipaddr($ask['address'])) {
			$new[$key] = $ask;
		}
	}
	foreach (array_chunk($new, 2000, TRUE) as $rows) {	// a request well under Core's 1 MiB body limit
		$reply = pfb_core_call('CheckListed', array('rows' => array_values($rows)), NULL, PFB_CORE_PAGE_TIMEOUT);
		if ($reply['status'] == 0) {
			$memo[''] = array();
			break;
		}
		foreach (array_keys($rows) as $i => $key) {
			$now = $reply['status'] == 200 ? ($reply['body']['rows'][$i] ?? NULL) : NULL;
			$memo[$key] = is_array($now) ? array('listed' => !empty($now['listed']), 'feed' => (string) ($now['feed'] ?? ''),
				'entry' => (string) ($now['entry'] ?? ''), 'alias' => (string) ($now['alias'] ?? ''),
				'reputation' => (string) ($now['reputation'] ?? ''), 'custom' => !empty($now['custom'])) : NULL;
		}
	}
}


// Test whether a single IP literal is contained within a CIDR range. Both the IP
// and the network of the CIDR are compared in their packed (inet_pton) binary form,
// byte-for-byte over the whole bytes of the prefix plus a masked compare of the
// remainder bit. Returns TRUE when $ip lies inside $cidr, FALSE otherwise (including
// a parse failure or a family mismatch between $ip and $cidr).
function pfb_ip_in_cidr($ip, $cidr) {

	if (!is_string($ip) || $ip === '' || !is_string($cidr) || strpos($cidr, '/') === FALSE) {
		return FALSE;
	}

	$bin = @inet_pton($ip);
	if ($bin === FALSE) {
		return FALSE;
	}

	list($net, $bits) = explode('/', $cidr, 2);
	$net_bin = @inet_pton($net);
	if ($net_bin === FALSE || strlen($net_bin) !== strlen($bin)) {
		// A parse failure or a family mismatch (v4 ip vs v6 cidr or vice versa).
		return FALSE;
	}

	$bits = (int) $bits;
	$full = intdiv($bits, 8);		// whole bytes that must match exactly
	$rem  = $bits % 8;			// remaining bits in the next byte

	if ($full > 0 && substr($bin, 0, $full) !== substr($net_bin, 0, $full)) {
		return FALSE;
	}
	if ($rem !== 0) {
		$mask = (~0 << (8 - $rem)) & 0xFF;
		if ((ord($bin[$full]) & $mask) !== (ord($net_bin[$full]) & $mask)) {
			return FALSE;
		}
	}

	return TRUE;
}


// Parse the General-settings 'internal-address exemption' allowlist into a list of
// valid IP/CIDR entries. The stored value is one entry per line (also accepting
// comma/space separators); blank and invalid entries are silently dropped (only a
// valid is_ipaddr() literal or an is_subnet() CIDR survives). $ignored receives the
// count of non-blank entries that were rejected as invalid (for a neutral log line).
function pfb_feed_internal_allowlist($ignored = NULL) {

	$ignored = 0;
	$raw = PfbConfig::read('gen/pfb_feed_internal_allowlist');
	if (!is_string($raw) || $raw === '') {
		return array();
	}

	// The allowlist is stored base64-encoded, like every other pfBlockerNG textarea
	// (suppression / whitelist / custom; see pfb_text_area_decode). Decode before
	// parsing; an undecodable value yields no entries, so the filter stays fail-closed.
	$raw = (string) base64_decode($raw);

	$entries = array();
	foreach (preg_split('/[\s,]+/', $raw) as $entry) {
		$entry = trim($entry);
		if ($entry === '') {
			continue;
		}
		if (is_ipaddr($entry) || is_subnet($entry)) {
			$entries[] = $entry;
		} else {
			$ignored++;
		}
	}

	return $entries;
}


// issue #1907: one-time upgrade migration disabling pfb_py_reply when a stored
// 'on' was inert under pre-upgrade Unbound mode. It was python-gated in 3.2
// ($mode == 'enabled' && dnsbl_mode == 'dnsbl_python'), so a stored 'on' under Unbound
// mode never actually took effect -- the #1907 default-on flip would otherwise silently
// activate it on upgrade. MUST run before adr02-dnsbl-python-mode, which overwrites
// dnsbl_mode and destroys the evidence this migration reads.
//
// $dconfig is the existing DNSBL-settings 'config/0' node. Guard: 'dnsbl_mode' must be
// PRESENT and NOT 'dnsbl_python' -- key-present-and-non-python is the only reliable
// pre-upgrade-Unbound-mode evidence. A fresh-4.0 install's registry-seeded section never
// carries 'dnsbl_mode' at all (the registry pass seeds only registered keys, and
// dnsbl_mode is unregistered), so an absent key must never be treated as pre-upgrade
// evidence -- that would wrongly disable a fresh install's seeded default-on toggle.
// Returns the updated config array to persist, or NULL when nothing should change.
function pfb_python_gated_toggles_migrate($dconfig) {

	if (!is_array($dconfig) || empty($dconfig)) {
		return NULL;
	}
	if (!array_key_exists('dnsbl_mode', $dconfig) || $dconfig['dnsbl_mode'] === 'dnsbl_python') {
		return NULL;
	}

	$changed = FALSE;
	if (($dconfig['pfb_py_reply'] ?? '') === 'on') {
		$dconfig['pfb_py_reply'] = 'off';
		$changed = TRUE;
	}

	return $changed ? $dconfig : NULL;
}


// ADR-02: one-time upgrade migration for the DNSBL python-only mode. $dconfig is the
// existing DNSBL-settings 'config/0' node. Forces 'dnsbl_mode' to 'dnsbl_python' and
// 'pfb_py_block' to 'on'. Idempotent: returns NULL when both keys already carry the target
// values (or when the section is empty/absent — no prior DNSBL config = nothing to migrate).
// Returns the updated config array to persist, or NULL when nothing should change.
function pfb_dnsbl_python_migrate($dconfig) {

	if (!is_array($dconfig) || empty($dconfig)) {
		return NULL;
	}
	if (($dconfig['dnsbl_mode'] ?? '') === 'dnsbl_python' && ($dconfig['pfb_py_block'] ?? '') === 'on') {
		return NULL;
	}
	$dconfig['dnsbl_mode']   = 'dnsbl_python';
	$dconfig['pfb_py_block'] = 'on';
	return $dconfig;
}


// PFBL-03: one-time upgrade seed for the deprecated legacy DNS-TXT control sub-toggle.
// $dconfig is the DNSBL-settings 'config/0' node; DNS-TXT transport is OFF by default, so to
// avoid breaking an operator already driving control over DNS TXT, the legacy sub-toggle is
// seeded ON IFF the pre-existing config already had 'pfb_control' == 'on'. A one-shot marker
// ('pfb_control_legacy_seeded') makes this run EXACTLY ONCE, so a later save never re-enables
// a toggle the operator turned back off. Returns the updated config, or NULL when nothing
// changes (empty config, or already seeded). Slated for removal with the legacy DNS-TXT path.
function pfb_control_legacy_seed($dconfig) {

	if (!is_array($dconfig) || empty($dconfig)) {
		return NULL;
	}
	if (($dconfig['pfb_control_legacy_seeded'] ?? '') === 'on') {
		return NULL;
	}
	if (($dconfig['pfb_control'] ?? '') == 'on') {
		$dconfig['pfb_control_legacy'] = 'on';
	}
	$dconfig['pfb_control_legacy_seeded'] = 'on';
	return $dconfig;
}

/** Normalize a concrete mechanism without admitting recursive inheritance; issue #3539: junk fails safe to Null Blocking, never VIP. */
function pfb_dnsbl_mechanism_normalize(mixed $stored): string {
	return (is_string($stored) && in_array($stored, PFB_DNSBL_CONCRETE_MECHANISMS, TRUE)) ? $stored : 'disabled_log';
}

/** Project legacy VIP markers (absent, '', 'enabled' in any case) without touching explicit choices; issue #4053: the VIP response is gone, so a marker answers Null Blocking (logging), as junk does. */
function pfb_dnsbl_group_logging(mixed $stored, bool $legacy = FALSE): string {

	if ($stored === 'default') {
		return 'default';
	}

	$is_vip_marker = ($stored === NULL) || ($stored === '')
		|| (is_string($stored) && strcasecmp($stored, 'enabled') === 0);
	if ($is_vip_marker) {
		return $legacy ? 'default' : 'disabled_log';
	}

	if (is_string($stored) && in_array($stored, PFB_DNSBL_CONCRETE_MECHANISMS, TRUE)) {
		return $stored;
	}

	return 'disabled_log';
}

/** Resolve once per group/feed, before emitting Python's existing logging flags. */
function pfb_dnsbl_effective_logging(mixed $group_logging, string $global_logging, PfbDnsblGlobalMode $mode, bool $legacy = FALSE): string {
	if ($mode === PfbDnsblGlobalMode::Override) {
		return $global_logging;
	}
	$normalized = pfb_dnsbl_group_logging($group_logging, $legacy);
	return $normalized === 'default' ? $global_logging : $normalized;
}

/** issue #3291: mechanism -> Python DNSBL logging flag, shared by per-list rows and the
 * built-in manifest flag. Issue #3539: unknown input fails closed to '0' (Null Blocking, logged). */
function pfb_dnsbl_mechanism_flag(string $mechanism): string {
	return match ($mechanism) {
		'disabled_log' => '0',
		'disabled'     => '2',
		'nxdomain_log' => '3',
		'nxdomain'     => '4',
		'nodata_log'   => '5',
		'nodata'       => '6',
		default        => '0',
	};
}

/** issue #3539: the one mechanism label map every page renders, in PFB_DNSBL_CONCRETE_MECHANISMS order. */
function pfb_dnsbl_mechanism_labels(): array {
	return array(
		'disabled_log'	=> 'Null Blocking (logging)',
		'disabled'	=> 'Null Blocking (no logging)',
		'nxdomain_log'	=> 'NXDOMAIN (logging)',
		'nxdomain'	=> 'NXDOMAIN (no logging)',
		'nodata_log'	=> 'NODATA (logging)',
		'nodata'	=> 'NODATA (no logging)',
	);
}

/** issue #3539: the one mechanism help, one list item per mechanism label, shared by the DNSBL tab, the group editor and the DNSBL Category page. */
function pfb_dnsbl_mechanism_help(): string {
	$notes = array(
		'disabled_log'	=> 'answer <code>0.0.0.0</code> for A and <code>::</code> for AAAA; log the block.',
		'disabled'	=> 'answer <code>0.0.0.0</code> for A and <code>::</code> for AAAA; do not log the event.',
		'nxdomain_log'	=> 'answer NXDOMAIN and log the block.',
		'nxdomain'	=> 'answer NXDOMAIN without an event log.',
		'nodata_log'	=> 'return an empty successful answer with an SOA record; log the block.',
		'nodata'	=> 'return an empty successful answer with an SOA record, without an event log.',
	);

	$help = '<ul>';
	foreach (pfb_dnsbl_mechanism_labels() as $token => $label) {
		$help .= "<li><strong>{$label}</strong>: {$notes[$token]}</li>";
	}
	return $help . '</ul>';
}

/** Existing groups count as domain configuration even without a settings section. */
function pfb_dnsbl_policy_is_fresh_install(array $dconfig, array $groups): bool {
	return empty(pfb_gconfig_operator_view($dconfig)) && empty($groups);
}

/** @return array{mode: PfbDnsblGlobalMode, mechanism: string, legacy: bool} */
function pfb_dnsbl_policy_config(array $dconfig, array $groups): array {
	$default_mechanism = pfb_cfg_registry()['dnsbl/global_log']['default'];

	if (pfb_dnsbl_policy_is_fresh_install($dconfig, $groups)) {
		return array('mode' => PfbDnsblGlobalMode::Default, 'mechanism' => $default_mechanism, 'legacy' => FALSE);
	}

	if (array_key_exists('global_log_mode', $dconfig)) {
		$raw_mechanism = $dconfig['global_log'] ?? $default_mechanism;
		return array(
			'mode'      => PfbDnsblGlobalMode::fromStored($dconfig['global_log_mode']),
			'mechanism' => pfb_dnsbl_mechanism_normalize($raw_mechanism),
			'legacy'    => FALSE,
		);
	}

	// Preserve the released single-field policy's falsy/no-override behavior.
	$raw_mechanism   = $dconfig['global_log'] ?? NULL;
	$override_active = is_string($raw_mechanism) && !empty($raw_mechanism);
	return array(
		'mode'      => $override_active ? PfbDnsblGlobalMode::Override : PfbDnsblGlobalMode::Default,
		'mechanism' => $override_active ? pfb_dnsbl_mechanism_normalize($raw_mechanism) : 'disabled_log',
		'legacy'    => TRUE,
	);
}

/** The one Blacklist-category logging projection: absent joins the Default/Override policy, '' stays the legacy VIP marker; issue #3539. */
function pfb_dnsbl_blacklist_logging(array $blconfig): mixed {
	return $blconfig['blacklist_logging'] ?? 'default';
}

/**
 * issue #3539: the DNSBL policy fields of a settings POST in their STORED form -- the one mapping the save
 * persists with and its VIP-demand check judges. global_log/global_log_mode are already select-validated.
 * An empty gTLD selection stores $default_tlds; a selection is prefixed with ARPA and the local TLD.
 */
function pfb_dnsbl_policy_from_post(array $post, string $local_tld, array $default_tlds): array {
	$on_off = static fn(string $key): string => pfb_filter($post[$key] ?? '', PFB_FILTER_ON_OFF, 'dnsbl') ?: '';
	$text   = static fn(string $key): string => is_string($post[$key] ?? NULL) ? $post[$key] : '';	// an array-valued field is no text
	$csv    = static fn(string $key): string => implode(',', (array) ($post[$key] ?? array()));
	return array(
		'global_log'		=> $post['global_log'] ?? '',
		'global_log_mode'	=> $post['global_log_mode'] ?? '',
		'pfb_regex'		=> $on_off('pfb_regex'),
		'pfb_regex_list'	=> base64_encode($text('pfb_regex_list')),
		'pfb_idn'		=> pfb_cfg_idn_mode_write(pfb_filter($post['pfb_idn'] ?? '', PFB_FILTER_WORD, 'dnsbl')),
		'tld_allow'		=> $on_off('tld_allow'),
		'tld_wildcard'		=> $on_off('tld_wildcard'),
		'tld_wildcard_blacklist'	=> base64_encode($text('tld_wildcard_blacklist')),
		'tld_allow_gtld'	=> empty($post['tld_allow_gtld']) ? implode(',', $default_tlds) : "arpa,{$local_tld}," . $csv('tld_allow_gtld'),
		'tld_allow_cctld'	=> $csv('tld_allow_cctld'),
		'tld_allow_itld'	=> $csv('tld_allow_itld'),
		'tld_allow_bgtld'	=> $csv('tld_allow_bgtld'),
	);
}

/**
 * Return changed raw sections, or NULL for fresh/already-converted policy.
 * The marker and mechanism travel together with the legacy group conversion.
 */
function pfb_dnsbl_policy_migrate(array $sections): ?array {

	$dnsbl_path  = PFB_SECTIONS['dnsbl'];
	$groups_path = 'installedpackages/pfblockerngdnsbl/config';
	$dconfig     = is_array($sections[$dnsbl_path] ?? NULL) ? $sections[$dnsbl_path] : array();
	$raw_groups  = $sections[$groups_path] ?? NULL;
	$groups      = is_array($raw_groups) ? $raw_groups : array();

	if (pfb_dnsbl_policy_is_fresh_install($dconfig, $groups)) {
		return NULL;
	}
	if (array_key_exists('global_log_mode', $dconfig)) {
		return NULL;
	}

	$policy = pfb_dnsbl_policy_config($dconfig, $groups);
	$dconfig['global_log_mode'] = $policy['mode']->toStored();
	$dconfig['global_log']      = $policy['mechanism'];

	$changed_groups = FALSE;
	if (is_array($raw_groups)) {
		foreach ($raw_groups as $index => $group) {
			if (!is_array($group)) {
				continue;
			}
			$logging = $group['logging'] ?? NULL;
			if ($logging !== 'default' && pfb_dnsbl_group_logging($logging, TRUE) === 'default') {
				$raw_groups[$index]['logging'] = 'default';
				$changed_groups = TRUE;
			}
		}
	}

	$result = array($dnsbl_path => $dconfig);
	if ($changed_groups) {
		$result[$groups_path] = $raw_groups;
	}
	return $result;
}

/**
 * Issue #4053: the WebServer/VIP response is removed. Every stored VIP marker becomes Null Blocking (logging): the global
 * mechanism, a group's logging (absent, '' or 'enabled' in any case: after #3288's migration those mean the VIP), and an
 * explicit Blacklist logging ('' or 'enabled'). An absent Blacklist logging follows the policy and stays absent.
 * Returns the sections to write back, or NULL when nothing is stored as the VIP.
 */
function pfb_dnsbl_vip_mechanism_migrate(array $sections): ?array {

	$dnsbl_path  = PFB_SECTIONS['dnsbl'];
	$groups_path = 'installedpackages/pfblockerngdnsbl/config';
	$bl_path     = 'installedpackages/pfblockerngblacklist';
	$is_vip      = static fn(mixed $v): bool => $v === NULL || $v === '' || (is_string($v) && strcasecmp($v, 'enabled') === 0);
	$result      = array();

	$dconfig = is_array($sections[$dnsbl_path] ?? NULL) ? $sections[$dnsbl_path] : array();
	if (is_string($dconfig['global_log'] ?? NULL) && strcasecmp($dconfig['global_log'], 'enabled') === 0) {
		$dconfig['global_log'] = 'disabled_log';
		$result[$dnsbl_path] = $dconfig;
	}

	$groups = $sections[$groups_path] ?? NULL;
	if (is_array($groups)) {
		$changed = FALSE;
		foreach ($groups as $index => $group) {
			if (is_array($group) && $is_vip($group['logging'] ?? NULL)) {
				$groups[$index]['logging'] = 'disabled_log';
				$changed = TRUE;
			}
		}
		if ($changed) {
			$result[$groups_path] = $groups;
		}
	}

	$blconfig = is_array($sections[$bl_path] ?? NULL) ? $sections[$bl_path] : array();
	if (array_key_exists('blacklist_logging', $blconfig) && $is_vip($blconfig['blacklist_logging'])) {
		$blconfig['blacklist_logging'] = 'disabled_log';
		$result[$bl_path] = $blconfig;
	}

	// The unchanged sections ride along, as #3288's migration returns them; an absent one stays absent.
	return $result === array() ? NULL : $result + array_filter($sections, static fn(mixed $s): bool => $s !== array() && $s !== NULL);
}

/**
 * Initialize or migrate before validated writes/apply, never from read-only loading.
 * Fresh initialization uses registry defaults; legacy writes preserve raw bystanders.
 */
function pfb_dnsbl_policy_upgrade(): bool {

	$dnsbl_path  = PFB_SECTIONS['dnsbl'];
	$groups_path = 'installedpackages/pfblockerngdnsbl/config';
	$dconfig     = PfbConfig::readSection($dnsbl_path);
	$groups      = PfbConfig::readSection($groups_path);

	if (pfb_dnsbl_policy_is_fresh_install($dconfig, $groups)) {
		$modes = pfb_registry_section_modes([]);
		$changes = pfb_registry_pass([$dnsbl_path => $dconfig], NULL, $modes);
		PfbConfig::writeSectionSystem($dnsbl_path, $changes[$dnsbl_path]);
		write_config('pfBlockerNG: initialized DNSBL mechanism policy');
		return TRUE;
	}

	if (array_key_exists('global_log_mode', $dconfig)) {
		return FALSE;
	}

	$result = pfb_dnsbl_policy_migrate(array($dnsbl_path => $dconfig, $groups_path => $groups));
	if ($result === NULL) {
		return FALSE;
	}
	foreach ($result as $section => $blob) {
		PfbConfig::writeSectionRawSystem($section, $blob);
	}
	write_config('pfBlockerNG: migrated DNSBL global logging policy to Default/Override (issue #3288)');
	return TRUE;
}


// issue #2371: fresh-install detector for the feed-at-suffix PSL policy fields
// (dnsbl/pfb_psl_feed_private_policy, dnsbl/pfb_psl_feed_icann_policy). Same
// empty($dconfig)-on-the-operator-view idiom as pfb_schedule_migrate's $is_fresh, but
// DELIBERATELY NOT an entry in pfb_migration_registry() and NOT called from
// pfb_run_migrations(): every pfb_migration_registry() entry's write lands BEFORE
// pfb_registry_pass() re-reads the section for its own per-section NEWCFG/OLDCFG mode
// decision (issue #1921) -- seeding new keys into an otherwise-EMPTY dnsbl section
// there would flip that section's mode to OLDCFG for every OTHER registered dnsbl/*
// field before the pass ever sees it, wrongly applying an ABSENT-grandfather map meant
// only for a genuine upgrade. Confirmed against dnsbl/pfb_dnsbl_lenient (grandfather ABSENT -> 'on'; now
// dnsbl/pfb_dnsbl_parse_mode, ABSENT -> 'lenient') via an executed probe: the same latent interaction already reaches
// gen/pfb_alias_delta_mode through pfb_schedule_migrate (#2308) today, empirically
// observed to yield 'replace' instead of the intended fresh-install 'auto'. #2371 does
// not fix that pre-existing interaction; it avoids adding a second instance of it by
// keeping this seed OUTSIDE pfb_migration_registry() entirely.
//
// pfblockerng_install.inc calls this on the section read BEFORE pfb_run_migrations()/
// pfb_registry_pass() run, then -- only when it returns TRUE -- applies the seed via
// PfbConfig::writeSystem() AFTER pfb_install_registry_writeback() has already persisted
// the registry pass's own (unrelated) '' defaults for these two fields.
//
// $dconfig is the DNSBL-settings 'config/0' node, read pre-mutation. Returns TRUE iff
// the section is genuinely fresh (empty under the operator view -- issues
// #1770/#1771/#1775), else FALSE.
function pfb_psl_feed_policy_is_fresh_install($dconfig) {

	if (!is_array($dconfig)) {
		return FALSE;
	}
	return empty(pfb_gconfig_operator_view($dconfig));
}


// Rename the retired keys inside ONE flat key => value node (a scalar section, or one feed
// row). Preflight per key: old absent -> nothing to do (covers both "never had it" and
// "already migrated"); old present, new absent -> move; both present and identical -> keep
// the new key and drop the old; both present and different -> a conflict this function
// refuses to resolve. The comparison is strict on the RAW stored value, because picking a
// winner is exactly the guess issue #1898 forbids. $changed / $conflicts accumulate across
// every node so the caller's decision stays all-or-nothing.
function pfb_legacy_key_rename_node(array $node, array $keys, $where, &$changed, array &$conflicts) {

	foreach ($keys as $old => $new) {
		if (!array_key_exists($old, $node)) {
			continue;
		}
		if (array_key_exists($new, $node) && $node[$old] !== $node[$new]) {
			$conflicts[] = "{$where}: [{$old}] and [{$new}] are both present with different values";
			continue;
		}
		if (!array_key_exists($new, $node)) {
			$node[$new] = $node[$old];
		}
		unset($node[$old]);
		$changed = TRUE;
	}

	return $node;
}


// Issue #1898: the one-time forward migration off the retired PER-ROW key name(s). Pure --
// it takes the section blobs the driver read and returns the blobs to persist, or NULL for a
// no-op (fresh install, already migrated, or a conflict). Atomic across every row: one
// unresolvable pair abandons the entire migration rather than leaving a row half-renamed, and
// the notice names the two keys but never their values. issue #1921: the scalar-section half
// of #1898 (TOP1M, TLD Allow, TLD Wildcard) now lives as registry 'old_name' slots consumed
// by pfb_registry_pass(), which is per-KEY (a conflict on one key never blocks its siblings);
// this migration keeps the dynamic per-feed row key, which pfb_registry_pass() cannot reach,
// and stays all-or-nothing across its rows.
function pfb_legacy_key_rename_migrate($sections) {

	if (!is_array($sections)) {
		return NULL;
	}

	$updated   = array();
	$changed   = FALSE;
	$conflicts = array();

	foreach (PFB_LEGACY_KEY_RENAMES as $spec) {
		$blob = $sections[$spec['section']] ?? array();
		if (!is_array($blob)) {
			continue;
		}
		if ($spec['rows']) {
			foreach ($blob as $index => $row) {
				if (is_array($row)) {
					$blob[$index] = pfb_legacy_key_rename_node($row, $spec['keys'],
						"{$spec['section']}/{$index}", $changed, $conflicts);
				}
			}
		} else {
			$blob = pfb_legacy_key_rename_node($blob, $spec['keys'], $spec['section'], $changed, $conflicts);
		}
		$updated[$spec['section']] = $blob;
	}

	if (!empty($conflicts)) {
		file_notice('pfBlockerNG',
			gettext('pfBlockerNG left the legacy configuration key names in place: ')
			. implode('; ', $conflicts)
			. gettext('. Remove the stale duplicate, or set both keys to the same value, then reinstall the package.'),
			'pfBlockerNG', '/pfblockerng/pfblockerng_dnsbl.php', 2);
		return NULL;
	}

	return $changed ? $updated : NULL;
}


/** @return array<string, string> Section path => NEWCFG/OLDCFG, including DNSBL group evidence. */
function pfb_registry_section_modes(array $sections, array $dnsbl_groups = array()): array {

	$modes = array();
	foreach (PFB_SECTIONS as $section) {
		$blob = $sections[$section] ?? array();
		$modes[$section] = is_array($blob) && !empty(pfb_gconfig_operator_view($blob)) ? 'OLDCFG' : 'NEWCFG';
	}
	if (!empty($dnsbl_groups)) {
		$modes[PFB_SECTIONS['dnsbl']] = 'OLDCFG';
	}
	return $modes;
}


/**
 * pfb_registry_pass — the one registry-driven install/upgrade pass (issue #1921).
 *
 * Replaces the former seeding pass, the scalar rename migration, and the four
 * grandfather/preservation migrations (#1887 x2, ADR-22, issue #281). For every
 * registered key, in registry order: RENAME -> GRANDFATHER-MAP -> SEED, as branch
 * order within that one key -- never three separate passes over the registry.
 *
 * Mode is computed ONCE per section, before any key in that section is mutated:
 * OLDCFG iff the blob is an array and pfb_gconfig_operator_view() of it is non-empty
 * (real operator data beyond the installer's own settings_family marker); otherwise
 * NEWCFG (covers a genuinely fresh install AND a marker-only section -- #1770/#1771/
 * #1775). A non-array blob is treated as empty. gen/settings_family itself is SKIPPED
 * entirely -- it is the mode instrument pfb_settings_family_record() owns, never a
 * peer row this pass renames/maps/seeds.
 *
 * NEWCFG: the key takes its registered default -- passed once through the grandfather
 * map's own non-ABSENT entries (the ABSENT entry itself is never consulted; it
 * specifically signals an EXISTING install, which a NEWCFG section by definition is
	 * not). A registered default can collide with its own map's non-ABSENT input;
	 * materialising the raw default there would
 * mint a value only to have the very next OLDCFG pass (the section is no longer empty
 * once seeded) immediately re-map it, breaking idempotency across a fresh install's
 * first upgrade. Running the default through the SAME lookup once, up front, is a
 * no-op for every other key and a stable fixed point for these -- the registry gate's
 * fixpoint rule below then guarantees no later pass can move it again.
 *
 * OLDCFG, per key:
 *   1. RENAME (only when 'old_name' is set and the old key is present): new absent ->
 *      move the value verbatim (any type, '' and '0' included), old unset. Both present
 *      and identical (===) -> keep new, drop old. Both present and different -> keep the
 *      new key's value, LEAVE THE OLD KEY IN PLACE, and record a conflict -- per-key, not
 *      all-or-nothing; every other key in the section is still processed.
 *   2. GRANDFATHER MAP: absent -> 'grandfather'[PFB_GF_ABSENT] if declared, else fall to
 *      SEED below. Present and a string -> 'grandfather'[value] if declared, else the
 *      value unchanged (identity). Present and NOT a string -> the value untouched,
 *      never used as a map key.
 *   3. SEED: absent with no ABSENT grandfather entry -> the registered default.
 *
 * Idempotent by construction: a present key short-circuits every RENAME/GRANDFATHER
 * branch above into identity, and the registry gate (CfgRegistryGrandfatherGateTest's
 * fixpoint check) guarantees a grandfather map's OUTPUT is never also one of its own
 * non-ABSENT INPUTs, so a repeat pass can never oscillate a value. '' is a stored value,
 * not absence -- it moves and maps exactly like any other value; only genuine
 * array_key_exists() absence is treated as absence.
 *
 * After the loop, one file_notice() names every RENAME conflict's key pair (never the
 * values -- these fields hold base64 blobs) if any fired; it does not abort anything.
 *
 * Pure: takes the section blobs the driver read, returns ONLY the sections whose blob
 * differs (!==) from the input -- the caller persists exactly those.
 *
 * @param  array      $sections  Section path => blob map (same shape the former seeding
 *                                pass took).
 * @param  array|null $registry  Defaults to pfb_cfg_registry(); parameter exists only so
 *                                a fixture registry can drive the pass in tests.
 * @param  array|null $modes     Optional pre-migration section path => NEWCFG/OLDCFG map.
 * @return array                 Section path => blob map, changed sections only.
 */
function pfb_registry_pass(array $sections, ?array $registry = NULL, ?array $modes = NULL): array {

	$registry = $registry ?? pfb_cfg_registry();

	$original = array();
	foreach (PFB_SECTIONS as $section) {
		$blob = $sections[$section] ?? array();
		if (!is_array($blob)) {
			$blob = array();
		}
		$original[$section] = $blob;
	}
	$modes = $modes ?? pfb_registry_section_modes($original);

	$result    = $original;
	$conflicts = array();

	foreach ($registry as $path_key => $entry) {
		if ($path_key === 'gen/settings_family') {
			continue;
		}
		[$alias, $key] = explode('/', $path_key, 2);
		$section = PFB_SECTIONS[$alias];
		$blob    = $result[$section];
		// Migrated/received values predate this section's captured NEWCFG mode (#3649, #3770: the pfB-DNS enable and the run-once
		// marker the DNSBL migration wrote). Unset DoT choices belong to the first Resolver seed, not the registry default.
		if (($alias === 'dns_shared' && (array_key_exists($key, $blob) ||
		    in_array($key, ['pfb_dns_dot', 'pfb_dns_dot_port'], TRUE))) ||
		    (in_array($path_key, ['dns/pfb_dns', 'dns/pfb_dns_dnsbl_migrated'], TRUE) && array_key_exists($key, $blob))) {
			continue;
		}
		$map     = $entry['grandfather'] ?? array();

		// issue #1921: the registered default, stabilised through the map's own
		// non-ABSENT entries once -- a no-op unless the default itself collides with a
		// map input (see the docblock). Shared by NEWCFG's seed and OLDCFG's
		// absent-with-no-ABSENT-entry seed below, so a value freshly materialised by
		// EITHER path can never be moved again by a later OLDCFG pass once the section
		// is no longer empty.
		$default        = $entry['default'];
		$stable_default = (is_string($default) && array_key_exists($default, $map)) ? $map[$default] : $default;

		if ($modes[$section] === 'NEWCFG') {
			// The ABSENT map entry never applies here -- it specifically signals an
			// EXISTING install, which a NEWCFG section by definition is not.
			$blob[$key]      = $stable_default;
			$result[$section] = $blob;
			continue;
		}

		// OLDCFG -- 1) RENAME.
		if (isset($entry['old_name']) && array_key_exists($entry['old_name'], $blob)) {
			$old = $entry['old_name'];
			if (!array_key_exists($key, $blob)) {
				$blob[$key] = $blob[$old];
				unset($blob[$old]);
			} elseif ($blob[$key] === $blob[$old]) {
				unset($blob[$old]);
			} else {
				$conflicts[] = "{$section}: [{$old}] and [{$key}] are both present with different values";
			}
		}

		// 2) GRANDFATHER MAP, then 3) SEED.
		if (!array_key_exists($key, $blob)) {
			$blob[$key] = array_key_exists(PFB_GF_ABSENT, $map) ? $map[PFB_GF_ABSENT] : $stable_default;
		} elseif (is_string($blob[$key]) && array_key_exists($blob[$key], $map)) {
			$blob[$key] = $map[$blob[$key]];
		}
		// else: present and (non-string, or a string with no map entry) -- identity, untouched.

		$result[$section] = $blob;
	}

	if (!empty($conflicts)) {
		// The notice links the DNSBL settings page because every current 'old_name'
		// lives in that section; a future gen/ip old_name needs a per-section link.
		file_notice('pfBlockerNG',
			gettext('pfBlockerNG left the legacy configuration key names in place: ')
			. implode('; ', $conflicts)
			. gettext('. Remove the stale duplicate, or set both keys to the same value, then reinstall the package.'),
			'pfBlockerNG', '/pfblockerng/pfblockerng_dnsbl.php', 2);
	}

	$changed = array();
	foreach ($result as $section => $blob) {
		if ($blob !== $original[$section]) {
			$changed[$section] = $blob;
		}
	}
	return $changed;
}


// Whether the feed-host internal-address filter is enabled. Reads the General-settings
// 'pfb_feed_internal_filter' on/off flag. Absence uses the registered On default; present
// empty and legacy 'off' are Off. issue #1887: reads the enum through the gateway — junk
// now falls back to Off like every other toggle (it was "anything but 'off' is ON"), and
// case variants are recognised.
function pfb_feed_filter_enabled(): bool {

	return PfbConfig::read('gen/pfb_feed_internal_filter') === PfbToggle::On;
}


// Collect tracker IDs from non-pfBlockerNG filter/rule rows so both tracker generators
// can avoid minting an ID that collides with a GUI or third-party rule. Only filter/rule
// is consulted -- NAT rules carry no tracker. Rows owned by pfBlockerNG (pfb_is_managed_obj)
// are excluded so we never treat our own prior rules as foreign, preventing re-mint churn.
function pfb_collect_foreign_trackers(): array {
	$trackers = array();
	foreach (config_get_path('filter/rule', array()) as $row) {
		if (!isset($row['tracker']) || $row['tracker'] === '') {
			continue;
		}
		if (pfb_is_managed_obj($row['descr'] ?? '')) {
			continue;
		}
		$trackers[] = (int) $row['tracker'];
	}
	return $trackers;
}


// Convert unique Alias details (via ascii table number) and return a 10 digit tracker ID
function pfb_tracker($alias, $int, $text) {
	global $pfb;

	$pfbtracker	= 0;
	$real_int	= get_real_interface($int);
	$ipaddr		= get_interface_ip($int);

	if (is_ipaddrv4($ipaddr)) {
		$ipaddr = ip2long32($ipaddr);
		$subnet = find_interface_subnet($real_int);
	}
	else {
		$ipaddr = get_interface_ipv6($real_int);
		$subnet = find_interface_subnetv6($real_int);
	}

	$search		= array( '1', '2', '3', '4', '5', '6', '7', '8', '9', '0' );
	$replace	= array( 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'zero' );
	$line		= "{$alias}{$int}{$text}{$real_int}{$ipaddr}{$subnet}";
	$line		= str_replace($search, $replace, $line);

	for ($i = 0; $i < strlen($line); $i++) {
		$pfbtracker += @ord($line[$i]);
	}

	$pfbtracker = '177' . str_pad($pfbtracker, 7, '0', STR_PAD_LEFT);
	if (strlen($pfbtracker) > 10) {
        	$pfbtracker = substr($pfbtracker, 0, 10);
	}
	
	// If duplicate Tracker ID found, pre-define a Tracker ID (Starts at 1700000010).
	// Also skip IDs already in use by non-pfBlockerNG filter rules (foreign_trackerids).
	if (in_array($pfbtracker, $pfb['trackerids']) || in_array($pfbtracker, $pfb['foreign_trackerids'] ?? [])) {
		$pfbtracker = ($pfb['last_trackerid'] + 1);

		// Increment prefix (digits 1&2) and reset Last_tracker ID after 10 digits
		if (strlen($pfbtracker) > 10) {
			$tracker_prefix = substr($pfbtracker, 0, 2);
			$pfbtracker	= ($tracker_prefix + 1) . '00000010';
		}
		// Keep bumping until free in both sets (handles runs of foreign collisions).
		while (in_array($pfbtracker, $pfb['trackerids']) || in_array($pfbtracker, $pfb['foreign_trackerids'] ?? [])) {
			$pfbtracker++;
			if (strlen($pfbtracker) > 10) {
				$tracker_prefix = substr($pfbtracker, 0, 2);
				$pfbtracker	= ($tracker_prefix + 1) . '00000010';
			}
		}
		$pfb['last_trackerid'] = $pfbtracker;
	}
	
	$pfb['trackerids'][] = $pfbtracker;
	return (int)$pfbtracker;
}


// Deterministic, IP-independent firewall-rule tracker for pfBlockerNG MANAGED STATIC rules
// (ADR-37 DoT/DoQ block). Modelled on pfb_tracker() (feed rules) but keyed on the rule's
// stable 'descr' ALONE — no interface IP/subnet — so the id is identical across re-syncs and
// survives a DHCP renewal; a fresh-each-sync tracker would churn write_config()/
// filter_configure() every sync. (ADR-36 NAT redirect rules need no tracker.) Namespaced '176'
// (distinct from feed trackers '177'); 176xxxxxxx is a PAST Unix epoch (~Oct 2025) so it can
// never collide with a future GUI rule's microtime() tracker, staying under pf's uint32
// ridentifier ceiling. Duplicates step to a sequential id in the same namespace.
function pfb_managed_rule_tracker(string $descr): int {
	global $pfb;

	if (!isset($pfb['trackerids']) || !is_array($pfb['trackerids'])) {
		$pfb['trackerids'] = array();
	}

	// Char-sum the descr (digit->word first, matching pfb_tracker()'s reduction so
	// digits don't bias the sum), then '176' + 7-digit body = a 10-digit numeric id.
	$search  = array('1', '2', '3', '4', '5', '6', '7', '8', '9', '0');
	$replace = array('one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'zero');
	$line    = str_replace($search, $replace, $descr);
	$sum     = 0;
	for ($i = 0, $n = strlen($line); $i < $n; $i++) {
		$sum += ord($line[$i]);
	}
	$tracker = (int) ('176' . str_pad((string) ($sum % 10000000), 7, '0', STR_PAD_LEFT));

	// Collision -> probe DETERMINISTICALLY by re-deriving from the descr's char-sum
	// (NOT a global running counter): a colliding descr maps to the SAME id on every
	// re-sync given the same set of occupied ids — preserving the determinism this
	// tracker exists for. Stays inside the '176' + 7-digit namespace (<= uint32) via
	// the modulo, and loops past any further collision so it never returns a duplicate.
	$probe = 0;
	while (in_array($tracker, $pfb['trackerids'], TRUE) || in_array($tracker, $pfb['foreign_trackerids'] ?? [], TRUE)) {
		$probe++;
		$tracker = (int) ('176' . str_pad((string) (($sum + $probe) % 10000000), 7, '0', STR_PAD_LEFT));
	}

	$pfb['trackerids'][] = $tracker;
	return $tracker;
}


// Define firewall rule settings
function pfb_firewall_rule($action, $pfb_alias, $vtype, $pfb_log, $agateway_in='default', $agateway_out='default',
	    $aaddrnot_in='', $adest_in='', $aports_in='', $aproto_in='', $anot_in='',
	    $aaddrnot_out='', $asrc_out='', $aports_out='', $aproto_out='', $anot_out='') {

	global $pfb;
	$rule = array();
	$rule_out = NULL;

	// issue #3382: a floating rule matches on the interface traffic ENTERS, so every floating
	// auto-rule is direction 'in', outbound ones included (a floating 'out' never saw client egress).
	switch ($action) {
		case 'Deny_Both':
		case 'Deny_Outbound':
			$rule = $pfb['base_rule'];
			$rule['type'] = "{$pfb['deny_action_outbound']}";
			if ($vtype == '_v6') {
				$rule['ipprotocol'] = 'inet6';
			}
			if ($pfb['float'] === PfbToggle::On) {
				$rule['direction'] = 'in';
			}
			$rule['descr'] = "{$pfb_alias}{$pfb['suffix']}";
			if (!empty($asrc_out)) {
				$rule['source'] = array('address' => "{$asrc_out}");
			} else {
				$rule['source'] = array('any' => '');
			}
			if (!empty($asrc_out) && $anot_out == 'on') {
				$rule['source']['not'] = '';
			}
			if (!empty($aports_out)) {
				$rule['destination'] = array('address' => "{$pfb_alias}", 'port' => "{$aports_out}");
			} else {
				$rule['destination'] = array('address' => "{$pfb_alias}");
			}
			if ($aaddrnot_out == 'on') {
				$rule['destination']['not'] = '';
			}
			if (!empty($aproto_out)) {
				$rule['protocol'] = "{$aproto_out}";
			}
			if ($pfb['global_log'] === PfbToggle::On || $pfb_log == 'enabled') {
				$rule['log'] = '';
			}
			if (!empty($agateway_out) && $agateway_out != 'default') {
				$rule['gateway'] = "{$agateway_out}";
			}
			$rule['created'] = array('time' => (int)microtime(TRUE), 'username' => 'Auto');
			$pfb['deny_outbound'][] = $rule;
			$rule_out = $rule;
			if ($action != 'Deny_Both') {
				break;
			}
		case 'Deny_Inbound':
			$rule = $pfb['base_rule'];
			$rule['type'] = "{$pfb['deny_action_inbound']}";
			if ($vtype == '_v6') {
				$rule['ipprotocol'] = 'inet6';
			}
			if ($pfb['float'] === PfbToggle::On) {
				$rule['direction'] = 'in';
			}
			$rule['descr'] = "{$pfb_alias}{$pfb['suffix']}";
			$rule['source'] = array('address' => "{$pfb_alias}");
			if ($aaddrnot_in == 'on') {
				$rule['source']['not'] = '';
			}
			if (!empty($adest_in) && !empty($aports_in)) {
				$rule['destination'] = array('address' => "{$adest_in}", 'port' => "{$aports_in}");
			} elseif (!empty($adest_in) && empty($aports_in)) {
				$rule['destination'] = array('address' => "{$adest_in}");
			} elseif (empty($adest_in) && !empty($aports_in)) {
				$rule['destination'] = array('any' => '', 'port' => "{$aports_in}");
			} else {
				$rule['destination'] = array('any' => '');
			}
			if (!empty($adest_in) && $anot_in == 'on') {
				$rule['destination']['not'] = '';
			}
			if (!empty($aproto_in)) {
				$rule['protocol'] = "{$aproto_in}";
			}
			if ($pfb['global_log'] === PfbToggle::On || $pfb_log == 'enabled') {
				$rule['log'] = '';
			}
			if (!empty($agateway_in) && $agateway_in != 'default') {
				$rule['gateway'] = "{$agateway_in}";
			}
			$rule['created'] = array('time' => (int)microtime(TRUE), 'username' => 'Auto');
			$pfb['deny_inbound'][] = $rule;
			break;
		case 'Permit_Both':
		case 'Permit_Outbound':
			$rule = $pfb['base_rule'];
			$rule['type'] = 'pass';
			if ($vtype == '_v6') {
				$rule['ipprotocol'] = 'inet6';
			}
			if ($pfb['float'] === PfbToggle::On) {
				$rule['direction'] = 'in';
			}
			$rule['descr'] = "{$pfb_alias}{$pfb['suffix']}";
			if (!empty($asrc_out)) {
				$rule['source'] = array('address' => "{$asrc_out}");
			} else {
				$rule['source'] = array('any' => '');
			}
			if (!empty($asrc_out) && $anot_out == 'on') {
				$rule['source']['not'] = '';
			}
			if (!empty($aports_out)) {
				$rule['destination'] = array('address' => "{$pfb_alias}", 'port' => "{$aports_out}");
			} else {
				$rule['destination'] = array('address' => "{$pfb_alias}");
			}
			if ($aaddrnot_out == 'on') {
				$rule['destination']['not'] = '';
			}
			if (!empty($aproto_out)) {
				$rule['protocol'] = "{$aproto_out}";
			}
			if ($pfb['global_log'] === PfbToggle::On || $pfb_log == 'enabled') {
				$rule['log'] = '';
			}
			if (!empty($agateway_out) && $agateway_out != 'default') {
				$rule['gateway'] = "{$agateway_out}";
			}
			$rule['created'] = array('time' => (int)microtime(TRUE), 'username' => 'Auto');
			$pfb['permit_outbound'][] = $rule;
			$rule_out = $rule;
			if ($action != 'Permit_Both') {
				break;
			}
		case 'Permit_Inbound':
			$rule = $pfb['base_rule'];
			$rule['type'] = 'pass';
			if ($vtype == '_v6') {
				$rule['ipprotocol'] = 'inet6';
			}
			if ($pfb['float'] === PfbToggle::On) {
				$rule['direction'] = 'in';
			}
			$rule['descr'] = "{$pfb_alias}{$pfb['suffix']}";
			$rule['source'] = array('address' => "{$pfb_alias}");
			if ($aaddrnot_in == 'on') {
				$rule['source']['not'] = '';
			}
			if (!empty($adest_in) && !empty($aports_in)) {
				$rule['destination'] = array('address' => "{$adest_in}", 'port' => "{$aports_in}");
			} elseif (!empty($adest_in) && empty($aports_in)) {
				$rule['destination'] = array('address' => "{$adest_in}");
			} elseif (empty($adest_in) && !empty($aports_in)) {
				$rule['destination'] = array('any' => '', 'port' => "{$aports_in}");
			} else {
				$rule['destination'] = array('any' => '');
			}
			if (!empty($adest_in) && $anot_in == 'on') {
				$rule['destination']['not'] = '';
			}
			if (!empty($aproto_in)) {
				$rule['protocol'] = "{$aproto_in}";
			}
			if ($pfb['global_log'] === PfbToggle::On || $pfb_log == 'enabled') {
				$rule['log'] = '';
			}
			if (!empty($agateway_in) && $agateway_in != 'default') {
				$rule['gateway'] = "{$agateway_in}";
			}
			$rule['created'] = array('time' => (int)microtime(TRUE), 'username' => 'Auto');
			$pfb['permit_inbound'][] = $rule;
			break;
		case 'Match_Both':
		case 'Match_Outbound':
			$rule = $pfb['base_rule_float'];
			$rule['type'] = 'match';
			unset($rule['quick']);
			if ($vtype == '_v6') {
				$rule['ipprotocol'] = 'inet6';
			}
			$rule['direction'] = 'in';
			$rule['descr'] = "{$pfb_alias}{$pfb['suffix']}";
			if (!empty($asrc_out)) {
				$rule['source'] = array('address' => "{$asrc_out}");
			} else {
				$rule['source'] = array('any' => '');
			}
			if (!empty($asrc_out) && $anot_out == 'on') {
				$rule['source']['not'] = '';
			}
			if (!empty($aports_out)) {
				$rule['destination'] = array('address' => "{$pfb_alias}", 'port' => "{$aports_out}");
			} else {
				$rule['destination'] = array('address' => "{$pfb_alias}");
			}
			if ($aaddrnot_out == 'on') {
				$rule['destination']['not'] = '';
			}
			if (!empty($aproto_out)) {
				$rule['protocol'] = "{$aproto_out}";
			}
			if ($pfb['global_log'] === PfbToggle::On || $pfb_log == 'enabled') {
				$rule['log'] = '';
			}
			if (!empty($agateway_out) && $agateway_out != 'default') {
				$rule['gateway'] = "{$agateway_out}";
			}
			$rule['created'] = array('time' => (int)microtime(TRUE), 'username' => 'Auto');
			$pfb['match_outbound'][] = $rule;
			$rule_out = $rule;
			if ($action != 'Match_Both') {
				break;
			}
		case 'Match_Inbound':
			$rule = $pfb['base_rule_float'];
			$rule['type'] = 'match';
			unset($rule['quick']);
			if ($vtype == '_v6') {
				$rule['ipprotocol'] = 'inet6';
			}
			$rule['direction'] = 'in';
			$rule['descr'] = "{$pfb_alias}{$pfb['suffix']}";
			$rule['source'] = array('address' => "{$pfb_alias}");
			if ($aaddrnot_in == 'on') {
				$rule['source']['not'] = '';
			}
			if (!empty($adest_in) && !empty($aports_in)) {
				$rule['destination'] = array('address' => "{$adest_in}", 'port' => "{$aports_in}");
			} elseif (!empty($adest_in) && empty($aports_in)) {
				$rule['destination'] = array('address' => "{$adest_in}");
			} elseif (empty($adest_in) && !empty($aports_in)) {
				$rule['destination'] = array('any' => '', 'port' => "{$aports_in}");
			} else {
				$rule['destination'] = array('any' => '');
			}
			if (!empty($adest_in) && $anot_in == 'on') {
				$rule['destination']['not'] = '';
			}
			if (!empty($aproto_in)) {
				$rule['protocol'] = "{$aproto_in}";
			}
			if ($pfb['global_log'] === PfbToggle::On || $pfb_log == 'enabled') {
				$rule['log'] = '';
			}
			if (!empty($agateway_in) && $agateway_in != 'default') {
				$rule['gateway'] = "{$agateway_in}";
			}
			$rule['created'] = array('time' => (int)microtime(TRUE), 'username' => 'Auto');
			$pfb['match_inbound'][] = $rule;
			break;
	}

	// issue #3382 (opt-in): locally originated packets never ENTER an interface, so the client rule
	// cannot see them. Twin = floating 'out' rule from (self); no Custom Source, no gateway (route-to).
	if ($rule_out !== NULL && ($pfb['fw_self'] ?? NULL) === PfbToggle::On && empty($asrc_out)) {
		$twin = array_merge($pfb['base_rule_float'], array_intersect_key($rule_out,
		    array_flip(array('type', 'ipprotocol', 'descr', 'destination', 'protocol', 'log', 'created'))));
		$twin['direction'] = 'out';
		$twin['source']    = array('network' => '(self)');
		if ($twin['type'] === 'match') {
			unset($twin['quick']);
		}
		$bucket = match ($twin['type']) {
			'pass'  => 'permit_self',
			'match' => 'match_self',
			default => 'deny_self',
		};
		$pfb[$bucket][] = $twin;
	}
	return;
}


// Archive IP aliastables and DNSBL database. ( Ramdisk installations only )
function pfb_aliastables($mode) {
	global $g, $pfb;

	$msg = '';
	$earlyshellcmd = '/usr/local/pkg/pfblockerng/pfblockerng.sh aliastables';

	// Reload config.xml to get any recent changes
	config_read_file(FALSE, TRUE);

	$a_earlyshellcmd = config_get_path('system/earlyshellcmd', []);
	$a_shellcmdsettings = config_get_path('installedpackages/shellcmdsettings/config', []);

	// Only execute function if Ramdisks are used.
	if (config_path_enabled('system', 'use_mfs_tmpvar')) {

		// Archive aliastable folder. #3713: 'conf' runs on every pass, so it also writes a missing archive; lists that
		// never change never reach 'update'.
		if ($mode == 'update' || ($mode == 'conf' && !file_exists("{$pfb['aliasarchive']}.zst") && !file_exists("{$pfb['aliasarchive']}.bz2"))) {
			pfb_logger("\nArchiving Aliastable folder", 1);

			$files_to_backup = '';
			// #468: IP-only. The DNSBL python integration is archived separately by
			// pfb_dnsbl_cache() (different lifecycle); ADR-08 had wrongly piggybacked
			// the /var/unbound/pfb_unbound* + pfb_py_* files onto this IP archive.
			$files = glob("{{$pfb['aliasdir']}/pfB_*.txt,{$pfb['dnsbl_file']}.conf}", GLOB_BRACE) ?: [];
			// ADR-43: include the due-ledger so cron schedules survive a RAM-disk reboot.
			$pfb_ledger = "{$pfb['outpostdir']}/pfb_due_ledger.json";
			if (is_file($pfb_ledger)) {
				$files[] = $pfb_ledger;
			}
			if (!empty($files)) {
				$files_to_backup = implode(' ', array_map('escapeshellarg', array_filter($files)));
			}

			// Archive IP Aliastables as required. #468: route through the shell
			// pfb_compress helper so the compression stays single-sourced;
			// it appends .zst to the base and retires an older .bz2 after a verified write.
			if (!empty($files_to_backup)) {
				exec(escapeshellarg($pfb['script']) . ' pfb_compress ' .
					escapeshellarg($pfb['aliasarchive']) . " {$files_to_backup} >/dev/null 2>&1");
				pfb_logger("\nArchiving selected pfBlockerNG files.\n", 1);
			} else {
				pfb_logger("\nNo Files to archive.\n", 1);
			}
		}

		// Check conf file for earlyshellcmd/shellcmd package settings
		if ($mode == 'conf') {

			// Add earlyshellcmd settings
			if (!empty($a_earlyshellcmd)) {
				if (!preg_grep("/pfblockerng.sh aliastables/", $a_earlyshellcmd)) {
					$a_earlyshellcmd[] = "{$earlyshellcmd}";
					$msg = "\n** Adding earlyshellcmd settings **\n";
				}
			}
			else {
				$a_earlyshellcmd = "{$earlyshellcmd}";
				$msg = "\n** Adding earlyshellcmd settings **\n";
			}

			// Add shellcmd package settings
			$found = FALSE;
			if (!empty($a_shellcmdsettings)) {
				foreach ($a_shellcmdsettings as $key => $shellcmd) {
					if (strpos($shellcmd['cmd'], 'pfblockerng.sh aliastables') !== FALSE) {
						$found = TRUE;
						break;
					}
				}
			}

			if (!$found) {
				$add = array(	'cmd' 		=> $earlyshellcmd,
						'cmdtype'	=> 'earlyshellcmd',
						'description'	=> 'pfBlockerNG earlyshellcmd. DO NOT EDIT/DELETE!');

				$a_shellcmdsettings[] = $add;
				$msg .= "\n** Adding shellcmd package settings **\n";
			}
		}
	}
	else {
		// Remove aliastables archive (.zst, .bz2 and .old) if found
		unlink_if_exists("{$pfb['aliasarchive']}.zst");
		unlink_if_exists("{$pfb['aliasarchive']}.bz2");
		unlink_if_exists("{$pfb['aliasarchive']}.old");

		// Remove earlyshellcmd settings
		if (!empty($a_earlyshellcmd)) {
			if (preg_grep("/pfblockerng.sh aliastables/", $a_earlyshellcmd)) {
				$a_earlyshellcmd = preg_grep("/pfblockerng.sh aliastables/", $a_earlyshellcmd, PREG_GREP_INVERT);
				$msg = "\n** Removing earlyshellcmd settings **\n";
			}
		}

		// Remove shellcmd package settings
		if (!empty($a_shellcmdsettings)) {
			foreach ($a_shellcmdsettings as $key => $shellcmd) {
				if (strpos($shellcmd['cmd'], 'pfblockerng.sh aliastables') !== FALSE) {
					unset($a_shellcmdsettings[$key]);
					$msg .= "\n** Removing shellcmd package settings**\n";
				}
			}
		}
	}

	if (!empty($msg)) {
		pfb_logger("{$msg}", 1);
		config_set_path('system/earlyshellcmd', $a_earlyshellcmd);
		config_set_path('installedpackages/shellcmdsettings/config', $a_shellcmdsettings);
		write_config('pfBlockerNG: saving earlyshellcmd');
	}
}


/** @return list<string> the interfaces of the loaded pfB rules */
function pfb_rule_interfaces(): array {
	global $pfb;

	exec("{$pfb['pfctl']} -vvsr 2>&1", $rules);
	$interfaces = array();
	foreach ($rules as $rule) {
		if (preg_match('/^@\S+ (?:block|pass|match)\b[^"<]*? on (\S+) [^"]*<pfB_/', $rule, $m) === 1) {
			$interfaces[$m[1]] = TRUE;
		}
	}
	return array_keys($interfaces);
}


// Function to remove existing firewall states for IPs that are have been recently added to IP block/reject aliastables
function pfb_remove_states() {
	global $pfb;

	$log = "\n===[  Kill States  ]==================================================\n";
	pfb_logger("{$log}", 1);

	$pfb_tables = array();
	// Collect all 'pfB_' and 'pfb_' rules that are 'Block/Reject' and do not have bypass states enabled
	foreach (config_get_path('aliases/alias', []) as $alias) {
		if ($alias['type'] == 'urltable' && strpos($alias['name'], 'pfB_') !== FALSE && strpos($alias['descr'], '[s]') === FALSE) {
			foreach (config_get_path('filter/rule', []) as $rule) {
				if ($rule['type'] == 'block' ||
					$rule['type'] == 'reject' ||
					strpos($rule['descr'], '[ks]') !== FALSE) {

					// The pfB_ alias may sit on either side (a Custom Source puts it on
					// the destination); an inverted side never contributes a table.
					foreach (array('source', 'destination') as $side) {
						if (($rule[$side]['address'] ?? '') === $alias['name'] && !isset($rule[$side]['not'])) {
							$pfb_tables[]	= $alias['name'];
						}
					}
				}
			}
		}
	}
	$pfb_tables = array_unique($pfb_tables);

	// List of IPs to suppress
	$pfb_local = $pfb_localsub = array();

	// Collect v4/v6 Suppression list entries (ADR-53): checked prefix-aware via
	// pfb_ip_suppressed() below, replacing the old exact-IP hashmap + subnetv4_expand()
	// '/24' materialisation -- which could only express a bare host or an exact '/24';
	// any other containing mask (v4 '/8'-'/23', any v6 mask) silently stayed
	// unsuppressed (ADR-53 §1.2/§2.2 -- a correctness strengthening).
	// ADR-53 review finding B: '?? ""' -- both keys are absent from config.xml
	// until their first save on an upgraded or fresh install.
	// The lists count only while Suppression is on: while it is off, the tables hold their addresses too.
	$suppress = $pfb['supp'] === PfbToggle::On;
	$v4suppression = $suppress ? pfb_text_area_decode($pfb['ipconfig']['v4suppression'] ?? '', TRUE, FALSE) : [];
	$v6suppression = $suppress ? pfb_text_area_decode($pfb['ipconfig']['v6suppression'] ?? '', TRUE, FALSE) : [];

	// Collect Interface list that have pfB Rules assigned
	$pfb_int = array_flip(pfb_rule_interfaces());

	// Collect local IPs. $pfb_local is an IP-keyed set (isset() lookups) END-TO-END:
	// pfb_collect_localip() already returns that shape, and plain lists are folded in
	// via array_fill_keys(). No trailing array_flip(array_unique()) dedup -- issue #769:
	// re-flipping the already-flipped map turned its keys back into integers, so the
	// isset($pfb_local[$s_ip]) exclusion below could never match those entries.
	$data = pfb_collect_localip();
	if (!empty($data[0])) {
		$pfb_local = array_merge($pfb_local, $data[0]);
	}
	$pfb_localsub = $data[1] ?: array();

	// The firewall's own outbound and 1:1 NAT addresses: a NAT state carries the
	// post-NAT address, and killing by it would clear every state translated through it.
	$if_bits = array();
	foreach (config_get_path('nat/onetoone', []) as $rule) {
		$network = is_array($rule) ? (string) ($rule['source']['network'] ?? '') : '';
		if ($network !== '' && !isset($if_bits[$network])) {
			$if_bits[$network] = array(4 => get_interface_subnet($network), 6 => get_interface_subnetv6($network));
		}
	}
	// pfSense loads the outbound NAT rules only in advanced or hybrid mode.
	$outbound_rules = in_array(config_get_path('nat/outbound/mode', ''), ['advanced', 'hybrid'], TRUE)
	    ? config_get_path('nat/outbound/rule', []) : [];
	$data = pfb_nat_owned_addresses($outbound_rules, config_get_path('nat/onetoone', []),
	    config_get_path('aliases/alias', []), $if_bits);
	$pfb_local	= array_merge($pfb_local, array_fill_keys($data['hosts'], 0));
	$pfb_localsub	= array_merge($pfb_localsub, $data['subnets']);

	// Collect DNS servers to suppress
	$pfb_dnsservers = get_dns_servers();
	if (!empty($pfb_dnsservers)) {
		$pfb_local = array_merge($pfb_local, array_fill_keys($pfb_dnsservers, 0));
	}

	// Collect any 'Permit' Customlist IPs to suppress
	$custom_supp = array();
	foreach (array('pfblockernglistsv4', 'pfblockernglistsv6') as $ip_type) {
		foreach (config_get_path("installedpackages/{$ip_type}/config", []) as $list) {
			if (!pfb_group_action_valid($list['action'] ?? NULL, 'ipv4')) {
				continue;
			}
			if (!empty($list['custom']) && strpos($list['action'], 'Permit_') !== FALSE) {
				$custom		= pfb_text_area_decode($list['custom'], TRUE, FALSE);
				$custom_supp	= array_merge($custom_supp, $custom);
			}
		}
	}

	$custom_supp = array_unique(array_filter($custom_supp));
	// Append '/32' CIDR as required
	foreach ($custom_supp as &$custom) {
		if (strpos($custom, '/') === FALSE) {
			$custom = $custom . '/32';
		}
	}
	unset($custom);

	$state_lines = $other_lines = $floating_lines = $unknown_lines = 0;
	$floating_sample = $unknown_sample = '';
	$sample		= static fn (string $line): string => addcslashes(substr($line, 0, 200), "\0..\37\177..\377");
	$examined	= array();
	$excluded	= array();
	$states		= array();
	$states[4]	= array();
	$states[6]	= array();

	// Read the state table straight from pfctl: no dump file at a fixed name in /tmp.
	// Its stderr goes to a file: a pipe that is read only after the states could fill up and stop pfctl.
	$err	= @tmpfile();
	$dump	= @proc_open([$pfb['pfctl'], '-vv', '-s', 'state'], [1 => ['pipe', 'w'], 2 => $err ?: ['file', '/dev/null', 'w']], $pipes);
	if ($dump !== FALSE) {
		foreach (pfb_read_states($pipes[1]) as [$state, $s_if]) {
			// SAMPLE : em0 udp 93.15.36.22:6881 -> 192.168.0.3:681		MULTIPLE:MULTIPLE
			// SAMPLE : pppoe0 udp 35.170.3.40:57197 (192.168.0.45:681) -> 22.41.123.206:1001	MULTIPLE:MULTIPLE
			// SAMPLE : em0 tcp 2001:65c:1398:101:124[443] <- 2001:170:2f:3e:a4c4:7b23:fe5f:b36e[52725]	FIN_WAIT_2:FIN_WAIT_2

			// Validate states for pfB Interfaces only
			if ($s_if === 'all') {
				if ($floating_lines++ == 0) {
					$floating_sample = $sample($state);
				}
				continue;
			}
			if (!isset($pfb_int[$s_if])) {
				$other_lines++;
				continue;
			}
			$state_lines++;

			// Every address on the line is a candidate: either end, and a NAT
			// translation address in parentheses.
			$parsed = pfb_state_line_addresses($state);
			if ($parsed === NULL) {
				if ($unknown_lines++ == 0) {
					$unknown_sample = $sample($state);
				}
				continue;
			}

			foreach ($parsed['addrs'] as $s_ip) {
				$examined[$s_ip] = TRUE;
				$ip_version = (strpos($s_ip, ':') !== FALSE) ? 6 : 4;

				// Exclude local and reserved IPs (Validate unique IPs only once)
				if (!isset($states[$ip_version][$s_ip])) {
					if (isset($excluded[$s_ip])) {
						continue;
					}

					if ($ip_version == 4) {
						if (isset($pfb_local[$s_ip]) ||
						    pfb_local_ip($s_ip, $pfb_localsub) ||
						    pfb_ip_suppressed($s_ip, $v4suppression) ||
						    is_private_ip($s_ip) ||
						    substr($s_ip, 0, 2) == '0.' ||
						    substr($s_ip, 0, 4) == '127.' ||
						    substr($s_ip, 0, 3) >= 224) {
							$excluded[$s_ip] = TRUE;
							continue;
						}
					}
					else {
						if (isset($pfb_local[$s_ip]) ||
						    pfb_local_ip($s_ip, $pfb_localsub) ||
						    pfb_ip_suppressed($s_ip, $v6suppression) ||
						    !filter_var($s_ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
							$excluded[$s_ip] = TRUE;
							continue;
						}
					}

					// Exclude any 'Permit' Customlist IPs
					foreach ($custom_supp as $custom) {
						if (ip_in_subnet($s_ip, $custom)) {
							$excluded[$s_ip] = TRUE;
							continue 2;
						}
					}
					$states[$ip_version][$s_ip] = array();
				}

				// Collect IP for state removal verification (keyed: each line once)
				$states[$ip_version][$s_ip][$state] = TRUE;
			}
		}
	}

	$dump_rc = ($dump !== FALSE) ? proc_close($dump) : -1;
	unset($pfb_local, $pfb_localsub, $custom_supp, $excluded);
	// The error is the last line pfctl writes to stderr, after any notes about the kernel.
	if ($dump_rc !== 0) {
		$dump_error = ($err !== FALSE && rewind($err))
		    ? $sample(substr((string) strrchr("\n" . rtrim((string) stream_get_contents($err)), "\n"), 1)) : '';
		pfb_logger("\n Kill States skipped: pfctl -vv -s state failed: " . ($dump_error ?: ($dump === FALSE ? 'it could not start' : "exit {$dump_rc}")) . "\n", 1);
		return;
	}

	$log = "\nKill States examined [ {$state_lines} ] state line(s) on pfB interfaces and [ " . count($examined)
	    . " ] address(es); tested [ " . count($states[4]) . " ] IPv4 and [ " . count($states[6])
	    . " ] IPv6 address(es) against [ " . count($pfb_tables) . " ] table(s)";
	if ($other_lines > 0) {
		$log .= "\n[ {$other_lines} ] state line(s) on other interfaces skipped";
	}
	if ($floating_lines > 0) {
		$log .= "\n[ {$floating_lines} ] floating state(s) without an interface skipped, first: {$floating_sample}";
	}
	if ($unknown_lines > 0) {
		$log .= "\n[ {$unknown_lines} ] state line(s) of an unrecognised format skipped, first: {$unknown_sample}";
	}
	pfb_logger("{$log}\n", 1);
	unset($examined);

	// One batched table test per table and address family; an address takes the
	// first table (in alias order) that holds it.
	$matched = array(4 => array(), 6 => array());
	foreach ($pfb_tables as $s_table) {
		foreach (array(4, 6) as $ip_version) {
			if (strpos($s_table, "_v{$ip_version}") === FALSE) {
				continue;
			}
			$pending = array_keys(array_diff_key($states[$ip_version], $matched[$ip_version]));
			if (empty($pending)) {
				continue;
			}
			$test_tmp = @tempnam(sys_get_temp_dir(), 'pfb_test_');
			$result = ($test_tmp === FALSE)
			    ? ['matched' => [], 'error' => 'could not create a temp file in ' . sys_get_temp_dir()]
			    : pfb_pfctl_table_test($s_table, $pending, $pfb['pfctl'], $test_tmp);
			if ($result['error'] !== '') {
				pfb_logger("\n[ {$s_table} ] table test failed: {$result['error']}\n", 1);
			}
			foreach (array_keys($result['matched']) as $s_ip) {
				if (isset($states[$ip_version][$s_ip]) && !isset($matched[$ip_version][$s_ip])) {
					$matched[$ip_version][$s_ip] = $s_table;
				}
			}
		}
	}

	$pfbfound = FALSE;
	foreach ($states as $ip_version => $details) {

		if (!empty($details)) {
			$log = "\nFirewall state(s) validation for [ " . count($details) . " ] IPv{$ip_version} address(es)...";
			pfb_logger("{$log}", 1);
			ksort($details, SORT_NATURAL);
		}

		foreach ($details as $s_ip => $state) {
			if (!isset($matched[$ip_version][$s_ip])) {
				continue;
			}
			$s_table	= $matched[$ip_version][$s_ip];
			$s_ip_esc	= escapeshellarg((string) $s_ip);

			$pfbfound = TRUE;
			$killed = 0;

			// Kill states from the IP, then states to it. pfctl requires both
			// destination-kill hosts to use the same address family (issue #3406).
			$output = [];
			exec("{$pfb['pfctl']} -k {$s_ip_esc} 2>&1", $output);
			$killed += pfb_pfctl_killed_count($output);

			$any_ip_esc = escapeshellarg($ip_version == 6 ? '::/0' : '0.0.0.0/0');
			$output = [];
			exec("{$pfb['pfctl']} -k {$any_ip_esc} -k {$s_ip_esc} 2>&1", $output);
			$killed += pfb_pfctl_killed_count($output);

			$log = "\n\n\t[ {$s_table} ] Removed {$killed} state(s) for [ {$s_ip} ]\n\n";
			pfb_logger("{$log}", 1);

			foreach (array_keys($state) as $line) {
				pfb_logger("\t\t{$line}\n", 1);
			}
		}
	}
	unset($states, $pfb_tables, $matched);

	if ($pfbfound) {
		pfb_logger("\n======================================================================\n", 1);
	} else {
		pfb_logger("\nNo matching states found\n\n======================================================================\n", 1);
	}
}


// For subnet addresses - Determine if alert host 'dest' is within a local IP range.
function pfb_local_ip($subnet, $pfb_localsub) {

	if (!empty($pfb_localsub)) {
		foreach ($pfb_localsub as $line) {
			if (ip_in_subnet($subnet, $line)) {
				return TRUE;
			}
		}
	}
	return FALSE;
}


// The members of alias $name, with nested aliases expanded in place. Each alias expands at most
// once, so cycles and self-references end and a wide alias-of-aliases tree costs work linear in
// config size. $alias_addrs maps an alias name to its space-separated 'address'. Returns
// ['hosts' => [...], 'subnets' => [...], 'other' => [...]]: 'other' holds members that are
// neither an address, a subnet nor an alias (a host name or a range), in config order.
//
// PURE -- no I/O, no globals, no side effects.
function pfb_alias_members(string $name, array $alias_addrs): array {
	$found = ['hosts' => [], 'subnets' => [], 'other' => []];
	$seen = [$name => TRUE];
	$members = preg_split('/\s+/', trim((string) ($alias_addrs[$name] ?? '')));
	while (!empty($members)) {
		$member = array_shift($members);
		if ($member === '') {
			continue;
		}
		if (is_ipaddr($member)) {
			$found['hosts'][] = $member;
		} elseif (is_subnet($member)) {
			$found['subnets'][] = $member;
		} elseif (!array_key_exists($member, $alias_addrs)) {
			$found['other'][] = $member;
		} elseif (!isset($seen[$member])) {
			$seen[$member] = TRUE;
			foreach (preg_split('/\s+/', trim($alias_addrs[$member])) as $sub_member) {
				$members[] = $sub_member;
			}
		}
	}
	return $found;
}


// TRUE when interface $ifname is a WAN: pfSense has a gateway on it. pfSense counts every OpenVPN interface as one, also a
// server's, whose subnet holds its own clients.
function pfb_interface_is_wan(string $ifname, bool $ipv6): bool {
	$ifcfg = $ifname === '' ? NULL : config_get_path("interfaces/{$ifname}");
	return is_array($ifcfg) && !str_starts_with($ifcfg['if'] ?? '', 'ovpns')
	    && ($ipv6 ? interface_has_gatewayv6($ifname) : interface_has_gateway($ifname));
}


// Collect local IP addresses. A WAN's subnet adds only the firewall's own addresses in it, not the other hosts there.
function pfb_collect_localip() {
	$pfb_local = $pfb_localsub = array();

	// Collect gateway IP addresses for inbound/outbound list matching.
	// Enumerate interfaces locally rather than calling core get_interfaces_with_gateway():
	// pfSense's XML parser stores an EMPTY interface element (e.g. <lan></lan>) as an empty
	// STRING, not an array, and core dereferences $ifcfg['ipaddr'] on every node -- a fatal
	// "Cannot access offset of type string on string" under PHP 8. Skip any non-array node so
	// a malformed/empty interface cannot abort the whole walk; behaviour is otherwise identical
	// to core for well-formed configs (dynamic-WAN ipaddr types, ovpn/ipsec, or an explicit gateway).
	foreach (config_get_path('interfaces', []) as $ifname => $ifcfg) {
		if (!is_array($ifcfg)) {
			continue;
		}
		$ipaddr = $ifcfg['ipaddr'] ?? '';
		$if     = $ifcfg['if'] ?? '';
		$has_gateway = in_array($ipaddr, array('dhcp', 'pppoe', 'pptp', 'l2tp', 'ppp'), TRUE)
			|| str_starts_with($if, 'ovpn')
			|| str_starts_with($if, 'ipsec')
			|| !empty($ifcfg['gateway']);
		if ($has_gateway) {
			$pfb_local[] = get_interface_ip($ifname) ?: 'Disabled';
		}
	}

	// Collect virtual IP aliases for inbound/outbound list matching
	foreach (config_get_path('virtualip/vip', []) as $list) {
		if (!empty($list['subnet']) && !empty($list['subnet_bits']) && is_subnet("{$list['subnet']}/{$list['subnet_bits']}")) {
			$ipv6 = is_ipaddrv6($list['subnet']);
			// The firewall answers for the whole range of a Proxy ARP or Other VIP, for one address of the other modes.
			if (in_array($list['mode'] ?? '', ['ipalias', 'carp'], TRUE) && pfb_interface_is_wan(pfb_vip_interface($list), $ipv6)) {
				$pfb_localsub[] = $list['subnet'] . ($ipv6 ? '/128' : '/32');
			}
			elseif (is_ipaddrv4($list['subnet'])) {
				if ($list['subnet_bits'] >= 24) {
					$pfb_local	= array_merge(subnetv4_expand("{$list['subnet']}/{$list['subnet_bits']}"), $pfb_local);
				} else {
					$pfb_localsub[]	= "{$list['subnet']}/{$list['subnet_bits']}";
				}
			}
			elseif (is_ipaddrv6($list['subnet'])) {
				$pfb_localsub[] = gen_subnetv6("{$list['subnet']}", "{$list['subnet_bits']}") . "/{$list['subnet_bits']}";
			}
		}
		elseif (is_ipaddr($list['subnet'])) {
			$pfb_local[] = "{$list['subnet']}";
		}
	}

	// Collect NAT IP addresses for inbound/outbound list matching
	foreach (config_get_path('nat/rule', []) as $natent) {
		$pfb_local[] = $natent['target'];
	}

	// Collect 1:1 NAT IP addresses for inbound/outbound list matching
	foreach (config_get_path('nat/onetoone', []) as $onetoone) {
		$pfb_local[] = $onetoone['source']['address'];
	}

	// Convert any 'Firewall Aliases' to IP address format.
	// A multi-entry alias's stored 'address' is a SPACE-SEPARATED string (e.g.
	// '10.0.0.1 10.0.0.2') -- replacing the matched $pfb_local entry with that
	// string verbatim leaves ONE unmatchable compound key once $pfb_local is
	// array_flip()ed below (#782). Split each matched alias's address and
	// classify every member individually: a plain IP becomes its own entry (so
	// it gets its own flipped key), a CIDR goes to $pfb_localsub (matched via
	// pfb_local_ip()), a member that is itself an alias NAME expands in place
	// (pfSense nested aliases, #784 -- visited-set walk: each distinct alias
	// expands at most once, so cycles/self-references terminate and a wide
	// alias-of-aliases tree costs work linear in config size), and anything
	// else (hostname, port) is dropped silently.
	$pfb_alias_addrs = array();
	foreach (config_get_path('aliases/alias', []) as $alias) {
		if (is_array($alias) && isset($alias['name'])) {
			$pfb_alias_addrs[$alias['name']] = (string) ($alias['address'] ?? '');
		}
	}
	if (!empty($pfb_alias_addrs)) {
		foreach ($pfb_local as $cnt => $entry) {
			// A malformed config value (e.g. an array-typed NAT target) must not
			// abort the walk: array_key_exists() throws a TypeError on a non-scalar
			// key under PHP 8. Leave it in place for the later array_flip() to
			// warn-and-drop, matching pre-#782 tolerance.
			if (!is_string($entry) || !array_key_exists($entry, $pfb_alias_addrs)) {
				continue;
			}
			unset($pfb_local[$cnt]);
			$members = pfb_alias_members($entry, $pfb_alias_addrs);
			// Append in place: array_merge() would renumber the keys this loop unsets by.
			array_push($pfb_local, ...$members['hosts']);
			array_push($pfb_localsub, ...$members['subnets']);
		}
	}

	// Collect all interface addresses for inbound/outbound list matching
	foreach (config_get_path('interfaces', []) as $ifname => $int) {
		if (!is_array($int)) {
			continue;
		}
		if ($int['ipaddr'] != 'dhcp') {
			if (is_ipaddrv4($int['ipaddr']) && pfb_interface_is_wan((string) $ifname, FALSE)) {
				$pfb_local[] = $int['ipaddr'];
			}
			elseif (!empty($int['ipaddr']) && !empty($int['subnet']) && is_subnet("{$int['ipaddr']}/{$int['subnet']}")) {
				if (is_ipaddrv4($int['ipaddr'])) {
					if ($int['subnet'] >= 24) {
						$pfb_local	= array_merge(subnetv4_expand("{$int['ipaddr']}/{$int['subnet']}"), $pfb_local);
					} else {
						$pfb_localsub[]	= "{$int['ipaddr']}/{$int['subnet']}";
					}
				}
			}
			elseif (is_ipaddr($int['ipaddr'])) {
				$pfb_local[] = "{$int['ipaddr']}";
			}
		}
	}

	// Collect runtime IPv6 addresses for inbound/outbound list matching.
	// pfSense stores an interface's IPv6 assignment under ['ipaddrv6']/['subnetv6'];
	// ['ipaddr'] (read by the interface loop above) only ever holds the IPv4 value or a
	// mode keyword (dhcp/pppoe/…) — never an IPv6 literal, static or dynamic. So this
	// runtime block is the SOLE source of interface-IPv6 locality, for every assignment
	// mode (static as well as track6/dhcp6/SLAAC): get_configured_ipv6_addresses()
	// returns the actual runtime addresses (keyed by friendly interface name).
	$pfb_v6 = get_configured_ipv6_addresses();
	if (!empty($pfb_v6)) {
		foreach ($pfb_v6 as $iface => $v6addr) {
			if (!is_ipaddrv6($v6addr)) {
				continue;
			}
			$pfb_local[] = $v6addr;
			// The virtual IPs are in this map too, as '_vip<uniqid>'; the loop above has them.
			if (str_starts_with($iface, '_vip') || pfb_interface_is_wan($iface, TRUE)) {
				continue;
			}
			$bits = get_interface_subnetv6($iface);
			if ($bits !== null && $bits !== '') {
				$subnet = gen_subnetv6($v6addr, (string) $bits);
				if (!empty($subnet)) {
					$pfb_localsub[] = $subnet . "/{$bits}";
				}
			}
		}
	}

	// pfSense names one address of each family for an interface, which can carry more: DHCPv6 beside SLAAC, a DHCP alias.
	foreach (array_keys(config_get_path('interfaces', [])) as $ifname) {
		foreach (array_unique([get_real_interface($ifname), get_real_interface($ifname, 'inet6')]) as $realif) {
			$ifaddrs = pfSense_get_ifaddrs((string) $realif);
			array_push($pfb_local, ...array_column($ifaddrs['addrs'] ?? [], 'addr'), ...array_column($ifaddrs['addrs6'] ?? [], 'addr'));
		}
	}

	// Remove any duplicate IPs
	if (!empty($pfb_local)) {
		$pfb_local = array_flip(array_filter(array_unique($pfb_local)));
	}
	$pfb_localsub = array_unique($pfb_localsub);

	return array($pfb_local, $pfb_localsub);
}


// Collect local hostnames
function pfb_collect_localhosts() {
	global $g, $pfb;

	// Collect DHCP hostnames/IPs
	$local_hosts = array();

	// Collect configured pfSense interfaces
	$pf_int = get_configured_ip_addresses();
	if (isset($pf_int)) {
		$local_hosts = array_merge($local_hosts, array_flip(array_filter($pf_int)));
	}
	$pf_int = get_configured_ipv6_addresses();
	if (isset($pf_int)) {
		$local_hosts = array_merge($local_hosts, array_flip(array_filter($pf_int)));
	}

	// Collect dynamic DHCP hostnames/IPs
	if (dhcp_is_backend('isc')) {

		// DHCP ISC
		$leasesfile = "{$g['dhcpd_chroot_path']}/var/db/dhcpd.leases";

		$end = $ip = $hostname = '';
		if (file_exists("{$leasesfile}")) {
			if (($l_handle = @fopen("{$leasesfile}", 'r')) !== FALSE) {
				while (($line = @fgets($l_handle)) !== FALSE) {
					if (strpos($line, '{') !== FALSE) {
						$end = FALSE;
						$data = explode(' ', $line);
						$ip = $data[1];
					}
					if (strpos($line, 'client-hostname') !== FALSE) {
						$data = explode(' ', $line);
						$hostname = trim(str_replace(array('"', ';'), '', $data[3]));
					}
					if (strpos($line, '}') !== FALSE) {
						$end = TRUE;
					}
					if ($end) {
						if (is_ipaddr($ip) && pfb_is_hostname($hostname)) {
							$local_hosts[$ip] = $hostname;
						}
						$ip = $hostname = '';
					}
				}
			}
		}
	}
	else {

		// DHCP KEA
		$leases = system_get_kea4leases();
		if (isset($leases) && is_array($leases['lease'])) {
			foreach ($leases['lease'] as $lease) {
				if (is_ipaddr($lease['ip'] ?? '') && pfb_is_hostname((string) ($lease['hostname'] ?? ''))) {
					$local_hosts[$lease['ip']] = $lease['hostname'];
				}
			}
		}
	}

	// A row without an address or a name is passed over: config.xml holds an empty one as ''
	$name = static function (mixed $address, mixed $label, string $port = '') use (&$local_hosts): void {
		$address = is_string($address) ? trim($address) : '';
		if ($address !== '' && is_string($label) && $label !== '') {
			$packed = @inet_pton($address); // the logs have an IPv6 address in its short form
			$local_hosts[($packed === FALSE ? $address : inet_ntop($packed)) . $port] = strtolower($label);
		}
	};

	// Collect static DHCP and DHCPv6 hostnames/IPs
	foreach (['dhcpd' => 'ipaddr', 'dhcpdv6' => 'ipaddrv6'] as $section => $field) {
		foreach ((array) config_get_path($section, []) as $dhcp) {
			foreach ((array) ($dhcp['staticmap'] ?? []) as $smap) {
				$name($smap[$field] ?? NULL, $smap['hostname'] ?? '');
			}
		}
	}

	// Collect Unbound Host overrides
	foreach ((array) config_get_path('unbound/hosts', []) as $host) {
		foreach (explode(',', is_string($host['ip'] ?? NULL) ? $host['ip'] : '') as $address) {
			$name($address, $host['descr'] ?? '');
		}
	}

	// Collect NAT IP addresses by Target:Port
	foreach ((array) config_get_path('nat/rule', []) as $natent) {
		$name($natent['target'] ?? NULL, $natent['descr'] ?? '', ':' . ($natent['local-port'] ?? ''));
	}

	// Collect virtual IP aliases
	foreach ((array) config_get_path('virtualip/vip', []) as $list) {
		if (!empty($list['subnet_bits'])) {
			$name($list['subnet'] ?? NULL, $list['descr'] ?? '');
		}
	}

	// Add localhost hostname
	if (!isset($local_hosts['127.0.0.1'])) {
		$local_hosts['127.0.0.1'] = strtolower((config_get_path('system/hostname', 'pfSense')) . '.' . (config_get_path('system/domain', 'localdomain')));
	}

	return $local_hosts;
}


// Reverse-DNS (PTR) lookup for block-log entries (issue #336). Defaults OFF for
// new installs; existing installs are seeded 'on' at upgrade (see
// pfb_rdns_seed_value() + pfblockerng_install.inc) to preserve prior behaviour.
function pfb_resolve_enabled(): bool {
	return PfbConfig::read('ip/enable_rdns') === PfbToggle::On;
}

// Decide the one-time upgrade seed for enable_rdns (issue #336). An EXISTING
// install (non-empty general config) that has no enable_rdns key yet predates
// the option and historically always resolved, so seed 'on' to preserve that.
// A fresh install (empty general config) is left unseeded -> defaults OFF.
// A box that already has the key (incl. an explicit '' opt-out) is never reseeded.
// $gconfig  = installedpackages/pfblockerng/config/0
// $ipconfig = installedpackages/pfblockerngipsettings/config/0
function pfb_rdns_seed_value(array $gconfig, array $ipconfig): ?string {
	if (!empty($gconfig) && !array_key_exists('enable_rdns', $ipconfig)) {
		return 'on';
	}
	return null;
}


// Read $path's modification time with the per-process stat cache CLEARED first, so a
// caller always sees the true on-disk mtime rather than a value PHP cached on an earlier stat of the same path. Single
// choke point so no call site has to remember to clear the cache. Returns the mtime, or
// FALSE if $path is absent.
function pfb_file_mtime($path) {
	clearstatcache(TRUE, $path);
	return @filemtime($path);
}

// ADR-42: content-hash helpers — xxh128-based, tagged sidecar format, and file comparison.
//
// Hash convention: PHP uses hash('xxh128')/hash_file('xxh128'); shell uses xxh128sum + the
// .xxhash128 extension. Legacy .md5 sidecars are read but never written (they are replaced
// on the first write). An unknown tag → sentinel 'changed' so the current consumer
// re-ingests rather than falsely skipping.
//
// Sidecar naming: {base}.xxhash128  (new),  {base}.md5  (legacy read-only).

// Returns the xxh128 hex digest of a file or a string (caller picks via $is_file).
// Returns FALSE on any I/O error (file unreadable or non-existent).
// Pure — no I/O side effects beyond reading the input file when $is_file === TRUE.
function pfb_content_hash($path_or_data, $is_file = TRUE) {
	if ($is_file) {
		if (!is_string($path_or_data) || !file_exists($path_or_data)) {
			return FALSE;
		}
		return @hash_file('xxh128', $path_or_data);
	}
	return hash('xxh128', (string) $path_or_data);
}


// Predicate for the Unified-log render loop (pfblockerng_alerts.php): TRUE once no converter
// (convert_dnsbl_log/convert_dns_reply_log/convert_ip_log) can render another row, so the
// caller can break out of fgetcsv() instead of parsing the rest of the log for nothing (issue
// #809). Non-filter mode: all three share one counter/limit, so done = `$unified_count >=
// $pfbentries`. Filter mode: each converter gates on its OWN counter/limit and sets its OWN
// flag; done = `$ipfilterlimit && $dnsblfilterlimit && $dnsfilterlimit` (mirrors the <tfoot>
// summary check) — an unlimited (0) knob never sets its flag, so the loop runs to EOF as
// before.
function pfb_alerts_unified_scan_done($filterlogentries, $unified_count, $pfbentries, $ipfilterlimit, $dnsblfilterlimit, $dnsfilterlimit): bool {
	if ($filterlogentries) {
		return $ipfilterlimit && $dnsblfilterlimit && $dnsfilterlimit;
	}
	return $unified_count >= $pfbentries;
}


// Pass-1 buffer-append rule for the IP two-pass render's two COMPRESSIBLE line kinds
// (pfblockerng_alerts.php). Extracted verbatim so the compression arithmetic is unit-pinned by
// AlertsBufferReplayTest instead of living only as inline page code. The third buffer shape —
// an ACCEPTED row, array($fields, TRUE) — is not compressible and stays appended inline.
// $kind is 'dup' (a duplicate-marker '-' line) or 'reject': 'dup' extends a trailing int run or
// a trailing gap marker's 'dup' counter, or opens a fresh int run. 'reject' zeroes a trailing
// gap marker's 'dup' counter, REPLACES a trailing pure int run with a fresh zero-dup gap, or
// opens a fresh zero-dup gap — a reject's fields are never kept since convert_ip_log()'s
// filter-reject path has a CONSTANT effect, so only the post-last-reject dup count survives.
// See pfb_alerts_ip_replay_step() for the Pass-2 counterpart.
function pfb_alerts_ip_buffer_push(array &$buf, string $kind): void {
	$last = count($buf) - 1;
	$last_is_int = $last >= 0 && is_int($buf[$last]);
	$last_is_gap = $last >= 0 && is_array($buf[$last]) && isset($buf[$last]['rej']);

	if ($kind === 'dup') {
		if ($last_is_int) {
			$buf[$last]++;
		} elseif ($last_is_gap) {
			$buf[$last]['dup']++;
		} else {
			$buf[] = 1;
		}
		return;
	}

	// 'reject'
	if ($last_is_gap) {
		$buf[$last]['dup'] = 0;
	} elseif ($last_is_int) {
		$buf[$last] = array('rej' => TRUE, 'dup' => 0);
	} else {
		$buf[] = array('rej' => TRUE, 'dup' => 0);
	}
}


// Pass-2 replay-decode counterpart to pfb_alerts_ip_buffer_push(): tells the IP render loop
// what a buffered entry MEANS, so it never has to inspect the buffer's storage shape itself.
//   int N -> array('dup_add' => N): a pure dup run, one accumulation into $dup[$rtype],
//     output-identical to N individual increments.
//   array('rej'=>...,'dup'=>N) -> array('gap' => N): a mixed dup/reject run — the caller must
//     SET $dup[$rtype] = N (never +=) and clear $p_query_port, exactly as a reject's
//     convert_ip_log() return does; N is the dup count AFTER the last reject in the run.
//   array($fields, TRUE) -> array('render' => $fields): an accepted row, replayed through the
//     unchanged convert_ip_log() call.
function pfb_alerts_ip_replay_step($entry): array {
	if (is_int($entry)) {
		return array('dup_add' => $entry);
	}
	if (isset($entry['rej'])) {
		return array('gap' => $entry['dup']);
	}

	list($fields, ) = $entry;
	return array('render' => $fields);
}



// TRUE when a pfBlockerNG UPDATE pass (cron/update/pfb_trigger/forcecheck/dcc/bl, or the Update Core runs) is
// currently running -- deliberately not the whole process list of pfBlockerNG verbs:
//   - EXCLUDES the `core_maintenance` verb of pfblockerng.inc: its caller is pfblockerng_maintenance() itself (the
//     log maintenance gate), which always sees its OWN process in `ps`. (?![-\w]) rather than \b: a hyphen
//     SATISFIES \b, so a bare 'cron' arm would match a 'cron-…' verb (issue #1204).
//   - INCLUDES the `core_update` verb of pfblockerng.inc, the Update Core runs (issue #3941), whose PHP process is no `pfblockerng.php` line.
//   - INCLUDES 'dcc'/'bl': both append to $pfb['extraslog'] for potentially minutes,
//     the same log pfb_log_mgmt()'s tail-to-temp-then-cat-over trim can race and lose
//     lines from, so a due-ledger-dispatched dcc/bl pass must also hold this gate closed.
// $ps_lines is injectable (bypasses exec()) so this is unit-testable off-appliance.
function pfb_update_pass_running(?array $ps_lines = NULL): bool {
	if ($ps_lines === NULL) {
		exec('/bin/ps -wax', $ps_lines);
	}
	return (bool) preg_grep('/pfblockerng[.](?:php\s+?(cron|update(ip|dnsbl)?|pfb_trigger|forcecheck|dcc|bl)|inc\s+core_update)(?![-\w])/', $ps_lines);
}


// Decide whether a plain Update-page load should AUTO-TAIL an in-progress update (stream it
// live like the View button) instead of pre-filling the last-run log tail. TRUE iff a
// pfBlockerNG feed task is running AND this request is neither a Run-Now/wizard dispatch
// ($run_dispatch) nor a View/End-View button click ($logview_posted) — those paths drive their
// own livetail. Pure (no globals/IO) so it is unit-tested directly; the page passes isset()
// booleans for the two POST signals.
function pfb_update_autotail(bool $task_running, bool $run_dispatch, bool $logview_posted): bool {
	return $task_running && !$run_dispatch && !$logview_posted;
}

// issue #1175: cross-process mutual exclusion for a feed pass --
// pfb_update_pass_running() above is a ps-scan guard
// (advisory-by-process-list); this flock-based sibling actually serializes two
// overlapping passes so they cannot corrupt shared recompute staging. Reentrant
// within a process: a second acquire by the same process is a no-op success.
// $timeout_s defaults to 0.0 -- one non-blocking attempt, the only shape a feed-pass
// dispatcher may use (it defers instead of queueing). A package install/uninstall waits
// (issues #3062/#3090, pfb_install_feed_pass_hold()) because it cannot be deferred.
function pfb_feed_pass_acquire(?bool &$contended = NULL, float $timeout_s = 0.0): bool {
	global $pfb;
	$contended = FALSE;

	if (isset($GLOBALS['pfb_feed_pass_lock']) && is_resource($GLOBALS['pfb_feed_pass_lock'])) {
		return TRUE;
	}

	$lockpath = "{$pfb['outpostdir']}/pfb_feed_pass.lock";
	$lock = @fopen($lockpath, 'c');	// 'c': create if absent, no truncate
	if ($lock === FALSE) {
		// issue #3000: fail CLOSED like the un-contended flock failure below --
		// continuing without the lock would run the pass unserialised over shared
		// recompute staging while still reporting success to the CLI.
		pfb_logger("\n Feed pass lock: open failed [ {$lockpath} ]; feed pass aborted.\n", 2);
		return FALSE;
	}
	if (!pfb_flock_bounded($lock, LOCK_EX, $timeout_s, $contended)) {
		@fclose($lock);
		if (!$contended) {
			pfb_logger("\n Feed pass lock: acquire failed [ {$lockpath} ]; feed pass aborted.\n", 2);
		}
		return FALSE;
	}

	$GLOBALS['pfb_feed_pass_lock'] = $lock;
	if (empty($GLOBALS['pfb_feed_pass_lock_shutdown_registered'])) {
		// flock also auto-releases on process death (kernel); this just keeps
		// the window tight in a long-lived web worker that acquired but never
		// explicitly released.
		register_shutdown_function('pfb_feed_pass_release');
		$GLOBALS['pfb_feed_pass_lock_shutdown_registered'] = TRUE;
	}
	return TRUE;
}

// Release the lock acquired by pfb_feed_pass_acquire(). No-op unless this
// process holds it -- safe to call from an unconditional cleanup path.
function pfb_feed_pass_release(): void {
	if (!isset($GLOBALS['pfb_feed_pass_lock']) || !is_resource($GLOBALS['pfb_feed_pass_lock'])) {
		return;
	}
	@flock($GLOBALS['pfb_feed_pass_lock'], LOCK_UN);
	@fclose($GLOBALS['pfb_feed_pass_lock']);
	unset($GLOBALS['pfb_feed_pass_lock']);
}

// TRUE iff ANOTHER process currently holds the feed-pass lock. This process's
// own hold (via pfb_feed_pass_acquire()) never reads as busy to itself. The
// probe takes a momentary LOCK_NB hold to test contention, then releases
// immediately -- never left locked.
function pfb_feed_pass_busy(): bool {
	global $pfb;

	if (isset($GLOBALS['pfb_feed_pass_lock']) && is_resource($GLOBALS['pfb_feed_pass_lock'])) {
		return FALSE;
	}

	$lockpath = "{$pfb['outpostdir']}/pfb_feed_pass.lock";
	$probe = @fopen($lockpath, 'c');
	if ($probe === FALSE) {
		return FALSE;	// fail open: an unwritable driver's folder never reports busy
	}
	if (!@flock($probe, LOCK_EX | LOCK_NB)) {
		@fclose($probe);
		return TRUE;
	}
	@flock($probe, LOCK_UN);
	@fclose($probe);
	return FALSE;
}

// issue #1175: acquire-or-log-skip choke point both sync funnels call, so a
// busy pass is skipped with the SAME logged message regardless of dispatcher.
function pfb_feed_pass_begin(string $label, ?bool &$contended = NULL): bool {
	if (pfb_feed_pass_acquire($contended)) {
		return TRUE;
	}
	if (!$contended) {
		return FALSE;
	}
	pfb_logger("\nFeed pass [ {$label} ] skipped -- another pfBlockerNG feed pass is running.\n", 1);
	logger(LOG_NOTICE, localize_text('Feed pass [ %s ] skipped - another pfBlockerNG feed pass is running.', $label),
		LOG_PREFIX_PKG_PFBLOCKERNG);
	return FALSE;
}

// issues #3062/#3090: the install's/uninstall's hold ($op names it in the log) on the feed-pass
// lock -- waits, then keeps it until this process exits (pfb_feed_pass_release() at shutdown).
// FALSE never aborts the caller: a package operation may not be abandoned. architecture-notes.md
// "The package install holds it too" / "The uninstall holds it too".
function pfb_install_feed_pass_hold(float $timeout_s = PFB_INSTALL_FEED_PASS_WAIT, string $op = 'install'): bool {
	if (pfb_feed_pass_busy()) {
		pfb_logger("\nPackage {$op}: waiting up to {$timeout_s}s for the in-flight feed pass to finish.\n", 1);
		logger(LOG_NOTICE, localize_text('Package %s waiting for the in-flight feed pass to finish.', $op),
			LOG_PREFIX_PKG_PFBLOCKERNG);
	}

	$contended = FALSE;
	if (pfb_feed_pass_acquire($contended, $timeout_s)) {
		return TRUE;
	}

	if ($contended) {
		pfb_logger("\nPackage {$op} proceeding WITHOUT the feed-pass lock: a feed pass is still running.\n", 2);
		logger(LOG_WARNING, localize_text('Package %s proceeding without the feed-pass lock - a feed pass is still running.', $op),
			LOG_PREFIX_PKG_PFBLOCKERNG);
	} else {
		pfb_logger("\nPackage {$op} proceeding WITHOUT the feed-pass lock: it could not be acquired.\n", 2);
		logger(LOG_WARNING, localize_text('Package %s proceeding without the feed-pass lock - it could not be acquired.', $op),
			LOG_PREFIX_PKG_PFBLOCKERNG);
	}
	return FALSE;
}


// Encode a string as a JavaScript string literal (including the surrounding double quotes) for
// assignment to a textarea's plain-text .value. json_encode gives correct JS-string escaping --
// unlike htmlspecialchars(), which HTML-entity-escapes (so a '>' would render as a literal
// '&gt;' in the .value) and leaves backslashes unescaped (a log line ending in '\' could break
// out of the literal). JSON_HEX_TAG/AMP/APOS/QUOT neutralise a '</script>' or quote breakout;
// JSON_INVALID_UTF8_SUBSTITUTE keeps invalid bytes in log data from making json_encode return
// FALSE (the fallback is an empty literal).
function pfb_js_string(string $text): string {
	$json = json_encode($text, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_INVALID_UTF8_SUBSTITUTE);
	return ($json === FALSE) ? '""' : $json;
}


// Open the per-run log window for the live viewer: truncate the run log once and turn on the
// pfb_logger() mirror (runlog_active). Idempotent within a process: a second call does NOT
// re-truncate mid-run (which would wipe the output the client is already tailing).
function pfb_runlog_begin() {
	global $pfb;
	// issue #3941: an Update Core runs logs to Core's progress log; the run log is never opened (or truncated) for it
	if (!empty($pfb['runlog']) && empty($pfb['runlog_active']) && empty($pfb['core_update'])) {
		@file_put_contents($pfb['runlog'], '');
		$pfb['runlog_active'] = TRUE;
	}
}


// Load/convert Feeds (w/alternative aliasname(s), if user-configured) and return as array
function convert_feeds_json() {
	global $pfb;

	$aconfig		= config_get_path('installedpackages/pfblockerngglobal', []);
	$pfb['feeds_list']	= $merge_feeds = $feed_info = array();

	$feed_info_raw = json_decode(@file_get_contents("{$pfb['feeds']}"), TRUE);
	if (json_last_error() !== JSON_ERROR_NONE || !is_array($feed_info_raw)) {
		return array('blank' => '');
	}

	// Issue #4983: the credential sets are no feed category; a feed of one registers where its set does
	$credentials = $feed_info_raw['credentials'] ?? array();
	unset($feed_info_raw['credentials']);

	$feed_count = array();
	foreach ($feed_info_raw as $type => $info) {

		if (!is_array($info) || (isset($info[0]) && $info[0] == '*')) {
			continue;
		}

		$feed_count[$type] = 0;
		foreach ($info as $aliasname => $data) {
			$l_aliasname = strtolower($aliasname);

			$feed_count[$type] = $feed_count[$type] + count($data['feeds']);
			foreach ($data['feeds'] as $key => $feed) {

				// Remove discontinued Feeds
				if (isset($feed['status']) && $feed['status'] == 'discontinued') {
					unset($data['feeds'][$key]);
					$feed_count[$type]--;
					continue;
				}

				if (isset($credentials[$feed['credential'] ?? '']['register'])) {
					$data['feeds'][$key]['register'] = $credentials[$feed['credential']]['register'];
				}
				foreach ($feed['alternate'] ?? array() as $a_key => $alternate) {
					$feed_count[$type]++;
					if (isset($credentials[$alternate['credential'] ?? '']['register'])) {
						$data['feeds'][$key]['alternate'][$a_key]['register'] = $credentials[$alternate['credential']]['register'];
					}
				}
			}

			if (!array_key_exists($type, $pfb['feeds_list'])) {
				$pfb['feeds_list'][$type] = array();
			}
			if (!array_key_exists($type, $feed_info)) {
				$feed_info[$type] = array();
			}

			// Use alternative Aliasname(s) and/or merge multiple aliasname Feeds together (if user configured)
			if (!empty($aconfig['feed_' . $l_aliasname])) {

				$alt_feed = $aconfig['feed_' . $l_aliasname];
				$pfb['feeds_list'][$type][$aliasname] = $alt_feed;	// Global list of all known Feed aliasnames

				if (!is_array($merge_feeds[$alt_feed])) {
					$merge_feeds[$alt_feed] = array();
				}
				$merge_feeds[$alt_feed] = array_merge( $merge_feeds[$alt_feed], (array)$data['feeds'] );

				if (!isset($feed_info[$type][$alt_feed])) {

					// Modify 'info' and 'description' fields to reference user-defined aliasname
					foreach (array('info', 'description') as $atype) {
						$match = strpos($data[$atype], $aliasname);
						if ($match !== FALSE) {
							$data[$atype] = substr_replace($data[$atype], $aconfig['feed_' . $l_aliasname], $match, strlen($aliasname));
						}
					}
					$feed_info[$type][$aconfig['feed_' . $l_aliasname]] = $data;
				}
				$feed_info[$type][$alt_feed]['feeds'] = $merge_feeds[$alt_feed];
			}
			else {
				$pfb['feeds_list'][$type][$aliasname] = $aliasname;
				$feed_info[$type][$aliasname] = $data;
			}
		}
	}
	$feed_info['count'] = $feed_count;
	return $feed_info;
}


// Define Alerts Tab 'default GET request' (Top row)
function pfb_alerts_default_page() {
	global $pfb;

	$valid_views = [
		'dnsbl_stat',
		'dnsbl_reply_stat',
		'ip_block_stat',
		'ip_permit_stat',
		'ip_match_stat',
		'reply',
		'unified'
	];

	if (isset($pfb['config_global']) &&
	    isset($pfb['config_global']['pfbpageload'])) {
		$view = $pfb['config_global']['pfbpageload'];
		if (in_array($view, $valid_views, TRUE)) {
			return "?view={$view}";
		}
	}
	return '';
}


// Clear IP Alias Packet Counts (widget)
function pfBlockerNG_clearip() {
	global $pfb;

	exec("{$pfb['pfctl']} -z 2>&1");
}


/**
 * The platform's half of a counters clear (issue #4449): pf's rule counters for the IP counters, the Resolver's own statistics for
 * the DNSBL counters. Core clears its statistics itself: ClearDNSCounters by hand (pfb_counters_clear()), its counters lane on schedule.
 */
function pfb_counters_clear_platform(bool $ip, bool $dnsbl): void {
	global $pfb;
	if ($ip) {
		pfBlockerNG_clearip();
	}
	if ($dnsbl && is_process_running('unbound')) {
		pfb_unbound_control_exec("{$pfb['chroot_cmd']} flush_stats 2>&1 < /dev/null", 'flush_stats');
	}
}

/**
 * Clear the IP counters, the DNSBL counters or both by hand (the widget, `pfblockerng.php clearip|cleardnsbl`): the platform's half,
 * then Core's (ClearDNSCounters, issue #4449). NULL once Core cleared its statistics; otherwise why not, which is also logged. Core
 * waits up to 5 s for the DNS service's writer on each of its two databases, so the call is given 15 s.
 */
function pfb_counters_clear(bool $ip, bool $dnsbl): ?string {
	pfb_counters_clear_platform($ip, $dnsbl);
	$failure = pfb_update_core_failure(pfb_core_call('ClearDNSCounters', ['requestId' => bin2hex(random_bytes(16)), 'ip' => $ip, 'dnsbl' => $dnsbl],
	    NULL, 15));
	if ($failure !== NULL) {
		pfb_logger("\n Clear counters: Core did not clear the DNS statistics: {$failure}\n", 1);
	}
	return $failure;
}


/**
 * Removes the root work files earlier versions kept under fixed names in /tmp, a shared folder where a name may already
 * exist. A name is removed itself, never through a link; the old country directory only when $owner (this user by default)
 * owns it and no one else can write to it. The old IP unlock store is pfb_ip_unlock_retire()'s.
 */
function pfb_sweep_legacy_tmp(string $tmp = '/tmp', ?int $owner = NULL): void {
	foreach (array('dnsbl_unlock', 'dnsbl_unlock.data', 'pfb_debug', 'pfb_continent', 'pfb_states') as $name) {
		@unlink("{$tmp}/{$name}");
	}
	$dir = "{$tmp}/geoip_cc";
	$stat = @lstat($dir);
	if ($stat === FALSE) {
		return;
	}
	if (($stat['mode'] & 0170000) !== 0040000) {
		@unlink($dir);
	} elseif ($stat['uid'] === ($owner ?? posix_geteuid()) && ($stat['mode'] & 0022) === 0) {
		pfb_remove_nofollow($dir);
	}
}

/**
 * The temporary IP unlocks Core holds (issue #1508, owner 2026-12-14: Core keeps each address out of the tables until it expires), as
 * rows of address, table (the one it was unlocked from) and expires (Unix seconds); an entry that is no address, whose table is no word
 * or that has no expiry or one already past (it has ended) is left out. $deny is the Deny tables, which every unlock covers besides its
 * own (issue #4716). A Core that does not answer gives none, and $error says why, as one line; it is NULL otherwise. $queued is TRUE when
 * the set is a change Core keeps until a running Update has ended. The call is bounded by PFB_CORE_PAGE_TIMEOUT.
 *
 * @param callable(string, array, ?string, int): array{status: int, body: ?array, error: ?string} $call pfb_core_call()
 * @param ?list<string> $deny
 * @return list<array{address: string, table: string, expires: int}>
 */
function pfb_ip_unlocks(callable $call, ?string &$error = NULL, ?bool &$queued = NULL, ?array &$deny = NULL): array {
	$queued = FALSE;
	$deny = [];
	$answer = $call('GetTemporaryIPUnlocks', [], NULL, PFB_CORE_PAGE_TIMEOUT);
	if (($error = pfb_update_core_failure($answer)) !== NULL) {
		return [];
	}
	$queued = ($answer['body']['queued'] ?? FALSE) === TRUE;
	$deny = array_values(array_filter((array) ($answer['body']['denyTables'] ?? []), 'is_string'));
	$set = [];
	$now = time();
	foreach ((array) ($answer['body']['unlocks'] ?? []) as $u) {
		$address = is_array($u) && is_string($u['address'] ?? NULL) ? $u['address'] : '';
		$table = is_array($u) && is_string($u['table'] ?? NULL) ? $u['table'] : '';
		$expires = is_array($u) && is_int($u['expires'] ?? NULL) ? $u['expires'] : 0;
		if (filter_var($address, FILTER_VALIDATE_IP) !== FALSE && preg_match('/^\w{1,31}$/', $table) === 1 && $expires > $now) {
			$set[] = ['address' => $address, 'table' => $table, 'expires' => $expires];
		}
	}
	return $set;
}

/**
 * The tables each address of $unlocks (pfb_ip_unlocks()) is unlocked in: its rows' own and every Deny table $deny (issue #4716).
 *
 * @param list<array{address: string, table: string, expires: int}> $unlocks
 * @param list<string> $deny
 * @return array<string, list<string>>
 */
function pfb_ip_unlock_tables(array $unlocks, array $deny): array {
	$tables = [];
	foreach ($unlocks as $u) {
		$tables[$u['address']] = array_values(array_unique(array_merge($tables[$u['address']] ?? [], [$u['table']], $deny)));
	}
	return $tables;
}

/**
 * The Alerts page's change of Core's temporary IP unlocks (SetTemporaryIPUnlocks, issue #1508): an Unlock ('unlock') of $ip from
 * the alert's $table until $expires (Unix seconds), also when it is unlocked already; the end of its unlock by a Lock ('lock'), which
 * has Core put the address back; or its end because a suppression or a permit now covers it ('exempt'), which leaves it out. An unlock
 * covers the feeds of every Deny table and of its own (issue #4716): an Unlock from a table none of $ip's rows covers (a second Native one) adds a row,
 * any Unlock moves the end of all its rows, and a Lock from any covered table ends them all. Core's
 * set is read, changed and sent back whole; Core, not the page, has the Outpost change the table. 'error' is why Core does not
 * hold the change, as one line to show the person (a Core that cannot give its set is sent nothing, since a set sent without it
 * would drop every other unlock); 'sent' is whether a change was sent ($ip had no unlock to end: none); 'queued' is whether Core
 * keeps it until a running Update has ended.
 *
 * @param callable(string, array, ?string, int): array{status: int, body: ?array, error: ?string} $call pfb_core_call()
 * @return array{error: ?string, sent: bool, queued: bool}
 */
function pfb_ip_unlock_toggle(callable $call, string $mode, string $ip, string $table, int $expires = 0): array {
	$packed = @inet_pton($ip);
	$ip = $packed === FALSE ? $ip : (string) inet_ntop($packed);	// as Core holds it, which is how pf logs it
	$error = NULL;
	$set = pfb_ip_unlocks($call, $error, $queued, $deny);
	if ($error !== NULL) {
		return ['error' => $error, 'sent' => FALSE, 'queued' => FALSE];
	}
	$covered = in_array($table, pfb_ip_unlock_tables($set, $deny)[$ip] ?? [], TRUE);
	$unlocks = [];
	$held = FALSE;
	foreach ($set as $u) {
		if ($u['address'] !== $ip) {
			$unlocks[] = $u;
			continue;
		}
		$held = TRUE;
		if ($mode === 'unlock') {
			$unlocks[] = array_replace($u, ['expires' => $expires]);
		}
	}
	if ($mode === 'unlock' && !$covered) {
		$unlocks[] = ['address' => $ip, 'table' => $table, 'expires' => $expires];
	} elseif (($mode === 'lock' && !$covered) || ($mode === 'exempt' && !$held)) {
		return ['error' => NULL, 'sent' => FALSE, 'queued' => FALSE];
	}
	$params = ['requestId' => bin2hex(random_bytes(16)), 'unlocks' => $unlocks];
	if ($mode === 'exempt') {
		$params['exempt'] = [$ip];
	}
	$answer = $call('SetTemporaryIPUnlocks', $params, NULL, PFB_CORE_PAGE_TIMEOUT);
	$error = pfb_update_core_failure($answer);
	return ['error' => $error, 'sent' => TRUE, 'queued' => $error === NULL && ($answer['body']['queued'] ?? FALSE) === TRUE];
}


// Function to clear pfBlockerNG folder/files
function pfb_clear_contents() {
	global $pfb;

	// issue #4450: the lists are Core's, in its database folder, which root does not write
	$failure = pfb_update_core_failure(pfb_core_call('ClearFeedData', ['requestId' => bin2hex(random_bytes(16))]));
	if ($failure !== NULL) {
		pfb_logger("\n Reset: Core did not clear the lists: {$failure}\n", 1);
	}
	foreach (array($pfb['dnsbl_cache'], "{$pfb['dnsbl_cache']}-wal", "{$pfb['dnsbl_cache']}-shm") as $legacy_cache) {
		unlink_if_exists($legacy_cache);
	}
	pfb_counters_clear(FALSE, TRUE);	// issue #4449: the DNS statistics are Core's
}


// ADR-38: the canonical installedpackages/package <logging> block pfBlockerNG registers for its
// dedicated syslog. The `pkg add` install path does NOT copy the package XML's <logging> block,
// so pfb_syslog_logging_register() asserts it here. 'logtab' pins the Status > System Logs > Packages
// subtab label to "pfBlockerNG" on both channels (core else falls back to the package short name,
// which reads "pfBlockerNG-devel" on the devel package).
function pfb_syslog_logging_want() {
	return array(
		'logtab' => 'pfBlockerNG',
		'facilityname' => 'pfblockerng',
		'logfilename' => 'pfblockerng_syslog.log',
	);
}

// TRUE when the stored <logging> block must be rewritten to the canonical one: any tracked field
// (logtab / facilityname / logfilename) mismatches, or a stale <logsocket> is present (the removed
// in-chroot socket, which core would otherwise regenerate). An already-canonical block with no
// logsocket is left untouched.
function pfb_syslog_logging_needs_update($current, $want) {
	if (!is_array($current)) {
		$current = array();
	}
	foreach (array('logtab', 'facilityname', 'logfilename') as $pfb_k) {
		if (($current[$pfb_k] ?? '') !== ($want[$pfb_k] ?? '')) {
			return TRUE;
		}
	}
	return !empty($current['logsocket']);
}

/**
 * Diff two filter-rule arrays, restricted to pfBlockerNG-owned rules (pfb_is_managed_obj()
 * on the rule 'descr'). Returns the descr lists of pfB rules created / modified / removed
 * between $old_rules and $new_rules, plus a 'reordered' flag = TRUE when no pfB rule was
 * added, modified, or removed (the caller only diffs when the full arrays already differ, so
 * an empty pfB diff means the change was a reorder and/or user-rule edit). User rules are
 * never reported — ADR-41 reorders them but pfB does not own them.
 *
 * @param array $old_rules Rules before the change (created-tag stripped).
 * @param array $new_rules Rules after the change (created-tag stripped).
 * @return array{created: list<string>, modified: list<string>, removed: list<string>, reordered: bool}
 */
function pfb_diff_managed_rules(array $old_rules, array $new_rules): array {
	// Build descr => rule maps for pfB-owned rules only (last wins on duplicate descr).
	$old_map = [];
	foreach ($old_rules as $r) {
		$descr = (string) ($r['descr'] ?? '');
		if (pfb_is_managed_obj($descr)) {
			$old_map[$descr] = $r;
		}
	}
	$new_map = [];
	foreach ($new_rules as $r) {
		$descr = (string) ($r['descr'] ?? '');
		if (pfb_is_managed_obj($descr)) {
			$new_map[$descr] = $r;
		}
	}

	$created  = array_values(array_diff(array_keys($new_map), array_keys($old_map)));
	$removed  = array_values(array_diff(array_keys($old_map), array_keys($new_map)));
	$modified = [];
	foreach (array_intersect(array_keys($old_map), array_keys($new_map)) as $descr) {
		if ($old_map[$descr] != $new_map[$descr]) {
			$modified[] = $descr;
		}
	}

	$reordered = empty($created) && empty($modified) && empty($removed);
	return ['created' => $created, 'modified' => $modified, 'removed' => $removed, 'reordered' => $reordered];
}

// A pfB-owned filter rule: descr starts 'pfB_', except the DNS-redirect / DoT-block bypass rules, which keep the prefix but stay user-managed.
function pfb_rule_is_pfb_owned(mixed $rule): bool {
	$descr = is_array($rule) ? ($rule['descr'] ?? '') : '';	// a corrupt non-array entry is a user rule, never a fatal
	return str_starts_with($descr, 'pfB_')
		&& !str_starts_with($descr, PFB_DNS_REDIR_DESCR_V4_PFX)
		&& !str_starts_with($descr, PFB_DOT_BLOCK_DESCR_PFX);
}

// Place each per-interface DoT/DoQ block rule (pfB_DoT_Block_<iface>) on its interface per the IP
// "Firewall 'Auto' Rule Order" ($order) and float mode ($float), like the other pfB block rules: with
// float mode off, order_1 / order_2 (pfSense Pass/Match before pfB_Block/Reject) put it just below the last pass rule on
// its interface; with float mode on (pfB's block rules are then floating and beat every interface pass),
// and for every other order (an empty or unknown one included), it goes above the first non-pfB rule
// there. Only non-floating rules on the same interface anchor it; with none it goes last. The floating
// DoT rule and every other rule keep their relative order. Used by the DoT sync and by
// pfb_build_autorule_list(), so neither undoes the other.
//
// PURE -- no I/O, no globals, no side effects.
function pfb_dot_rule_placed(array $rules, ?string $order, PfbToggle $float = PfbToggle::Off): array {
	$dot = $rest = [];
	foreach ($rules as $rule) {
		if (is_array($rule) && str_starts_with($rule['descr'] ?? '', PFB_DOT_BLOCK_DESCR_PFX) && ($rule['floating'] ?? '') !== 'yes') {
			$dot[] = $rule;
		} else {
			$rest[] = $rule;
		}
	}

	$pass_first = ($float !== PfbToggle::On) && in_array($order, ['order_1', 'order_2'], TRUE);
	foreach ($dot as $dot_rule) {
		$iface = $dot_rule['interface'] ?? '';
		$after_pass = $first_user = $last = NULL;
		foreach ($rest as $i => $rule) {
			if (!is_array($rule) || ($rule['floating'] ?? '') === 'yes' || ($rule['interface'] ?? '') !== $iface) {
				continue;
			}
			$last = $i;
			if (($rule['type'] ?? '') === 'pass' || isset($rule['associated-rule-id'])) {
				$after_pass = $i + 1;
			}
			if ($first_user === NULL && !pfb_rule_is_pfb_owned($rule)) {
				$first_user = $i;
			}
		}
		if ($pass_first && $after_pass !== NULL) {
			$at = $after_pass;
		} elseif ($first_user !== NULL) {
			$at = $first_user;
		} elseif ($last !== NULL) {
			$at = $last + 1;
		} else {
			$at = count($rest);
		}
		array_splice($rest, $at, 0, [$dot_rule]);
	}
	return $rest;
}

/**
 * pfb_build_autorule_list() — pure emission helper of the Outpost apply's rule writes (pfb_apply_objects()).
 *
 * Reconciles the firewall auto-rules by a STABLE bucket reorder: every surviving rule is sorted
 * into one of four buckets — pfB pass/match, pfB block/reject, user pass/match, user block/reject
 * — and the buckets are concatenated in the sequence the `pass_order` setting dictates. Whole
 * buckets move; nothing INSIDE a bucket is reordered (except the per-interface DoT/DoQ block rule,
 * which pfb_dot_rule_placed() places after the concatenation), and no user rule is ever duplicated,
 * dropped, or content-mutated. pfB rules are regenerated from $pfb_generated; user rules pass
 * through verbatim.
 *
 * The reorder is applied INDEPENDENTLY to the two pf rule groups, because pf evaluates them
 * separately: the FLOATING group (always carries the DNSBL/match pass rules and the firewall-traffic
 * twins; also the pfB permit/deny when float mode is on, since the call site then builds them from
 * base_rule_float) and the INTERFACE group (the per-interface pfB permit/deny when float mode is
 * off). Each group orders its own four buckets by the same ORDER table:
 *
 *   order_0 | pfB pass/match | pfB block/reject | user (not split) |
 *   order_1 | user pass/match | pfB pass/match | pfB block/reject | user block/reject |
 *   order_2 | pfB pass/match | user pass/match | pfB block/reject | user block/reject |
 *   order_3 | pfB pass/match | pfB block/reject | user pass/match | user block/reject |
 *   order_4 | pfB pass/match | pfB block/reject | user block/reject | user pass/match |
 *   absent / unknown → order_0
 *
 * Returns the new filter/rule array. No I/O, no config writes, no pfctl — pure array logic.
 *
 * @param array  $existing_rules  The current filter/rule array from config.xml.
 * @param array  $pfb_generated   Pre-built pfB rule templates and DNSBL float rules:
 *                                  'permit_inbound'   => array of pfB pass template rules (inbound)
 *                                  'permit_outbound'  => array of pfB pass template rules (outbound)
 *                                  'deny_inbound'     => array of pfB block/reject template rules (inbound)
 *                                  'deny_outbound'    => array of pfB block/reject template rules (outbound)
 *                                  'match_inbound'    => array of pfB match template rules (inbound)
 *                                  'match_outbound'   => array of pfB match template rules (outbound)
 *                                  'inbound_floating' => interface string for match_inbound floating
 *                                  'outbound_floating'=> interface string for match_outbound floating
 *                                  'dnsbl_float'      => array of 0-2 pre-built DNSBL ping/permit rules
 *                                  'permit_self'      => (optional, absent = []) pfB pass twins of the outbound rules
 *                                  'deny_self'        => (optional, absent = []) pfB block/reject twins
 *                                  'match_self'       => (optional, absent = []) pfB match twins
 *                                Twins are floating `out` rules sourced from (self): one per $in_ifaces
 *                                entry (with float on that entry is the comma-joined floating list, as for
 *                                permit_inbound/deny_inbound), in the floating group whatever $float (issue #3382).
 * @param ?string $order          The pass_order value ('order_0' .. 'order_4'). The production
 *                                call site already passes `$pfb['order'] ?: 'order_0'`, so this is
 *                                never null/empty there (#532); nullable + the order_0 normalisation
 *                                below are defensive so any empty/unknown value behaves as order_0.
 * @param PfbToggle $float        Float mode. Typed since issue #1887: $pfb['float'] is a
 *                                PfbToggle, so the historical unconfigured-null case (which
 *                                this used to coerce to '') can no longer reach here.
 * @param array  $in_ifaces       Inbound interface names.
 * @param array  $out_ifaces      Outbound interface names.
 * @return array The new filter/rule array to write back to config.xml.
 */
function pfb_build_autorule_list(
	array   $existing_rules,
	array   $pfb_generated,
	?string $order,
	PfbToggle $float,
	array   $in_ifaces,
	array   $out_ifaces
): array {
	// $float arrives as a PfbToggle (issue #1887); $order
	// arrives pre-defaulted to 'order_0' from the call site (#532) but is accepted nullable too.
	// The historical inline code used these raw values in loose comparisons ('== on' / '== order_N'),
	// where null simply matches nothing -- so a null is behaviour-equivalent to ''. Coerce here
	// (the params are nullable) rather than let a strict string typehint TypeError on the null the
	// call site legitimately passes (e.g. enable_float unset).
	$order = $order ?? '';

	// Any value that is not a known order_1..4 behaves as order_0 -- the IP-settings default.
	// An empty/unknown order must never drop a user rule (issue #532/#539): normalise up front so
	// the bucketing and the order switch below always have a defined sequence.
	if (!in_array($order, ['order_1', 'order_2', 'order_3', 'order_4'], TRUE)) {
		$order = 'order_0';
	}
	$managed = array_merge($in_ifaces, $out_ifaces);

	// --- Partition surviving user rules into stable buckets --------------------------------
	// A rule is pfB-owned (regenerated below) iff its descr starts 'pfB_' AND it is not a
	// DNS-redirect / DoT-block bypass rule (those keep the prefix but stay user-managed). Every
	// surviving user rule lands in EXACTLY ONE bucket -- never duplicated -- and its content is
	// left untouched. The split mirrors the former PHP update pass's "Assign Rules" logic
	// verbatim. $fpermit and $fmatch only fill when pfB float mode is on (so user floating rules
	// order relative to the floating pfB rules), and $user_pm only fills when it is off.
	$user_pm = [];   // user pass/match on a managed iface  (float off, order != order_0)
	$user_br = [];   // every other non-floating user rule  (block/reject, order_0 catch-all, unmanaged)
	$fpermit = [];   // user floating pass   (float on)
	$fmatch  = [];   // user floating match  (float on)
	$fother  = [];   // user floating other  (float-on block/reject; ALL floating user rules when float off)

	foreach ($existing_rules as $rule) {
		if (pfb_rule_is_pfb_owned($rule)) {
			continue;  // pfB-owned — regenerated below
		}

		$is_floating = ($rule['floating'] ?? '') === 'yes';
		$type        = $rule['type'] ?? '';

		if ($float === PfbToggle::On) {
			if ($order === 'order_0' && $is_floating) {
				$fother[]  = $rule;
			} elseif ($is_floating && $type === 'pass') {
				$fpermit[] = $rule;
			} elseif ($is_floating && $type === 'match') {
				$fmatch[]  = $rule;
			} elseif ($is_floating) {
				$fother[]  = $rule;
			} else {
				$user_br[] = $rule;
			}
		} elseif ($is_floating) {
			$fother[] = $rule;
		} elseif (in_array($rule['interface'] ?? '', $managed, TRUE) &&
		          ($type === 'pass' || isset($rule['associated-rule-id'])) &&
		          $order !== 'order_0') {
			$user_pm[] = $rule;
		} else {
			$user_br[] = $rule;
		}
	}

	// --- Regenerate the pfB rule buckets ---------------------------------------------------
	// DNSBL floating pass pair and the floating match rules ALWAYS belong to the floating pf
	// group; the per-interface permit/deny join the floating group when float mode is on and the
	// interface group otherwise (handled in the assembly below). The match rule is floating-only
	// and emitted ONCE across all interfaces; it rides in the pass/match bucket. (Grouping it
	// after the per-interface permits rather than mid-loop is inert: a match rule does not
	// short-circuit, and interface-scoped permits on different interfaces never interact.)
	$dnsbl   = [];   // pfB floating DNSBL pass (ping/permit pair, or empty)
	$ppermit = [];   // pfB permit (per managed interface)
	$pmatch  = [];   // pfB floating match (emitted once)
	$pdeny   = [];   // pfB block/reject (per managed interface)

	foreach ($pfb_generated['dnsbl_float'] as $cb_rules) {
		$dnsbl[] = $cb_rules;
	}

	$pfbrunonce = TRUE;
	foreach ($in_ifaces as $inbound_interface) {
		foreach ($pfb_generated['permit_inbound'] as $cb_rules) {
			$cb_rules['interface'] = $inbound_interface;
			$cb_rules['tracker']   = pfb_tracker($cb_rules['descr'], $inbound_interface, 'permit_in');
			$ppermit[]             = $cb_rules;
		}
		if ($pfbrunonce && !empty($pfb_generated['match_inbound'])) {
			foreach ($pfb_generated['match_inbound'] as $cb_rules) {
				$cb_rules['interface'] = $pfb_generated['inbound_floating'];
				$cb_rules['tracker']   = pfb_tracker($cb_rules['descr'], $inbound_interface, 'match_in');
				$pmatch[]              = $cb_rules;
				$pfbrunonce            = FALSE;
			}
		}
		foreach ($pfb_generated['deny_inbound'] as $cb_rules) {
			$cb_rules['interface'] = $inbound_interface;
			$cb_rules['tracker']   = pfb_tracker($cb_rules['descr'], $inbound_interface, 'deny_in');
			$pdeny[]               = $cb_rules;
		}
	}

	$pfbrunonce = TRUE;
	foreach ($out_ifaces as $outbound_interface) {
		foreach ($pfb_generated['permit_outbound'] as $cb_rules) {
			$cb_rules['interface'] = $outbound_interface;
			$cb_rules['tracker']   = pfb_tracker($cb_rules['descr'], $outbound_interface, 'permit_out');
			$ppermit[]             = $cb_rules;
		}
		if ($pfbrunonce && !empty($pfb_generated['match_outbound'])) {
			foreach ($pfb_generated['match_outbound'] as $cb_rules) {
				$cb_rules['interface'] = $pfb_generated['outbound_floating'];
				$cb_rules['tracker']   = pfb_tracker($cb_rules['descr'], $outbound_interface, 'match_out');
				$pmatch[]              = $cb_rules;
				$pfbrunonce            = FALSE;
			}
		}
		foreach ($pfb_generated['deny_outbound'] as $cb_rules) {
			$cb_rules['interface'] = $outbound_interface;
			$cb_rules['tracker']   = pfb_tracker($cb_rules['descr'], $outbound_interface, 'deny_out');
			$pdeny[]               = $cb_rules;
		}
	}

	// issue #3382: firewall-traffic twins ride the INBOUND interfaces (one rule per $in_ifaces entry,
	// which is the comma-joined list with float on) and are floating whatever the float mode.
	$twins = ['permit_self' => [], 'match_self' => [], 'deny_self' => []];
	foreach ($in_ifaces as $inbound_interface) {
		foreach (array_keys($twins) as $role) {
			foreach ($pfb_generated[$role] ?? [] as $cb_rules) {
				$cb_rules['interface'] = $inbound_interface;
				$cb_rules['tracker']   = pfb_tracker($cb_rules['descr'], $inbound_interface, $role);
				$twins[$role][]        = $cb_rules;
			}
		}
	}

	// --- Assemble each pf group's four buckets in pass_order sequence -----------------------
	// $apply moves whole buckets per the ORDER table; order_0 and order_3 share a sequence
	// (order_0 leaves $upm empty by construction, so user pass/match is never split out).
	$apply = static function (string $o, array $pm, array $br, array $upm, array $ubr): array {
		return match ($o) {
			'order_1' => array_merge($upm, $pm, $br, $ubr),
			'order_2' => array_merge($pm, $upm, $br, $ubr),
			'order_4' => array_merge($pm, $br, $ubr, $upm),
			default   => array_merge($pm, $br, $upm, $ubr),  // order_0 / order_3
		};
	};

	if ($float === PfbToggle::On) {
		// Float mode on: the pfB permit/deny are floating too, so the whole pass_order reorder
		// happens in the floating group; the interface group carries only non-floating user rules.
		$float_seq = $apply($order, array_merge($dnsbl, $ppermit, $pmatch, $twins['permit_self'], $twins['match_self']),
		                    array_merge($pdeny, $twins['deny_self']), array_merge($fpermit, $fmatch), $fother);
		$iface_seq = $apply($order, [], [], [], $user_br);
	} else {
		// Float mode off: pfB permit/deny are interface rules; only DNSBL/match and the
		// always-floating twins are floating. In the floating group the user's floating rules
		// ($fother) historically lead for order_1 and trail otherwise — the $upm slot reproduces that.
		$float_seq = $apply($order, array_merge($dnsbl, $pmatch, $twins['permit_self'], $twins['match_self']),
		                    $twins['deny_self'], $fother, []);
		$iface_seq = $apply($order, $ppermit, $pdeny, $user_pm, $user_br);
	}

	// The per-interface DoT/DoQ block rule rides in a user bucket above; place it per pass_order and float mode.
	return pfb_dot_rule_placed(array_values(array_merge($float_seq, $iface_seq)), $order, $float);
}

require_once __DIR__ . '/pfblockerng_apply.inc';
require_once __DIR__ . '/pfblockerng_geoip.inc';
require_once __DIR__ . '/pfblockerng_spoa.inc';
require_once __DIR__ . '/pfblockerng_crowdsec.inc';
require_once __DIR__ . '/pfblockerng_credentials.inc';
require_once __DIR__ . '/pfblockerng_policies.inc';

/**
 * Core's counter lane (issue #3996): clears the platform's counters Core names, `clearip` and `cleardnsbl`, each at most once and in that
 * order; Core cleared its statistics of the same verbs before it started this (issue #4449). Core decided from the `maintenance`
 * projection which are due, so this reads no setting and gates on neither the master switch nor the cron-disable sentinel.
 *
 * @param list<string> $verbs
 * @return int 0, or 2 with nothing cleared when no verb is given or any is not `clearip` or `cleardnsbl`
 */
function pfb_core_counters(array $verbs): int {
	foreach ($verbs as $verb) {
		if ($verb !== 'clearip' && $verb !== 'cleardnsbl') {
			fwrite(STDERR, "Core counters: every argument must be clearip or cleardnsbl.\n");
			return 2;
		}
	}
	if ($verbs === []) {
		fwrite(STDERR, "Core counters: give clearip, cleardnsbl or both.\n");
		return 2;
	}
	pfb_counters_clear_platform(in_array('clearip', $verbs, TRUE), in_array('cleardnsbl', $verbs, TRUE));
	return 0;
}

// issue #3941: the update program Core runs once per Update (--update-cmd, behind pfb_core_update.sh): the request on stdin, the progress on stdout,
// the result on fd 3. It runs after the requires above: the pass it serves lives in them.
if (isset($argv[1]) && $argv[1] == 'core_update') {
	pfb_global();
	exit(pfb_core_update_serve((string) stream_get_contents(STDIN, PFB_CORE_UPDATE_MAX_REQUEST + 1)));
}
// Core calls the quarter-hour maintenance only while the package is on and the cron-disable sentinel is absent (`maintenance` projection): it has no gate and no request or fd 3 result.
if (isset($argv[1]) && $argv[1] == 'core_maintenance') {
	pfb_global();
	pfblockerng_maintenance();
	exit(0);
}
// Core's counter lane at a local day change: argv is the counters due, `clearip` and/or `cleardnsbl`.
if (isset($argv[1]) && $argv[1] == 'core_counters') {
	pfb_global();
	exit(pfb_core_counters(array_slice($argv, 2)));
}
// Core's iphole job (issue #1508): punch or restore one address in one table, as Core directs.
if (isset($argv[1]) && $argv[1] == 'core_iphole') {
	pfb_global();
	exit(pfb_ip_hole_run($pfb['pfctl'], $pfb['aliasdir'], $pfb['outpostdir'], (string) ($argv[2] ?? ''), (string) ($argv[3] ?? ''), (string) ($argv[4] ?? '')));
}

// Remove owned firewall objects (VIP, NAT, filter rules) BEFORE the config reference data is
// wiped by pfb_remove_config_settings(). Catches orphans that the normal disable teardown missed.
// Idempotent — no write when nothing found.
function pfb_deinstall_sweep_managed_objects(): void {
	global $pfb;

	$swept = FALSE;
	// Sweep all pfB_-owned VIPs, NAT rules, and filter rules.
	foreach (['virtualip/vip', 'nat/rule', 'filter/rule'] as $deinstall_section) {
		$deinstall_rows     = config_get_path($deinstall_section, []);
		$deinstall_filtered = [];
		$deinstall_removed  = FALSE;
		foreach ($deinstall_rows as $deinstall_row) {
			if (pfb_is_managed_obj($deinstall_row['descr'] ?? '')) {
				$deinstall_removed = TRUE;
			} else {
				$deinstall_filtered[] = $deinstall_row;
			}
		}
		if ($deinstall_removed) {
			config_set_path($deinstall_section, $deinstall_filtered);
			$swept = TRUE;
		}
	}
	// Also explicitly remove DNS-redirect NAT rules and DoT/DoQ block filter rules
	// by marker prefix (covers the inline-managed objects).
	if (pfb_remove_managed_obj('nat/rule', PFB_DNS_REDIR_DESCR_V4_PFX)) {
		$swept = TRUE;
	}
	if (pfb_remove_managed_obj('filter/rule', PFB_DOT_BLOCK_DESCR_PFX)) {
		$swept = TRUE;
	}

	if ($swept) {
		write_config('pfBlockerNG: sweep orphan firewall objects on deinstall');
	}
	// The recorded objects are gone: a keep-settings reinstall must not report its own rewrite as missing copies.
	unlink_if_exists("{$pfb['outpostdir']}/pfb_sync_copied.json");
}

/**
 * issue #4064: run the package's install step when pfSense skipped it. A pfSense upgrade defers install scripts to the next boot and
 * there runs only those of packages from pfSense's own repository, so one from ours keeps the previous version's service scripts
 * and settings. pfSense records the version in config.xml when the install step starts: one that differs from the installed
 * package's was skipped. install_package_xml() runs the resync command too, so after TRUE the caller has nothing left to do.
 */
function pfb_install_step_rerun(): bool {
	global $g, $pfb;

	$packages = config_get_path('installedpackages/package', []);
	$id = array_search('pfblockerng.xml', array_map(static fn($package) => $package['configurationfile'] ?? '', $packages), TRUE);
	if ($id === FALSE) {
		return FALSE;
	}
	$registered = $packages[$id]['version'] ?? '';
	$installed = (read_package_config($packages[$id]['name'])['version'] ?? '') ?: $registered;
	if ($installed === $registered) {
		return FALSE;
	}
	pfb_logger("\nThe install step of pfBlockerNG {$installed} did not run during the upgrade; running it now.\n", 1);
	try {
		install_package_xml($packages[$id]['name']);
		return TRUE;
	} catch (Throwable $e) {
		// Nothing in pfSense's boot-time package start catches this: the packages after this one would not start. The old entry
		// goes back whole (pfSense has replaced it with info.xml's fields), so that the next resync tries again.
		unset($g['pfblockerng_install'], $pfb['hook_lifecycle']);
		config_set_path("installedpackages/package/{$id}", $packages[$id]);
		write_config("pfBlockerNG: the install step of {$installed} failed and is tried again at the next package resync", FALSE, TRUE);
		pfb_logger("\nThe install step of pfBlockerNG {$installed} failed: {$e->getMessage()}\n", 2);
		return FALSE;
	}
}

/**
 * Function to De-Install pfBlockerNG.
 *
 * @return bool FALSE iff the removal must stop: the DNS Resolver is still moved to the DNS proxy (the first check runs before the
 *         disable pass, so nothing it tears down was removed), or config.xml did not take the write that removes Unbound's python
 *         settings (the check after the pass, before the teardown deletes the scripts they name); what pfSense removed before the
 *         hook ran is put back (pfb_package_removal_recover()); TRUE otherwise
 */
function pfblockerng_php_pre_deinstall_command(): bool {
	require_once('config.inc');
	global $g, $pfb;

	// Keep Settings remains governed by the existing pfb_keep boundary.
	pfb_settings_family_pre_uninstall();

	// #697: tear down ONLY on a genuine removal; keep pfBlockerNG live across a package upgrade.
	// pfSense reaches the pre-deinstall for both, but with a different pkg operation (read from the
	// pkg ancestor's argv): a real uninstall -- and a MAJOR OS upgrade's mass-removal -- is
	// `pkg delete` (op 'delete'); the GUI Update / `pkg upgrade` / a forced reinstall is
	// `pkg install -f` / `pkg upgrade` (op install|reinstall|upgrade). On a non-delete op we SKIP
	// the teardown and let the package's post-install resync re-apply -- so a version bump keeps
	// pfBlockerNG running. On a delete we tear down (uninstall = OFF); a major OS upgrade takes that
	// path too and is reinstalled after reboot, settings kept by keep=on (the default). '' fails safe
	// to teardown (a real uninstall is always a detectable `pkg delete`).
	$pfb_pkg_op = pfb_pkg_operation();
	if (!pfb_pkg_op_tears_down($pfb_pkg_op)) {
		update_status("Keeping pfBlockerNG active across the package {$pfb_pkg_op} (not a removal).\n");
		return TRUE;
	}

	// issue #3090: hold the feed-pass lock across the whole removal -- the disable pass below only
	// DEFERS on contention (#3062 install shape; architecture-notes.md "The uninstall holds it too").
	update_status("Serialising against any in-flight pfBlockerNG feed pass...");
	update_status(pfb_install_feed_pass_hold(PFB_INSTALL_FEED_PASS_WAIT, 'uninstall') ? " done.\n" : " lock not taken; continuing anyway.\n");
	// issue #3107: the feed-pass hold does not imply dispatcher ownership; a cron tick can
	// still hold that lock while the uninstall reaches its disable sync. Keep the same
	// bounded package-operation wait so the disable pass is not silently skipped.
	update_status("Serialising against any in-flight scheduler tick...");
	$pfb_dispatch_contended = FALSE;
	update_status(pfb_schedule_dispatch_begin(PFB_INSTALL_FEED_PASS_WAIT, $pfb_dispatch_contended)
		? " done.\n" : " lock not taken; continuing anyway.\n");

	// issue #3515: the proxy's certificate goes before the disable pass tears anything down; a failed python-settings removal of an earlier pass stops the removal here, before any of that.
	if (!pfb_dns_proxy_deinstall()) {
		return pfb_package_removal_stopped();
	}

	// Set these two variables to disable pfBlockerNG on de-install. pfb_global() turns the
	// install/reinstall flag into enable/dnsbl='' (2129), so this runs a full DISABLE pass --
	// uninstall == turning pfBlockerNG OFF (rules removed, DNSBL/Unbound disabled, its pre/post
	// hooks fired so external consumers reconfigure to the off state), a no-op if already off.
	$pfb['save'] = $pfb['install'] = TRUE;
	// #684: publish the pkg transition to the hooks fired by the disable pass below (they get
	// PFB_PRE_UNINSTALL=1). It also keeps the removal from creating what it removes: pfb_global() makes no folder and the apply
	// entry writes no DNSBL policy while it is set (issue #5288).
	$pfb['hook_lifecycle'] = 'uninstall';

	update_status("Removing pfBlockerNG...");
	pfb_outpost_disable_pass();
	// issue #3515: the disable pass can move the Resolver again, so the check runs once more: Unbound's python settings the
	// pass could not remove stop the removal
	if (!pfb_dns_proxy_deinstall()) {
		return pfb_package_removal_stopped();
	}
	pfb_top1m_teardown_call();

	// issue #3216: the disable pass above mirrors its progress to the pkg output and can end
	// mid-line -- close it so the teardown rows below start on their own line.
	pfb_stdout_close_line();

	// Live-object teardown always runs regardless of $pfb['keep'], so that uninstalling
	// with the default keep=on still removes active pf tables, boot hooks, owned firewall
	// objects, generated DNSBL files, Unbound chroot module, and the dashboard widget.
	update_status(" Removing live firewall objects and generated files...");

	// Remove all pfB aliastables
	exec("{$pfb['pfctl']} -s Tables 2>/dev/null | {$pfb['grep']} '^pfB_'", $pfb_tables);
	if (isset($pfb_tables)) {
		foreach ($pfb_tables as $pfb_table) {
			pfb_pfctl_table_op($pfb_table, 'kill');
		}
	}

	// #738 F7: marker must not survive uninstall (see pfb_deinstall_clear_pending_changes()).
	pfb_deinstall_clear_pending_changes();

	// Remove aliastables archive (.zst + .bz2 + .old) and earlyshellcmd if found.
	@unlink_if_exists("{$pfb['aliasarchive']}.zst");
	@unlink_if_exists("{$pfb['aliasarchive']}.bz2");
	@unlink_if_exists("{$pfb['aliasarchive']}.old");
	if (config_get_path('system/earlyshellcmd') !== null) {
		$a_earlyshellcmd = config_get_path('system/earlyshellcmd', '');
		if (preg_grep("/pfblockerng.sh aliastables/", $a_earlyshellcmd)) {
			config_set_path('system/earlyshellcmd',
							preg_grep("/pfblockerng.sh aliastables/", $a_earlyshellcmd, PREG_GREP_INVERT));
		}
	}
	foreach (config_get_path('installedpackages/shellcmdsettings/config', []) as $key => $shellcmd) {
		if (strpos($shellcmd['cmd'], 'pfblockerng.sh aliastables') !== FALSE) {
			config_del_path("installedpackages/shellcmdsettings/config/{$key}");
		}
	}

	// #468: Remove DNSBL cache archive (.zst + .bz2 + .old) + restore earlyshellcmd if found
	// (separate 'dnsbl_cache restore' string from the IP aliastables hook above).
	@unlink_if_exists("{$pfb['dnsblarchive']}.zst");
	@unlink_if_exists("{$pfb['dnsblarchive']}.bz2");
	@unlink_if_exists("{$pfb['dnsblarchive']}.old");
	if (config_get_path('system/earlyshellcmd') !== null) {
		$a_earlyshellcmd = config_get_path('system/earlyshellcmd', '');
		if (preg_grep("/pfblockerng.sh dnsbl_cache restore/", $a_earlyshellcmd)) {
			config_set_path('system/earlyshellcmd',
							preg_grep("/pfblockerng.sh dnsbl_cache restore/", $a_earlyshellcmd, PREG_GREP_INVERT));
		}
	}
	foreach (config_get_path('installedpackages/shellcmdsettings/config', []) as $key => $shellcmd) {
		if (strpos($shellcmd['cmd'], 'pfblockerng.sh dnsbl_cache restore') !== FALSE) {
			config_del_path("installedpackages/shellcmdsettings/config/{$key}");
		}
	}

	pfb_deinstall_sweep_managed_objects();
	pfb_dns_listen_advertisements_drop();

	unlink_if_exists("{$pfb['dnsbl_conf']}");
	unlink_if_exists("{$pfb['dnsbl_cert']}");
	// aliasarchive (every suffix) already removed above (co-located with the aliastables boot-hook teardown).
	pfb_metrics_configure_export(FALSE);
	pfblockerng_retire_cron_jobs();
	// Outside dbdir like the pending-changes marker, so the keep=off sweep below never reaches them.
	unlink_if_exists($pfb['metrics_lock']);
	unlink_if_exists($pfb['pass_status']);

	// pfb_unbound_include.inc (the retired DNSBL module's mount hook) nullfs-mounted host dirs into the chroot
	// (var/log/pfblockerng, usr/local/share/GeoIP); a box that ran an older package can still hold them. A keep=off
	// uninstall would rmdir the host log source under a live mount (#484), so unmount them first; teardown keeps the
	// include only while unbound.conf still names the module (#3795). Bounded loop clears any stacked mounts.
	foreach (array('var/log/pfblockerng', 'usr/local/share/GeoIP') as $pfb_cmnt) {
		$pfb_cmnt_path = "{$g['unbound_chroot_path']}/{$pfb_cmnt}";
		for ($pfb_cmnt_i = 0; $pfb_cmnt_i < 8; $pfb_cmnt_i++) {
			if (empty(exec("/sbin/mount 2>/dev/null | {$pfb['grep']} " . escapeshellarg($pfb_cmnt_path) . " 2>&1"))) {
				break;
			}
			exec("/sbin/umount -t nullfs " . escapeshellarg($pfb_cmnt_path) . " 2>&1", $pfb_cmnt_out, $pfb_cmnt_rv);
			if ($pfb_cmnt_rv != 0) {
				break;
			}
		}
	}

	exec('/usr/local/pkg/pfblockerng/pfblockerng.sh dnsbl_cache teardown >/dev/null 2>&1');

	// Remove widget (code from Snort deinstall)
	$pfb['widgets'] = config_get_path('widgets/sequence', '');
	if (!empty($pfb['widgets'])) {
		$widgetlist = explode(',', $pfb['widgets']);
		foreach ($widgetlist as $key => $widget) {
			if (strpos($widget, 'pfblockerng') !== FALSE) {
				unset($widgetlist[$key]);
			}
		}
		config_set_path('widgets/sequence', implode(',', $widgetlist));
		write_config('pfBlockerNG: Remove widget', FALSE);
	}

	// Maintain pfBlockerNG settings and database files if $pfb['keep'] is ON.
	if ($pfb['keep'] !== PfbToggle::On) {
		update_status(" Removing all customizations/data...");
		// Remove the driver's folder and root's database and log folders, as 4.0 removed them; Core's subfolders in them go once
		// it has stopped (pfb_core_install_remove())
		pfb_remove_nofollow($pfb['outpostdir']);
		pfb_remove_all_but($pfb['pkgdbdir'], $pfb['dbdir']);
		pfb_remove_all_but($pfb['logdir'], $pfb['corelogdir']);

		// ADR-38: remove the dedicated syslog-export log + its newsyslog rotations.
		// It lives at /var/log/pfblockerng_syslog.log (outside logdir), so it is not
		// covered by the rmdir above. Core removes the syslog.d routing drop-in on
		// uninstall; we own the log file itself.
		foreach (glob('/var/log/pfblockerng_syslog.log*') ?: array() as $pfb_syslogfile) {
			unlink_if_exists($pfb_syslogfile);
		}

		// Remove settings from config.xml
		pfb_remove_config_settings();
	}
	else {
		update_status(" All customizations/data will be retained...");
	}

	unlink_if_exists('/usr/local/sbin/lighttpd_pfb');
	stop_service('pfb_core');
	pfb_core_install_remove($pfb['keep']);
	pfb_crowdsec_teardown();
	unlink_if_exists(PFB_CORE_RCFILE);
	unlink_if_exists('/usr/local/etc/rc.d/pfb_dnsbl.sh');

	foreach (array($pfb['dnsbl_cache'], "{$pfb['dnsbl_cache']}-wal", "{$pfb['dnsbl_cache']}-shm") as $legacy_cache) {
		unlink_if_exists($legacy_cache);
	}

	// Remove incorrect xml setting
	config_del_path('installedpackages/pfblockerngantartica');

	// Persist the config-section removals above. config_del_path()/pfb_remove_config_settings()
	// only mutate the in-memory config; without this final write the uninstall's section wipe
	// (keep=off) and the legacy-misspelled-section cleanup are lost on disk — the package
	// reads back as "still installed" in config.xml (#484 fan-out).
	write_config('pfBlockerNG: remove package config sections on deinstall');

	update_status(" done.\n");
	return TRUE;
}


// Remove settings from config.xml — deinstall wipe of whole pfBlockerNG sections.
function pfb_remove_config_settings() {
	global $pfb;

	// Sweep EVERY installedpackages/pfblockerng* section dynamically rather than a
	// hardcoded list. A fixed list silently leaves behind any section a later feature
	// adds — e.g. pfblockerngdnsbleasylist (ADR-07 ABP/EasyList), the wizard temp
	// section, or the misspelled legacy 'pfblockerngantartica' — so a keep=off
	// uninstall did not fully remove the package (#484 fan-out). Removing every
	// pfblockerng-prefixed section is exactly the keep=off "full removal" contract and
	// is future-proof.
	//
	// ADR-29 foreign-key exclusion: a deinstall wipes whole package sections
	// (dynamic per-row lists, blacklist, continent structures) — a section-level
	// operation, not a registered scalar-field access. Use config_del_path directly.
	foreach (array_keys(config_get_path('installedpackages', array())) as $type) {
		if (strpos((string) $type, 'pfblockerng') === 0) {
			config_del_path("installedpackages/{$type}");
		}
	}
}


/* Uses XMLRPC to synchronize the changes to a remote node */
function pfblockerng_sync_on_changes() {
	global $pfb;

	// Create array of sync settings and exit if sync is disabled.
	$pfb_sync = config_get_path('installedpackages/pfblockerngsync/config/0', []);
	if (!empty($pfb_sync)) {
		// the installer stores syncscope alone, so a node whose sync page was never saved has neither key
		if (empty($pfb_sync['varsynconchanges']) || $pfb_sync['varsynconchanges'] == 'disabled') {
			return;
		}
		$synctimeout = ($pfb_sync['varsynctimeout'] ?? '') ?: 150;
	} else {
		return;
	}

	// A policy received from a peer is never echoed back while this node's policy still equals it.
	if (pfb_sync_receive_suppressed()) {
		return;
	}

	// issue #3452: targets but no configured scope sends nothing; say so instead of a transport failure.
	$scope = pfb_sync_stored_scope();
	if ($pfb_sync['varsynconchanges'] === 'manual' && isset($pfb_sync['row']) && $scope === NULL) {
		logger(LOG_WARNING, localize_text('XMLRPC sync scope is not configured; nothing was sent.'), LOG_PREFIX_PKG_PFBLOCKERNG);
		return;
	}

	pfb_logger("\n===[  XMLRPC Sync ]===================================================\n", 1);
	logger(LOG_NOTICE, localize_text('XMLRPC sync is starting.'), LOG_PREFIX_PKG_PFBLOCKERNG);

	if (config_get_path('installedpackages/pfblockerngsync/config') != null) {
		switch ($pfb_sync['varsynconchanges']) {
			case 'manual':
				if (isset($pfb_sync['row'])) {
					$rs = $pfb_sync['row'];
				} else {
					logger(LOG_WARNING, localize_text('Manual XMLRPC sync is enabled but there are no replication targets configured.'), LOG_PREFIX_PKG_PFBLOCKERNG);
					return;
				}
				break;
			default:
				return;
				break;
		}
		if (isset($rs)) {
			// Every entry carries the digest of the payload this pass sent; the legacy scopes have none.
			$attempts = array();
			$digest   = $scope === 'policy' ? pfb_sync_policy_current_digest() : NULL;
			foreach ($rs as $sh) {
				// Only sync enabled replication targets
				if ($sh['varsyncdestinenable']) {
					$sync_to_ip	= $sh['varsyncipaddress'];
					$port		= $sh['varsyncport'];
					$password	= $sh['varsyncpassword'];
					$protocol	= $sh['varsyncprotocol'];
					$username	= $sh['varsyncusername'] ?: 'admin';

					// issue #1778: PFB_FILTER_HOSTNAME (pfblockerng_sync.php, #1731)
					// accepts and persists a Unicode (IDN) sync target, but the gate
					// below and the XMLRPC connection (pfblockerng_do_xmlrpc_sync())
					// are ASCII-only -- punycode-convert at the point of use so both
					// see a candidate they can validate/dial. Keep the original for
					// the human-facing log lines -- the operator sees the target as
					// configured, not its punycode form. A conversion failure leaves
					// $sync_to_ip unchanged, so the existing gate rejects it exactly
					// as before. An ASCII target (the common case) is untouched.
					// Convert with the flags PFB_FILTER_HOSTNAME validates with, so the
					// dialled name is the saved name, never a transitional fold of it.
					$sync_to_ip_display = $sync_to_ip;
					if (preg_match('/[^\x00-\x7F]/', (string) $sync_to_ip)) {
						$sync_to_ip_ascii = idn_to_ascii((string) $sync_to_ip, IDNA_CHECK_CONTEXTJ | IDNA_NONTRANSITIONAL_TO_ASCII);
						if (!empty($sync_to_ip_ascii)) {
							$sync_to_ip = $sync_to_ip_ascii;
						}
					}

					$validate = TRUE;
					$error = '| ';

					if (empty($password)) {
						$error .= 'Password parameter missing. | ';
						$validate = FALSE;
					}
					if (!is_ipaddr($sync_to_ip) && !is_hostname($sync_to_ip) && !is_domain($sync_to_ip)) {
						$error .= 'Mis-configured Target IP/Host address. | ';
						$validate = FALSE;
					}
					if (!is_port($port)) {
						$error .= 'Mis-configured Target Port setting. |';
						$validate = FALSE;
					}

					if ($validate) {
						pfb_logger("\n Sync with [ {$protocol}://{$sync_to_ip_display}:{$port} ] ...", 1);
						$client_error = NULL;
						$success = pfblockerng_do_xmlrpc_sync($sync_to_ip, $port, $protocol, $username, $password, $synctimeout, $client_error);
						$attempt = array('target' => "{$sync_to_ip_display}:{$port}", 'time' => time(), 'outcome' => $success ? 'sent' : 'failed');
						if (!$success) {
							$attempt['error'] = (string) $client_error;
						}
						$attempts[] = $attempt + ($digest === NULL ? array() : array('digest' => $digest));

						if ($success) {
							pfb_logger(" done.\n", 1);
							if ($scope === 'policy') {
								// Core returns true for an ignored or refused policy payload too (#3452).
								logger(LOG_NOTICE, localize_text("XMLRPC policy sync to [ %s ] sent, acceptance unconfirmed.", "{$sync_to_ip_display}:{$port}"), LOG_PREFIX_PKG_PFBLOCKERNG);
							} else {
								logger(LOG_NOTICE, localize_text("XMLRPC sync to [ %s ] completed successfully.", "{$sync_to_ip_display}:{$port}"), LOG_PREFIX_PKG_PFBLOCKERNG);
							}
						} else {
							pfb_logger(" Failed!\n", 1);
						}
					} else {
						pfb_logger(" terminated due to the following error(s): {$error}", 1);
						logger(LOG_ERR, localize_text("XMLRPC sync to [ %s:%s ] terminated due to the following error(s): %s", $sync_to_ip_display, $port, $error), LOG_PREFIX_PKG_PFBLOCKERNG);
						$attempts[] = array('target' => "{$sync_to_ip_display}:{$port}", 'time' => time(), 'outcome' => 'failed', 'error' => trim($error, '| '));
					}
				}
			}
			if ($attempts !== array()) {
				pfb_sync_send_record($attempts, $pfb['outpostdir']);
			}
		}
	}
	pfb_logger("\n======================================================================\n", 1);
}


/*
 * Bare 'installedpackages/*' section names synced between XMLRPC nodes.
 * $include_interfaces adds the General/IP/DNSBL "Tab Customizations"
 * sections ahead of the always-synced list.
 */
function pfblockerng_sync_sections($include_interfaces) {
	$sections = [];

	if ($include_interfaces) {
		$sections = array_merge($sections, [
			'pfblockerng',
			'pfblockerngipsettings',
			'pfblockerngdnsblsettings'
		]);
	}

	return array_merge($sections, [
		'pfblockernglistsv4',
		'pfblockernglistsv6',
		'pfblockerngreputation',
		'pfblockerngtopspammers',
		'pfblockerngafrica',
		'pfblockerngantarctica',
		'pfblockerngasia',
		'pfblockerngeurope',
		'pfblockerngnorthamerica',
		'pfblockerngoceania',
		'pfblockerngsouthamerica',
		'pfblockerngproxyandsatellite',
		'pfblockerngdnsbl',
		'pfblockerngblacklist',
		'pfblockerngglobal',
		'pfblockerngsafesearch'
	]);
}

/**
 * Legacy-only sections: never extend the policy projection with node listener settings (#3649).
 * @return list<string>
 */
function pfb_sync_legacy_sections(bool $all): array {
	return $all ? [...pfblockerng_sync_sections(TRUE), 'pfblockerngdnssettings'] : pfblockerng_sync_sections(FALSE);
}

/**
 * The sections scope 'policy' carries: the synced ones plus pfblockerngdns, of which only the pfB-DNS enable is policy
 * (the registry's 'sync' class; the snapshot, listener lists and transports stay node-local). DNSBL runs only through
 * pfB-DNS, so the enable travels with the DNSBL enable (#3770). Then pfblockerngcrowdsec, whose bouncer key, log level and
 * interfaces stay local (#4071). The legacy scopes keep pfb_sync_legacy_sections(), so they never send either.
 * @return list<string>
 */
function pfb_sync_policy_sections(): array {
	return [...pfblockerng_sync_sections(TRUE), 'pfblockerngdns', 'pfblockerngcrowdsec'];
}

/**
 * Digest of the payload each legacy scope in $scopes would send from $sections (bare section name => subtree; NULL
 * reads this node's stored ones), taken in the persisted shape, so a received policy suppresses a legacy send only
 * while that payload is as accepted (#3674). Scope 'all' also carries the one pfblockerngdns leaf pfSense's HA sync sends
 * for it, the pfB-DNS enable (#3770), so this node's own edit of it lifts the suppression.
 * @param list<'all'|'lists'> $scopes
 * @return array<string,string> scope => digest
 */
function pfb_sync_legacy_digests(array $scopes, ?array $sections = NULL): array {
	$sections ??= pfb_sync_stored_sections([...pfb_sync_legacy_sections(TRUE), 'pfblockerngdns']);
	$digests  = array();
	foreach ($scopes as $scope) {
		$payload = array_intersect_key($sections, array_flip(pfb_sync_legacy_sections($scope === 'all')));
		$enable  = array_get_path($sections, 'pfblockerngdns/config/0/pfb_dns');
		if ($scope === 'all' && $enable !== NULL) {
			array_set_path($payload, 'pfblockerngdns/config/0/pfb_dns', $enable);
		}
		$digests[$scope] = hash('sha256', json_encode(pfb_sync_copied_sorted(array_map('pfb_sync_persisted_shape', $payload)), JSON_THROW_ON_ERROR));
	}
	return $digests;
}

/**
 * pfb_sync_path_is_local — TRUE when the section-relative key path $rel of a deny-list synced
 * section is receiver-local under the pfb_sync_local_paths() schema $local (issue #3450). The
 * projection and the receive merge (issue #3451) share this deny-list rule. A group's script that pfBlockerNG
 * ships ($value, the leaf at $rel) is on every install, so it is policy (issue #5136).
 *
 * @param array{row:list<string>,section:array<string,list<string>>,policy_only:array<string,list<string>>} $local
 * @param list<string> $rel
 */
function pfb_sync_path_is_local(array $local, string $section, array $rel, mixed $value = NULL): bool {
	if (isset($local['policy_only'][$section])) {
		foreach ($local['policy_only'][$section] as $prefix) {
			if (str_starts_with($rel[0], $prefix)) {
				return FALSE;
			}
		}
		return TRUE;
	}
	if (count($rel) >= 3 && $rel[0] === 'config' && in_array($rel[2], $local['row'], TRUE)) {
		$type = $section === 'pfblockerngdnsbl' ? 'dnsbl' : 'ip';
		return !(is_string($value) && preg_match('/^script_(pre|post)$/D', $rel[2], $when) === 1
		    && preg_match("/^{$type}_{$when[1]}_pfB_\w+\.star\$/D", $value) === 1);
	}
	foreach ($local['section'][$section] ?? array() as $pattern) {
		$segments = explode('/', $pattern);
		if (count($segments) > count($rel)) {
			continue;
		}
		foreach ($segments as $i => $segment) {
			if ($segment !== '*' && $segment !== $rel[$i]) {
				continue 2;
			}
		}
		return TRUE;
	}
	return FALSE;
}

/**
 * pfb_sync_settings_sections — the settings sections of the synced set (issue #3450/#3451, #3770, #4071): bare
 * section name => [registry alias, path segments of the settings map inside the section]. The
 * projection and the receive merge share it.
 *
 * @return array<string,array{0:string,1:list<string>}>
 */
function pfb_sync_settings_sections(): array {
	$settings = array();
	foreach (array('gen', 'ip', 'dnsbl', 'dns', 'crowdsec') as $alias) {
		[, $name, $prefix] = explode('/', PFB_SECTIONS[$alias], 3);
		$settings[$name]   = array($alias, explode('/', $prefix));
	}
	return $settings;
}

/**
 * pfb_sync_policy_projection — the ordered policy leaves of a node's synced sections
 * (issue #3450; docs/specs/xmlrpc-per-field-sync.md, "Policy projection").
 *
 * Input: bare section name => stored subtree. Output: 'installedpackages/<section>/<key
 * path>' => leaf, in pfb_sync_policy_sections() order and stored order within a
 * section, row indices kept verbatim. A leaf is a non-array value or an empty array; NULL
 * counts as absent. Values are copied as stored: normalising them for the wire belongs to
 * the manual builder.
 *
 * Settings sections are an allowlist: only a key of config/0 whose registry entry says
 * 'policy' projects. Every other synced section is a deny list (pfb_sync_local_paths()).
 * Anything outside pfb_sync_policy_sections(), pfblockerngsync included, contributes nothing.
 *
 * Pure: reads only pfb_cfg_registry(), PFB_SECTIONS and the two section/schema functions.
 *
 * @param  array<string,mixed> $sections
 * @return array<string,mixed>
 */
function pfb_sync_policy_projection(array $sections): array {

	$registry = pfb_cfg_registry();
	$local    = pfb_sync_local_paths();

	$settings = pfb_sync_settings_sections();

	$out    = array();
	$leaves = static function (string $path, mixed $value) use (&$leaves, &$out): void {
		if (is_array($value) && $value !== array()) {
			foreach ($value as $key => $child) {
				$leaves($path . '/' . $key, $child);
			}
		} elseif ($value !== NULL) {
			$out[$path] = $value;
		}
	};

	$rel  = array();
	$walk = static function (string $section, array $node) use (&$walk, &$rel, &$out, $local): void {
		foreach ($node as $key => $value) {
			$rel[] = (string) $key;
			if (!pfb_sync_path_is_local($local, $section, $rel, $value)) {
				if (is_array($value) && $value !== array()) {
					$walk($section, $value);
				} elseif ($value !== NULL) {
					$out['installedpackages/' . $section . '/' . implode('/', $rel)] = $value;
				}
			}
			array_pop($rel);
		}
	};

	foreach (pfb_sync_policy_sections() as $section) {
		$blob = $sections[$section] ?? NULL;
		if (!is_array($blob)) {
			continue;
		}

		if (!isset($settings[$section])) {
			$walk($section, $blob);
			continue;
		}

		[$alias, $prefix] = $settings[$section];
		$node = $blob;
		foreach ($prefix as $segment) {
			$node = $node[$segment] ?? NULL;
		}
		if (!is_array($node)) {
			continue;
		}
		foreach ($node as $key => $value) {
			if (($registry["{$alias}/{$key}"]['sync'] ?? NULL) === 'policy') {
				$leaves('installedpackages/' . $section . '/' . implode('/', $prefix) . '/' . $key, $value);
			}
		}
	}

	return $out;
}


/**
 * pfb_sync_policy_digest — a stable sha256 of a policy projection (issue #3450).
 *
 * The projection is rebuilt into a tree over pfb_sync_policy_sections() (paths outside them are
 * ignored; an array leaf counts as the empty string) and canonicalised below the section
 * level: an array with only integer keys is a list kept in position order with its indices
 * renumbered, any other array is a map sorted by key. Two nodes with the same policy
 * therefore agree, whatever their key order or row-index gaps; a changed value, row order or
 * leaf moves the digest.
 *
 * Callers pass leaves already in the persisted form (true as '', false omitted): normalising them is the manual builder's job.
 *
 * @param  array<string,mixed> $projection  pfb_sync_policy_projection() output.
 * @return string                           64 lowercase hex characters.
 */
function pfb_sync_policy_digest(array $projection): string {

	$tree = array_fill_keys(pfb_sync_policy_sections(), array());

	foreach ($projection as $path => $value) {
		$segments = explode('/', (string) $path);
		if (count($segments) < 3 || $segments[0] !== 'installedpackages' || !array_key_exists($segments[1], $tree)) {
			continue;
		}
		$last = array_pop($segments);
		$node = &$tree[$segments[1]];
		foreach (array_slice($segments, 2) as $segment) {
			if (!is_array($node[$segment] ?? NULL)) {
				$node[$segment] = array();
			}
			$node = &$node[$segment];
		}
		$node[$last] = is_array($value) ? '' : (string) $value;
		unset($node);
	}

	$canonical = static function (array $node) use (&$canonical): array {
		$is_list = TRUE;
		foreach (array_keys($node) as $key) {
			if (!is_int($key)) {
				$is_list = FALSE;
				break;
			}
		}
		if ($is_list) {
			$node = array_values($node);
		} else {
			ksort($node, SORT_STRING);
		}
		foreach ($node as $key => $child) {
			if (is_array($child)) {
				$node[$key] = $canonical($child);
			}
		}
		return $node;
	};

	foreach ($tree as $section => $node) {
		$tree[$section] = $canonical($node);
	}

	return hash('sha256', serialize($tree));
}

/**
 * pfb_sync_policy_merge — apply a sender's policy snapshot to a receiver's sections
 * (issue #3451; docs/specs/xmlrpc-per-field-sync.md, "Receive merge").
 *
 * Both arguments are bare section name => stored subtree. The result is the receiver's new
 * subtree for each of pfb_sync_policy_sections() present on either side, in
 * that order; keys outside those sections (pfblockerngsync
 * included) are ignored and never returned. A policy leaf takes the incoming string
 * verbatim ([] becomes ''); a receiver policy key the sender no longer has is deleted; a
 * receiver-local key (pfb_sync_path_is_local(), plus every non-policy key of a settings
 * section) is kept as is and an incoming value for it is ignored. Rows of the
 * aliasname/xml identity lists take the sender's order and keys, matched rows keep the
 * receiver's local leaves, new rows get the editor's local defaults, absent rows drop with
 * their locals. When the receiver's policy already equals the incoming one the result is
 * identical (===) to $current, and merging twice equals merging once. An incoming script that pfBlockerNG ships
 * (issue #5136) fills an empty selection only; one that is kept out is reported in $ignored.
 *
 * A payload without any pfblockerngdns section (a sender older than #3770, which never sent the pfB-DNS enable) leaves
 * the receiver's pfblockerngdns section as it is, the enable included; a section that is present applies as usual,
 * so an explicit Off still turns the receiver off.
 *
 * Pure: reads no config and writes no log; it consults the registry, the section/schema functions
 * and pfb_normalize_row_header(), and never modifies the argument arrays. Closing the status ledger
 * of a removed alias belongs to the receive hook, which diffs the aliasname sets of $current and the
 * result.
 *
 * A payload key that is not a lower-case XML element name (core lower-cases element names on reload
 * and writes them unescaped) cannot be classified and is ignored at every depth; digit-only keys are
 * valid only as list positions.
 *
 * Both inputs are validated whole before anything is built. A malformed shape, a leaf that is
 * neither a string nor [], a feed Header that pfb_normalize_row_header() would change, or a missing
 * or duplicate row identity throws \InvalidArgumentException naming the section path (integer
 * segments only; every key shows as '*'); the message never carries a value. An aliasname is the
 * category editor's: not '0', word characters only, at most 24 for IPv4/IPv6 groups. A Blacklist
 * xml is the schedule projection's identity (pfb_blacklist_identity_valid()) without the comma.
 *
 * @param array<string,mixed> $incoming  The sender's policy snapshot.
 * @param array<string,mixed> $current   The receiver's stored sections.
 * @param ?array<int,string>  $ignored   Out: sorted unique 'installedpackages/<section>/<path>' of every incoming leaf under a key
 *                                       skipped as receiver-local or unknown (an empty array is a leaf); a segment that is neither
 *                                       a list position nor a lower-case element name is written '*'. Left untouched on a throw.
 * @return array<string,mixed>
 * @throws \InvalidArgumentException
 */
function pfb_sync_policy_merge(array $incoming, array $current, ?array &$ignored = NULL): array {

	$registry = pfb_cfg_registry();
	$local    = pfb_sync_local_paths();

	// Bare settings section name => [registry alias, path of the shared map]; the map is always config/0.
	$settings = pfb_sync_settings_sections();

	// Identity lists: section => [list key, identity field, local defaults of a new row]
	// (pfblockerng_category_edit.php writes agateway_* for IPv4/IPv6 groups only).
	$ip_row = array('srcint' => '', 'script_pre' => '', 'script_post' => '', 'agateway_in' => 'default', 'agateway_out' => 'default');
	$lists  = array(
		'pfblockernglistsv4'   => array('config', 'aliasname', $ip_row),
		'pfblockernglistsv6'   => array('config', 'aliasname', $ip_row),
		'pfblockerngdnsbl'     => array('config', 'aliasname', array_slice($ip_row, 0, 3)),
		'pfblockerngblacklist' => array('item', 'xml', array('username' => '', 'password' => '')),
	);
	$flat = array('pfblockerngsafesearch' => TRUE, 'pfblockerngglobal' => TRUE);

	// Only integer path segments are echoed: keys are payload content and the reason is shown to the operator.
	$bad = static function (string $side, string $section, array $path): never {
		$path = array_map(static fn (string $key): string => (string) (int) $key === $key ? $key : '*', $path);
		throw new \InvalidArgumentException("pfb_sync_policy_merge: invalid {$side} value at "
		    . implode('/', array_merge(array($section), $path)));
	};

	// Container positions of the schema; every other position is a leaf.
	$container = static function (string $s, array $p) use ($settings, $flat): bool {
		$n = count($p);
		if ($n === 0) {
			return TRUE;
		}
		if ($s === 'pfblockerngblacklist') {
			return $p[0] === 'item' && $n <= 2;
		}
		if (isset($flat[$s]) || $p[0] !== 'config') {
			return FALSE;
		}
		return $n <= 2 || (!isset($settings[$s]) && $p[2] === 'row' && $n <= 4);
	};
	$feed = static fn(array $p): bool => count($p) === 4 && $p[0] === 'config' && $p[2] === 'row';
	// issue #4983: a feed row's one leaf that is a list, its request headers: {item: [{name, value}]}, an empty value as [] on the wire.
	$headers = static fn(array $p, mixed $v): bool => count($p) === 5 && $feed(array_slice($p, 0, 4)) && $p[4] === 'headers'
	    && is_array($v) && array_keys($v) === array('item') && is_array($v['item']) && array_is_list($v['item'])
	    && array_filter($v['item'], static fn(mixed $h): bool => !is_array($h) || count($h) !== 2 || !is_string($h['name'] ?? NULL)
	        || !(is_string($h['value'] ?? NULL) || ($h['value'] ?? NULL) === array())) === array();

	// Settings sections are an allowlist over config/0; the rest share the projection's deny list.
	$is_local = static function (string $s, array $p, mixed $v = NULL) use ($local, $settings, $registry, $container): bool {
		// Core lower-cases element names on reload and writes them unescaped: anything else cannot be classified.
		// List children (config/N, config/N/row/M, item/N: even depth at a container) are positional only.
		$key = (string) end($p);
		if ($container($s, $p) && count($p) % 2 === 0 ? !ctype_digit($key) : preg_match('/^[a-z_][a-z0-9_.-]*$/D', $key) !== 1) {
			return TRUE;
		}
		if (!isset($settings[$s])) {
			return pfb_sync_path_is_local($local, $s, $p, $v);
		}
		if ($p[0] !== 'config' || (isset($p[1]) && $p[1] !== '0')) {
			return TRUE;
		}
		return isset($p[2]) && ($registry["{$settings[$s][0]}/{$p[2]}"]['sync'] ?? NULL) !== 'policy';
	};

	// Identity list: ids present, unique and valid (the category editor's aliasname rule, the blacklist identity
	// rule for xml); G rows may be empty elements. An incoming row under an ignored key is not validated.
	$ids = static function (string $s, array $rows, string $side, array $p) use ($lists, $bad, $is_local): void {
		[, $id] = $lists[$s];
		$seen   = array();
		foreach ($rows as $k => $row) {
			if ($id === 'aliasname' && ($row === '' || $row === array())) {
				continue;
			}
			if ($side === 'incoming' && $is_local($s, array_merge($p, array((string) $k)))) {
				continue;
			}
			$v  = is_array($row) ? ($row[$id] ?? NULL) : NULL;
			$ok = is_string($v) && !isset($seen[$v]) && ($id === 'aliasname'
			    ? $v !== '' && $v !== '0' && preg_match('/\W/', $v) === 0 && (strlen($v) <= 24 || $s === 'pfblockerngdnsbl')
			    : pfb_blacklist_identity_valid($v) && !str_contains($v, ','));
			if (!$ok) {
				$bad($side, $s, array_merge($p, array((string) $k)));
			}
			$seen[$v] = TRUE;
		}
	};

	// Leaves of an incoming subtree the merge skips; keys are payload content, so only a safe segment is echoed.
	$skipped = array();
	$collect = static function (string $s, array $p, mixed $v) use (&$collect, &$skipped): void {
		if (is_array($v) && $v !== array()) {
			foreach ($v as $k => $child) {
				$collect($s, array_merge($p, array((string) $k)), $child);
			}
			return;
		}
		$safe = array_map(static fn (string $key): string => strlen($key) <= 64 && (ctype_digit($key) || preg_match('/^[a-z_][a-z0-9_.-]*$/D', $key) === 1) ? $key : '*', $p);
		$skipped['installedpackages/' . implode('/', array_merge(array($s), $safe))] = TRUE;
	};

	$check = static function (string $s, array $p, mixed $v) use (&$check, $container, $feed, $headers, $is_local, $ids, $lists, $bad, $collect): void {
		if (!$container($s, $p)) {
			if (!is_string($v) && $v !== array() && !$headers($p, $v)) {
				$bad('incoming', $s, $p);
			}
			return;
		}
		if (!is_array($v)) {
			// Empty elements: a feed row, or a G group row (dropped by the merge).
			if ($v === '' && ($feed($p) || (isset($lists[$s]) && $lists[$s][0] === 'config' && count($p) === 2))) {
				return;
			}
			$bad('incoming', $s, $p);
		}
		foreach ($v as $k => $child) {
			$q = array_merge($p, array((string) $k));
			if ($is_local($s, $q, $child)) {
				$collect($s, $q, $child);
			} else {
				$check($s, $q, $child);
			}
		}
		if ($feed($p) && is_string($v['header'] ?? NULL) && pfb_normalize_row_header($v['header'])['changed']) {
			$bad('incoming', $s, array_merge($p, array('header')));
		}
		if (isset($lists[$s]) && $p === array($lists[$s][0])) {
			$ids($s, $v, 'incoming', $p);
		}
	};

	// NULL $iv = absent from incoming, NULL $cv = absent on the receiver, NULL result = omit.
	$node = static function (string $s, array $p, mixed $iv, mixed $cv) use (&$node, $container, $feed, $headers, $is_local, $lists, $collect): mixed {
		if (!$container($s, $p)) {
			if ($headers($p, $iv)) {	// the sender's whole list
				return array('item' => array_map(static fn(array $h): array => array('name' => $h['name'], 'value' => $h['value'] === array() ? '' : $h['value']), $iv['item']));
			}
			return is_array($iv) ? '' : $iv;
		}
		if ($feed($p) && ($iv === '' || $iv === array())) {
			return '';
		}

		if (isset($lists[$s]) && $p === array($lists[$s][0])) {
			[, $id, $defaults] = $lists[$s];
			$by = array();
			foreach (is_array($cv) ? $cv : array() as $row) {
				if (is_array($row) && $row !== array()) {
					$by[$row[$id]] = $row;
				}
			}
			$rows = array();
			foreach (is_array($iv) ? $iv : array() as $k => $row) {
				if (!is_array($row) || $row === array() || $is_local($s, array_merge($p, array((string) $k)))) {
					continue;
				}
				$old      = $by[$row[$id]] ?? NULL;
				$new      = $node($s, array_merge($p, array((string) $k)), $row, $old);
				$rows[$k] = $old === NULL ? $new + $defaults : $new;
			}
			return $iv === NULL ? NULL : $rows;
		}

		$in  = is_array($iv) ? $iv : array();
		$cur = is_array($cv) ? $cv : array();
		$out = array();
		foreach ($cur as $k => $value) {
			$q = array_merge($p, array((string) $k));
			if ($is_local($s, $q)) {
				$fills   = isset($in[$k]) && !$is_local($s, $q, $in[$k]);	// a script we ship, for a group without one
				$out[$k] = $fills && $value === '' ? $in[$k] : $value;
				if ($fills && $out[$k] !== $in[$k]) {
					$collect($s, $q, $in[$k]);
				}
			} elseif (($merged = $node($s, $q, $in[$k] ?? NULL, $value)) !== NULL) {
				$out[$k] = $merged;
			}
		}
		foreach ($in as $k => $value) {
			$q = array_merge($p, array((string) $k));
			if (!array_key_exists($k, $cur) && !$is_local($s, $q, $value) && ($merged = $node($s, $q, $value, NULL)) !== NULL) {
				$out[$k] = $merged;
			}
		}
		return $out === array() && $iv === NULL ? NULL : $out;
	};

	$sections = pfb_sync_policy_sections();
	foreach ($sections as $s) {
		$inc = $incoming[$s] ?? NULL;
		$cur = $current[$s] ?? NULL;
		if ($inc !== NULL) {
			$check($s, array(), $inc);
		}
		if ($cur !== NULL && $cur !== '' && !is_array($cur)) {
			$bad('current', $s, array());
		}
		if (isset($lists[$s]) && is_array($cur)) {
			$list = $cur[$lists[$s][0]] ?? NULL;
			if (is_array($list)) {
				$ids($s, $list, 'current', array($lists[$s][0]));
			} elseif ($list !== NULL && $list !== '') {
				$bad('current', $s, array($lists[$s][0]));
			}
		}
	}

	$out = array();
	foreach ($sections as $s) {
		$inc = $incoming[$s] ?? NULL;
		$cur = $current[$s] ?? NULL;
		if ($inc !== NULL || $cur !== NULL) {
			// #3770, #4071 version skew: an older sender sends no pfblockerngdns or pfblockerngcrowdsec at all, which is no statement
			// about their settings.
			$skew = $inc === NULL && in_array($s, array('pfblockerngdns', 'pfblockerngcrowdsec'), TRUE);
			$out[$s] = $skew ? $cur : ($node($s, array(), $inc, $cur) ?? ($cur === '' ? '' : array()));
		}
	}

	$ignored = array_keys($skipped);
	sort($ignored, SORT_STRING);

	return $out;
}

// issue #3441: TRUE when pfSense HA copies this node's pfB_DNSBLIP_* rules to a peer whose
// DNSBL settings are excluded from pfBlockerNG sync, so the peer can serve an empty alias.
// issue #3452: only the 'lists' scope excludes them; 'all' and 'policy' carry DNSBL policy.
// issue #3770: no aliases exist while DNSBL does not run, and it needs pfB-DNS on as it needs the package on ($pfbdns: the stored enable).
function pfblockerng_sync_dnsblip_mismatch(string $scope, mixed $synconchanges, PfbToggle $enable,
	PfbToggle $dnsbl, mixed $dnsbl_ip_action, mixed $hasync_rules, PfbToggle $pfbdns): bool {
	$dnsbl_ip_action = pfb_dnsblip_action_value($dnsbl_ip_action);
	return $scope === 'lists'
	    && in_array($synconchanges, ['auto', 'manual'], TRUE)
	    && $enable === PfbToggle::On
	    && $pfbdns === PfbToggle::On
	    && $dnsbl === PfbToggle::On
	    && $hasync_rules === 'on'
	    && $dnsbl_ip_action !== 'Disabled'
	    && !str_starts_with($dnsbl_ip_action, 'Alias_');
}

/* Do the actual XMLRPC sync */
function pfblockerng_do_xmlrpc_sync($sync_to_ip, $port, $protocol, $username, $password, $synctimeout, &$error = NULL) {
	global $g;
	$success = TRUE;

	// issue #3452: only the stored leaf selects a scope; the registry default never sends.
	$scope = pfb_sync_stored_scope();
	if ($scope === NULL) {
		return FALSE;
	}

	// Take care of IPv6 literal address
	if (is_ipaddrv6($sync_to_ip)) {
		$sync_to_ip = "[{$sync_to_ip}]";
	}

	if ($scope === 'policy') {
		$method = 'restore_config_section';

		$stored = pfb_sync_stored_sections();

		// Normalize each leaf as write_config persists it, then build the payload with core's
		// own expression so both transports put the same array on the wire (#3452).
		$gate       = PFB_SECTIONS['sync'] . '/syncscope';
		$normalized = array();
		$paths      = array($gate);
		array_set_path($normalized, $gate, 'policy');
		foreach (pfb_sync_policy_projection($stored) as $path => $leaf) {
			if ($leaf === FALSE) {
				continue;
			}
			array_set_path($normalized, $path, is_array($leaf) ? $leaf : ($leaf === TRUE ? '' : (string) $leaf));
			$paths[] = $path;
		}

		$xml = array();
		foreach ($paths as $path) {
			array_set_path($xml, $path, array_get_path($normalized, $path, array()));
		}
	} else {
		$method = 'merge_installedpackages_section';

		// 'lists' removes the General/IP/DNSBL tab sections from the sync (#2123).
		// #3770: never pfblockerngdns here, not even its enable: this method replaces each sent section wholesale and calls no
		// receive hook, so a one-leaf section would erase the receiver's Resolver snapshot and listener lists. The enable
		// travels in scope 'policy' and, for 'all', through pfSense's HA sync (pfblockerng_plugin_xmlrpc_send()).
		$sections = pfb_sync_legacy_sections($scope === 'all');

		/* xml will hold the sections to sync */
		$xml = array();

		foreach ($sections as $section) {
			$section_config = config_get_path("installedpackages/{$section}");
			if (!isset($section_config)) {
				continue;
			}
			$xml[$section] = $section_config;
		}
	}

	require_once('xmlrpc_client.inc');

	// xmlrpc cannot encode NULL objects/arrays
	foreach ($xml as $xmlkey => $xmlvalue) {
		if (gettype($xmlvalue) == 'NULL') {
			$xml[$xmlkey] = array();
		}
	}

	$synctimeout = intval($synctimeout);
	$rpc_client = new pfsense_xmlrpc_client();
	$rpc_client->setConnectionData($sync_to_ip, $port, $username, $password, $protocol);
	$resp = $rpc_client->xmlrpc_method($method, $xml, $synctimeout);

	if (!isset($resp)) {
		// The client's own message (peer-controlled for a fault) stays in the system log where pfSense writes it; the state keeps only its class.
		// The target host is echoed (tls://<host>, getaddrinfo for <host>) and may contain class words (ssl.lan, timeout.lan); remove it there only.
		$text  = (string) $rpc_client->get_error();
		if ((string) $sync_to_ip !== '') {
			$text = preg_replace('/(?:(?<=:\/\/)|(?<=getaddrinfo for ))' . preg_quote((string) $sync_to_ip, '/') . '(?![\w.\-])/i', '', $text) ?? $text;
		}
		$error = match (TRUE) {
			$text === ''                                                            => 'no response from the XMLRPC client',
			preg_match('/authentication/i', $text) === 1                            => 'authentication failed',
			preg_match('/^Exception calling XMLRPC method \S+ #-?\d+ : /', $text) === 1 => 'the peer returned an XMLRPC fault',
			preg_match('/timed? ?out/i', $text) === 1                               => 'timeout',
			preg_match('/\b(?:ssl|tls)\b(?!:\/\/)|certificate/i', $text) === 1      => 'TLS error',
			preg_match('/communications error|CurlException/i', $text) === 1        => 'connection error',
			default                                                                 => 'transport error',
		};
		return FALSE;
	} else {
		return TRUE;
	}
}

function pfblockerng_plugin_xmlrpc_send() {
	global $pfb;

	if (config_get_path('installedpackages/pfblockerngsync/config/0/varsynconchanges') != 'auto') {
		return [];
	}

	// issue #3452: a node whose policy still equals the last accepted received one must not echo it back.
	if (pfb_sync_receive_suppressed()) {
		return [];
	}

	// issue #3452: only the stored leaf selects a scope; the registry default never sends.
	$scope = pfb_sync_stored_scope();
	if ($scope === 'policy') {
		$paths = [PFB_SECTIONS['sync'] . '/syncscope', ...array_keys(pfb_sync_policy_projection(pfb_sync_stored_sections()))];
		pfb_sync_send_record(array(array('target' => 'pfSense HA sync', 'time' => time(), 'outcome' => 'handed', 'digest' => pfb_sync_policy_current_digest())), $pfb['outpostdir']);
		return $paths;
	}
	if ($scope === NULL) {
		return [];
	}

	$section_paths_temp = [
		'installedpackages/pfblockerngsync/config/0/varsynconchanges'
	];
	// 'lists' removes the General/IP/DNSBL tab sections from the sync (#2123).
	$sections = pfb_sync_legacy_sections($scope === 'all');
	foreach ($sections as $section) {
		$section_paths_temp[] = "installedpackages/{$section}";
	}
	// #3770: 'all' also hands over the pfB-DNS enable, the one leaf of pfblockerngdns that is not node-local (DNSBL runs only
	// through pfB-DNS). Core's receive writes the paths the hook returns, so a leaf alone never touches the rest of the section.
	if ($scope === 'all') {
		$section_paths_temp[] = PFB_SECTIONS['dns'] . '/pfb_dns';
	}

	$section_paths = [];
	foreach ($section_paths_temp as $path) {
		$section_config = config_get_path($path);
		if (!isset($section_config)) {
			continue;
		}
		$section_paths[] = $path;
	}

	if ($section_paths !== array()) {
		pfb_sync_send_record(array(array('target' => 'pfSense HA sync', 'time' => time(), 'outcome' => 'handed')), $pfb['outpostdir']);
	}
	return $section_paths;
}

/*
 * Blacklist providers that need a username/password: those whose '*_global_usage' file carries a 'REG:'
 * line, the same source the Blacklist page reads. Keys are the sanitised XML identity.
 *
 * @return array<string,true>
 */
function pfb_blacklist_reg_providers(string $usage_glob = '/usr/local/pkg/pfblockerng/*_global_usage'): array {
	$providers = array();
	foreach (glob($usage_glob) ?: array() as $file) {
		$xml = NULL;
		$reg = FALSE;
		foreach (file($file, FILE_SKIP_EMPTY_LINES | FILE_IGNORE_NEW_LINES) ?: array() as $line) {
			if (preg_match('/^\s*XML\s*:\s*(.*)$/', $line, $match)) {
				$xml ??= strtolower((string) preg_replace('/\W/', '', $match[1]));	// same sanitising as the Blacklist page
			} elseif (preg_match('/^\s*REG\s*:/', $line)) {
				$reg = TRUE;
			}
		}
		if ($reg && $xml !== NULL && $xml !== '') {
			$providers[$xml] = TRUE;
		}
	}
	return $providers;
}

/*
 * Facts about received policy that cannot take effect on this node, read from the state the apply pass
 * just used. Names and flags only, never a credential, VIP address or interface.
 *
 * @return array{vip_disabled: bool, maxmind_missing: list<string>, asn_token_missing: bool, top1m_token_missing: bool, reserved_headers: list<string>, blacklist_missing: list<string>, vip_conflict: list<string>}
 */
function pfb_sync_effective_facts(string $usage_glob = '/usr/local/pkg/pfblockerng/*_global_usage'): array {
	global $pfb;

	// Formats of the enabled list rows (and enabled continents, which are MaxMind lists too).
	$formats = array();
	if (($pfb['enable'] ?? NULL) === PfbToggle::On) {
		foreach (array('pfblockernglistsv4', 'pfblockernglistsv6') as $section) {
			foreach (config_get_path("installedpackages/{$section}/config", array()) as $list) {
				if (($list['action'] ?? 'Disabled') === 'Disabled') {
					continue;
				}
				foreach (($list['row'] ?? array()) as $row) {
					if (!empty($row['url']) && ($row['state'] ?? '') !== 'Disabled') {
						$formats[(string) ($row['format'] ?? '')] = TRUE;
					}
				}
			}
		}
		foreach (array_keys($pfb['continents'] ?? array()) as $continent) {
			$action = config_get_path('installedpackages/pfblockerng' . strtolower(str_replace(' ', '', $continent)) . '/config/0/action', 'Disabled');
			if ($action !== 'Disabled' && pfb_group_action_valid($action, 'geoip')) {
				$formats['geoip'] = TRUE;
			}
		}
	}

	$maxmind_missing = array();
	if (isset($formats['geoip'])) {
		if (($pfb['maxmind_key'] ?? '') === '') {
			$maxmind_missing[] = 'license key';
		}
		if (($pfb['maxmind_account'] ?? '') === '') {
			$maxmind_missing[] = 'account ID';
		}
	}

	$blacklist_missing = array();
	$blacklist         = PfbConfig::readSection('installedpackages/pfblockerngblacklist');
	$bl_enable         = (string) ($blacklist['blacklist_enable'] ?? '');
	if ($bl_enable !== '' && $bl_enable !== 'Disable') {
		$selected  = array_flip(explode(',', (string) ($blacklist['blacklist_selected'] ?? '')));
		$providers = pfb_blacklist_reg_providers($usage_glob);
		foreach (($blacklist['item'] ?? array()) as $item) {
			$xml = is_array($item) ? (string) ($item['xml'] ?? '') : '';
			if (isset($providers[$xml], $selected[$xml]) && !empty($item['selected'])
			    && (($item['username'] ?? '') === '' || ($item['password'] ?? '') === '')) {
				$blacklist_missing[] = $xml;
			}
		}
	}

	// The rows of the enabled groups whose header, stripped as the update pass stripped it, is reserved: the pass skipped them
	// (issue #1270) and recorded them here (#3453); with the pass gone, they are read from config.xml (issue #3977).
	$reserved = array();
	if (($pfb['enable'] ?? NULL) === PfbToggle::On) {
		foreach (array('pfblockernglistsv4' => 'ipv4', 'pfblockernglistsv6' => 'ipv6', 'pfblockerngdnsbl' => 'dnsbl') as $section => $gtype) {
			$lists = config_get_path("installedpackages/{$section}/config", array());
			foreach (is_array($lists) ? $lists : array() as $list) {
				if (!is_array($list) || !pfb_group_action_valid($list['action'] ?? NULL, $gtype) || $list['action'] === 'Disabled'
				    || !is_array($list['row'] ?? NULL) || empty($list['row'][0]['url'])) {
					continue;	// a custom list alone has no row the pass read
				}
				foreach ($list['row'] as $row) {
					$header = pfb_normalize_row_header(is_array($row) ? (string) ($row['header'] ?? '') : '');
					if ($header['reserved_error'] !== '') {
						$reserved[] = "{$header['header']} ({$section})";
					}
				}
			}
		}
	}

	return array(
		'maxmind_missing'     => $maxmind_missing,
		'asn_token_missing'   => isset($formats['asn']) && empty($pfb['asn_token']),
		'top1m_token_missing' => ($pfb['dnsbl_top1m'] ?? NULL) === PfbToggle::On
					&& is_array(pfb_top1m_active_provider()['auth'] ?? NULL)
					&& (string) PfbConfig::read('dnsbl/top1m_token') === '',
		'reserved_headers'    => $reserved,
		'blacklist_missing'   => $blacklist_missing,
		'drift'               => pfb_sync_receive_drift($pfb['outpostdir']) === TRUE,
	);
}

/*
 * Maps the facts to fixed, value-free finding strings: sorted, unique.
 *
 * @param array<string,mixed> $facts
 * @return list<string>
 */
function pfb_sync_effective_findings(array $facts): array {
	$findings = array();
	foreach (($facts['maxmind_missing'] ?? array()) as $field) {
		$findings[] = "MaxMind: {$field} missing";
	}
	if (!empty($facts['asn_token_missing'])) {
		$findings[] = 'ASN: IPinfo token missing';
	}
	if (!empty($facts['top1m_token_missing'])) {
		$findings[] = 'TOP1M: provider token missing';
	}
	foreach (($facts['reserved_headers'] ?? array()) as $header) {
		$findings[] = "Header skipped as reserved: {$header}";
	}
	foreach (($facts['blacklist_missing'] ?? array()) as $xml) {
		$findings[] = "Blacklist {$xml}: username or password missing";
	}
	if (!empty($facts['drift'])) {
		$findings[] = 'Policy changed locally since the last accepted receive';
	}
	$findings = array_values(array_unique($findings));
	sort($findings, SORT_STRING);
	return $findings;
}

// The decoded JSON object or array at $path; NULL when the file is missing, unreadable or holds anything else.
function pfb_sync_json_read(string $path): ?array {
	$data = is_file($path) ? json_decode((string) @file_get_contents($path), TRUE) : NULL;
	return is_array($data) ? $data : NULL;
}

/*
 * Findings state, {$dbdir}/pfb_sync_findings.json (root-only, finding strings only). Kept apart from the
 * receive state, whose writer rebuilds that file from its own keys. A missing or corrupt file reads as no
 * findings; non-string entries are dropped.
 *
 * @return array{time: ?int, findings: list<string>}
 */
function pfb_sync_findings_read(string $dbdir): array {
	$state = array('time' => NULL, 'findings' => array());
	$data  = pfb_sync_json_read("{$dbdir}/pfb_sync_findings.json");
	if ($data !== NULL) {
		$state['time'] = is_int($data['time'] ?? NULL) ? $data['time'] : NULL;
		if (is_array($data['findings'] ?? NULL)) {
			$state['findings'] = array_values(array_filter($data['findings'], 'is_string'));
		}
	}
	return $state;
}

/*
 * Stores the findings and raises ONE notice and log line when the list changed; an unchanged list touches
 * nothing and a cleared list is stored without a notice. FALSE = not published (one value-free log line).
 * $io is the publisher's test-only seam.
 *
 * @param list<string> $findings
 */
function pfb_sync_findings_record(array $findings, string $dbdir, array $io = array()): bool {
	$findings  = array_values($findings);
	$untouched = FALSE;
	$published = pfb_schedule_atomic_json_publish(
		"{$dbdir}/pfb_sync_findings.json",
		static function () use ($findings, $dbdir, &$untouched): ?array {
			$untouched = pfb_sync_findings_read($dbdir)['findings'] === $findings;
			return $untouched ? NULL : array('time' => time(), 'findings' => $findings);
		},
		'is_array',
		$io
	);
	if ($published && $findings !== array()) {
		$text = 'Policy that cannot take effect on this node: ' . implode('; ', $findings);
		file_notice('pfBlockerNG Sync', $text, 'pfBlockerNG', '/pfblockerng/pfblockerng_sync.php', 2);
		logger(LOG_WARNING, $text, LOG_PREFIX_PKG_PFBLOCKERNG);
	} elseif (!$published && !$untouched) {
		logger(LOG_WARNING, 'XMLRPC policy findings: state not published.', LOG_PREFIX_PKG_PFBLOCKERNG);
	}
	return $published || $untouched;
}

/*
 * Send state, {$dbdir}/pfb_sync_send.json (root-only, never a secret): the last sync pass, one entry per
 * target, so one unreachable target never hides the others. A missing or corrupt file reads as no attempts;
 * an entry that is not well formed is dropped whole, and a non-string digest or error is dropped from its entry.
 *
 * @return array{time: ?int, attempts: list<array{target: string, time: int, outcome: string, digest?: string, error?: string}>}
 */
function pfb_sync_send_state_read(string $dbdir): array {
	$state = array('time' => NULL, 'attempts' => array());
	$data  = pfb_sync_json_read("{$dbdir}/pfb_sync_send.json");
	if ($data === NULL) {
		return $state;
	}
	$state['time'] = is_int($data['time'] ?? NULL) ? $data['time'] : NULL;
	foreach (is_array($data['attempts'] ?? NULL) ? $data['attempts'] : array() as $entry) {
		if (!is_array($entry) || !is_string($entry['target'] ?? NULL) || !is_int($entry['time'] ?? NULL)
		    || !in_array($entry['outcome'] ?? NULL, array('sent', 'failed', 'handed'), TRUE)) {
			continue;
		}
		$attempt = array('target' => $entry['target'], 'time' => $entry['time'], 'outcome' => $entry['outcome']);
		foreach (array('digest', 'error') as $key) {
			if (is_string($entry[$key] ?? NULL)) {
				$attempt[$key] = $entry[$key];
			}
		}
		$state['attempts'][] = $attempt;
	}
	return $state;
}

/*
 * Replaces the send state with one sync pass: $attempts in order, one entry per target. FALSE = not published
 * (one value-free log line). $io is the publisher's test-only seam.
 *
 * @param list<array<string,mixed>> $attempts
 */
function pfb_sync_send_record(array $attempts, string $dbdir, array $io = array()): bool {
	$published = pfb_schedule_atomic_json_publish(
		"{$dbdir}/pfb_sync_send.json",
		static fn (): array => array('time' => time(), 'attempts' => array_values($attempts)),
		'is_array',
		$io
	);
	if (!$published) {
		logger(LOG_WARNING, 'XMLRPC sync attempts: state not published.', LOG_PREFIX_PKG_PFBLOCKERNG);
	}
	return $published;
}

/*
 * The Sync page's receiver panel: only what this node recorded when a peer sent it a policy. '' without a
 * receive record, so a peer that never sent one (or cannot) is never labeled accepted. The apply record has
 * its own row and never changes the receipt wording. Every stored value is escaped; a wrong-typed one reads as absent.
 *
 * @param array<string,mixed> $receive  pfb_sync_receive_state_read() result.
 * @param array<string,mixed> $findings pfb_sync_findings_read() result.
 * @param array<string,mixed> $copied   pfb_sync_copied_read() result, or array().
 */
function pfb_sync_receiver_panel(array $receive, ?bool $drift, array $findings, array $copied): string {
	$last = $receive['last'] ?? NULL;
	if (!is_array($last)) {
		return '';
	}
	$e    = static fn (mixed $value): string => htmlspecialchars(is_string($value) ? $value : '', ENT_QUOTES);
	$when = static fn (mixed $time): string => is_int($time) ? date('Y-m-d H:i:s', $time) : 'unknown time';
	$ul   = static fn (array $escaped): string => '<ul><li>' . implode('</li><li>', $escaped) . '</li></ul>';
	$strs = static fn (mixed $values): array => array_values(array_filter(is_array($values) ? $values : array(), 'is_string'));
	$why  = static fn (mixed $reason): string => is_string($reason) && $reason !== '' ? ': ' . htmlspecialchars($reason, ENT_QUOTES) : '';

	$received = match ($last['outcome'] ?? NULL) {
		'changed'   => 'accepted with changes',
		'unchanged' => 'accepted unchanged',
		'refused'   => 'refused' . $why($last['reason'] ?? NULL),
		default     => 'unknown outcome',
	};

	$ignored = $strs($last['ignored'] ?? NULL);
	$count   = is_int($last['ignored_count'] ?? NULL) ? $last['ignored_count'] : count($ignored);

	$apply = $receive['apply'] ?? NULL;
	if (!is_array($apply)) {
		$applied = 'no apply record';
	} else {
		$applied = match ($apply['outcome'] ?? NULL) {
			'waiting' => 'waiting for the quiet-hours window (opened ' . $when($apply['opened'] ?? $apply['time'] ?? NULL) . ')',
			'failed'  => 'failed' . $why($apply['reason'] ?? NULL) . ' (' . $when($apply['time'] ?? NULL) . ')',
			'applied' => 'applied: the update pass completed (' . $when($apply['time'] ?? NULL) . ')',
			default   => 'unknown apply state',
		};
	}

	// Only an accepting receiver reports findings; a write that raced a Sync save is not shown.
	$found = ($receive['accepted_digest'] ?? NULL) !== NULL ? $strs($findings['findings'] ?? NULL) : array();

	$objects = array();
	foreach (is_array($copied['findings'] ?? NULL) ? $copied['findings'] : array() as $kind => $labels) {
		if (!is_string($kind)) {
			continue;
		}
		foreach (is_array($labels) ? $labels : array() as $label => $attrs) {
			$attrs     = $strs($attrs);
			$objects[] = htmlspecialchars("{$kind}: {$label}", ENT_QUOTES) . ($attrs === array() ? '' : ' (' . implode(', ', array_map($e, $attrs)) . ')');
		}
	}

	$rows = array(
		'receive'  => array('Last receive', $when($last['time'] ?? NULL) . ' — ' . $received),
		'incoming' => array('Incoming digest', is_string($last['incoming_digest'] ?? NULL) ? $e($last['incoming_digest']) : '—'),
		'accepted' => array('Accepted digest', is_string($last['accepted_digest'] ?? NULL) ? $e($last['accepted_digest']) : '—'),
		'ignored'  => array('Ignored paths', $count > 0 ? "{$count} ignored path(s)" . ($ignored === array() ? '' : $ul(array_map($e, $ignored))) : 'none'),
		'apply'    => array('Apply', $applied),
		'drift'    => array('Drift', match ($drift) {
			TRUE    => 'policy changed locally since the last accepted receive',
			FALSE   => 'none',
			NULL    => 'no accepted digest to compare',
		}),
		'findings' => array('Effective policy', $found === array() ? 'none' : $ul(array_map($e, $found))),
		'copied'   => array('Copied pfB objects', $objects === array() ? 'none' : $ul($objects)),
	);

	$html = '<div class="panel panel-default" id="pfb-sync-receiver"><div class="panel-heading"><h2 class="panel-title">Receiver: last policy receive</h2></div><div class="panel-body"><table class="table table-condensed">';
	foreach ($rows as $key => $row) {
		$html .= "<tr id=\"pfb-sync-receiver-{$key}\"><th>{$row[0]}</th><td>{$row[1]}</td></tr>";
	}
	return $html . '</table></div></div>';
}

/*
 * The Sync page's sender panel: what this node did on its last sync pass, one row per target. A returned
 * call proves nothing about the peer, so the panel never says what the peer made of it; '' without attempts.
 *
 * @param array<string,mixed> $send pfb_sync_send_state_read() result.
 */
function pfb_sync_sender_panel(array $send): string {
	$e    = static fn (mixed $value): string => htmlspecialchars(is_string($value) ? $value : '', ENT_QUOTES);
	$rows = '';
	foreach (is_array($send['attempts'] ?? NULL) ? $send['attempts'] : array() as $attempt) {
		if (!is_array($attempt)) {
			continue;
		}
		$error  = $attempt['error'] ?? NULL;
		$result = match ($attempt['outcome'] ?? NULL) {
			'sent'   => 'sent, acceptance unconfirmed',
			'failed' => 'failed' . (is_string($error) && $error !== '' ? ': ' . $e($error) : ''),
			'handed' => 'handed to pfSense HA sync',
			default  => 'unknown result',
		};
		$digest = $attempt['digest'] ?? NULL;
		$rows  .= '<tr><td>' . $e($attempt['target'] ?? NULL) . '</td><td>'
		    . (is_int($attempt['time'] ?? NULL) ? date('Y-m-d H:i:s', $attempt['time']) : 'unknown time') . '</td><td>'
		    . (is_string($digest) && $digest !== '' ? $e($digest) : 'n/a') . "</td><td>{$result}</td></tr>";
	}
	if ($rows === '') {
		return '';
	}
	return '<div class="panel panel-default" id="pfb-sync-sender"><div class="panel-heading"><h2 class="panel-title">Sender: last sync attempts</h2></div><div class="panel-body">'
	    . '<table class="table table-condensed"><thead><tr><th>Target</th><th>Time</th><th>Payload digest</th><th>Result</th></tr></thead><tbody>' . $rows . '</tbody></table>'
	    . '<p class="help-block">A returned call does not show what the peer did with it; the receiving firewall\'s own <strong>Sync</strong> page shows its receive. A failure shows its class; the system log keeps the client\'s full message.</p></div></div>';
}

/*
 * Receive state, {$dbdir}/pfb_sync_receive.json (root-only, never a payload value): the digest of the
 * last accepted policy, the last receive outcome, once a changed receive opened one, the apply
 * record and, from an accepted receive on, the legacy payload digests at that receive (#3674).
 * A missing or corrupt file reads as both NULL with no apply or legacy_digests key.
 *
 * @return array{accepted_digest: ?string, last: ?array<string,mixed>, apply?: array<string,mixed>, legacy_digests?: array<string,mixed>}
 */
function pfb_sync_receive_state_read(string $dbdir): array {
	$state = array('accepted_digest' => NULL, 'last' => NULL);
	$data  = pfb_sync_json_read("{$dbdir}/pfb_sync_receive.json");
	if ($data !== NULL) {
		$state['accepted_digest'] = is_string($data['accepted_digest'] ?? NULL) ? $data['accepted_digest'] : NULL;
		$state['last']            = is_array($data['last'] ?? NULL) ? $data['last'] : NULL;
		if (is_array($data['apply'] ?? NULL)) {
			$state['apply'] = $data['apply'];
		}
		if (is_array($data['legacy_digests'] ?? NULL)) {
			$state['legacy_digests'] = $data['legacy_digests'];
		}
	}
	return $state;
}

/*
 * Read-modify-write of the receive state under the publisher's sidecar lock, so a receive and a settling
 * tick can never publish over each other. $mutate gets the state read INSIDE the lock and returns the
 * next one, or NULL to leave the file alone. FALSE = the update was not published (one value-free log line).
 * $io is the publisher's test-only seam.
 *
 * @param callable(array<string,mixed>): ?array<string,mixed> $mutate
 */
function pfb_sync_receive_state_update(string $dbdir, callable $mutate, array $io = []): bool {
	$untouched = FALSE;
	$published = pfb_schedule_atomic_json_publish(
		"{$dbdir}/pfb_sync_receive.json",
		static function () use ($dbdir, $mutate, &$untouched): ?array {
			$next      = $mutate(pfb_sync_receive_state_read($dbdir));
			$untouched = $next === NULL;
			return $next;
		},
		'is_array',
		$io
	);
	if (!$published && !$untouched) {
		logger(LOG_WARNING, 'XMLRPC policy receive: state not published.', LOG_PREFIX_PKG_PFBLOCKERNG);
	}
	return $published || $untouched;
}

/*
 * Records one receive and logs one value-free line. A refusal keeps the previous accepted digest and
 * legacy digests; an accepted receive ('changed' or 'unchanged') replaces them with $accepted_digest and
 * $legacy_digests (none given, none kept). An accepted receive
 * that could not be recorded fails closed, so only the unpublished-state line is logged for it.
 * $detail (digests, ignored paths) joins the last record; it is never logged and never overrides time/outcome/reason.
 */
function pfb_sync_receive_record(string $outcome, ?string $accepted_digest, string $reason, string $dbdir, array $io = [], array $detail = [], ?array $legacy_digests = NULL): bool {
	$published = pfb_sync_receive_state_update($dbdir, static function (array $state) use ($outcome, $accepted_digest, $reason, $detail, $legacy_digests): array {
		$last = array('time' => time(), 'outcome' => $outcome);
		if ($reason !== '') {
			$last['reason'] = $reason;
		}
		$next = array(
			'accepted_digest' => $outcome === 'refused' ? $state['accepted_digest'] : $accepted_digest,
			'last'            => $last + $detail,
		);
		if (isset($state['apply'])) {
			$next['apply'] = $state['apply'];
		}
		$legacy = $outcome === 'refused' ? ($state['legacy_digests'] ?? NULL) : $legacy_digests;
		if ($legacy !== NULL) {
			$next['legacy_digests'] = $legacy;
		}
		return $next;
	}, $io);

	if ($published || $outcome === 'refused') {
		logger(
			$outcome === 'refused' ? LOG_WARNING : LOG_NOTICE,
			localize_text('XMLRPC policy receive: %s%s.', $outcome, $reason === '' ? '' : " ({$reason})"),
			LOG_PREFIX_PKG_PFBLOCKERNG
		);
	}
	return $published;
}

/*
 * Moves the apply record of a received policy (waiting -> failed|applied, with a fixed value-free
 * reason). Only a changed receive opens one ($open); every other caller moves an OPEN record
 * (waiting|failed), so a purely local apply never creates or changes it. The record keeps the time it
 * was opened ('opened'; a record without one falls back to its last move). With $moved_by set, a record
 * opened after that time stays as it is (a pass settles only what it could have applied); a later
 * move of an older record, such as the maintenance's waiting re-stamp, does not hide it from the pass.
 */
function pfb_sync_apply_record(string $outcome, string $reason, string $dbdir, bool $open = FALSE, ?int $moved_by = NULL, array $io = []): void {
	pfb_sync_receive_state_update($dbdir, static function (array $state) use ($outcome, $reason, $open, $moved_by): ?array {
		$opened = $state['apply']['opened'] ?? $state['apply']['time'] ?? 0;
		if (!$open && (!in_array($state['apply']['outcome'] ?? NULL, array('waiting', 'failed'), TRUE)
		    || ($moved_by !== NULL && $opened > $moved_by))) {
			return NULL;
		}
		$now = time();
		$state['apply'] = array('time' => $now, 'opened' => $open ? $now : $opened, 'outcome' => $outcome) + ($reason === '' ? array() : array('reason' => $reason));
		return $state;
	}, $io);
}

// Drops the accepted digest and the stored findings (the Sync page save calls this); the last outcome and the apply record stay.
function pfb_sync_receive_accepted_clear(string $dbdir, array $io = []): void {
	$cleared = pfb_sync_receive_state_update($dbdir, static function (array $state): ?array {
		if ($state['accepted_digest'] === NULL) {
			return NULL;
		}
		$state['accepted_digest'] = NULL;
		return $state;
	}, $io);
	// A failed clear leaves the node accepting, so its findings stay.
	if ($cleared) {
		@unlink("{$dbdir}/pfb_sync_findings.json");
	}
}

/*
 * The apply of a received policy writes into synced sections too (DNSBL auto-VIP, name cleanup, one-shot flags). A pass
 * that started suppressed records its result as the accepted legacy payload, so its own writes never read as an edit (#3674).
 * shortcut: an operator save landing during that pass is absorbed as well; record per writer if that is ever reported.
 */
function pfb_sync_receive_legacy_absorb(string $dbdir): void {
	pfb_sync_receive_state_update($dbdir, static function (array $state): ?array {
		if ($state['accepted_digest'] === NULL) {
			return NULL;
		}
		$state['legacy_digests'] = pfb_sync_legacy_digests(array('all', 'lists'));
		return $state;
	});
}

/*
 * Copied pfB object detector (#3453, owner fork 1 of #3443): reports a pfB-managed object that another writer
 * changed after this node wrote it, never re-owns it; the state file keeps digests and attribute names, never a value.
 */

// Every level key-sorted so equal rows serialize equal.
function pfb_sync_copied_sorted(array $node): array {
	ksort($node, SORT_STRING);
	foreach ($node as $key => $child) {
		if (is_array($child)) {
			$node[$key] = pfb_sync_copied_sorted($child);
		}
	}
	return $node;
}

/**
 * Identity hash => [display label, raw row without created/updated, key-sorted]. An alias is identified by its name,
 * a rule by its descr plus the occurrence index among same-descr rules, so per-interface rules pair up positionally.
 * The hash keeps identities whose labels collide apart; the label is [A-Za-z0-9_. -] with '?' for the rest.
 *
 * @param list<array<string,mixed>> $objects
 * @return array<string,array{string,array<string,mixed>}>
 */
function pfb_sync_copied_index(array $objects): array {
	$index = $seen = array();
	foreach ($objects as $object) {
		if (!is_array($object)) {
			continue;
		}
		unset($object['created'], $object['updated']);
		$name   = $object['name'] ?? NULL;
		$raw    = is_string($name) ? $name : (is_string($object['descr'] ?? NULL) ? $object['descr'] : '');
		$suffix = is_string($name) ? '' : '#' . ($seen[$raw] = ($seen[$raw] ?? -1) + 1);

		$index[hash('sha256', $raw . $suffix)] = array(preg_replace('/[^' . PFB_SYNC_COPIED_LABEL_CLASS . ']/', '?', $raw) . $suffix, pfb_sync_copied_sorted($object));
	}
	return $index;
}

function pfb_sync_copied_digest(array $row): string {
	return hash('sha256', serialize($row));
}

/**
 * Identity hash => digest, what a writer records about the objects it leaves in config.
 *
 * @param list<array<string,mixed>> $objects
 * @return array<string,string>
 */
function pfb_sync_copied_digests(array $objects): array {
	$digests = array_map(static fn (array $entry): string => pfb_sync_copied_digest($entry[1]), pfb_sync_copied_index($objects));
	ksort($digests, SORT_STRING);
	return $digests;
}

/**
 * Attribute paths where two canonical rows differ, never a value; a subtree one side lacks reports each of its
 * leaves, and a segment outside [A-Za-z0-9_.-] (NUL included) is '*'.
 *
 * @param array<string,mixed> $current
 * @param array<string,mixed> $expected
 * @return list<string>
 */
function pfb_sync_copied_paths(array $current, array $expected, string $prefix = ''): array {
	$paths = array();
	foreach (array_keys($current + $expected) as $key) {
		$name = (string) $key;
		$path = $prefix . (preg_match('/^[A-Za-z0-9_.-]+$/D', $name) === 1 ? $name : '*');
		$here = is_array($current[$name] ?? NULL) ? $current[$name] : array();
		$want = is_array($expected[$name] ?? NULL) ? $expected[$name] : array();
		if ($here !== array() || $want !== array()) {
			$paths = array_merge($paths, pfb_sync_copied_paths($here, $want, "{$path}/"));
		} elseif (!array_key_exists($name, $current) || !array_key_exists($name, $expected) || $current[$name] !== $expected[$name]) {
			$paths[] = $path;
		}
	}
	return $paths;
}

/**
 * Copied objects: label => differing attribute paths. An object is reported only when it is not what this node
 * recorded writing AND not what it generates now; NULL $recorded (first run, lost state) reports nothing.
 *
 * @param ?array<string,string> $recorded
 * @param list<array<string,mixed>> $current
 * @param list<array<string,mixed>> $expected
 * @return array<string,list<string>>
 */
function pfb_sync_copied_diff(?array $recorded, array $current, array $expected): array {
	if ($recorded === NULL) {
		return array();
	}
	$now      = pfb_sync_copied_index($current);
	$wanted   = pfb_sync_copied_index($expected);
	$findings = array();
	foreach (array_keys($now + $wanted) as $id) {
		$want = $wanted[$id][1] ?? NULL;
		[$label, $row] = $now[$id] ?? array($wanted[$id][0], NULL);
		if ($row === NULL) {
			// An object this node never wrote is not an external change when absent.
			$attrs = isset($recorded[$id]) ? array('(missing)') : array();
		} elseif ($row === $want || pfb_sync_copied_digest($row) === ($recorded[$id] ?? NULL)) {
			continue;
		} else {
			$attrs = $want === NULL ? array('(unexpected)') : pfb_sync_copied_paths($row, $want);
		}
		if ($attrs !== array()) {
			$findings[$label] = array_merge($findings[$label] ?? array(), $attrs);
		}
	}
	ksort($findings, SORT_STRING);
	return array_map(static function (array $attrs): array {
		sort($attrs, SORT_STRING);
		return array_values(array_unique($attrs));
	}, $findings);
}

// TRUE for exactly {recorded: kind => key => sha256 hex, findings: kind => label => list of attribute paths}, so nothing else is ever shown.
function pfb_sync_copied_well_formed(mixed $data): bool {
	if (!is_array($data) || !is_array($data['recorded'] ?? NULL) || !is_array($data['findings'] ?? NULL)) {
		return FALSE;
	}
	$kinds   = array('aliases', 'filter', 'nat', 'dnsbl_nat', 'dot_filter');
	$segment = '(?:[A-Za-z0-9_.-]+|\*)';
	foreach ($data['recorded'] as $kind => $digests) {
		if (!in_array($kind, $kinds, TRUE) || !is_array($digests)) {
			return FALSE;
		}
		foreach ($digests as $id => $digest) {
			if (preg_match('/^[0-9a-f]{64}$/D', (string) $id) !== 1 || !is_string($digest) || preg_match('/^[0-9a-f]{64}$/D', $digest) !== 1) {
				return FALSE;
			}
		}
	}
	foreach ($data['findings'] as $kind => $found) {
		if (!in_array($kind, $kinds, TRUE) || !is_array($found)) {
			return FALSE;
		}
		foreach ($found as $label => $attrs) {
			if (preg_match('/^[' . PFB_SYNC_COPIED_LABEL_CLASS . ']*(?:#[0-9]+)?$/D', (string) $label) !== 1 || !is_array($attrs) || !array_is_list($attrs)) {
				return FALSE;
			}
			foreach ($attrs as $attr) {
				if (!is_string($attr) || preg_match("~^(?:\((?:unexpected|missing)\)|{$segment}(?:/{$segment})*)\$~D", $attr) !== 1) {
					return FALSE;
				}
			}
		}
	}
	return TRUE;
}

/**
 * The copied-object state, {$dbdir}/pfb_sync_copied.json (root-only); a missing, corrupt or malformed file reads as empty.
 *
 * @return array{recorded: array<string,mixed>, findings: array<string,mixed>}
 */
function pfb_sync_copied_read(string $dbdir): array {
	$data = pfb_sync_json_read("{$dbdir}/pfb_sync_copied.json");
	return pfb_sync_copied_well_formed($data)
		? array('recorded' => $data['recorded'], 'findings' => $data['findings'])
		: array('recorded' => array(), 'findings' => array());
}

/**
 * Called by each writer of pfB-managed objects with $current read BEFORE any removal and $expected as it will
 * leave them; records $expected, stores this kind's findings and raises ONE notice when the findings changed to
 * something non-empty. $kind is aliases, filter, nat, dnsbl_nat or dot_filter.
 *
 * @param list<array<string,mixed>> $current
 * @param list<array<string,mixed>> $expected
 */
function pfb_sync_copied_check(string $kind, array $current, array $expected, string $dbdir): void {
	$report    = '';
	$published = pfb_schedule_atomic_json_publish(
		"{$dbdir}/pfb_sync_copied.json",
		static function () use ($kind, $current, $expected, $dbdir, &$report): array {
			$state = pfb_sync_copied_read($dbdir);
			ksort($state['findings'], SORT_STRING);

			$recorded = $state['recorded'][$kind] ?? NULL;
			$diff     = pfb_sync_copied_diff(is_array($recorded) ? $recorded : NULL, $current, $expected);
			$findings = $state['findings'];
			if ($diff === array()) {
				unset($findings[$kind]);
			} else {
				$findings[$kind] = $diff;
			}
			if ($findings !== $state['findings'] && $findings !== array()) {
				$parts = array();
				foreach ($findings as $found) {
					foreach ($found as $label => $attrs) {
						$parts[] = "{$label} (" . implode(', ', $attrs) . ')';
					}
				}
				$report = localize_text("Copied pfB objects differ from this node's generated objects: %s", implode('; ', $parts));
			}
			$state['findings']        = $findings;
			$state['recorded'][$kind] = pfb_sync_copied_digests($expected);
			return $state;
		},
		'is_array'
	);

	if (!$published) {
		logger(LOG_WARNING, 'Copied pfB objects: state not published.', LOG_PREFIX_PKG_PFBLOCKERNG);
	} elseif ($report !== '') {
		file_notice('pfBlockerNG Sync', $report, 'pfBlockerNG', '/pfblockerng/pfblockerng_sync.php', 2);
		logger(LOG_WARNING, $report, LOG_PREFIX_PKG_PFBLOCKERNG);
	}
}

// Request-local: set by a policy receive that changed configuration, consumed by plugin_xmlrpc_recv_done.
function pfb_sync_receive_changed(?bool $set = NULL): bool {
	static $changed = FALSE;
	if ($set !== NULL) {
		$changed = $set;
	}
	return $changed;
}

// Request-local: set by a receive that changed the master enable's section or the CrowdSec section, consumed by plugin_xmlrpc_recv_done.
function pfb_crowdsec_received(?bool $set = NULL): bool {
	static $changed = FALSE;
	if ($set !== NULL) {
		$changed = $set;
	}
	return $changed;
}

// A receive's paths, before core writes them: does the bouncer's "should run" decision have to be applied again (issue #4139)? A path
// whose value equals the stored one is no change (the legacy merge returns a section the payload never carried).
function pfb_crowdsec_receive_note(array $paths): void {
	foreach (array('installedpackages/pfblockerng', 'installedpackages/pfblockerngcrowdsec') as $path) {
		if (array_key_exists($path, $paths) && $paths[$path] !== config_get_path($path, array())) {
			pfb_crowdsec_received(TRUE);
		}
	}
}

// The stored scope of this node's sync ('policy', 'all' or 'lists'); NULL for anything else, so the registry default never sends.
function pfb_sync_stored_scope(): ?string {
	$scope = PfbConfig::readSection(PFB_SECTIONS['sync'])['syncscope'] ?? NULL;
	return in_array($scope, array('policy', 'all', 'lists'), TRUE) ? $scope : NULL;
}

// This node's stored synced sections (or $names), bare section name => subtree; absent sections are omitted.
function pfb_sync_stored_sections(?array $names = NULL): array {
	$sections = array();
	foreach ($names ?? pfb_sync_policy_sections() as $section) {
		$stored = config_get_path("installedpackages/{$section}");
		if ($stored !== NULL) {
			$sections[$section] = $stored;
		}
	}
	return $sections;
}

/*
 * The value pfSense settles on for $value once write_config() wrote it and later requests reread
 * config.xml (xmlparse.inc @9363ac5b, dump_xml_config_sub(), startElement() and endElement()); NULL
 * when nothing is written. Keys read back lowercased, FALSE is not written, TRUE and an empty
 * container read back as '', and a listtag key keeps only its non-empty entries and is not written
 * without one.
 * shortcut: text is kept as is, while the parser trims tabs and newlines at its ends; trim too if a synced leaf ever carries them.
 */
function pfb_sync_persisted_shape(mixed $value): mixed {
	static $listtags = NULL;
	$listtags ??= listtags();

	if (!is_array($value)) {
		return $value === FALSE ? NULL : ($value === TRUE ? '' : (string) $value);
	}
	$shape = array();
	foreach ($value as $key => $child) {
		$key = strtolower((string) $key);
		if (!isset($listtags[$key])) {
			$child = pfb_sync_persisted_shape($child);
			if ($child !== NULL) {
				$shape[$key] = $child;
			}
			continue;
		}
		foreach (is_array($child) ? $child : array($child) as $entry) {
			$entry = pfb_sync_persisted_shape($entry);
			if ($entry !== NULL && $entry !== '') {
				$shape[$key][] = $entry;
			}
		}
	}
	return $shape === array() ? '' : $shape;
}

// The policy digest of this node's stored sections, in the persisted shape the accepted digest is taken in.
function pfb_sync_policy_current_digest(): string {
	return pfb_sync_policy_digest(
		pfb_sync_policy_projection(array_map('pfb_sync_persisted_shape', pfb_sync_stored_sections()))
	);
}

/*
 * TRUE while what this node would send still equals the last accepted received policy (it must not echo it back):
 * in scope 'policy' its policy digest, in a legacy scope its legacy payload (#3674). A state without legacy digests
 * (written before them) suppresses no legacy send, as a lost state file.
 */
function pfb_sync_receive_suppressed(): bool {
	global $pfb;

	$state = pfb_sync_receive_state_read($pfb['outpostdir']);
	if ($state['accepted_digest'] === NULL) {
		return FALSE;
	}
	$scope = pfb_sync_stored_scope();
	if ($scope === 'all' || $scope === 'lists') {
		return ($state['legacy_digests'][$scope] ?? NULL) === pfb_sync_legacy_digests(array($scope))[$scope];
	}
	return $state['accepted_digest'] === pfb_sync_policy_current_digest();
}

// NULL without an accepted digest, else whether this node's policy has moved off it.
function pfb_sync_receive_drift(string $dbdir): ?bool {
	$accepted = pfb_sync_receive_state_read($dbdir)['accepted_digest'];
	return $accepted === NULL ? NULL : $accepted !== pfb_sync_policy_current_digest();
}

/*
 * Policy-gated receive (docs/specs/xmlrpc-per-field-sync.md, "Receive merge"): returns only the
 * changed installedpackages/<section> paths. $new_sections is an array here, as the gate leaf was found in it.
 */
function pfb_sync_receive_policy(array $new_sections, mixed $gate): array {
	global $pfb;

	if ($gate !== 'policy') {
		pfb_sync_receive_record('refused', NULL, 'syncscope is not policy', $pfb['outpostdir']);
		return array();
	}

	$current = pfb_sync_stored_sections();
	try {
		$merged = pfb_sync_policy_merge($new_sections['installedpackages'], $current, $ignored);
	} catch (\InvalidArgumentException $e) {
		pfb_sync_receive_record('refused', NULL, $e->getMessage(), $pfb['outpostdir']);
		return array();
	}

	// #4813: the node-local captcha secret belongs to its provider: a received change of provider clears it, as a save does
	$captcha = static fn (array $sections, string $field): mixed => array_get_path($sections, "pfblockerngcrowdsec/config/0/{$field}") ?: '';
	if ($captcha($merged, 'captcha_provider') !== $captcha($current, 'captcha_provider') && $captcha($merged, 'captcha_secret') !== '') {
		array_set_path($merged, 'pfblockerngcrowdsec/config/0/captcha_secret', '');
	}

	// Compare and digest the shape pfSense persists, so a reread empty container is no change.
	$changed = array();
	$settled = array();
	foreach ($merged as $section => $value) {
		$settled[$section] = pfb_sync_persisted_shape($value);
		if ($settled[$section] !== (isset($current[$section]) ? pfb_sync_persisted_shape($current[$section]) : NULL)) {
			$changed["installedpackages/{$section}"] = $value;
		}
	}

	// Every payload leaf of the synced sections in the persisted shape: its digest differs from the accepted one by ignored leaves, and
	// by what this node keeps and the payload does not have, which $ignored need not list: a shipped script (issue #5136), and a
	// section that an older sender does not send.
	$flat = array();
	$walk = static function (string $path, mixed $value) use (&$walk, &$flat): void {
		if (is_array($value) && $value !== array()) {
			foreach ($value as $key => $child) {
				$walk("{$path}/{$key}", $child);
			}
		} else {
			$flat[$path] = $value;
		}
	};
	foreach (pfb_sync_policy_sections() as $section) {
		if (isset($new_sections['installedpackages'][$section])) {
			$walk("installedpackages/{$section}", pfb_sync_persisted_shape($new_sections['installedpackages'][$section]));
		}
	}
	$accepted = pfb_sync_policy_digest(pfb_sync_policy_projection($settled));
	// What this node's legacy scopes send once the merge is written: merged sections as settled, the rest as stored.
	$legacy = pfb_sync_legacy_digests(array('all', 'lists'), $settled + pfb_sync_stored_sections(pfb_sync_legacy_sections(TRUE)));

	// The accepted digest suppresses the echo of this policy: a receive whose record cannot be published fails closed, applying nothing.
	if (!pfb_sync_receive_record(
		$changed === array() ? 'unchanged' : 'changed',
		$accepted,
		'',
		$pfb['outpostdir'],
		array(),
		array(
			'incoming_digest' => pfb_sync_policy_digest($flat),
			'accepted_digest' => $accepted,
			'ignored'         => array_slice($ignored, 0, 100),
			'ignored_count'   => count($ignored),
		),
		$legacy
	)) {
		return array();
	}

	// A removed alias closes its ledger entries once, after the whole payload was accepted.
	$aliases = static function (mixed $section): array {
		$names = array();
		foreach (is_array($section['config'] ?? NULL) ? $section['config'] : array() as $row) {
			if (is_array($row) && is_string($row['aliasname'] ?? NULL) && $row['aliasname'] !== '') {
				$names[] = $row['aliasname'];
			}
		}
		return $names;
	};
	foreach (array('pfblockernglistsv4' => 'ipv4', 'pfblockernglistsv6' => 'ipv6', 'pfblockerngdnsbl' => 'dnsbl') as $section => $gtype) {
		foreach (array_diff($aliases($current[$section] ?? NULL), $aliases($merged[$section] ?? NULL)) as $name) {
			pfb_sync_status_close_removed_alias($gtype, $name, $pfb['outpostdir']);
		}
	}

	if ($changed !== array()) {
		pfb_sync_receive_changed(TRUE);
	}
	pfb_crowdsec_receive_note($changed);

	return $changed;
}

// Core calls this after a receive wrote its paths and reloaded the filter, in the same request.
function pfblockerng_plugin_xmlrpc_recv_done($unused) {
	global $pfb;

	// issue #4139: the bouncer follows a received master enable or CrowdSec setting here, in the receive itself; the pass never applies it
	if (pfb_crowdsec_received()) {
		pfb_crowdsec_received(FALSE);
		pfb_crowdsec_resync();
	}
	if (!pfb_sync_receive_changed()) {
		return;
	}
	pfb_sync_receive_changed(FALSE);
	// Record before mark: a pass that cleared an earlier mark then still settles this record, and one that missed it leaves both.
	$reason = pfb_quiet_hours_in_window(time(), (string) PfbConfig::read('gen/pfb_quiet_hours')) ? '' : 'outside the apply window';
	pfb_sync_apply_record('waiting', $reason, $pfb['outpostdir'], TRUE);
	pfb_mark_pending_changes();
	pfb_dns_listen_vips_upkeep();	// issue #4798: the received Resolver VIPs and the Resolver hook are in place before Core serves the received settings
	pfb_dns_resolver_hook_write();
	// issue #4599: Core reads the received settings and starts the apply inside the apply window, else once it opens. A Core that
	// is not told now still finds the pending change at its next quarter hour.
	pfb_core_settings_changed(force: TRUE, pending_apply: TRUE);
}

function pfblockerng_plugin_xmlrpc_recv($new_sections) {
	// A present gate leaf is a policy payload: any value but 'policy' is refused, never merged as legacy.
	$gate = array_get_path($new_sections, PFB_SECTIONS['sync'] . '/syncscope');
	if ($gate !== NULL) {
		return pfb_sync_receive_policy($new_sections, $gate);
	}

	if (array_get_path($new_sections, 'installedpackages/pfblockerngsync/config/0/varsynconchanges') != 'auto') {
		return [];
	}

	$section_paths = [];
	foreach (pfb_sync_legacy_sections(TRUE) as $section) {
		$section_paths[] = "installedpackages/{$section}";
	}

	$ret = [
		'xmlrpc_recv_result' => FALSE
	];
	foreach ($section_paths as $path) {
		$old_section = config_get_path($path, []);
		$new_section = array_get_path($new_sections, $path, []);

		// Don't save empty configuration sections.
		if (empty($old_section) && empty($new_section)) {
			continue;
		}
		// Ignore unchanged configuration sections.
		if ($old_section === $new_section) {
			continue;
		}

		$ret[$path] = array_merge($old_section, $new_section);
		$ret['xmlrpc_recv_result'] = TRUE;
	}

	// #3770: scope 'all' carries the pfB-DNS enable as the one leaf of pfblockerngdns; set that key alone, as the rest of the
	// section (Resolver snapshot, listener lists, transports) is node-local. The XMLRPC replication targets never carry it
	// (see pfblockerng_do_xmlrpc_sync()).
	$enable_path = PFB_SECTIONS['dns'] . '/pfb_dns';
	$enable      = array_get_path($new_sections, $enable_path);
	$enable      = $enable === array() ? '' : $enable;
	if (is_string($enable) && $enable !== config_get_path($enable_path)) {
		$ret[$enable_path]         = $enable;
		$ret['xmlrpc_recv_result'] = TRUE;
	}
	pfb_crowdsec_receive_note($ret);

	return $ret;
}
