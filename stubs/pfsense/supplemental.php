<?php
/**
 * pfSense supplemental stubs — IDE/PHPStan static analysis only.
 *
 * Hand-maintained. Holds pfSense functions AND classes that pfBlockerNG calls
 * on its supported target (CE 2.8) but which are ABSENT from the pinned
 * stub-source version used by scripts/update-pfsense-stubs.py (currently
 * 2.7.2 — the newest public pfSense source; Netgate's GitHub mirror has no
 * RELENG_2_8_0 ref) — plus symbols the generator can never cover: native PHP extension
 * functions with no PHP source at all (pfSense_get_pf_rules, pfSense_get_ifaddrs).
 *
 * The generator never overwrites this file (it is not a STUB_MODULES output),
 * and its symbols seed the generator's cross-file dedup set. Drop an entry once
 * the stub-source version catches up and the generator provides the function.
 *
 * Not shipped in release archives (stubs/ is dev-only).
 */

// @codingStandardsIgnoreFile

/** Read and parse the pfSense configuration (config.lib.inc; pfSense CE 2.8+): TRUE when it parsed. */
function config_read_file(bool $use_backup = false, bool $use_cache = true): bool {}

/** Keep what this process sets in a configuration copy of its own until write_config() (pfSense 26.10 and later). */
function config_provider_force_local(?bool $force_local = null) {}

/** Return true if the current logged-in user may access $page, per their privilege match list (priv.inc). */
function isAllowedPage($page) {}

/** A user's config entry as ['idx' => int|null, 'item' => array], NULL when there is none (auth.inc; CE 2.8 shape). */
function getUserEntry($name) {}

/** TRUE when the user entry holds privilege $privid (auth.inc). */
function userHasPrivilege($userent, $privid = false) {}

/** The friendly interface name a gateway sits on, FALSE for an unknown gateway name (gwlb.inc; stable CE 2.8.0..master). */
function lookup_gateway_interface_by_name($name) {}

/** The <ca> entry whose refid matches, as ['idx' => config index, 'item' => the entry], item NULL when none does (certs.inc; read in pfSense master 9363ac5b). */
function lookup_ca($refid) {}

/** The <cert> entry whose refid matches, as ['idx' => config index, 'item' => the entry], item NULL when none does (certs.inc; read in pfSense master 9363ac5b). */
function lookup_cert($refid) {}

/**
 * PEAR XML_RPC2, which etc/inc/xmlrpc_client.inc loads and pfsense_xmlrpc_client is built on. pfBlockerNG makes its sync request with it
 * directly (issue #6625); only what that request uses is declared. A method of the peer is a call on the client (__call).
 */
class XML_RPC2_Client
{
    /** @param array<string, mixed> $options */
    public static function create(string $uri, array $options = []): XML_RPC2_Client { return new self(); }

    /** @param array<int, mixed> $arguments */
    public function __call(string $name, array $arguments): mixed { return null; }
}

class XML_RPC2_FaultException extends Exception
{
    public function getFaultCode(): mixed { return 0; }

    public function getFaultString(): mixed { return ''; }
}

class XML_RPC2_CurlException extends Exception {}

/**
 * HA/XMLRPC config-sync client (etc/inc/xmlrpc_client.inc; stable CE 2.8.0..master,
 * dated commit ed6c2eb8 2025-05-28 — mirror carries no RELENG_2_8_0 ref). Upstream
 * has more members (xmlrpc_exec_php/getUrl); only what pfBlockerNG
 * calls is declared.
 */
class pfsense_xmlrpc_client
{
    public function __construct() {}

    public function setConnectionData(mixed $syncip, mixed $port, mixed $username, mixed $password, mixed $scheme = ''): void {}

    public function xmlrpc_method(string $method, mixed $parameter = '', int $timeout = 240): mixed {}

    public function get_error(): ?string { return null; }
}

/**
 * Begin/end a buffered PHP session (etc/inc/phpsessionmanager.inc; stable
 * CE 2.8.0..master, dated commit ed6c2eb8 2025-05-28).
 */
function phpsession_begin(): void {}

function phpsession_end(bool $write = false): void {}

/**
 * Native PHP extension function (pfSense-utils; no PHP source to cite) —
 * returns the live pf ruleset with packet/byte counters, one row per rule.
 * Shape inferred from its sole call site in pfblockerng.widget.php.
 */
function pfSense_get_pf_rules(mixed ...$args): array {}

/**
 * Native PHP extension function (pfSense PHP module) — every address a real interface carries:
 * ['addrs' => [['addr' => ...], ...], 'addrs6' => [...], ...], NULL when the system has no such interface.
 */
function pfSense_get_ifaddrs(string $interface): ?array {}
