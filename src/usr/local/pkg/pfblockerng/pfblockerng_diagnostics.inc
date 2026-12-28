<?php
/*
 * pfblockerng_diagnostics.inc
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
// What the Diagnostics page offers: the sanitized export of the settings (issue #1485, docs/specs/adr-52-sanitized-config-export.md).

/**
 * One export: pfBlockerNG's sections of config.xml and Core's settings as one XML document, without secrets, and with fake but valid
 * stand-ins for the names and addresses of users and devices when $standIns. A setting that CLASSES does not name is REDACTED.
 */
final class PfbDiagExport
{
	private const REDACTED = 'REDACTED';

	/**
	 * The class of each setting that holds text, by its name, or by its parent's name and its own where the name alone says too little. The
	 * names ending in * are the start of a name.
	 *
	 * plain: kept. secret: always REDACTED. text: free text of the administrator. url: a source, whose path is kept only for a catalog
	 * feed. server: a URL of the user's own service. host: a name of the box. address: one of a user or the box. server-address: a
	 * DNS server's. servers: Core's DNS servers. list: lines of text. json: a JSON document, whose settings have their own class. *64: stored as base64. name:*: a name
	 * whose stand-ins are called so.
	 */
	private const CLASSES = [
		'plain' => 'settings_family enable_cb pfb_keep pfb_scheduled_feed_updates pfb_schedule_weekday pfb_schedule_hour pfb_schedule_minute skipfeed
			pfb_agg_types log_max_* log_maxlines pfb_log_trim_margin_pct pfb_reentry_timeout pfb_software_check pfb_feed_internal_filter pfb_feed_sanity pfb_feeds_catalog_updates
			pfb_require_converter_scripts pfb_metrics_export pfb_metrics_client_ip pfb_alias_delta_mode pfb_alias_delta_batch pfb_quiet_hours
			pfb_syntax_highlight log_syslog pfb_wizard_skip pfb_dns_listen_vip pfb_dns_listen_vip_only pfb_dns_listen_vip4 pfb_dns_listen_vip6
			pfb_dns_listen_interface
			pfb_dnsbl top1m_enable top1m_source top1m_count top1m_inclusion global_log global_log_mode pfb_dnsbl_parse_mode pfb_py_reply pfb_idn
			pfb_idn_block_malicious pfb_idn_escalate_suspicious pfb_regex pfb_regex_cap pfb_cname tld_allow pfb_psl_include_private
			pfb_psl_allow_private pfb_psl_feed_private_policy pfb_psl_feed_icann_policy tld_allow_sort tld_allow_gtld tld_allow_cctld tld_allow_itld
			tld_allow_bgtld pfb_noaaaa pfb_gp action pfb_control pfb_control_legacy pfb_py_cache_max tld_wildcard aliaslog dnsbl_redir dnsbl_redir_int
			dnsbl_redir_exclude dnsbl_dot_block dnsbl_dot_block_int dnsbl_dot_block_exclude dnsbl_dot_block_action dnsbl_dot_block_floating
			autoaddrnot_in autoports_in autoaddr_in autonot_in autoaddrnot_out autoports_out autoaddr_out autonot_out agateway_in agateway_out
			aliasaddr_in aliasaddr_out aliasports_in aliasports_out autoproto_in autoproto_out
			safesearch_enable safesearch_youtube safesearch_doh safesearch_doh_list
			suppression suppression_cidr suppression_cidr_v6 enable_dup enable_agg enable_log enable_rdns database_cc enable_float fw_self_outbound
			killstates ip_placeholder geoip_provider asn_provider maxmind_locale asn_reporting inbound_interface inbound_deny_action outbound_interface outbound_deny_action
			pass_order autorule_suffix spoa_enable spoa_aliases
			enable_rep enable_pdup enable_dedup p24_max_var p24_pmax_var p24_dmax_var ccwhite ccblack ccexclude et_header et_update etblock etmatch
			countries4 countries6 pfb_table_limit
			alertrefresh widget-* feed_* dnsblfilterlimitentries dnsfilterlimitentries ipfilterlimitentries hostlookup pfbblockstat pfbchart1 pfbchart2
			pfbchartcnt pfbchartstyle pfbdenycnt pfbdnsblreplystat pfbdnsblstat pfbdnscnt pfbdnsreplycnt pfbextdns pfbmatchcnt pfbmatchstat pfbmaxtable
			pfbpageload pfbpermitcnt pfbpermitstat pfbreplyrec pfbreplytypes pfbunicnt uniblock uniblock2 unimatch unimatch2 unipermit unipermit2 unidnsbl unidnsbl2 unireply unireply2
			uniupstream uniupstream2
			pfb_dns pfb_dns_dnsbl_migrated pfb_dns_doh pfb_dns_doh_port pfb_dns_doh_port6 pfb_dns_doh_interface pfb_dns_doq pfb_dns_doq_port
			pfb_dns_doq_port6 pfb_dns_doq_interface pfb_dns_ddr pfb_dns_interface pfb_dns_dot pfb_dns_dot_port pfb_dns_dot_port6
			pfb_dns_dot_interface pfb_dns_sslcertref pfb_dns_ddr_doh_443_interfaces pfb_zta_exempt pfb_zta_interfaces pfb_zta_mode pfb_dns_mode pfb_dns_servers pfb_dns_transport
			pfb_dns_cache_max pfb_dns_cache_size pfb_dns_max_* pfb_dns_idle_timeout
			enable log_level rules_all_interfaces rules_interfaces rules_log rules_tag rule_v4 rule_v6 appsec_timeout appsec_failure_action captcha_provider
			aliasname format state header credential catalog_feed catalog_source catalog_script script_pre script_post cron dow order sort logging srcint filter_top1m whois_convert stateremoval
			schedule_override schedule_weekday schedule_hour schedule_minute config.id config.name item.name kind code asn provider category
			blacklist_enable blacklist_lang blacklist_freq blacklist_logging blacklist_selected title xml size selected
			sets.id values.name headers.name credentialSets.id rows.id groups.name feeds.id feeds.name entries.ref entries.name categoryProviders.id appsecFailureAction appsecTimeout
			captchaProvider logLevel idnMode noAaaaList.domain pslFeedIcannPolicy pslFeedPrivatePolicy etHeader countryProvider asnProvider maxmindLocale top1mProvider postScript
			preScript catalogFeed content updateFrequency feedCatalogUpdates countriesV4.code countriesV6.code listClass script when applyWindow dnsblParseMode clearDnsblCounters clearIpCounters
			ddrDoH443Interfaces dohInterfaces dohPort dohPort6 doqInterfaces doqPort doqPort6 dotInterfaces dotPort dotPort6 interfaces mode servers
			transport ztaExempt ztaInterfaces ztaMode cnameValidation deny.domain permit.domain whitelist.domain
			dnsblGroups.group policyOnlyGroups.group noAaaa regex safeSearch safeSearchDoh safeSearchDohList.host safeSearchYoutube tldAllow
			tldAllowList.tld tldAllowBgtld.tld tldAllowCctld.tld tldAllowGtld.tld tldAllowItld.tld tldBlacklist.tld tldExclusions.domain tldWildcard
			top1m top1mInclusions.tld aliases.alias dnsblIpAction aggregates.class countryBlacklistAction countryWhitelist.code
			countryWhitelistAction etBlock.category etMatch.category suppressionV4.cidr suppressionV6.cidr categoryFrequency spoa.aliases',
		'secret' => 'pfb_dns_custom_servers.host maxmind_account maxmind_key asn_token ip2location_token top1m_token api_key captcha_secret captcha_site_key basic_user basic_password username password
			value apiKey captchaSecret captchaSiteKey ipinfoToken ip2locationToken maxmindAccount maxmindKey top1mToken basicUser basicPassword credentials proxyUser
			proxyPassword',
		'text' => 'description descr label scheduleLabel',
		'url' => 'url feed',
		'server' => 'lapi_url appsec_url lapiUrl appsecUrl proxyUrl',
		'host' => 'pfb_dns_name dnsName',
		'address' => 'pfb_dns_listen_auto4 pfb_dns_listen_auto6 pfb_dns_listen_added spoa_listen pfb_dns_doh_trusted dohTrusted bindAddress bindAddressV6 groupPolicyBypassList.cidr feedHostAllowlist.cidr selfAddresses.address
			networks.network identifiers.identifier',
		'server-address' => 'pfb_dns_custom_servers.address',
		'servers' => 'customServers',
		'json64' => 'pfb_dns_custom_servers pfb_client_policies',
		'list' => 'feeds.text denyRegex.pattern permitRegex.pattern regexList.pattern',
		'list64' => 'custom config.text v4suppression v6suppression whitelist pfb_regex_list pfb_noaaaa_list tld_wildcard_blacklist tld_wildcard_exclusion',
		'address64' => 'pfb_gp_bypass_list pfb_feed_internal_allowlist',
		'name:user' => 'users.name users.user',
		'name:user-group' => 'userGroups.name',
		'name:user-group-id' => 'userGroups.id userGroups.group',
		'name:policy' => 'policies.name',
		'name:policy-id' => 'policies.id',
		'name:schedule' => 'schedule',
	];

	/** The ends of a setting's name that make it a secret, whatever CLASSES says: at least the test harness's _SENSITIVE_TAG_WORDS. */
	private const SECRET_WORDS = ['password', 'passwd', 'secret', 'token', 'apikey', 'authkey', 'privatekey', 'passphrase', 'psk', 'credential', 'key'];

	/** The private ranges by the size of an address: the first bits of an address, and how many of them a stand-in keeps. */
	private const PRIVATE_RANGES = [
		32 => [['00001010', 8], ['101011000001', 12], ['1100000010101000', 16], ['0110010001', 10], ['1010100111111110', 16]],
		128 => [['1111110', 8], ['1111111010', 64]],
	];

	// A dot can be escaped: a Regex List has addresses and names too
	// and a letter before it can be of an escape, such as \b
	private const IPV4 = '(?:(?<![\w.])|(?<=\\\\[a-z]))\d{1,3}(?:\\\\?\.\d{1,3}){3}(?:/\d{1,3})?(?!\w|\\\\?\.\w)';
	private const IPV6 = '(?<![\w:.])[0-9a-f]{0,4}:[0-9a-f:]*:(?:[0-9a-f]{0,4}|\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,3})?(?![\w:]|\.\w)';
	// a word can touch a MAC address, but another group of an IPv6 address cannot
	private const MAC = '(?<![^\W_]|::|\b[0-9a-f]:|\b[0-9a-f]{2}:|\b[0-9a-f]{3}:|\b[0-9a-f]{4}:)(?:[0-9a-f]{2}([:-])[0-9a-f]{2}(?:\1[0-9a-f]{2}){4}|[0-9a-f]{4}(?:\.[0-9a-f]{4}){2})(?![^\W_]|:[0-9a-f]{1,4}(?!\w))';

	private readonly string $key;
	private string $domain = '';
	/** @var array<string, true> the public names of the box and of the user's own services */
	private array $hosts = [];
	/** @var array<string, array<string, string>> the stand-ins given so far, by kind and real value */
	private array $given = [];
	/** @var array<int, array<string, true>> the public addresses and networks that a user or the box has: their first bits, by how many */
	private array $own = [];
	/** @var array<string, true> the catalog's addresses, without http:// or https:// */
	private array $catalog = [];

	/** @param array<mixed> $catalog pfb_feeds_catalog() */
	public function __construct(private readonly bool $standIns, array $catalog)
	{
		$this->key = random_bytes(32);
		array_walk_recursive($catalog, function (mixed $value): void {
			if (is_string($value) && str_contains($value, '://')) {
				$this->catalog[self::schemeless($value)] = TRUE;
			}
		});
	}

	/** The export of the config.xml $file and of Core's settings. Throws RuntimeException when $file cannot be read as XML. */
	public function export(string $file): string
	{
		$stored = $this->stored($file);
		$reply = pfb_core_call('GetSettings', [], NULL, PFB_CORE_PAGE_TIMEOUT);
		$projections = $reply['body']['projections'] ?? NULL;
		$core = is_array($projections) ? ['revision' => $reply['body']['revision'] ?? NULL, 'projections' => []] : NULL;
		foreach ($core === NULL ? [] : $projections as $projection) {
			$core['projections'][substr($projection['resourceId'], strlen('settings/'))] = $projection['value'];
		}
		$missing = $reply['error'] ?? $reply['body']['error']['message'] ?? "HTTP {$reply['status']}";
		if ($this->standIns) {
			$this->document($stored, $core, $missing);	// finds the addresses that users and the box have, wherever they are first named
		}
		return $this->document($stored, $core, $missing);
	}

	/**
	 * The class of the setting whose names, from the outermost, are $path; NULL for one nobody classified.
	 *
	 * @param non-empty-list<string> $path
	 */
	public static function classOf(array $path): ?string
	{
		static $classes = NULL;
		if ($classes === NULL) {
			foreach (self::CLASSES as $class => $names) {
				$classes = ($classes ?? []) + array_fill_keys(preg_split('/\s+/', $names), $class);
			}
		}
		$name = (string) end($path);
		$words = implode('|', self::SECRET_WORDS);
		if ($name !== 'credential' && preg_match("/(?:{$words})s?$/iD", $name) === 1) {
			return 'secret';
		}
		$class = $classes[implode('.', array_slice($path, -2))] ?? $classes[$name] ?? NULL;
		foreach ($class === NULL ? $classes : [] as $start => $of) {
			if (str_ends_with($start, '*') && str_starts_with($name, substr($start, 0, -1))) {
				return $of;
			}
		}
		return $class;
	}

	/** pfBlockerNG's sections of the config.xml $file, without the HA Sync section and the hooks, as the root of a new document. */
	private function stored(string $file): DOMDocument
	{
		// pfSense before 2.9 writes an accented letter as an entity of HTML, which XML does not know
		$text = (string) preg_replace_callback('/&(?!(?:amp|lt|gt|quot|apos);)\w+;/', static fn(array $m): string => html_entity_decode($m[0], ENT_HTML5),
			(string) @file_get_contents($file));
		$config = new DOMDocument();
		if ($text === '' || !@$config->loadXML($text, LIBXML_NONET | LIBXML_PARSEHUGE)) {
			throw new RuntimeException('config.xml cannot be read');
		}
		$xpath = new DOMXPath($config);
		$this->domain = strtolower(trim((string) $xpath->evaluate('string(/*/system/domain)')));
		$out = new DOMDocument('1.0', 'UTF-8');
		$root = $out->appendChild($out->createElement('pfblockerng_sanitized_export'));
		foreach ($xpath->query('/*/installedpackages/*[starts-with(name(), "pfblockerng") and name() != "pfblockerngsync"]') as $section) {
			$root->appendChild($out->importNode($section, TRUE));
		}
		foreach (iterator_to_array((new DOMXPath($out))->query('/*/pfblockerng//hooks')) as $dropped) {
			$dropped->parentNode->removeChild($dropped);
		}
		return $out;
	}

	/** @param ?array<string, mixed> $core Core's settings; NULL when Core did not answer, for the reason $missing */
	private function document(DOMDocument $stored, ?array $core, string $missing): string
	{
		$out = clone $stored;
		$out->formatOutput = TRUE;
		$root = $out->documentElement;
		$root->setAttribute('stand-ins', $this->standIns ? 'on' : 'off');
		$this->elements($root, []);
		$part = $root->appendChild($out->createElement('core'));
		if ($core === NULL) {
			$part->setAttribute('missing', $missing);
		} else {
			$part->textContent = self::json(['revision' => $core['revision'], 'projections' => $this->tree($core['projections'], [])]);
		}
		return (string) $out->saveXML();
	}

	/** Sanitizes each setting in $element, whose names from the outermost are $path. @param list<string> $path */
	private function elements(DOMElement $element, array $path): void
	{
		$children = iterator_to_array($element->childNodes);
		$inner = array_filter($children, static fn(DOMNode $n): bool => $n instanceof DOMElement);
		if ($inner === [] && $path !== []) {
			$element->textContent = $this->setting($path, $element->textContent);
			return;
		}
		foreach ($children as $child) {
			if ($child instanceof DOMElement) {
				$this->elements($child, [...$path, $child->nodeName]);
			} else {
				$element->removeChild($child);	// a comment, or text between elements, is no setting
			}
		}
	}

	/** $value of Core's settings with each text in it sanitized; a switch and a number stay. @param list<string> $path */
	private function tree(mixed $value, array $path): mixed
	{
		if (is_array($value)) {
			foreach ($value as $name => $item) {
				$value[$name] = $this->tree($item, is_int($name) ? $path : [...$path, $name]);
			}
			return $value;
		}
		return is_string($value) ? $this->setting($path === [] ? [''] : $path, $value) : $value;
	}

	/** @param non-empty-list<string> $path */
	private function setting(array $path, string $value): string
	{
		if (trim($value) === '') {
			return '';
		}
		$class = self::classOf($path) ?? 'secret';
		if (str_ends_with($class, '64')) {
			$value = base64_decode($value, TRUE);
			if ($value === FALSE) {
				return self::REDACTED;
			}
			$value = pfb_sanitize_text_area($value);
		}
		if ($class !== 'json64') {
			$value = $this->macs($value);
		}
		if (str_starts_with($class, 'name:')) {
			return $this->name(substr($class, strlen('name:')), $value);
		}
		return match ($class) {
			'plain' => $this->scan($value),
			'text' => $this->standIns ? self::REDACTED : $value,
			'url' => $this->url($value, FALSE),
			'server' => $this->url($value, TRUE),
			'host' => $this->host($value, TRUE),
			'address' => $this->scan($value, TRUE),
			'list', 'list64' => $this->lines($value, FALSE),
			'address64' => $this->lines($value, TRUE),
			'server-address' => $this->serverAddress($value),
			'servers' => $this->servers($value),
			'json64' => $this->document64($path, $value),
			default => self::REDACTED,
		};
	}

	/** The JSON document $json that the setting $path holds. @param non-empty-list<string> $path */
	private function document64(array $path, string $json): string
	{
		$value = json_decode($json, TRUE);
		return is_array($value) ? self::json($this->tree($value, $path)) : self::REDACTED;
	}

	private function lines(string $text, bool $own): string
	{
		$lines = [];
		foreach (explode("\n", $text) as $line) {
			[$entry, $comment] = explode('#', $line, 2) + [1 => NULL];
			$lines[] = $this->scan($entry, $own) . ($comment === NULL ? '' : '#' . ($this->standIns && trim($comment) !== '' ? ' ' . self::REDACTED : $comment));
		}
		return implode("\n", $lines);
	}

	/** Core's list of DNS servers, one `transport address name` a line: a name can hold the account's id at the provider. */
	private function servers(string $text): string
	{
		return implode("\n", array_map(function (string $line): string {
			$words = explode(' ', $line);
			foreach ($words as $i => $word) {
				$words[$i] = $i === 0 ? $this->scan($word) : (@inet_pton($word) !== FALSE ? $this->serverAddress($word) : self::REDACTED);
			}
			return implode(' ', $words);
		}, explode("\n", $text)));
	}

	/** The address of a DNS server: a provider can put the account's id into an IPv6 one, as into the server's name. */
	private function serverAddress(string $address): string
	{
		return str_contains($address, ':') ? self::REDACTED : $this->scan($address);
	}

	/** $url without a login, a query, or a path the catalog does not have: a provider can take its key in any of them. */
	private function url(string $url, bool $own): string
	{
		$url = html_entity_decode($url);
		if (isset($this->catalog[self::schemeless($url)])) {
			return $url;
		}
		// an @ further on: the login has a / ? or # of its own, and what looks like the host is a part of it
		if (preg_match('~^([a-z][a-z0-9+.-]*://)([^/?#@]*@)?(\[[0-9a-f:.]+\]|[\w.-]*)(:\d+)?([/?#][^@]*)?$~iDu', $url, $m) === 1) {
			[$path, $query] = explode('?', $m[5] ?? '', 2) + [1 => NULL];
			return $m[1] . (($m[2] ?? '') === '' ? '' : self::REDACTED . '@') . $this->host($m[3], $own) . ($m[4] ?? '')
				. ($path === '' || $path === '/' ? $path : '/' . self::REDACTED) . ($query === NULL ? '' : '?' . self::REDACTED);
		}
		// the ID of a feed, an AS number, a country or a continent with its name, a domain to look up, or a file of the GeoIP database; else a path or an rsync module
		return preg_match(PFB_FEED_ID, $url) === 1 || preg_match('~^(?:(?:(?i:AS)\d+|[A-Z][A-Z0-9](?:_rep)?)(?: \[.*\])?|[A-Za-z_]+ \[(?:Continent|GeoIP)\]|[\w-]+(?:\.[\w-]+)+|/usr/local/share/(?:GeoIP|pfb_core/geoip)/[\w./-]+)$~Du', $url) === 1
			? $this->scan($url) : self::REDACTED;
	}

	/** The host $host of a URL, or, when it is the box's $own service, whatever it is. */
	private function host(string $host, bool $own): string
	{
		$bare = trim($host, '[]');
		if (!$this->standIns || $host === '' || strcasecmp($host, 'localhost') === 0) {
			return $host;
		}
		if (@inet_pton($bare) !== FALSE) {
			return str_replace($bare, $this->address($bare, $own), $host);
		}
		if ($own && str_contains($host, '.')) {
			$this->hosts[strtolower($host)] = TRUE;
		}
		return $own || !str_contains($host, '.') ? $this->localHost($host) : $this->scan($host);
	}

	private function localHost(string $host): string
	{
		return $this->name('host', strtolower($host)) . '.home.arpa';
	}

	/** $text with a stand-in for each MAC address in it, in both states of the option. */
	private function macs(string $text): string
	{
		return preg_replace_callback('~' . self::MAC . '~i', function (array $m): string {
			$given = count($this->given['mac'] ?? []);
			// 02: locally administered, so no manufacturer's
			return $this->given['mac'][strtolower(str_replace([':', '-', '.'], '', $m[0]))] ??= '02:' . implode(':', str_split(sprintf('%010x', $given + 1), 2));
		}, $text) ?? self::REDACTED;
	}

	private function name(string $kind, string $value): string
	{
		if (!$this->standIns) {
			return $value;
		}
		$given = count($this->given[$kind] ?? []);
		return $this->given[$kind][$value] ??= "{$kind}-" . ($given + 1);
	}

	/** $text with a stand-in for each private address, each address of a user or the box, and each local host name in it. */
	private function scan(string $text, bool $own = FALSE): string
	{
		if (!$this->standIns) {
			return $text;
		}
		$text = preg_replace_callback('~(' . self::IPV6 . '|' . self::IPV4 . ')(?:(\s*-\s*)(' . self::IPV6 . '|' . self::IPV4 . '))?~i',
			function (array $m) use ($own): string {
				$from = self::unescaped($m[1], fn(string $address): string => $this->address($address, $own));
				if (!isset($m[3])) {
					return $from;
				}
				$to = self::unescaped($m[3], fn(string $address): string => $this->address($address, $own));
				return strcmp((string) @inet_pton($from), (string) @inet_pton($to)) > 0 ? $to . $m[2] . $from : $from . $m[2] . $to;
			}, $text) ?? self::REDACTED;
		$local = ['local', 'localdomain', 'lan', 'internal', 'home.arpa', 'in-addr.arpa', 'ip6.arpa', 'fritz.box'];
		$domains = array_diff([$this->domain, ...array_keys($this->hosts)], ['', ...$local]);
		// one word is no name by itself: it can be any setting's value
		$local = [...$local, ...array_filter($domains, static fn(string $name): bool => !str_contains($name, '.'))];
		$pattern = static fn(string $name): string => str_replace(['\.', '\-'], ['\\\\?\.', '\\\\?-'], preg_quote($name, '~'));
		$label = '(?:[\w-]|\\\\-)++\\\\?\.';
		$names = "(?:{$label})+(?:" . implode('|', array_map($pattern, $local)) . ')'
			. "|(?:{$label})*(?:" . implode('|', array_map($pattern, array_diff($domains, $local)) ?: ['(?!)']) . ')';
		return preg_replace_callback("~(?:(?<![\\w\\\\-])|(?<=\\\\[a-z]))(?:{$names})(?![\\w-]|\\\\?\\.\\w)~iu",
			fn(array $m): string => self::unescaped($m[0], $this->localHost(...)), $text) ?? self::REDACTED;
	}

	/** What $standIn makes of $text without the backslashes before its dots and hyphens; the dots get theirs back. */
	private static function unescaped(string $text, callable $standIn): string
	{
		$fake = $standIn(str_replace(['\\.', '\\-'], ['.', '-'], $text));
		return str_contains($text, '\\.') ? str_replace('.', '\\.', $fake) : $fake;
	}

	/**
	 * The stand-in of the address or network $text, or $text when it names nobody. Two addresses that share their first n bits share exactly
	 * n after it too, so that a client stays in its network: each bit is flipped, or not, by what a random key makes of the bits before it.
	 */
	private function address(string $text, bool $own): string
	{
		[$address, $length] = explode('/', $text, 2) + [1 => NULL];
		$bytes = @inet_pton((string) preg_replace('/\b0+(?=[0-9a-f])/i', '', $address));	// it takes no leading zero in an IPv4 address
		if ($bytes === FALSE) {
			return $text;
		}
		if (str_starts_with($bytes, "\0\0\0\0\0\0\0\0\0\0\xff\xff") && (int) ($length ?? 128) >= 96) {
			$inner = $this->address(inet_ntop(substr($bytes, 12)) . ($length === NULL ? '' : '/' . ((int) $length - 96)), $own);
			return '::ffff:' . strtok($inner, '/') . ($length === NULL ? '' : "/{$length}");
		}
		$size = 8 * strlen($bytes);
		$bits = vsprintf(str_repeat('%08b', strlen($bytes)), unpack('C*', $bytes));
		$network = $length !== NULL && !str_contains(substr($bits, (int) $length), '1');
		$fake = '';
		foreach (self::PRIVATE_RANGES[$size] as [$start, $kept]) {
			if (str_starts_with($bits, $start)) {
				$fake = substr($bits, 0, $kept);
			}
		}
		if ($fake === '') {
			// the addresses for tests and for documentation: 198.18.0.0/15 and 2001:db8::/32
			$fake = $size === 32 ? sprintf('%08b%07b', 198, 9) : sprintf('%016b%016b', 0x2001, 0xdb8);
			$loopback = $size === 32 ? $bytes[0] === "\x7f" || $bytes[0] === "\0" : str_starts_with($bytes, str_repeat("\0", 15));
			// the address of a client with its network's prefix stands for the network
			$shared = $network || $own && (int) $length > strlen($fake) ? (int) $length : $size;
			// an IPv6 address with ff:fe in the middle of its last half has a device's MAC address around it
			if (!$loopback && $shared > strlen($fake) && ($own || $size === 128 && substr($bytes, 11, 2) === "\xff\xfe")) {
				$this->own[$shared][substr($bits, 0, $shared)] = TRUE;
			}
			if (array_filter($this->own, static fn(array $own, int $n): bool => $n <= $shared && isset($own[substr($bits, 0, $n)]), ARRAY_FILTER_USE_BOTH) === []) {
				return $text;
			}
		}
		$keep = strlen($fake);
		if ($network && (int) $length <= $keep) {
			return $text;
		}
		for ($i = $keep; $i < $size; $i++) {
			$fake .= (string) ((int) $bits[$i] ^ (ord(hash_hmac('sha256', substr($bits, 0, $i), $this->key, TRUE)) & 1));
		}
		if ($network) {
			$fake = str_pad(substr($fake, 0, (int) $length), $size, '0');
		}
		$fake = (string) inet_ntop(implode('', array_map(static fn(string $byte): string => chr((int) bindec($byte)), str_split($fake, 8))));
		return $fake . ($length === NULL ? '' : "/{$length}");
	}

	private static function schemeless(string $url): string
	{
		return (string) preg_replace('~^https?://~i', '', $url);
	}

	private static function json(array $value): string
	{
		return (string) json_encode($value, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
	}
}
