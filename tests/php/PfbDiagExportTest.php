<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #1485: the sanitized export of the settings (docs/specs/adr-52-sanitized-config-export.md). No secret leaves the box in either
 * state of the option, no user or device is named with the stand-ins on, and a setting nobody classified is hidden.
 */
#[CoversClass(PfbDiagExport::class)]
final class PfbDiagExportTest extends TestCase
{
	/** Every secret of the fixtures holds this. */
	private const SECRET = 'S3CR3T';
	/** What names a user or a device in the fixtures; not 192.168.7.0/24, whose stand-in is one of 256 networks, itself among them. */
	private const PERSONAL = ['Alice', 'Bobs Phone', 'Kids', 'kids-id', 'Bedtime', 'bed-id', 'nas.lan', 'printer.acme.example', 'dns.acme.example',
		'192.168.7.20', '203.0.113.77', '2001:db9:1::5', 'fd12:3456:789a::7', '10.9.8.7', 'my private note',
		'proxy.corp.example', 'crowd.corp.example', '198.51.200.9', '198.51.201.9', '198.51.202.9', 'Alice bedtime'];

	private string $file = '';

	protected function setUp(): void
	{
		$this->file = sys_get_temp_dir() . '/pfb_diag_' . getmypid() . '_' . bin2hex(random_bytes(6)) . '.xml';
		$GLOBALS['pfb_test_core_call'] = fn(string $method): array => ['status' => 200, 'error' => NULL,
			'body' => $method === 'GetSettings' ? $this->core() : NULL];
	}

	protected function tearDown(): void
	{
		@unlink($this->file);
		unset($GLOBALS['pfb_test_core_call']);
	}

	/** The document policy/clients as Core and dnsbl/pfb_client_policies hold it. @return array<string, mixed> */
	private function clients(): array
	{
		return [
			'users' => [
				['name' => 'Alice', 'description' => 'my private note', 'identifiers' => [['identifier' => '192.168.7.20'], ['identifier' => '203.0.113.77']]],
				['name' => 'Bobs Phone', 'description' => 'has a4:83:e7:11:22:33', 'identifiers' => [['identifier' => 'a4:83:e7:11:22:33'], ['identifier' => '2001:db9:1::5']]]],
			'userGroups' => [['id' => 'kids-id', 'name' => 'Kids', 'description' => 'my private note', 'users' => [['user' => 'Bobs Phone']],
				'networks' => [['network' => '192.168.7.0/24']], 'aliases' => [['alias' => 'lan_hosts', 'label' => 'my private note']]]],
			'policies' => [['id' => 'bed-id', 'name' => 'Bedtime', 'description' => '', 'enabled' => TRUE, 'userGroups' => [['group' => 'kids-id']],
				'schedule' => 'Alice bedtime',
				'dnsblGroups' => [['group' => 'ADs_Basic']], 'deny' => [['domain' => 'videos.example.org']], 'idnMode' => 'fallthrough']],
			'policyOnlyGroups' => []];
	}

	/** What GetSettings answers. @return array<string, mixed> */
	private function core(): array
	{
		$projections = [
			'feeds/ipv4' => ['groups' => [['name' => 'PRI1', 'action' => 'Deny_Both']], 'feeds' => [['name' => 'Own', 'text' => "192.168.7.20 # my private note\n198.51.100.9"],
				['name' => 'Mine', 'state' => 'enabled', 'format' => 'auto', 'url' => 'https://lists.example.net/' . self::SECRET . '/x.txt',
					'credentials' => ['present' => TRUE], 'basicUser' => self::SECRET, 'basicPassword' => self::SECRET, 'credential' => 'acme',
					'headers' => [['name' => 'X-Api', 'value' => self::SECRET]]]]],
			'policy/clients' => $this->clients(),
			'ingest' => ['proxyUrl' => 'http://proxy.corp.example:3128', 'proxyUser' => self::SECRET, 'proxyPassword' => ['present' => TRUE],
				'suppressionCidrV4' => 12, 'selfAddresses' => [['address' => '203.0.113.77'], ['address' => '198.51.200.9']]],
			'extras' => ['maxmindAccount' => self::SECRET, 'maxmindLocale' => 'pt-BR', 'countryProvider' => 'ipinfo'],
			'pfbdns' => ['dnsName' => 'dns.acme.example', 'customServers' => 'dot 9.9.9.9 ' . self::SECRET . ".dns.example.com\ndoq 192.168.7.20"],
			'futures' => ['surprise' => self::SECRET, 'count' => 7]];
		$out = [];
		foreach ($projections as $id => $value) {
			$out[] = ['resourceId' => "settings/{$id}", 'generation' => 1, 'value' => $value];
		}
		return ['initialized' => TRUE, 'revision' => 42, 'projections' => $out];
	}

	private static function xml(string $name, string $value, bool $cdata): string
	{
		return "<{$name}>" . ($cdata ? "<![CDATA[{$value}]]>" : htmlspecialchars($value, ENT_XML1)) . "</{$name}>";
	}

	private function config(bool $cdata): string
	{
		$x = static fn(string $name, string $value): string => self::xml($name, $value, $cdata);
		$s = self::SECRET;
		$list = static fn(string $text): string => base64_encode($text);
		$feed = static fn(string $header, string $url, string $more = ''): string => '<row>' . $x('format', 'auto') . $x('state', 'Enabled')
			. $x('url', $url) . $x('header', $header) . $more . '</row>';
		return "<?xml version=\"1.0\"?>\n<pfsense><system><domain>acme.example</domain>" . $x('password', "{$s}-system") . '</system><installedpackages>'
			. '<package><name>other</name></package>'
			. '<pfblockerng><config>' . $x('enable_cb', 'on') . $x('pfb_quiet_hours', '01:00-05:00') . '<hooks><row>' . $x('script', "curl -H 'Authorization: {$s}'")
			. '</row></hooks>' . $x('brand_new_setting', $s) . '</config></pfblockerng>'
			. '<pfblockerngsync><config>' . $x('varsyncpassword', $s) . $x('varsyncipaddress', '10.9.8.7') . '</config></pfblockerngsync>'
			. '<pfblockerngipsettings><config>' . $x('maxmind_key', $s) . $x('maxmind_account', $s) . $x('asn_token', $s) . $x('ip2location_token', $s) . $x('asn_provider', 'ip2location') . $x('maxmind_locale', 'de') . $x('geoip_provider', 'ipinfo')
			. $x('v4suppression', $list("192.168.7.20/32 # my private note\n198.51.100.9\n10.0.0.0/8\n198.51.200.9\n198.51.201.9\n198.51.202.9"))
			. $x('spoa_listen', '198.51.202.9:10090') . '</config></pfblockerngipsettings>'
			. '<pfblockerngcredentials><config>' . $x('id', 'acme') . '<item>' . $x('name', 'token_name') . $x('value', $s) . '</item></config></pfblockerngcredentials>'
			. '<pfblockernglistsv4><config>' . $x('aliasname', 'PRI1') . $x('description', 'my private note, A4-83-E7-11-22-33') . $x('custom', $list("192.168.7.20\nfd12:3456:789a::7"))
			. $feed('Query', "https://q.example.net/list?token={$s}")
			. $feed('Login', "https://me:{$s}@l.example.net")
			. $feed('Path', "https://p.example.net/{$s}/list.txt")
			. $feed('Catalog', 'https://catalog.example.net/kept/list.txt')
			. $feed('Local', 'http://nas.lan/list.txt')
			. $feed('Sync', "{$s}@r.example.net::mod/{$s}")
			. $feed('Asn', 'AS64500 [ Example Net ]')
			. $feed('Set', 'https://s.example.net', $x('credential', 'acme') . $x('basic_user', $s) . $x('basic_password', $s)
				. '<headers><item>' . $x('name', 'X-Api') . $x('value', $s) . '</item></headers>')
			. '</config></pfblockernglistsv4>'
			. '<pfblockerngblacklist><blacklist_enable>Enable</blacklist_enable><item>' . $x('title', 'UT1') . $x('username', $s) . $x('password', $s)
			. '</item></pfblockerngblacklist>'
			. '<pfblockerngdnsblsettings><config>' . $x('whitelist', $list("printer.acme.example\n.nas.lan\n.example.com # my private note a483.e711.2233"))
			. $x('pfb_gp_bypass_list', $list("192.168.7.20\n10.9.8.7\n198.51.201.9")) . $x('top1m_token', $s) . $x('pfb_regex_list', $list('^ads[0-9]+\\.'))
			. $x('pfb_client_policies', $list((string) json_encode($this->clients()))) . $x('tld_wildcard_exclusion', '%%% no base64')
			. '</config></pfblockerngdnsblsettings>'
			. '<pfblockerngdns><config>' . $x('pfb_dns_name', 'dns.acme.example') . $x('pfb_dns_custom_servers', $list((string) json_encode([
				['transport' => 'dot', 'host' => "{$s}.dns.example.com", 'address' => '9.9.9.9', 'descr' => 'my private note']]))) . '</config></pfblockerngdns>'
			. '<pfblockerngcrowdsec><config>' . $x('lapi_url', 'http://10.9.8.7:8080/') . $x('api_key', $s) . $x('captcha_secret', $s)
			. $x('appsec_url', 'https://crowd.corp.example:7422/')
			. $x('secret', $s) . $x('apikey', $s) . $x('wg_tokens', $s) . '</config></pfblockerngcrowdsec>'
			. '</installedpackages></pfsense>';
	}

	private function export(bool $standIns, bool $cdata = FALSE, ?string $config = NULL): string
	{
		file_put_contents($this->file, $config ?? $this->config($cdata));
		return (new PfbDiagExport($standIns, ['ipv4' => ['x' => ['feeds' => [['url' => 'https://catalog.example.net/kept/list.txt']]]]]))->export($this->file);
	}

	/** The first element named $name of the export, as text. */
	private function value(string $xml, string $name, int $index = 0): ?string
	{
		$dom = new DOMDocument();
		$this->assertTrue($dom->loadXML($xml));
		return $dom->getElementsByTagName($name)->item($index)?->textContent;
	}

	/** Core's part of the export, by projection. @return array<string, mixed> */
	private function coreOf(string $xml): array
	{
		return json_decode((string) $this->value($xml, 'core'), TRUE, flags: JSON_THROW_ON_ERROR)['projections'];
	}

	/** @return array<string, array{0: bool, 1: bool}> */
	public static function states(): array
	{
		return ['stand-ins' => [TRUE, FALSE], 'stand-ins, CDATA' => [TRUE, TRUE], 'real values' => [FALSE, FALSE], 'real values, CDATA' => [FALSE, TRUE]];
	}

	#[DataProvider('states')]
	public function testNoSecretInEitherState(bool $standIns, bool $cdata): void
	{
		$xml = $this->export($standIns, $cdata);
		$this->assertStringNotContainsString(self::SECRET, $xml);
		$this->assertStringNotContainsString(base64_encode(self::SECRET), $xml);
		$this->assertDoesNotMatchRegularExpression('/a4[:-]?83[:.-]?e7/i', $xml, 'a MAC address is replaced in both states');
		foreach (['varsync', 'pfblockerngsync', '<hooks', 'curl', '<system', '>other<'] as $absent) {
			$this->assertStringNotContainsString($absent, $xml);
		}
	}

	#[DataProvider('states')]
	public function testWhatADiagnosisNeedsStays(bool $standIns, bool $cdata): void
	{
		$xml = $this->export($standIns, $cdata);
		foreach (['enable_cb' => 'on', 'pfb_quiet_hours' => '01:00-05:00', 'aliasname' => 'PRI1', 'maxmind_locale' => 'de', 'geoip_provider' => 'ipinfo', 'asn_provider' => 'ip2location', 'ip2location_token' => 'REDACTED', 'maxmind_account' => 'REDACTED',
			'pfb_regex_list' => '^ads[0-9]+\\.', 'credential' => 'acme', 'title' => 'UT1', 'brand_new_setting' => 'REDACTED',
			'tld_wildcard_exclusion' => 'REDACTED', 'wg_tokens' => 'REDACTED', 'id' => 'acme'] as $name => $want) {
			$this->assertSame($want, $this->value($xml, $name), $name);
		}
		$urls = array_map(fn(int $i): ?string => $this->value($xml, 'url', $i), range(0, 7));
		$local = $standIns ? 'http://host-1.home.arpa/REDACTED' : 'http://nas.lan/REDACTED';
		$this->assertSame(['https://q.example.net/REDACTED?REDACTED', 'https://REDACTED@l.example.net', 'https://p.example.net/REDACTED',
			'https://catalog.example.net/kept/list.txt', $local, 'REDACTED', 'AS64500 [ Example Net ]', 'https://s.example.net'],
			$standIns ? preg_replace('/host-\d+/', 'host-1', $urls) : $urls);
		$core = $this->coreOf($xml);
		$this->assertSame(['present' => TRUE], $core['ingest']['proxyPassword'], 'Core says that a secret is set');
		$this->assertSame(12, $core['ingest']['suppressionCidrV4']);
		$this->assertSame('pt-BR', $core['extras']['maxmindLocale']);
		$this->assertSame('ipinfo', $core['extras']['countryProvider']);
		$this->assertSame(['surprise' => 'REDACTED', 'count' => 7], $core['futures']);
		$this->assertSame('X-Api', $core['feeds/ipv4']['feeds'][1]['headers'][0]['name']);
		$this->assertStringContainsString('dot 9.9.9.9 REDACTED', $core['pfbdns']['customServers']);
		$this->assertStringContainsString('198.51.100.9', (string) $this->value($xml, 'v4suppression'), 'a public address of a list stays');
		$this->assertStringContainsString('.example.com', (string) $this->value($xml, 'whitelist'));
	}

	/** Issue #6119: a feed once, and groups whose entries refer to it; what is typed is a list of the user's own. */
	#[DataProvider('states')]
	public function testTheStoredFeedsAndGroups(bool $standIns, bool $cdata): void
	{
		$x = static fn(string $name, string $value): string => self::xml($name, $value, $cdata);
		[$id, $typed] = ['aaaaaaaa-1111-4111-8111-111111111111', 'bbbbbbbb-2222-4222-8222-222222222222'];
		$text = "192.168.7.20 # my private note\nexample.com";
		$entry = ['kind' => 'country', 'ref' => 'NL_rep', 'enabled' => TRUE, 'name' => 'NL', 'preScript' => '', 'postScript' => ''];
		$GLOBALS['pfb_test_core_call'] = static fn(): array => ['status' => 200, 'error' => NULL, 'body' => ['initialized' => TRUE, 'revision' => 1, 'projections' => [
			['resourceId' => 'settings/feeds/ipv4', 'value' => ['feeds' => [['id' => $typed, 'name' => 'Own', 'typed' => TRUE, 'text' => $text]], 'groups' => [['name' => 'PRI1', 'entries' => [$entry]]]]]]]];
		$xml = $this->export($standIns, $cdata, '<pfsense><installedpackages><pfblockerngfeedsv4><config>' . $x('id', $id) . $x('name', 'Mine')
			. $x('url', 'https://p.example.net/' . self::SECRET) . '</config><config>' . $x('id', $typed) . $x('name', 'Own') . $x('text', base64_encode($text)) . '</config></pfblockerngfeedsv4>'
			. '<pfblockernggroupsv4><config>' . $x('aliasname', 'PRI1') . '<item>' . $x('kind', 'feed') . $x('feed', $id) . '</item><item>' . $x('kind', 'country') . $x('code', 'NL_rep')
			. $x('name', 'NL') . '</item><item>' . $x('kind', 'asn') . $x('asn', 'AS64500') . '</item></config></pfblockernggroupsv4><pfblockernggroupsdnsbl><config><item>'
			. $x('provider', 'ut1') . $x('category', 'adult') . '</item></config></pfblockernggroupsdnsbl></installedpackages></pfsense>');
		$this->assertStringNotContainsString(self::SECRET, $xml);
		$list = $this->value($xml, 'text');
		$this->assertMatchesRegularExpression($standIns ? "/^192\\.168\\.\\d+\\.\\d+ # REDACTED\nexample\\.com$/" : '/^' . preg_quote($text, '/') . '$/', (string) $list);
		$names = array_map(fn(int $i): ?string => $this->value($xml, 'name', $i), [0, 1, 2]);
		$this->assertSame([$id, ['Mine', 'Own', 'NL'], 'feed', $id, 'NL_rep', 'AS64500', 'ut1', 'adult'], [$this->value($xml, 'id'), $names, $this->value($xml, 'kind'),
			$this->value($xml, 'feed'), $this->value($xml, 'code'), $this->value($xml, 'asn'), $this->value($xml, 'provider'), $this->value($xml, 'category')]);
		$this->assertSame(['feeds' => [['id' => $typed, 'name' => 'Own', 'typed' => TRUE, 'text' => $list]], 'groups' => [['name' => 'PRI1', 'entries' => [$entry]]]], $this->coreOf($xml)['feeds/ipv4']);
	}

	public function testStandInsNameNoUserOrDevice(): void
	{
		$xml = $this->export(TRUE);
		$text = html_entity_decode($xml);
		foreach (self::PERSONAL as $personal) {
			$this->assertDoesNotMatchRegularExpression('~(?<![\w.:])' . preg_quote($personal, '~') . '(?!\w)~i', $text, $personal);
		}
		$this->assertStringContainsString('stand-ins="on"', $xml);
	}

	public function testRealValuesOnRequest(): void
	{
		$xml = $this->export(FALSE);
		$text = html_entity_decode($xml);
		foreach (self::PERSONAL as $personal) {
			$this->assertStringContainsString($personal, $text);
		}
		$this->assertStringContainsString('stand-ins="off"', $xml);
		$this->assertStringContainsString('# my private note', (string) $this->value($xml, 'v4suppression'));
	}

	public function testOneValueHasOneStandInInBothParts(): void
	{
		$xml = $this->export(TRUE);
		$core = $this->coreOf($xml)['policy/clients'];
		$stored = json_decode((string) $this->value($xml, 'pfb_client_policies'), TRUE);
		$this->assertSame($core, $stored);
		[$alice, $bob] = $core['users'];
		$this->assertNotSame($alice['name'], $bob['name']);
		$this->assertMatchesRegularExpression('/^user-\d+$/', $alice['name']);
		$this->assertSame($bob['name'], $core['userGroups'][0]['users'][0]['user']);
		$this->assertSame($core['userGroups'][0]['id'], $core['policies'][0]['userGroups'][0]['group']);
		$this->assertSame('02:00:00:00:00:01', $bob['identifiers'][0]['identifier']);
		$this->assertSame('lan_hosts', $core['userGroups'][0]['aliases'][0]['alias']);
		$this->assertSame('videos.example.org', $core['policies'][0]['deny'][0]['domain']);
		$this->assertSame('ADs_Basic', $core['policies'][0]['dnsblGroups'][0]['group']);

		$ip = $alice['identifiers'][0]['identifier'];
		$this->assertStringContainsString($ip, (string) $this->value($xml, 'custom'));
		$this->assertStringStartsWith("{$ip}/32 # REDACTED\n198.51.100.9\n10.0.0.0/8", (string) $this->value($xml, 'v4suppression'));
		$this->assertStringContainsString("doq {$ip}", $this->coreOf($xml)['pfbdns']['customServers']);
		$this->assertStringStartsWith('192.168.', $ip, 'a private address stays in its range');
		$this->assertSame(ip2long($ip) & ~0xff, ip2long(strstr($core['userGroups'][0]['networks'][0]['network'], '/', TRUE)), 'a client stays in its network');
		$this->assertStringEndsWith('/24', $core['userGroups'][0]['networks'][0]['network']);
		$public = $alice['identifiers'][1]['identifier'];
		$this->assertMatchesRegularExpression('/^198\.1[89]\./', $public);
		$this->assertSame($public, $this->coreOf($xml)['ingest']['selfAddresses'][0]['address']);
		$this->assertStringStartsWith('2001:db8:', $bob['identifiers'][1]['identifier']);
	}

	public function testPrivateAddressesKeepTheirSharedPrefixes(): void
	{
		$real = ['10.1.2.3', '10.1.2.4', '10.1.9.4', '10.200.0.1', '172.16.0.1', '172.31.255.254', '192.168.0.1', '192.168.0.2', '100.64.0.9', '100.127.3.4', '169.254.3.4', '169.254.200.9'];
		$xml = $this->export(TRUE, FALSE, '<pfsense><installedpackages><pfblockerngipsettings><config><v4suppression>'
			. base64_encode(implode("\n", $real)) . '</v4suppression></config></pfblockerngipsettings></installedpackages></pfsense>');
		$fake = explode("\n", (string) $this->value($xml, 'v4suppression'));
		$this->assertCount(count($real), array_unique($fake));
		$this->assertLessThan(2, count(array_intersect_assoc($real, $fake)), 'chance keeps one at most, a forgotten range both of its addresses');
		$shared = static fn(string $a, string $b): int => 32 - strlen(ltrim(sprintf('%032b', ip2long($a) ^ ip2long($b)), '0'));
		foreach ($real as $i => $a) {
			foreach ($real as $j => $b) {
				$this->assertSame($shared($a, $b), $shared($fake[$i], $fake[$j]), "{$a} and {$b}");
			}
		}
	}

	/** @return array<string, array{0: string, 1: string}> a line of a list, and what it becomes */
	public static function lines(): array
	{
		return ['a public address' => ['8.8.8.8', '~^8\.8\.8\.8$~'], 'a private range' => ['192.168.0.0/16', '~^192\.168\.0\.0/16$~'],
			'loopback' => ['127.0.0.1', '~^127\.0\.0\.1$~'], 'loopback, IPv6' => ['::1', '~^::1$~'], 'everything' => ['0.0.0.0/0', '~^0\.0\.0\.0/0$~'],
			'a range of addresses' => ['10.4.4.4-10.4.4.9', '~^(10\.(?!4\.4\.4-)[\d.]+)-(10\.[\d.]+)$~'],
			'ULA' => ['fd12:3456:789a::7', '~^fd(?!12:3456)[0-9a-f:]+$~'], 'mapped' => ['::ffff:10.4.4.4', '~^::ffff:10\.(?!4\.4\.4$)[\d.]+$~'],
			'link-local' => ['fe80::a683:e7ff:fe11:2233', '~^fe80::(?!a683)[0-9a-f:]+$~'], 'reverse name' => ['4.4.4.10.in-addr.arpa', '~^host-1\.home\.arpa$~'],
			'host bits, the range\'s own prefix' => ['192.168.7.20/16', '~^192\.168\.(?!7\.20/)[\d.]+/16$~'],
			'host bits, a wide prefix' => ['10.9.8.7/8', '~^10\.(?!9\.8\.7/)[\d.]+/8$~'], 'mapped, with a prefix' => ['::ffff:10.4.4.4/128', '~^::ffff:10\.(?!4\.4\.4/)[\d.]+/128$~'],
			'a MAC address in a link-local network' => ['fe80::a683:e7ff:fe11:2233/64', '~^fe80::(?!a683)[0-9a-f:]+/64$~'],
			'a MAC address in a public address' => ['2001:470:1::a683:e7ff:fe11:2233', '~^2001:db8:(?!.*e7ff:fe11)[0-9a-f:]+$~'],
			'escaped address' => ['^192\.168\.7\.20$', '~^\^192\\\.168\\\.(?!7\\\.20\$)\d+\\\.\d+\$$~'],
			'escaped name' => ['^alice-pc\.lan$', '~^\^host-1\\\.home\\\.arpa\$$~'], 'accented name' => ['büro-josé.lan', '~^host-1\.home\.arpa$~'],
			'escaped address after \b' => ['\b192\.168\.7\.20\b', '~^\\\b192\\\.168\\\.(?!7\\\.20\\\b)\d+\\\.\d+\\\b$~'],
			'escaped range' => ['192\.168\.7\.20-192\.168\.9\.30', '~^(?!.*7\\\.20(?!\d))(?!.*9\\\.30(?!\d))192\\\.168\\\.\d+\\\.\d+-192\\\.168\\\.\d+\\\.\d+$~'],
			'leading zeros' => ['010.004.004.004', '~^10\.(?!4\.4\.4$)[\d.]+$~'], 'an empty comment' => ['example.net #', '~^example\.net #$~'],
			'a wildcard' => ['.nas.lan', '~^\.host-1\.home\.arpa$~'], 'a phone' => ['alices-iphone.local', '~^host-1\.home\.arpa$~'],
			'escaped name after \b' => ['\bnas\.lan\b', '~^\\\bhost-1\\\.home\\\.arpa\\\b$~'],
			'escaped hyphen' => ["^alice\-pc\.lan$\nalice-pc.lan\nalice\-pc.acme.lan", '~^\^host-1\\\.home\\\.arpa\$\nhost-1\.home\.arpa\nhost-2\.home\.arpa$~'],
			'router of a home' => ['nas.fritz.box', '~^host-1\.home\.arpa$~'],
			'a longer name' => ['nas.lan.example.com', '~^nas\.lan\.example\.com$~'],
			'no address' => ['1.2.3.4.example.com', '~^1\.2\.3\.4\.example\.com$~'], 'a TLD' => ['lan', '~^lan$~']];
	}

	#[DataProvider('lines')]
	public function testALineOfAList(string $line, string $want): void
	{
		$xml = $this->export(TRUE, FALSE, '<pfsense><system><domain>home.arpa</domain></system><installedpackages><pfblockerngipsettings><config><v4suppression>'
			. base64_encode($line) . '</v4suppression></config></pfblockerngipsettings></installedpackages></pfsense>');
		$got = (string) $this->value($xml, 'v4suppression');
		$this->assertMatchesRegularExpression($want, $got);
		if (str_contains($got, '-1')  && str_contains($line, '-1')) {
			[$from, $to] = explode('-', $got);
			$this->assertLessThanOrEqual(ip2long($to), ip2long($from));
		}
	}

	public function testAOneWordDomainOfTheBoxIsNoNameByItself(): void
	{
		$xml = $this->export(TRUE, FALSE, '<pfsense><system><domain>home</domain></system><installedpackages><pfblockernglistsv4><config><aliasname>Home</aliasname>'
			. '<custom>' . base64_encode('nas.home') . '</custom></config></pfblockernglistsv4></installedpackages></pfsense>');
		$this->assertSame('Home', $this->value($xml, 'aliasname'));
		$this->assertSame('host-1.home.arpa', $this->value($xml, 'custom'));
	}

	public function testADomainOfTheBoxWithAnEscapedHyphenIsReplaced(): void
	{
		foreach (['my-home.example', 'my-home'] as $domain) {
			$xml = $this->export(TRUE, FALSE, "<pfsense><system><domain>{$domain}</domain></system><installedpackages><pfblockerngdnsblsettings><config><pfb_regex_list>"
				. base64_encode('^nas\\.' . str_replace(['-', '.'], ['\\-', '\\.'], $domain) . "$\nnas.{$domain}")
				. '</pfb_regex_list></config></pfblockerngdnsblsettings></installedpackages></pfsense>');
			$this->assertSame("^host-1\\.home\\.arpa$\nhost-1.home.arpa", $this->value($xml, 'pfb_regex_list'), $domain);
		}
	}

	public function testATextTooLongToSearchIsHiddenAndNotShownAsEmpty(): void
	{
		$xml = $this->export(TRUE, FALSE, '<pfsense><installedpackages><pfblockernglistsv4><config><custom>'
			. base64_encode(str_repeat('a.', 200000) . 'b') . '</custom></config></pfblockernglistsv4></installedpackages></pfsense>');
		$this->assertSame('REDACTED', $this->value($xml, 'custom'));
	}

	/** @return array<string, array{0: string, 1: string}> a note, and what it becomes with the real values */
	public static function notes(): array
	{
		$fake = '02:00:00:00:00:01';
		return ['a label' => ['MAC:a4:83:e7:11:22:33', "MAC:{$fake}"], 'a label, hyphens' => ['MAC-a4-83-e7-11-22-33', "MAC-{$fake}"],
			'a colon after it' => ['a4:83:e7:11:22:33: Bobs phone', "{$fake}: Bobs phone"], 'a word after it' => ['a4:83:e7:11:22:33-desk', "{$fake}-desk"],
			'a word before it' => ['phone-a4:83:e7:11:22:33', "phone-{$fake}"], 'an underscore' => ['mac_a4:83:e7:11:22:33_x', "mac_{$fake}_x"],
			'an IP address before it' => ['192.168.1.5-a4:83:e7:11:22:33-2', "192.168.1.5-{$fake}-2"],
			'IPv6, one digit before' => ['2001:1:11:22:33:44:55:66', '2001:1:11:22:33:44:55:66'], 'IPv6, four before' => ['1:2001:11:22:33:44:55:66', '1:2001:11:22:33:44:55:66'],
			'IPv6, four after' => ['11:22:33:44:55:66:abcd:1', '11:22:33:44:55:66:abcd:1'],
			'dots' => ['mac:a483.e711.2233: x', "mac:{$fake}: x"],
			'an IPv6 address' => ['2001:db8:11:22:33:44:55:66', '2001:db8:11:22:33:44:55:66'], 'a short IPv6 address' => ['fe80::11:22:33:44:55:66', 'fe80::11:22:33:44:55:66'],
			'IPv6, pairs only' => ['11:22:33:44:55:66:77:88', '11:22:33:44:55:66:77:88'], 'mixed separators' => ['11:22-33:44-55:66', '11:22-33:44-55:66']];
	}

	#[DataProvider('notes')]
	public function testAMacAddressInANote(string $note, string $want): void
	{
		$this->assertSame($want, $this->value($this->export(FALSE, FALSE, '<pfsense><installedpackages><pfblockernglistsv4><config>'
			. self::xml('description', $note, FALSE) . '</config></pfblockernglistsv4></installedpackages></pfsense>'), 'description'));
	}

	/** Core keeps a description after a regular expression (pfb_core_regex_entry()). */
	public function testADescriptionInCoresRegularExpressionsIsHidden(): void
	{
		$policy = ['name' => 'x', 'denyRegex' => [['pattern' => 'ads[0-9]+ # my private note']], 'permitRegex' => [['pattern' => 'ok # my private note']]];
		$GLOBALS['pfb_test_core_call'] = static fn(): array => ['status' => 200, 'error' => NULL, 'body' => ['revision' => 1, 'projections' => [
			['resourceId' => 'settings/dns', 'value' => ['regexList' => [['pattern' => '(^|\.)tiktok\.com$ # my private note']]]],
			['resourceId' => 'settings/policy/clients', 'value' => ['policies' => [$policy]]]]]];
		$core = $this->coreOf($this->export(TRUE));
		$this->assertSame('(^|\.)tiktok\.com$ # REDACTED', $core['dns']['regexList'][0]['pattern']);
		$this->assertSame('ads[0-9]+ # REDACTED', $core['policy/clients']['policies'][0]['denyRegex'][0]['pattern']);
		$this->assertSame('ok # REDACTED', $core['policy/clients']['policies'][0]['permitRegex'][0]['pattern']);
		$this->assertStringContainsString('my private note', (string) json_encode($this->coreOf($this->export(FALSE))));
	}

	/** A public name of the box, its proxy or its CrowdSec server is replaced wherever it is, as an address is. */
	public function testAPublicNameOfTheBoxIsReplacedWhereverItIs(): void
	{
		$xml = $this->export(TRUE, FALSE, '<pfsense><system><domain>home.arpa</domain></system><installedpackages><pfblockernglistsv4><config><custom>'
			. base64_encode("dns.smith.example\n^dns\\.smith\\.example$\nsmith.example") . '</custom><row><url>https://dns.smith.example/list</url></row></config></pfblockernglistsv4>'
			. '<pfblockerngdns><config><pfb_dns_name>DNS.smith.example</pfb_dns_name></config></pfblockerngdns></installedpackages></pfsense>');
		$name = (string) $this->value($xml, 'pfb_dns_name');
		$this->assertMatchesRegularExpression('/^host-\d+\.home\.arpa$/', $name);
		$this->assertSame("{$name}\n^" . str_replace('.', '\\.', $name) . "$\nsmith.example", $this->value($xml, 'custom'));
		$this->assertSame("https://{$name}/REDACTED", $this->value($xml, 'url'));
	}

	/** The Resolver's own VIP is an address of the box, also when Core is not there to say so. */
	public function testAPublicVipIsReplacedWithoutCore(): void
	{
		$GLOBALS['pfb_test_core_call'] = static fn(): array => ['status' => 0, 'error' => 'connection refused', 'body' => NULL];
		$xml = $this->export(TRUE, FALSE, '<pfsense><installedpackages><pfblockerng><config><pfb_dns_listen_auto4>203.0.113.5</pfb_dns_listen_auto4>'
			. '<pfb_dns_listen_auto6>2001:470:9::53</pfb_dns_listen_auto6><pfb_dns_listen_added>{"lan":"2001:470:9::54"}</pfb_dns_listen_added></config></pfblockerng>'
			. '</installedpackages></pfsense>');
		$this->assertStringNotContainsString('203.0.113.5', $xml);
		$this->assertStringNotContainsString('2001:470:9', $xml);
	}

	/** Some providers put the account's id into the IPv6 address of their server, such as 2a07:a8c0::ab:cdef. */
	#[DataProvider('states')]
	public function testTheIpv6AddressOfACustomDnsServerIsHidden(bool $standIns, bool $cdata): void
	{
		$servers = base64_encode((string) json_encode([['transport' => 'dot', 'host' => '', 'address' => '2a07:a8c0::ab:cdef']]));
		$GLOBALS['pfb_test_core_call'] = static fn(): array => ['status' => 200, 'error' => NULL, 'body' => ['revision' => 1, 'projections' => [
			['resourceId' => 'settings/pfbdns', 'value' => ['customServers' => "dot 2a07:a8c0::ab:cdef\ndot 9.9.9.9"]]]]];
		$xml = $this->export($standIns, $cdata, '<pfsense><installedpackages><pfblockerngdns><config>' . self::xml('pfb_dns_custom_servers', $servers, $cdata)
			. '</config></pfblockerngdns></installedpackages></pfsense>');
		$this->assertStringNotContainsString('ab:cdef', $xml);
		$this->assertSame("dot REDACTED\ndot 9.9.9.9", $this->coreOf($xml)['pfbdns']['customServers']);
	}

	/** The Group Policy bypass list takes an address with its network's prefix, and Core reads it as the network. */
	public function testAnAddressWithAPrefixStandsForItsNetwork(): void
	{
		$xml = $this->export(TRUE, FALSE, '<pfsense><installedpackages><pfblockerngipsettings><config><v4suppression>' . base64_encode("2001:470:7::9\n2001:470:8::9")
			. '</v4suppression></config></pfblockerngipsettings><pfblockerngdnsblsettings><config><pfb_gp_bypass_list>' . base64_encode('2001:470:7::5/64')
			. '</pfb_gp_bypass_list></config></pfblockerngdnsblsettings></installedpackages></pfsense>');
		[$in, $out] = explode("\n", (string) $this->value($xml, 'v4suppression'));
		$this->assertStringStartsWith('2001:db8:', $in);
		$this->assertSame('2001:470:8::9', $out);
		$this->assertStringStartsWith('2001:db8:', (string) $this->value($xml, 'pfb_gp_bypass_list'));
	}

	public function testTwoExportsHaveDifferentStandIns(): void
	{
		$this->assertNotSame($this->value($this->export(TRUE), 'pfb_gp_bypass_list'), $this->value($this->export(TRUE), 'pfb_gp_bypass_list'));
	}

	public function testEachMacAddressHasItsOwnStandIn(): void
	{
		$xml = $this->export(FALSE, FALSE, '<pfsense><installedpackages><pfblockernglistsv4><config><description>a4:83:e7:11:22:33 a4:83:e7:11:22:34 A4-83-E7-11-22-33'
			. '</description><custom></custom></config></pfblockernglistsv4></installedpackages></pfsense>');
		$this->assertSame('02:00:00:00:00:01 02:00:00:00:00:02 02:00:00:00:00:01', $this->value($xml, 'description'));
		$this->assertSame('', $this->value($xml, 'custom'), 'a setting that is not set reads so');
	}

	/** The settings that hold a user, a device, the box or a service of the user: 'plain' would show a public one. */
	public function testPersonalSettingsKeepTheirClass(): void
	{
		$classes = ['address' => ['dohTrusted', 'pfb_dns_doh_trusted', 'bindAddress', 'bindAddressV6', 'groupPolicyBypassList.cidr', 'feedHostAllowlist.cidr', 'selfAddresses.address'],
			'address64' => ['pfb_gp_bypass_list', 'pfb_feed_internal_allowlist'], 'text' => ['scheduleLabel', 'label', 'description', 'descr'],
			'server' => ['lapiUrl', 'appsecUrl', 'proxyUrl'], 'url' => ['categoryProviders.feed']];
		foreach ($classes as $class => $names) {
			foreach ($names as $name) {
				$this->assertSame($class, PfbDiagExport::classOf(['', ...explode('.', $name)]), $name);
			}
		}
	}

	public function testLoopbackAndAPublicDnsServerStayInPersonalSettings(): void
	{
		$xml = $this->export(TRUE, FALSE, '<pfsense><installedpackages><pfblockerngipsettings><config><spoa_listen>127.0.0.1:10090</spoa_listen></config>'
			. '</pfblockerngipsettings><pfblockerngdnsblsettings><config><pfb_gp_bypass_list>' . base64_encode('::1') . '</pfb_gp_bypass_list></config>'
			. '</pfblockerngdnsblsettings></installedpackages></pfsense>');
		$this->assertSame('127.0.0.1:10090', $this->value($xml, 'spoa_listen'));
		$this->assertSame('::1', $this->value($xml, 'pfb_gp_bypass_list'));
		$this->assertSame([['transport' => 'dot', 'host' => 'REDACTED', 'address' => '9.9.9.9', 'descr' => 'REDACTED']],
			json_decode((string) $this->value($this->export(TRUE), 'pfb_dns_custom_servers'), TRUE));
	}

	/** @return array<string, array{0: string, 1: string}> a feed's source, and what it becomes in both states */
	public static function sources(): array
	{
		$s = self::SECRET;
		return ['a country' => ['US [ United States ]', 'US [ United States ]'], 'a country, reputation' => ['DE_rep [ Germany ]', 'DE_rep [ Germany ]'],
			'a continent' => ['North_America [Continent]', 'North_America [Continent]'], 'proxies' => ['Proxy_and_Satellite [GeoIP]', 'Proxy_and_Satellite [GeoIP]'],
			'a file of the GeoIP database' => ['/usr/local/share/pfb_core/geoip/cc/US_v4.txt', '/usr/local/share/pfb_core/geoip/cc/US_v4.txt'],
			'the same, where it was before' => ['/usr/local/share/GeoIP/cc/US_v4.txt', '/usr/local/share/GeoIP/cc/US_v4.txt'],
			'an AS number in small letters' => ['as64500', 'as64500'],
			'a domain' => ['example.net', 'example.net'], 'a bare key' => [$s, 'REDACTED'], 'a login with a slash' => ["https://user:12/{$s}@h.example.net/", 'REDACTED'],
			'a login with a slash, no port' => ["https://user:{$s}/x@h.example.net/", 'REDACTED'], 'a login with a hash' => ["https://user:12#{$s}@h.example.net/", 'REDACTED'],
			'no host' => ["https://h.example.net;key={$s}", 'REDACTED'], 'a port' => ["https://h.example.net:8443/{$s}", 'https://h.example.net:8443/REDACTED'],
			'an entity' => ["https://h.example.net/x?a=1&amp;key={$s}", 'https://h.example.net/REDACTED?REDACTED'], 'a local file' => ["/root/{$s}.txt", 'REDACTED']];
	}

	#[DataProvider('sources')]
	public function testASource(string $source, string $want): void
	{
		$config = '<pfsense><installedpackages><pfblockernglistsv4><config><row>' . self::xml('url', $source, FALSE)
			. '</row></config></pfblockernglistsv4></installedpackages></pfsense>';
		$this->assertSame($want, $this->value($this->export(TRUE, FALSE, $config), 'url'));
		$this->assertSame($want, $this->value($this->export(FALSE, FALSE, $config), 'url'));
	}

	public function testAnAddressInsideAUsersPublicNetworkIsReplacedWithIt(): void
	{
		$clients = ['users' => [['name' => 'Alice', 'identifiers' => [['identifier' => '198.51.77.0/24'], ['identifier' => '2001:470:7::/64']]]]];
		$xml = $this->export(TRUE, FALSE, '<pfsense><installedpackages><pfblockerngipsettings><config><v4suppression>'
			. base64_encode("198.51.77.9/32\n2001:470:7::9\n198.51.78.9/32") . '</v4suppression></config></pfblockerngipsettings><pfblockerngdnsblsettings><config>'
			. '<pfb_client_policies>' . base64_encode((string) json_encode($clients)) . '</pfb_client_policies></config></pfblockerngdnsblsettings>'
			. '</installedpackages></pfsense>');
		[$v4, $v6] = array_column(json_decode((string) $this->value($xml, 'pfb_client_policies'), TRUE)['users'][0]['identifiers'], 'identifier');
		[$in4, $in6, $out] = explode("\n", (string) $this->value($xml, 'v4suppression'));
		$this->assertSame('198.51.78.9/32', $out);
		$this->assertStringEndsWith('/24', $v4);
		$this->assertSame(ip2long(strstr($v4, '/', TRUE)), ip2long(strstr($in4, '/', TRUE)) & ~0xff);
		$this->assertSame(substr((string) inet_pton(strstr($v6, '/', TRUE)), 0, 8), substr((string) inet_pton($in6), 0, 8));
		$this->assertStringStartsWith('2001:db8:', $in6);
	}

	public function testCoreThatDoesNotAnswerIsNamed(): void
	{
		$GLOBALS['pfb_test_core_call'] = static fn(): array => ['status' => 0, 'error' => 'connection refused', 'body' => NULL];
		$xml = $this->export(TRUE);
		$this->assertStringContainsString('<core missing="connection refused"/>', $xml);
		$this->assertSame('PRI1', $this->value($xml, 'aliasname'));

		$GLOBALS['pfb_test_core_call'] = static fn(): array => ['status' => 503, 'error' => NULL, 'body' => ['error' => ['code' => 'unavailable', 'message' => 'starting']]];
		$this->assertStringContainsString('<core missing="starting"/>', $this->export(TRUE));
	}

	public function testAnEntityOfAnOlderPfSenseIsRead(): void
	{
		$xml = $this->export(FALSE, FALSE, '<pfsense><installedpackages><pfblockernglistsv4><config><description>caf&eacute; &amp; bar</description></config>'
			. '</pfblockernglistsv4></installedpackages></pfsense>');
		$this->assertSame('café & bar', $this->value($xml, 'description'));
	}

	public function testAConfigThatDoesNotReadGivesNoFile(): void
	{
		$this->expectException(RuntimeException::class);
		$this->export(TRUE, FALSE, '<pfsense><installedpackages>');
	}

	/** @return array<string, array{0: string, 1: string, 2: int, 3: list<string>}> a file, what names its settings in it, at least how many, and those it does not store */
	public static function pages(): array
	{
		$www = 'src/usr/local/www/pfblockerng/pfblockerng_';
		return ['GeoIP and Reputation' => ['src/usr/local/pkg/pfblockerng/pfblockerng_geoip.inc', "~config'\\]\\['(\\w+)'\\]~", 30, ['config']],
			'Reports' => ["{$www}alerts.php", "~aglobal'\\]\\['(\\w+)'\\]~", 20, []],
			'Reports, colours' => ["{$www}alerts.php", "~\\\$pfb\\['(uni(?:block|match|permit|dnsbl|reply|upstream)2?)'\\]~", 10, []],
			'widget' => ['src/usr/local/www/widgets/widgets/pfblockerng.widget.php', "~wglobal'\\]\\['([\\w-]+)'\\]~", 8, ['widget-']]];
	}

	#[DataProvider('pages')]
	public function testEverySettingThatAPageStoresOutsideTheRegistryHasAClass(string $file, string $pattern, int $least, array $notStored): void
	{
		$found = preg_match_all($pattern, (string) file_get_contents(dirname(__DIR__, 2) . "/{$file}"), $m) > 0 ? array_unique($m[1]) : [];
		$this->assertGreaterThanOrEqual($least, count($found), 'vacuity guard');
		$this->assertSame([], array_values(array_filter(array_diff($found, $notStored), static fn(string $name): bool => PfbDiagExport::classOf(['', $name]) === NULL)));
	}

	/** Every setting has a class: a new one fails here until PfbDiagExport::CLASSES names it. */
	public function testEverySettingHasAClass(): void
	{
		$missing = [];
		foreach (array_keys(pfb_cfg_registry()) as $key) {
			[$alias, $name] = explode('/', $key, 2);
			if ($alias !== 'sync' && PfbDiagExport::classOf([basename(PFB_SECTIONS[$alias]), $name]) === NULL) {
				$missing[] = $key;
			}
		}
		$open = [];
		$fields = json_decode((string) file_get_contents(dirname(__DIR__) . '/core/fixtures/settings_text_fields.json'), TRUE, flags: JSON_THROW_ON_ERROR);
		foreach ($fields as $path => $secret) {
			$class = PfbDiagExport::classOf(explode('.', $path));
			if ($class === NULL) {
				$missing[] = $path;
			} elseif ($secret && $class !== 'secret') {
				$open[] = $path;
			}
		}
		$this->assertSame([], $missing, 'name the setting in PfbDiagExport::CLASSES');
		$this->assertSame([], $open, 'Core calls these secret');
		$this->assertNull(PfbDiagExport::classOf(['pfblockerng', 'brand_new_setting']));
	}
}
