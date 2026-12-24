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
	/** What names a user or a device in the fixtures. */
	private const PERSONAL = ['Alice', 'Bobs Phone', 'Kids', 'kids-id', 'Bedtime', 'bed-id', 'nas.lan', 'printer.acme.example', 'dns.acme.example',
		'192.168.7.20', '192.168.7.0/24', '203.0.113.77', '2001:db9:1::5', 'fd12:3456:789a::7', '10.9.8.7', 'my private note'];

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
				['name' => 'Bobs Phone', 'description' => '', 'identifiers' => [['identifier' => 'a4:83:e7:11:22:33'], ['identifier' => '2001:db9:1::5']]]],
			'userGroups' => [['id' => 'kids-id', 'name' => 'Kids', 'description' => 'my private note', 'users' => [['user' => 'Bobs Phone']],
				'networks' => [['network' => '192.168.7.0/24']], 'aliases' => [['alias' => 'lan_hosts', 'label' => 'my private note']]]],
			'policies' => [['id' => 'bed-id', 'name' => 'Bedtime', 'description' => '', 'enabled' => TRUE, 'userGroups' => [['group' => 'kids-id']],
				'dnsblGroups' => [['group' => 'ADs_Basic']], 'deny' => [['domain' => 'videos.example.org']], 'idnMode' => 'fallthrough']],
			'policyOnlyGroups' => []];
	}

	/** What GetSettings answers. @return array<string, mixed> */
	private function core(): array
	{
		$projections = [
			'feeds/ipv4' => ['groups' => [['name' => 'PRI1', 'action' => 'Deny_Both', 'customList' => "192.168.7.20 # my private note\n198.51.100.9",
				'feeds' => [['header' => 'Mine', 'state' => 'enabled', 'format' => 'auto', 'url' => 'https://lists.example.net/' . self::SECRET . '/x.txt',
					'credentials' => ['present' => TRUE], 'basicUser' => self::SECRET, 'basicPassword' => self::SECRET, 'credential' => 'acme',
					'headers' => [['name' => 'X-Api', 'value' => self::SECRET]]]]]]],
			'policy/clients' => $this->clients(),
			'ingest' => ['proxyUrl' => 'http://proxy.corp.example:3128', 'proxyUser' => self::SECRET, 'proxyPassword' => ['present' => TRUE],
				'suppressionCidrV4' => 12, 'selfAddresses' => [['address' => '203.0.113.77']]],
			'extras' => ['maxmindAccount' => self::SECRET, 'maxmindLocale' => 'pt-BR'],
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
			. '<pfblockerngipsettings><config>' . $x('maxmind_key', $s) . $x('maxmind_account', $s) . $x('asn_token', $s) . $x('maxmind_locale', 'de')
			. $x('v4suppression', $list("192.168.7.20/32 # my private note\n198.51.100.9\n10.0.0.0/8")) . '</config></pfblockerngipsettings>'
			. '<pfblockerngcredentials><config>' . $x('id', 'acme') . '<item>' . $x('name', 'token_name') . $x('value', $s) . '</item></config></pfblockerngcredentials>'
			. '<pfblockernglistsv4><config>' . $x('aliasname', 'PRI1') . $x('description', 'my private note') . $x('custom', $list("192.168.7.20\nfd12:3456:789a::7"))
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
			. '<pfblockerngdnsblsettings><config>' . $x('whitelist', $list("printer.acme.example\n.nas.lan\n.example.com # my private note"))
			. $x('pfb_gp_bypass_list', $list("192.168.7.20\n10.9.8.7")) . $x('top1m_token', $s) . $x('pfb_regex_list', $list('^ads[0-9]+\\.'))
			. $x('pfb_client_policies', $list((string) json_encode($this->clients()))) . $x('tld_wildcard_exclusion', '%%% no base64')
			. '</config></pfblockerngdnsblsettings>'
			. '<pfblockerngdns><config>' . $x('pfb_dns_name', 'dns.acme.example') . $x('pfb_dns_custom_servers', $list((string) json_encode([
				['transport' => 'dot', 'host' => "{$s}.dns.example.com", 'address' => '9.9.9.9', 'descr' => 'my private note']]))) . '</config></pfblockerngdns>'
			. '<pfblockerngcrowdsec><config>' . $x('lapi_url', 'http://10.9.8.7:8080/') . $x('api_key', $s) . $x('captcha_secret', $s)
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
		$this->assertStringNotContainsStringIgnoringCase('a4:83:e7', $xml, 'a MAC address is replaced in both states');
		foreach (['varsync', 'pfblockerngsync', '<hooks', 'curl', '<system', '>other<'] as $absent) {
			$this->assertStringNotContainsString($absent, $xml);
		}
	}

	#[DataProvider('states')]
	public function testWhatADiagnosisNeedsStays(bool $standIns, bool $cdata): void
	{
		$xml = $this->export($standIns, $cdata);
		foreach (['enable_cb' => 'on', 'pfb_quiet_hours' => '01:00-05:00', 'aliasname' => 'PRI1', 'maxmind_locale' => 'de', 'maxmind_account' => 'REDACTED',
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
		$this->assertSame(['surprise' => 'REDACTED', 'count' => 7], $core['futures']);
		$this->assertSame('X-Api', $core['feeds/ipv4']['groups'][0]['feeds'][0]['headers'][0]['name']);
		$this->assertStringContainsString('dot 9.9.9.9 REDACTED', $core['pfbdns']['customServers']);
		$this->assertStringContainsString('198.51.100.9', (string) $this->value($xml, 'v4suppression'), 'a public address of a list stays');
		$this->assertStringContainsString('.example.com', (string) $this->value($xml, 'whitelist'));
	}

	public function testStandInsNameNoUserOrDevice(): void
	{
		$xml = $this->export(TRUE);
		$text = html_entity_decode($xml);
		foreach (self::PERSONAL as $personal) {
			$this->assertDoesNotMatchRegularExpression('~(?<![\w.:])' . preg_quote($personal, '~') . '(?![\w:])~i', $text, $personal);
		}
		$this->assertStringContainsString('stand-ins="on"', $xml);
	}

	public function testRealValuesOnRequest(): void
	{
		$xml = $this->export(FALSE);
		$text = html_entity_decode($xml);
		foreach (array_diff(self::PERSONAL, ['proxy.corp.example']) as $personal) {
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
		$real = ['10.1.2.3', '10.1.2.4', '10.1.9.4', '10.200.0.1', '172.16.0.1', '172.31.255.254', '192.168.0.1', '192.168.0.2', '100.64.0.9', '169.254.3.4'];
		$xml = $this->export(TRUE, FALSE, '<pfsense><installedpackages><pfblockerngipsettings><config><v4suppression>'
			. base64_encode(implode("\n", $real)) . '</v4suppression></config></pfblockerngipsettings></installedpackages></pfsense>');
		$fake = explode("\n", (string) $this->value($xml, 'v4suppression'));
		$this->assertCount(count($real), array_unique($fake));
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
