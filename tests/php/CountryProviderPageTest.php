<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/** Issue #291: the choice of the source of the country data on the IP page, and what the other pages say of the chosen one. */
#[CoversFunction('pfb_country_credential_notice')]
#[CoversFunction('pfb_asn_credit')]
#[CoversFunction('pfb_country_credit')]
#[CoversFunction('pfb_country_provider_help')]
#[CoversFunction('pfb_country_saved_message')]
#[CoversFunction('pfb_country_empty_selections')]
final class CountryProviderPageTest extends TestCase
{
	private const SRC = __DIR__ . '/../../src/usr/local/';

	private mixed $pfb = NULL;
	private mixed $config = NULL;
	private string $dir = '';

	protected function setUp(): void
	{
		$this->pfb = $GLOBALS['pfb'];
		$this->config = $GLOBALS['config'] ?? NULL;
		$this->dir = sys_get_temp_dir() . '/pfb_provider_' . bin2hex(random_bytes(8));
		mkdir($this->dir, 0700);
		$GLOBALS['config'] = [];
		$GLOBALS['pfb'] = ['geoip_provider' => 'maxmind', 'maxmind_key' => '', 'maxmind_account' => '', 'asn_token' => '', 'ip2location_token' => ''] + $GLOBALS['pfb'];
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->pfb;
		$GLOBALS['config'] = $this->config;
		unset($GLOBALS['pfb_test_table_entries_limit']);
		$_POST = [];
		rmdir_recursive($this->dir);
	}

	/** pfctl answers with $tables, name => entries, or fails when that is NULL. @param ?array<string, int> $tables */
	private function pfctl(?array $tables): void
	{
		$out = '';
		foreach ($tables ?? [] as $name => $entries) {
			$out .= "-pa-r--\t{$name}\n\tAddresses:   {$entries}\n";
		}
		file_put_contents("{$this->dir}/out", $out);
		file_put_contents("{$this->dir}/pfctl", "#!/bin/sh\ncat " . escapeshellarg("{$this->dir}/out") . "\nexit " . ($tables === NULL ? 1 : 0) . "\n");
		chmod("{$this->dir}/pfctl", 0700);
		$GLOBALS['pfb']['pfctl'] = "{$this->dir}/pfctl";
	}

	/** @return array<string, array{0: string, 1: array<string, string>, 2: string}> the provider, the stored credentials, and what the notice names */
	public static function credentials(): array
	{
		$maxmind = ['maxmind_key' => 'k', 'maxmind_account' => '1'];
		return [
			'MaxMind with both'                 => ['maxmind', $maxmind, ''],
			'MaxMind with a token alone'        => ['maxmind', ['asn_token' => 't'], 'MaxMind now requires an Account ID and License Key!'],
			'MaxMind without the key'           => ['maxmind', ['maxmind_account' => '1'], 'MaxMind now requires a License Key!'],
			'IPinfo with the token'             => ['ipinfo', ['asn_token' => 't'], ''],
			'IPinfo with MaxMind\'s alone'      => ['ipinfo', $maxmind, 'IPinfo requires a token!'],
			'IP2Location with its token'        => ['ip2location', ['ip2location_token' => 't'], ''],
			'IP2Location with IPinfo\'s alone'  => ['ip2location', ['asn_token' => 't'], 'IP2Location requires a token!'],
		];
	}

	/** @param array<string, string> $stored */
	#[DataProvider('credentials')]
	public function testTheNoticeAsksForTheCredentialsOfTheChosenProviderAlone(string $provider, array $stored, string $says): void
	{
		$GLOBALS['pfb'] = ['geoip_provider' => $provider] + $stored + $GLOBALS['pfb'];
		$notice = pfb_country_credential_notice();
		$says === '' ? $this->assertSame('', $notice) : $this->assertStringContainsString($says, $notice);
	}

	/** Lists made from the former provider's data stay in use after a switch, and every licence asks for the credit: it names all. */
	public function testTheCreditNamesEveryProvider(): void
	{
		$credit = pfb_country_credit();
		$this->assertStringContainsString('GeoLite2', $credit);
		$this->assertStringContainsString('href="https://www.maxmind.com"', $credit);
		$this->assertStringContainsString('IPinfo Lite', $credit);
		$this->assertStringContainsString('href="https://ipinfo.io"', $credit);
		$this->assertStringContainsString('uses the IP2Location LITE database for <a target="_blank" rel="noopener noreferrer" href="https://www.ip2location.com">IP geolocation</a>', $credit);
		$this->assertSame(3, substr_count($credit, 'Creative Commons Attribution-ShareAlike 4.0'));
	}

	/** The ASN data in use can be of the former source too. */
	public function testTheCreditOfTheAsnDataNamesBothSources(): void
	{
		$credit = pfb_asn_credit();
		$this->assertStringContainsString('href="https://ipinfo.io"', $credit);
		$this->assertStringContainsString('uses the IP2Location LITE ASN database for <a target="_blank" rel="noopener noreferrer" href="https://www.ip2location.com">autonomous system lookup</a>', $credit);
		$this->assertSame(2, substr_count($credit, 'Creative Commons Attribution-ShareAlike 4.0'));
	}

	/** @param array<string, mixed> ...$groups */
	private static function storeGroups(string $family, array ...$groups): void
	{
		config_set_path("installedpackages/pfblockernggroups{$family}/config", $groups);
	}

	/** GIVEN countries in GeoIP aliases and in groups THEN the represented countries, proxies, satellite providers and Kosovo of those in use are named. */
	public function testTheSelectionsThatTheOtherSourcesLeaveEmptyAreNamed(): void
	{
		$this->assertSame([], pfb_country_empty_selections(), 'nothing is selected');
		config_set_path('installedpackages/pfblockerngeurope/config/0', ['action' => 'Deny_Both', 'countries4' => 'NL,NL_rep,DE_rep,XK', 'countries6' => 'NL']);
		config_set_path('installedpackages/pfblockerngasia/config/0', ['action' => 'Disabled', 'countries4' => 'JP_rep']);
		config_set_path('installedpackages/pfblockerngproxyandsatellite/config/0', ['action' => 'Alias_Native', 'countries6' => 'A1_US,A2_GB_rep']);
		self::storeGroups('v4', ['aliasname' => 'Mixed', 'action' => 'Deny_Both', 'item' => [
			['kind' => 'country', 'code' => 'FR_rep', 'name' => 'FR_rep', 'state' => 'Enabled'],
			['kind' => 'country', 'code' => 'BE_rep', 'name' => 'BE_rep', 'state' => 'Disabled'],
			['kind' => 'country', 'code' => 'AD', 'name' => 'AD', 'state' => 'Enabled'],
			['kind' => 'country', 'code' => 'Proxy_and_Satellite', 'name' => 'Proxies', 'state' => 'Enabled'],
			['kind' => 'asn', 'asn' => 'AS64500', 'name' => 'x_rep', 'state' => 'Enabled'],
		]], ['aliasname' => 'Europe', 'action' => 'Deny_Both', 'item' => [['kind' => 'country', 'code' => 'AD', 'name' => 'AD', 'state' => 'Enabled']]],
			['aliasname' => 'Mixed', 'action' => 'Deny_Both', 'item' => [['kind' => 'country', 'code' => 'IT_rep', 'name' => 'IT_rep', 'state' => 'Enabled']]],
			['aliasname' => 'Spared', 'action' => 'Exempt', 'item' => [['kind' => 'country', 'code' => 'ES_rep', 'name' => 'ES_rep', 'state' => 'Enabled']]]);
		$entry = [['kind' => 'country', 'code' => 'IT_rep', 'name' => 'IT_rep', 'state' => 'Enabled']];
		self::storeGroups('v6', ['aliasname' => 'Off', 'action' => 'Disabled', 'item' => $entry], ['aliasname' => 'Odd', 'action' => 'Deny_Nothing', 'item' => $entry],
			['action' => 'Deny_Both', 'item' => $entry]);

		$this->assertSame([
			'pfB_Europe_v4' => ['NL_rep', 'DE_rep', 'XK'],
			'pfB_PS_v6'     => ['A1_US', 'A2_GB_rep'],
			'pfB_Mixed_v4'  => ['FR_rep', 'Proxy_and_Satellite'],
			'Spared_v4'     => ['ES_rep'],	// an Exempt group makes no alias
		], pfb_country_empty_selections(), 'a group that Core does not use is not named: off, without a valid action or name, the second of a name, or one with the name of a continent in use');
	}

	/** The IP page's check of a token that is submitted: run as the page has it, up to the check of the next field. */
	public function testASavedTokenOfIP2LocationIsAWord(): void
	{
		$page = (string) file_get_contents(self::SRC . 'www/pfblockerng/pfblockerng_ip.php');
		$this->assertSame(1, preg_match('/\$pfb_ip2location_token_post = .*?\n\t\t}\n/s', $page, $m));
		$errors = static function (string $token) use ($m): array {
			$_POST = ['ip2location_token' => $token];
			$input_errors = [];
			eval($m[0]);
			return $input_errors;
		};
		$this->assertSame([[], [], ['IP2Location Token Invalid']], [$errors('AbC_123'), $errors(''), $errors('a b!')], 'a blank one keeps the stored token');
	}

	public function testTheHelpSaysWhatASwitchBrings(): void
	{
		$this->pfctl(['pfB_Europe_v4' => 120000, 'bogons' => 34]);
		config_set_path('system/maximumtableentries', '400000');
		$help = pfb_country_provider_help();
		$this->assertStringContainsString('several times', $help);
		$this->assertStringContainsString('120,034', $help);
		$this->assertStringContainsString('400,000', $help);
		$this->assertStringNotContainsString('_rep', $help, 'no selection becomes empty');

		config_set_path('installedpackages/pfblockerngeurope/config/0', ['action' => 'Deny_Both', 'countries4' => 'NL_rep,DE_rep']);
		self::storeGroups('v4', ['aliasname' => 'a<b>', 'action' => 'Deny_Both', 'item' => [['kind' => 'country', 'code' => 'FR_rep', 'name' => 'FR_rep', 'state' => 'Enabled']]]);
		$help = pfb_country_provider_help();
		$this->assertStringContainsString('<li>pfB_Europe_v4: NL_rep, DE_rep</li>', $help);
		$this->assertStringContainsString('<li>pfB_a&lt;b&gt;_v4: FR_rep</li>', $help);
		$this->assertStringContainsString('empty with a source that does not know them:', $help, 'not every source lacks each of them: IPinfo knows Kosovo');

		config_del_path('system/maximumtableentries');
		$GLOBALS['pfb_test_table_entries_limit'] = '300000';
		$this->assertStringContainsString('300,000', pfb_country_provider_help(), 'no setting: the limit that pf has');

		$this->pfctl(NULL);
		$help = pfb_country_provider_help();
		$this->assertStringNotContainsString('300,000', $help, 'pf did not answer: no number');
		$this->assertStringContainsString('several times', $help);
	}

	/** @return array<string, array{0: array<string, string>, 1: array<string, string>, 2: string}> the settings before the save, what it changes, and the text's key */
	public static function saves(): array
	{
		$mm = ['maxmind_key' => 'k', 'maxmind_account' => '1'];
		$ip = ['geoip_provider' => 'ipinfo'];
		$fr = ['maxmind_locale' => 'fr'];
		$i2 = ['geoip_provider' => 'ip2location'];
		$locale = 'ip.maxmind_locale.changed';
		$switch = 'ip.geoip_provider.changed';
		$missing = 'ip.geoip_provider.credentials_missing';
		return [
			'nothing changed'                       => [[], [], ''],
			'the language'                          => [$mm, $fr, $locale],
			'the language without a key'            => [[], $fr, $missing],
			'the language without an account'       => [['maxmind_key' => 'k'], $fr, $missing],
			'the language, which IPinfo has not'    => [$ip + ['asn_token' => 't'], $fr, ''],
			'to IPinfo with the stored token'       => [['asn_token' => 't'], $ip, $switch],
			'to IPinfo with its token'              => [[], $ip + ['asn_token' => 't'], $switch],
			'to IPinfo without a token'             => [$mm, $ip, $missing],
			'IPinfo stays without a token'          => [$ip, [], $missing],
			'IPinfo stays and gets its token'       => [$ip, ['asn_token' => 't'], ''],
			'to IP2Location with its token'         => [$mm, $i2 + ['ip2location_token' => 't'], $switch],
			'to IP2Location with IPinfo\'s token'   => [['asn_token' => 't'], $i2, $missing],
			'the language, which IP2Location has not' => [$i2 + ['ip2location_token' => 't'], $fr, ''],
			'IP2Location stays without a token'     => [$i2, [], $missing],
			'back to MaxMind, and the language'     => [$ip + $mm, ['geoip_provider' => 'maxmind'] + $fr, $switch],
			'back to MaxMind without an account'    => [$ip + ['maxmind_key' => 'k'], ['geoip_provider' => 'maxmind'], $missing],
		];
	}

	/** @param array<string, string> $stored @param array<string, string> $posted */
	#[DataProvider('saves')]
	public function testASaveSaysWhatFollows(array $stored, array $posted, string $key): void
	{
		$was = $stored + ['geoip_provider' => 'maxmind', 'asn_provider' => 'ipinfo', 'maxmind_locale' => 'en'];
		$this->assertSame($key === '' ? '' : pfb_text($key), pfb_country_saved_message($was, $posted + $was));
	}

	/** The source of the ASN data is a choice of its own: the save says what follows from each of the two. */
	public function testASaveSaysWhatFollowsFromTheSourceOfTheAsnData(): void
	{
		$was = ['geoip_provider' => 'maxmind', 'asn_provider' => 'ipinfo', 'maxmind_locale' => 'en', 'maxmind_key' => 'k', 'maxmind_account' => '1', 'asn_token' => 't'];
		$to = ['asn_provider' => 'ip2location'];
		$token = ['ip2location_token' => 't'];
		$this->assertSame(pfb_text('ip.asn_provider.credentials_missing'), pfb_country_saved_message($was, $to + $was));
		$this->assertSame(pfb_text('ip.asn_provider.changed'), pfb_country_saved_message($was, $to + $token + $was));
		$this->assertSame('', pfb_country_saved_message($to + $was, $to + $was), 'nothing changed');
		$this->assertSame(pfb_text('ip.asn_provider.changed'), pfb_country_saved_message($to + $was, $was), 'back to IPinfo, whose token is stored');
		$this->assertSame(pfb_text('ip.geoip_provider.changed') . ' ' . pfb_text('ip.asn_provider.changed'),
			pfb_country_saved_message($was, $to + $token + ['geoip_provider' => 'ip2location'] + $was), 'both');
	}

	/** The page compares what it showed with what it stored, where a blank key or token has kept the stored one. */
	public function testTheIpPageAsksForTheMessageOnceItHasStoredTheSettings(): void
	{
		$page = php_strip_whitespace(self::SRC . 'www/pfblockerng/pfblockerng_ip.php');
		$message = strpos($page, "\$savemsg = pfb_country_saved_message(\$pconfig, \$pfb['iconfig']);");
		$this->assertIsInt($message);
		$this->assertGreaterThan(strpos($page, "PfbConfig::writeSection('installedpackages/pfblockerngipsettings/config/0', \$pfb['iconfig']);"), $message);
	}

	/** @return array<string, array{0: string, 1: array<string, string>, 2: ?bool, 3: bool, 4: string, 5: bool}> */
	public static function installs(): array
	{
		$token = ['asn_token' => 't'];
		$key = ['maxmind_key' => 'k'];
		$register = 'register for a free account';
		return [
			// the provider, its credentials, what the render of the last apply's catalog gives (NULL: no catalog), the Reputation page is there; the text, the page is built empty
			'a new install'                               => ['maxmind', [], NULL, FALSE, $register, TRUE],
			'no credentials and no catalog'               => ['maxmind', [], NULL, TRUE, $register, TRUE],
			'IPinfo with MaxMind\'s key and no catalog'  => ['ipinfo', $key, NULL, TRUE, $register, TRUE],
			'IPinfo without its token, and a catalog'     => ['ipinfo', $key, TRUE, TRUE, 'Rebuilding GeoIP tabs... done.', FALSE],
			'MaxMind without its key, and a catalog'      => ['maxmind', $token, TRUE, TRUE, 'Rebuilding GeoIP tabs... done.', FALSE],
			'a render that failed'                        => ['ipinfo', [], FALSE, TRUE, 'Rebuilding GeoIP tabs... failed.', FALSE],
			'IP2Location with its token and no catalog'   => ['ip2location', ['ip2location_token' => 't'], NULL, TRUE, 'rebuilt by the next Update', FALSE],
			'IP2Location without its token, no catalog'   => ['ip2location', $token, NULL, TRUE, $register, TRUE],
			'IPinfo with its token and no catalog'        => ['ipinfo', $token, NULL, TRUE, 'rebuilt by the next Update', FALSE],
			'MaxMind with its key and no page'            => ['maxmind', $key, NULL, FALSE, 'rebuilt by the next Update', TRUE],
		];
	}

	/** An upgrade keeps the countries of the Reputation page whenever the last apply's catalog is there: the credentials say nothing of the lists in use. */
	#[DataProvider('installs')]
	public function testAnUpgradeKeepsTheCountriesOfTheReputationPage(string $provider, array $stored, ?bool $render, bool $page, string $says, bool $emptied): void
	{
		$file = "{$this->dir}/reputation.php";
		$page && touch($file);
		$code = str_replace(['update_status(', 'pfb_geoip_install_render(', 'pfb_build_reputation_tab(', "'/usr/local/www/pfblockerng/pfblockerng_reputation.php'"],
			['$status(', '$render(', '$build(', '$file'],
			pfb_test_page_region('src/usr/local/pkg/pfblockerng/pfblockerng_install.inc', '$geoip_credential = ', '$widgets = config_get_path('));
		$said = '';
		$built = 0;
		pfb_test_page_eval($code, [
			'pfb' => ['geoip_provider' => $provider] + $stored + $GLOBALS['pfb'] + ['outpostdir' => '', 'wwwdir' => ''],
			'file' => $file,
			'status' => static function (string $text) use (&$said): void {
				$said .= $text;
			},
			'render' => static fn(string $from, string $to): ?bool => $render,
			'build' => static function () use (&$built): bool {
				$built++;
				return TRUE;
			},
		]);
		$this->assertStringContainsString($says, $said);
		$this->assertSame($emptied ? 1 : 0, $built);
	}

	/** The page's own select, its validation and its save. */
	public function testTheIpPageOffersValidatesAndStoresTheChoice(): void
	{
		$page = php_strip_whitespace(self::SRC . 'www/pfblockerng/pfblockerng_ip.php');
		$this->assertMatchesRegularExpression("/new Form_Select\(\s*'geoip_provider',\s*pfb_text\('ip\.geoip_provider\.label'\),\s*\\\$pconfig\['geoip_provider'\],\s*\\\$options_geoip_provider/", $page);
		$this->assertSame(1, preg_match('/\$options_geoip_provider = (\[.*?\]);/s', $page, $m));
		$this->assertSame(['maxmind', 'ipinfo', 'ip2location'], array_keys(eval("return {$m[1]};")));
		$this->assertStringContainsString("'geoip_provider' => 'maxmind',", $page, 'a value that is no choice is MaxMind');
		$this->assertStringContainsString("\$pfb['iconfig']['geoip_provider'] = \$_POST['geoip_provider'];", $page);
		$this->assertStringContainsString("\$pconfig['geoip_provider'] = PfbConfig::read('ip/geoip_provider');", $page);
	}

	/** So for the ASN data, whose stored token is never shown, and is kept by a blank one. */
	public function testTheIpPageOffersValidatesAndStoresTheSourceOfTheAsnData(): void
	{
		$page = php_strip_whitespace(self::SRC . 'www/pfblockerng/pfblockerng_ip.php');
		$this->assertMatchesRegularExpression("/new Form_Select\(\s*'asn_provider',\s*pfb_text\('ip\.asn_provider\.label'\),\s*\\\$pconfig\['asn_provider'\],\s*\\\$options_asn_provider/", $page);
		$this->assertSame(1, preg_match('/\$options_asn_provider = (\[.*?\]);/s', $page, $m));
		$this->assertSame(['ipinfo', 'ip2location'], array_keys(eval("return {$m[1]};")));
		$this->assertStringContainsString("'asn_provider' => 'ipinfo',", $page, 'a value that is no choice is IPinfo');
		$this->assertStringContainsString("\$pfb['iconfig']['asn_provider'] = \$_POST['asn_provider'];", $page);
		$this->assertMatchesRegularExpression("/new Form_Input\(\s*'ip2location_token',\s*pfb_text\('ip\.ip2location_token\.label'\),\s*'password'/", $page);
		$this->assertStringContainsString("if (\$pfb_ip2location_token_post !== '') { \$pfb['iconfig']['ip2location_token'] = \$pfb_ip2location_token_post; }", $page);
	}

	/** Each place that turned GeoIP off, or worded it, by MaxMind's credentials alone asks for the chosen provider's. */
	public function testNoPageAsksForMaxmindsCredentialsWhateverTheProvider(): void
	{
		foreach (['www/pfblockerng/pfblockerng_category.php', 'pkg/pfblockerng/pfblockerng_geoip_page.inc', 'pkg/pfblockerng/pfblockerng_feed_pages.inc'] as $file) {
			$source = php_strip_whitespace(self::SRC . $file);
			$this->assertStringNotContainsString('pfb_maxmind_credential_notice(', $source, $file);
			$this->assertStringContainsString('pfb_country_credential_notice()', $source, $file);
		}
		$this->assertStringNotContainsString('pfb_maxmind_credential_notice(', php_strip_whitespace(self::SRC . 'pkg/pfblockerng/pfblockerng_reputation_page.inc'));
	}

	public function testGlobalStateHoldsTheProvider(): void
	{
		config_set_path('installedpackages/pfblockerngipsettings/config/0/geoip_provider', 'ipinfo');
		config_set_path('installedpackages/pfblockerngipsettings/config/0/asn_provider', 'ip2location');
		config_set_path('installedpackages/pfblockerngipsettings/config/0/ip2location_token', 'tok');
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');
		config_set_path('installedpackages/pfblockerng/config/0/skipfeed', '0');
		$GLOBALS['g']['unbound_chroot_path'] ??= '/var/unbound';
		pfb_global();
		$this->assertSame(['ipinfo', 'ip2location', 'tok'], [$GLOBALS['pfb']['geoip_provider'], $GLOBALS['pfb']['asn_provider'], $GLOBALS['pfb']['ip2location_token']]);
	}
}
