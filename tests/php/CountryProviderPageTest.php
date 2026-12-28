<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/** Issue #291: the choice of the source of the country data on the IP page, and what the other pages say of the chosen one. */
#[CoversFunction('pfb_country_credential_notice')]
#[CoversFunction('pfb_country_credit')]
#[CoversFunction('pfb_country_provider_help')]
#[CoversFunction('pfb_country_saved_message')]
#[CoversFunction('pfb_ipinfo_empty_selections')]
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
		$GLOBALS['pfb'] = ['geoip_provider' => 'maxmind', 'maxmind_key' => '', 'maxmind_account' => '', 'asn_token' => ''] + $GLOBALS['pfb'];
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->pfb;
		$GLOBALS['config'] = $this->config;
		unset($GLOBALS['pfb_test_table_entries_limit']);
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

	/** Lists made from the former provider's data stay in use after a switch, and both licences ask for the credit: it names both. */
	public function testTheCreditNamesBothProviders(): void
	{
		$credit = pfb_country_credit();
		$this->assertStringContainsString('GeoLite2', $credit);
		$this->assertStringContainsString('href="https://www.maxmind.com"', $credit);
		$this->assertStringContainsString('IPinfo Lite', $credit);
		$this->assertStringContainsString('href="https://ipinfo.io"', $credit);
		$this->assertSame(2, substr_count($credit, 'Creative Commons Attribution-ShareAlike 4.0'));
	}

	/** @param array<string, mixed> ...$groups */
	private static function storeGroups(string $family, array ...$groups): void
	{
		config_set_path("installedpackages/pfblockernggroups{$family}/config", $groups);
	}

	/** GIVEN countries in GeoIP aliases and in groups THEN the represented countries, proxies and satellite providers of those in use are named. */
	public function testTheSelectionsThatIPinfoLeavesEmptyAreNamed(): void
	{
		$this->assertSame([], pfb_ipinfo_empty_selections(), 'nothing is selected');
		config_set_path('installedpackages/pfblockerngeurope/config/0', ['action' => 'Deny_Both', 'countries4' => 'NL,NL_rep,DE_rep', 'countries6' => 'NL']);
		config_set_path('installedpackages/pfblockerngasia/config/0', ['action' => 'Disabled', 'countries4' => 'JP_rep']);
		config_set_path('installedpackages/pfblockerngproxyandsatellite/config/0', ['action' => 'Alias_Native', 'countries6' => 'A1_US,A2_GB_rep']);
		self::storeGroups('v4', ['aliasname' => 'Mixed', 'action' => 'Deny_Both', 'item' => [
			['kind' => 'country', 'code' => 'FR_rep', 'name' => 'FR_rep', 'state' => 'Enabled'],
			['kind' => 'country', 'code' => 'BE_rep', 'name' => 'BE_rep', 'state' => 'Disabled'],
			['kind' => 'country', 'code' => 'AD', 'name' => 'AD', 'state' => 'Enabled'],
			['kind' => 'country', 'code' => 'Proxy_and_Satellite', 'name' => 'Proxies', 'state' => 'Enabled'],
			['kind' => 'asn', 'asn' => 'AS64500', 'name' => 'x_rep', 'state' => 'Enabled'],
		]], ['aliasname' => 'Europe', 'action' => 'Deny_Both', 'item' => [['kind' => 'country', 'code' => 'AD', 'name' => 'AD', 'state' => 'Enabled']]],
			['aliasname' => 'Mixed', 'action' => 'Deny_Both', 'item' => [['kind' => 'country', 'code' => 'IT_rep', 'name' => 'IT_rep', 'state' => 'Enabled']]]);
		$entry = [['kind' => 'country', 'code' => 'IT_rep', 'name' => 'IT_rep', 'state' => 'Enabled']];
		self::storeGroups('v6', ['aliasname' => 'Off', 'action' => 'Disabled', 'item' => $entry], ['aliasname' => 'Odd', 'action' => 'Deny_Nothing', 'item' => $entry],
			['action' => 'Deny_Both', 'item' => $entry]);

		$this->assertSame([
			'pfB_Europe_v4' => ['NL_rep', 'DE_rep'],
			'pfB_PS_v6'     => ['A1_US', 'A2_GB_rep'],
			'pfB_Mixed_v4'  => ['FR_rep', 'Proxy_and_Satellite'],
		], pfb_ipinfo_empty_selections(), 'a group that Core does not use is not named: off, without a valid action or name, the second of a name, or one with the name of a continent in use');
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
			'back to MaxMind, and the language'     => [$ip + $mm, ['geoip_provider' => 'maxmind'] + $fr, $switch],
			'back to MaxMind without an account'    => [$ip + ['maxmind_key' => 'k'], ['geoip_provider' => 'maxmind'], $missing],
		];
	}

	/** @param array<string, string> $stored @param array<string, string> $posted */
	#[DataProvider('saves')]
	public function testASaveSaysWhatFollows(array $stored, array $posted, string $key): void
	{
		$was = $stored + ['geoip_provider' => 'maxmind', 'maxmind_locale' => 'en'];
		$this->assertSame($key === '' ? '' : pfb_text($key), pfb_country_saved_message($was, $posted + $was));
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
		$this->assertSame(['maxmind', 'ipinfo'], array_keys(eval("return {$m[1]};")));
		$this->assertStringContainsString("'geoip_provider' => 'maxmind',", $page, 'a value that is no choice is MaxMind');
		$this->assertStringContainsString("\$pfb['iconfig']['geoip_provider'] = \$_POST['geoip_provider'];", $page);
		$this->assertStringContainsString("\$pconfig['geoip_provider'] = PfbConfig::read('ip/geoip_provider');", $page);
	}

	/** Each place that turned GeoIP off, or worded it, by MaxMind's credentials alone asks for the chosen provider's. */
	public function testNoPageAsksForMaxmindsCredentialsWhateverTheProvider(): void
	{
		foreach (['www/pfblockerng/pfblockerng_category.php', 'pkg/pfblockerng/pfblockerng_geoip.inc', 'pkg/pfblockerng/pfblockerng_feed_pages.inc'] as $file) {
			$source = php_strip_whitespace(self::SRC . $file);
			$this->assertStringNotContainsString('pfb_maxmind_credential_notice(', $source, $file);
			$this->assertStringContainsString('pfb_country_credential_notice()', $source, $file);
		}
	}

	public function testGlobalStateHoldsTheProvider(): void
	{
		config_set_path('installedpackages/pfblockerngipsettings/config/0/geoip_provider', 'ipinfo');
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');
		config_set_path('installedpackages/pfblockerng/config/0/skipfeed', '0');
		$GLOBALS['g']['unbound_chroot_path'] ??= '/var/unbound';
		pfb_global();
		$this->assertSame('ipinfo', $GLOBALS['pfb']['geoip_provider']);
	}
}
