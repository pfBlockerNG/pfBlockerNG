<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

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

	/** Both licences ask that the one whose data is used is named. */
	public function testTheCreditNamesTheChosenProvider(): void
	{
		$maxmind = pfb_country_credit();
		$this->assertStringContainsString('GeoLite2', $maxmind);
		$this->assertStringContainsString('href="https://www.maxmind.com"', $maxmind);
		$this->assertStringNotContainsString('ipinfo.io', $maxmind);

		$GLOBALS['pfb']['geoip_provider'] = 'ipinfo';
		$ipinfo = pfb_country_credit();
		$this->assertStringContainsString('Creative Commons Attribution-ShareAlike 4.0', $ipinfo);
		$this->assertStringContainsString('href="https://ipinfo.io"', $ipinfo);
		$this->assertStringNotContainsString('maxmind', strtolower($ipinfo));
	}

	/** @param array<string, mixed> $group */
	private static function group(string $family, array $group): void
	{
		config_set_path("installedpackages/pfblockernggroups{$family}/config", [$group]);
	}

	/** GIVEN countries in GeoIP aliases and in groups THEN the represented countries, proxies and satellite providers of those in use are named. */
	public function testTheSelectionsThatIPinfoLeavesEmptyAreNamed(): void
	{
		$this->assertSame([], pfb_ipinfo_empty_selections(), 'nothing is selected');
		config_set_path('installedpackages/pfblockerngeurope/config/0', ['action' => 'Deny_Both', 'countries4' => 'NL,NL_rep,DE_rep', 'countries6' => 'NL']);
		config_set_path('installedpackages/pfblockerngasia/config/0', ['action' => 'Disabled', 'countries4' => 'JP_rep']);
		config_set_path('installedpackages/pfblockerngproxyandsatellite/config/0', ['action' => 'Alias_Native', 'countries6' => 'A1_US,A2_GB_rep']);
		self::group('v4', ['aliasname' => 'Mixed', 'action' => 'Deny_Both', 'item' => [
			['kind' => 'country', 'code' => 'FR_rep', 'name' => 'FR_rep', 'state' => 'Enabled'],
			['kind' => 'country', 'code' => 'BE_rep', 'name' => 'BE_rep', 'state' => 'Disabled'],
			['kind' => 'country', 'code' => 'AD', 'name' => 'AD', 'state' => 'Enabled'],
			['kind' => 'asn', 'asn' => 'AS64500', 'name' => 'x_rep', 'state' => 'Enabled'],
		]]);
		self::group('v6', ['aliasname' => 'Off', 'action' => 'Disabled', 'item' => [['kind' => 'country', 'code' => 'IT_rep', 'state' => 'Enabled']]]);

		$this->assertSame([
			'pfB_Europe_v4' => ['NL_rep', 'DE_rep'],
			'pfB_PS_v6'     => ['A1_US', 'A2_GB_rep'],
			'pfB_Mixed_v4'  => ['FR_rep'],
		], pfb_ipinfo_empty_selections());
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
		$this->assertStringContainsString('<li>pfB_Europe_v4: NL_rep, DE_rep</li>', pfb_country_provider_help());

		$this->pfctl(NULL);
		$help = pfb_country_provider_help();
		$this->assertStringNotContainsString('400,000', $help, 'pf did not answer: no number');
		$this->assertStringContainsString('several times', $help);
	}

	/** @return array<string, array{0: string, 1: string, 2: string, 3: string, 4: bool, 5: list<string>}> */
	public static function saves(): array
	{
		$locale = 'ip.maxmind_locale.changed';
		$switch = 'ip.geoip_provider.changed';
		$missing = 'ip.geoip_provider.credentials_missing';
		return [
			'nothing changed'                      => ['maxmind', 'maxmind', 'en', 'en', FALSE, []],
			'the language'                         => ['maxmind', 'maxmind', 'en', 'fr', FALSE, [$locale]],
			'the language, which IPinfo has not'   => ['ipinfo', 'ipinfo', 'en', 'fr', TRUE, []],
			'to IPinfo'                            => ['maxmind', 'ipinfo', 'en', 'en', TRUE, [$switch]],
			'to IPinfo without a token'            => ['maxmind', 'ipinfo', 'en', 'en', FALSE, [$missing]],
			'IPinfo stays without a token'         => ['ipinfo', 'ipinfo', 'en', 'en', FALSE, [$missing]],
			'back to MaxMind, and the language'    => ['ipinfo', 'maxmind', 'en', 'fr', TRUE, [$switch]],
			'back to MaxMind without a key'        => ['ipinfo', 'maxmind', 'en', 'en', FALSE, [$missing]],
		];
	}

	/** @param list<string> $keys */
	#[DataProvider('saves')]
	public function testASaveSaysWhatFollows(string $from, string $to, string $was, string $locale, bool $credentials, array $keys): void
	{
		$this->assertSame(implode(' ', array_map(pfb_text(...), $keys)), pfb_country_saved_message($from, $to, $was, $locale, $credentials));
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
