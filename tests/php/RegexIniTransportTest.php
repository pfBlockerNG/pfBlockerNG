<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** The configured regex textarea remains an opaque stored blob in MAIN. */
final class RegexIniTransportTest extends TestCase
{
	private string $tmp;
	private array $originalPfb = [];
	private array $originalConfig = [];
	private array $originalG = [];

	protected function setUp(): void
	{
		$this->originalPfb = $GLOBALS['pfb'] ?? [];
		$this->originalConfig = $GLOBALS['config'] ?? [];
		$this->originalG = $GLOBALS['g'] ?? [];
		$GLOBALS['config'] = [];
		$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
		$this->tmp = sys_get_temp_dir() . '/pfb_regex_ini_' . uniqid('', TRUE);
		mkdir($this->tmp, 0777, TRUE);
		$GLOBALS['pfb'] = array_merge($this->originalPfb, [
			'logdir'          => $this->tmp,
			'log'             => "{$this->tmp}/pfblockerng.log",
			'errlog'          => "{$this->tmp}/error.log",
			'unbound_py_conf' => "{$this->tmp}/pfb_unbound.ini",
			'unbound_py_wh'   => "{$this->tmp}/pfb_whitelist.txt",
			'unbound_py_sources' => "{$this->tmp}/pfb_sources.json",
		]);
		$this->seedConfig();
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->originalPfb;
		$GLOBALS['config'] = $this->originalConfig;
		$GLOBALS['g'] = $this->originalG;
		rmdir_recursive($this->tmp);
	}

	private function seedConfig(): void
	{
		$gen = 'installedpackages/pfblockerng/config/0';
		$ip = 'installedpackages/pfblockerngipsettings/config/0';
		$dnsbl = 'installedpackages/pfblockerngdnsblsettings/config/0';
		PfbConfig::writeSectionSystem($gen, ['pfb_min' => '0', 'pfb_hour' => '0', 'pfb_dailystart' => '0', 'skipfeed' => '0']);
		PfbConfig::writeSectionSystem($ip, [
			'suppression' => '', 'database_cc' => '', 'asn_token' => '', 'maxmind_account' => '',
			'maxmind_key' => '', 'maxmind_locale' => 'en', 'asn_reporting' => 'disabled',
		]);
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');
		PfbConfig::writeSectionSystem($dnsbl, [
			'pfb_dnsvip4' => '', 'pfb_dnsvip6' => '', 'pfb_dnsport' => '8081', 'pfb_dnsport_ssl' => '8443',
			'top1m_enable' => '', 'pfb_py_reply' => '', 'pfb_regex' => '', 'pfb_regex_list' => '',
			'pfb_cname' => '', 'tld_allow' => '', 'pfb_py_nolog' => '', 'pfb_noaaaa' => '', 'pfb_noaaaa_list' => '',
			'pfb_gp' => '', 'pfb_gp_bypass_list' => '', 'whitelist' => '', 'tld_wildcard' => '',
			'pfb_dnsbl' => '', 'pfb_dnsvip_auto' => '', 'dnsbl_interface' => 'lo0',
		]);
		$GLOBALS['pfb']['dnsbl_tld_wildcard'] = '';
		$GLOBALS['pfb']['dnsbl_control'] = PfbToggle::Off;
		$GLOBALS['pfb']['dnsbl_control_legacy'] = PfbToggle::Off;
	}

	private function emit(string $regexToggle, string $storedBlob): string
	{
		PfbConfig::writeSystem('dnsbl/pfb_regex', $regexToggle);
		PfbConfig::writeSystem('dnsbl/pfb_regex_list', $storedBlob);
		pfb_unbound_python('enabled');
		$ini = file_get_contents($GLOBALS['pfb']['unbound_py_conf']);
		$this->assertNotFalse($ini, 'writer must create the Python INI');
		return $ini;
	}

	public function testWriterEmitsStoredRegexBlobUnderMainWithoutDecode(): void
	{
		$decoded = "(?i)evil\xff\n[unterminated";
		$stored = base64_encode($decoded);
		$ini = $this->emit('on', $stored);

		$this->assertStringContainsString('[MAIN]', $ini);
		$this->assertStringContainsString("regex_list = {$stored}", $ini);
		$this->assertStringNotContainsString($decoded, $ini);
		$this->assertStringNotContainsString('[REGEX]', $ini);
	}

	public function testWriterOmitsStoredBlobWhenRegexToggleIsOff(): void
	{
		$stored = base64_encode('legacy.regex');
		$ini = $this->emit('', $stored);
		$this->assertStringNotContainsString("regex_list = {$stored}", $ini);
	}

	public function testWriterOmitsEmptyRegexBlobWhenToggleIsOn(): void
	{
		$ini = $this->emit('on', '');
		$this->assertStringNotContainsString('regex_list =', $ini);
	}

	/** @return array<string,array{0:string}> A stored value the page never writes: not one line of base64. */
	public static function valuesThatAreNoBase64Line(): array
	{
		return [
			'more settings after a line break' => ["Zm9v\npython_control = on\n[x]"],
			'trailing line break'              => ["Zm9v\n"],
			'trailing line break, length of base64' => ["Zm9\n"],
			'base64 wrapped over two lines'    => ["Zm9v\nYmFy"],
			'plain text'                       => ['^ads\\.example\\.com$'],
			'text after the padding'           => ['Zm8=Zm8='],
			'a word of base64 letters'         => ['example'],
			'one padding character too many'   => ['Zm9v='],
		];
	}

	#[DataProvider('valuesThatAreNoBase64Line')]
	public function testWriterSkipsAndLogsAValueThatIsNotOneLineOfBase64(string $stored): void
	{
		$log = "{$this->tmp}/pfblockerng.log";
		$strip = static fn(string $ini): string => (string) preg_replace('/File created:.* ]/', 'File created: ]', $ini);
		$good = $this->emit('on', base64_encode('^main\\.example\\.com$'));
		$this->assertStringContainsString('regex_list =', $good, 'control: a base64 value is written');
		$this->assertStringNotContainsString('Regex List', (string) @file_get_contents($log), 'control: a base64 value logs nothing');
		$empty = $strip($this->emit('on', ''));

		$ini = $strip($this->emit('on', $stored));

		$this->assertSame($empty, $ini, 'the ini is the one an empty Regex List gives');
		$this->assertStringContainsString('Regex List', (string) @file_get_contents($log), 'the skipped value is logged');
		$errors = (string) @file_get_contents("{$this->tmp}/error.log");
		$this->assertSame(1, substr_count($errors, 'Regex List'), "one error line per ini, got:\n{$errors}");
	}

	/**
	 * Issue #3194: #3192's pfb_regex_exception_list shipped only in pre-alpha, so it is
	 * dropped outright with no migration and no fold-back. A value left behind in a dev
	 * config is inert -- the resolver blob is the MAIN list byte-for-byte, and the stale
	 * pattern never reaches Unbound.
	 */
	public function testWriterIgnoresAStaleExceptionListValueLeftInTheConfig(): void
	{
		config_set_path(
			'installedpackages/pfblockerngdnsblsettings/config/0/pfb_regex_exception_list',
			base64_encode('^stale\\.example\\.com$')
		);
		$stored = base64_encode('^main\\.example\\.com$');
		$ini = $this->emit('on', $stored);

		$this->assertStringContainsString("regex_list = {$stored}", $ini);
		$this->assertStringNotContainsString('stale', pfb_b64_text($stored));
		preg_match('/regex_list = ([A-Za-z0-9+\/=]+)/', $ini, $match);
		$this->assertSame(
			'^main\\.example\\.com$',
			pfb_b64_text($match[1] ?? ''),
			'the emitted blob must be the main list alone'
		);
	}
}
