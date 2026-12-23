<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The DNSBL page greys out the two Virtual IP fields while "Create VIPs automatically" is ticked, and a browser does not
 * send a greyed-out field. After an input error the form still shows the stored VIPs. The page's whole save runs here,
 * from the raw request.
 */
#[CoversNothing]
final class DnsblAutoVipStoredChoiceTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php';
	private const STORED = ['pfb_dnsvip4' => '_vip4stored', 'pfb_dnsvip6' => '_vip6stored'];

	/** @var array<string, mixed> */
	private array $saved = [];

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/PageStatementLoader.php';
	}

	protected function setUp(): void
	{
		foreach (['config', 'pfb'] as $name) {
			$this->saved[$name] = $GLOBALS[$name] ?? NULL;
		}
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['dconfig'] = self::STORED + ['dnsbl_webpage' => 'dnsbl_default.php'];
	}

	protected function tearDown(): void
	{
		foreach ($this->saved as $name => $value) {
			$GLOBALS[$name] = $value;
		}
		$_POST = [];
	}

	/**
	 * The page's save with a name in DNSBL Whitelist that is no domain.
	 *
	 * @param array<string, string> $sent
	 * @return array<string, mixed> what the form shows afterwards
	 */
	private function saveWithAnInputError(array $sent): array
	{
		$_POST = ['save' => 'Save', 'whitelist' => 'not a domain', 'pfb_dnsport' => '8081', 'pfb_dnsport_ssl' => '8443', 'pfb_idn' => 'off'] + $sent;
		$options = array_fill_keys(['options_dnsbl_interface', 'options_global_log', 'options_global_log_mode', 'options_pfb_dnsbl_parse_mode',
			'options_dnsbl_webpage', 'options_top1m_source', 'options_top1m_count', 'options_action', 'options_aliaslog', 'options_autoproto_in',
			'options_autoproto_out', 'options_agateway_in', 'options_agateway_out', 'options_dnsbl_dot_block_action', 'options_safesearch_doh',
			'options_dnsbl_allow_int', 'options_top1m_inclusion', 'options_safesearch_doh_list', 'options_tld_allow_gtld', 'options_tld_allow_cctld',
			'options_tld_allow_itld', 'options_tld_allow_bgtld', 'options_dnsbl_redir_int', 'options_dnsbl_dot_block_int'], []);
		$scope = pfb_test_page_eval(
			'global $pfb; ' . pfb_test_page_region(self::PAGE, '// $input_errors and $savemsg are read unconditionally', '$pgtitle = array('),
			$options + ['local_tld' => 'local', 'default_tlds' => ['arpa', 'local', 'com'], 'pconfig' => self::STORED + ['global_log' => 'disabled_log',
				'global_log_mode' => 'default', 'pfb_dnsbl_parse_mode' => 'strict', 'whitelist' => '']]
		);
		$this->assertContains('Customlist whitelist: Invalid Domain name entry: [ not a domain ]', $scope['input_errors']);
		$this->assertSame('not a domain', $scope['pconfig']['whitelist'], 'what was typed');
		return $scope['pconfig'];
	}

	public function testTheFormShowsTheStoredVipsWhenTheFieldsWereGreyedOut(): void
	{
		$shown = $this->saveWithAnInputError(['pfb_dnsvip_auto' => 'on']);

		$this->assertSame(self::STORED, ['pfb_dnsvip4' => $shown['pfb_dnsvip4'], 'pfb_dnsvip6' => $shown['pfb_dnsvip6']]);
		$this->assertSame('on', $shown['pfb_dnsvip_auto']);
	}

	/** @return array<string, array{string, string}> what is sent for a field, what the form shows */
	public static function choices(): array
	{
		return ['another VIP' => ['_vipother', '_vipother'], 'no VIP' => ['none', ''], 'empty' => ['', '']];
	}

	#[DataProvider('choices')]
	public function testTheFormShowsTheChoiceThatWasSent(string $sent, string $expected): void
	{
		$shown = $this->saveWithAnInputError(['pfb_dnsvip4' => $sent, 'pfb_dnsvip6' => $sent]);

		$this->assertSame([$expected, $expected], [$shown['pfb_dnsvip4'], $shown['pfb_dnsvip6']]);
	}
}
