<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The IP page stores the Inbound and Outbound interface selections as CSV lists that the rule
 * builder writes into the interface field of every pfB_ firewall rule. A save keeps only the
 * interfaces the two selects offer: a posted name the select does not list is dropped, the way
 * the page already drops an unknown aggregate alias type, so no other text reaches the rules.
 *
 * The page cannot be require()d off-appliance, so its own Save handler (from the POST check
 * through the end of the save) is extracted from the shipped source and evaluated
 * (PageStatementLoader.php), with the select options the page builds from pfb_build_if_list().
 * The redirect's exit is the only line rewritten, so a completed save ends the evaluation.
 * The live save leg is tests/smoke/ui/test_ip_interface_save.py.
 */
final class IpInterfaceSaveOptionsTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_ip.php';
	private const SECTION = 'installedpackages/pfblockerngipsettings/config/0';
	private const EXIT_LINE = "\n\t\t\texit;";

	/** The interfaces the two selects offer (pfb_build_if_list() keys). */
	private const OFFERED = ['wan' => 'WAN', 'lan' => 'LAN', 'opt1' => 'OPT1'];

	/** A Save of the page's other fields with values the handler accepts unchanged. */
	private const BASE_POST = [
		'save'                  => 'Save',
		'ip_placeholder'        => '127.1.7.7',
		'maxmind_locale'        => 'en',
		'asn_reporting'         => 'disabled',
		'inbound_deny_action'   => 'block',
		'outbound_deny_action'  => 'reject',
		'pass_order'            => 'order_0',
		'autorule_suffix'       => 'autorule',
		'suppression_cidr'      => 'Disabled',
		'suppression_cidr_v6'   => 'Disabled',
		'v4suppression'         => '',
		'v6suppression'         => '',
		'pfb_alias_delta_mode'  => 'auto',
		'pfb_alias_delta_batch' => '',
	];

	private mixed $savedConfig;

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/PageStatementLoader.php';
	}

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
		config_set_path(self::SECTION, ['inbound_interface' => 'wan', 'outbound_interface' => 'lan', 'maxmind_locale' => 'en']);
		unset($GLOBALS['pfb_test_write_config_calls']);
	}

	protected function tearDown(): void
	{
		$_POST = [];
		unset($GLOBALS['pfb_test_write_config_calls']);
		$GLOBALS['config'] = $this->savedConfig;
	}

	/**
	 * Run the page's Save handler with $post as the request.
	 *
	 * @param array<string, mixed> $post
	 * @return array<string, mixed> the page's variables afterwards
	 */
	private function runSave(array $post): array
	{
		$region = pfb_test_page_region(self::PAGE, '// Validate input fields and save', '$pgtitle = array(');
		$this->assertSame(1, substr_count($region, self::EXIT_LINE), 'the Save handler ends a save with one exit');
		$region = str_replace(self::EXIT_LINE, "\n\t\t\t\$pfb_test_saved = TRUE;", $region);
		$this->assertStringNotContainsString('exit', $region, 'no other exit may remain in the evaluated region');

		$_POST = $post;
		// A warning in the page's own code (an array cast to text) is a failure, not a passing save.
		set_error_handler(static function (int $errno, string $errstr, string $errfile): bool {
			if (str_contains($errfile, "eval()'d code")) {
				throw new ErrorException($errstr, 0, $errno);
			}
			return FALSE;
		}, E_WARNING | E_NOTICE);
		try {
			return $this->evalSave($region);
		} finally {
			restore_error_handler();
		}
	}

	/** @return array<string, mixed> */
	private function evalSave(string $region): array
	{
		return pfb_test_page_eval($region, [
			'pfb'                        => ['iconfig' => PfbConfig::readSection(self::SECTION), 'extraslog' => '/dev/null'],
			'pconfig'                    => ['maxmind_locale' => 'en', 'asn_reporting' => 'disabled'],
			'options_inbound_interface'  => self::OFFERED,
			'options_outbound_interface' => self::OFFERED,
			'options_asn_reporting'      => ['disabled' => 'Disabled'],
			'options_maxmind_locale'     => ['en' => 'English'],
			'options_inbound_deny_action'  => ['block' => 'Block', 'reject' => 'Reject'],
			'options_outbound_deny_action' => ['block' => 'Block', 'reject' => 'Reject'],
			'options_pass_order'         => ['order_0' => 'default'],
			'options_autorule_suffix'    => ['autorule' => 'auto rule'],
			'options_suppression_cidr'   => ['Disabled' => 'Disabled'],
			'options_suppression_cidr_v6' => ['Disabled' => 'Disabled'],
			'options_pfb_agg_types'      => ['Deny' => 'Deny'],
			'options_pfb_alias_delta_mode' => ['auto' => 'Auto'],
			'input_errors'               => [],
			'pfb_test_saved'             => FALSE,
		]);
	}

	/** @param array<string, mixed> $scope */
	private function assertSaved(array $scope): void
	{
		$this->assertSame([], $scope['input_errors'], 'the Save is accepted');
		$this->assertTrue($scope['pfb_test_saved'], 'the Save completes');
		$this->assertSame(['[pfBlockerNG] save IP settings'], $GLOBALS['pfb_test_write_config_calls'] ?? []);
	}

	/**
	 * Given  the selects offer wan, lan and opt1, and wan is stored as the Inbound interface
	 * When   a Save posts lan plus a name the Inbound select does not offer
	 * Then   only lan is stored: the unlisted name never reaches the rules' interface field
	 */
	public function testAnInboundNameTheSelectDoesNotOfferIsNotStored(): void
	{
		$this->assertSame('wan', config_get_path(self::SECTION . '/inbound_interface'), 'before: wan is stored');

		$scope = $this->runSave(self::BASE_POST + ['inbound_interface' => ['lan', 'lan quick pass'], 'outbound_interface' => ['wan']]);

		$this->assertSaved($scope);
		$this->assertSame('lan', config_get_path(self::SECTION . '/inbound_interface'));
	}

	/**
	 * Given  the selects offer wan, lan and opt1, and lan is stored as the Outbound interface
	 * When   a Save posts opt1 plus a name the Outbound select does not offer
	 * Then   only opt1 is stored
	 */
	public function testAnOutboundNameTheSelectDoesNotOfferIsNotStored(): void
	{
		$this->assertSame('lan', config_get_path(self::SECTION . '/outbound_interface'), 'before: lan is stored');

		$scope = $this->runSave(self::BASE_POST + ['inbound_interface' => ['wan'], 'outbound_interface' => ['bogus0', 'opt1']]);

		$this->assertSaved($scope);
		$this->assertSame('opt1', config_get_path(self::SECTION . '/outbound_interface'));
	}

	/**
	 * Given  the selects offer wan, lan and opt1
	 * When   a Save posts a nested list inside a select's list
	 * Then   the nested member is dropped and the offered names are stored
	 */
	public function testANestedListInsideASelectIsNotStored(): void
	{
		$scope = $this->runSave(self::BASE_POST + ['inbound_interface' => [['wan'], 'opt1'], 'outbound_interface' => ['lan', ['opt1']]]);

		$this->assertSaved($scope);
		$this->assertSame('opt1', config_get_path(self::SECTION . '/inbound_interface'));
		$this->assertSame('lan', config_get_path(self::SECTION . '/outbound_interface'));
	}

	/**
	 * Given  the selects offer wan, lan and opt1
	 * When   a Save posts only offered names, in the order the browser sent them
	 * Then   both lists are stored as posted
	 */
	public function testOfferedNamesAreStoredAsPosted(): void
	{
		$scope = $this->runSave(self::BASE_POST + ['inbound_interface' => ['opt1', 'wan'], 'outbound_interface' => ['lan', 'opt1']]);

		$this->assertSaved($scope);
		$this->assertSame('opt1,wan', config_get_path(self::SECTION . '/inbound_interface'));
		$this->assertSame('lan,opt1', config_get_path(self::SECTION . '/outbound_interface'));
	}

	/**
	 * Given  wan is stored as the Inbound and lan as the Outbound interface
	 * When   a Save selects nothing in either select (the browser posts no key)
	 * Then   both lists are stored empty, as before
	 */
	public function testAnEmptySelectionStoresNoInterface(): void
	{
		$scope = $this->runSave(self::BASE_POST);

		$this->assertSaved($scope);
		$this->assertSame('', config_get_path(self::SECTION . '/inbound_interface'));
		$this->assertSame('', config_get_path(self::SECTION . '/outbound_interface'));
	}
}
