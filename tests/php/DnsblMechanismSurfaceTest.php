<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issues #3539, #6583 -- every page names the answers to a blocked name by ONE map and explains them with ONE help, and the choices of a group say
 * what the global setting is now.
 *
 * Pages are hermetic-unreachable, so each page's OWN assignment is extracted from the shipped source and evaluated (PageStatementLoader.php);
 * the live render of the same markup is pinned by tests/smoke/ui/test_dnsbl_blocking_modes.py.
 */
#[CoversFunction('pfb_dnsbl_block_response_labels')]
#[CoversFunction('pfb_dnsbl_block_response_help')]
#[CoversFunction('pfb_dnsbl_group_block_choices')]
final class DnsblMechanismSurfaceTest extends TestCase
{
	private const DNSBL_PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php';
	private const LABELS = ['null' => 'Null address', 'nxdomain' => 'NXDOMAIN', 'nodata' => 'NODATA'];

	private mixed $pfb;

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/PageStatementLoader.php';
	}

	protected function setUp(): void
	{
		$this->pfb = $GLOBALS['pfb'] ?? NULL;
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->pfb;
	}

	public function testTheAnswersAndTheirHelp(): void
	{
		$this->assertSame(self::LABELS, pfb_dnsbl_block_response_labels());
		$this->assertSame(PFB_DNSBL_BLOCK_RESPONSES, array_keys(pfb_dnsbl_block_response_labels()));
		foreach (self::LABELS as $label) {
			$this->assertStringContainsString("<strong>{$label}</strong>", pfb_dnsbl_block_response_help());
		}
		$this->assertStringEndsWith('<p>A client that supports extended DNS errors is also told that the name was blocked.</p>', pfb_dnsbl_block_response_help());
	}

	public function testTheDnsblPageOffersTheSharedAnswers(): void
	{
		$scope = pfb_test_page_eval(pfb_test_page_statement(self::DNSBL_PAGE, '/\$options_block_response\s*=/'), []);
		$this->assertSame(self::LABELS, $scope['options_block_response']);
	}

	/** @return array<string, array{0: PfbDnsblGlobalMode, 1: string, 2: bool, 3: array<string, string>, 4: array<string, string>}> */
	public static function policies(): array
	{
		return [
			'Default' => [PfbDnsblGlobalMode::Default, 'nxdomain', TRUE, ['default' => 'Default (NXDOMAIN)'] + self::LABELS, ['default' => 'Default (On)', 'on' => 'On', 'off' => 'Off']],
			'Override' => [PfbDnsblGlobalMode::Override, 'nodata', FALSE, ['default' => 'Default', 'nodata' => 'NODATA (Override)'] + self::LABELS,
				['default' => 'Default', 'on' => 'On', 'off' => 'Off (Override)']],
		];
	}

	#[DataProvider('policies')]
	public function testTheChoicesOfAGroupNameTheGlobalOne(PfbDnsblGlobalMode $mode, string $response, bool $log, array $responses, array $logs): void
	{
		$GLOBALS['pfb'] = ['dnsbl_global_mode' => $mode, 'dnsbl_block_response' => $response, 'dnsbl_block_log' => $log];
		$choices = pfb_dnsbl_group_block_choices();
		$this->assertEquals(['block_response' => $responses, 'block_log' => $logs], $choices);
		$this->assertSame(['default', 'null', 'nxdomain', 'nodata'], array_keys($choices['block_response']));
	}

	/** issue #6583: the list and the editor of the groups show their own choices, so with Override a note says what counts instead. */
	public function testOverrideIsSaidWithTheSettingsThatCount(): void
	{
		$GLOBALS['pfb'] = ['dnsbl_global_mode' => PfbDnsblGlobalMode::Override, 'dnsbl_block_response' => 'nodata', 'dnsbl_block_log' => FALSE];
		$notice = pfb_dnsbl_override_notice();
		$this->assertStringContainsString('for every group <strong>Block Response</strong> is <strong>NODATA</strong> and <strong>Log blocks</strong> is <strong>Off</strong>', $notice);
		$this->assertStringContainsString('<a href="/pfblockerng/pfblockerng_dnsbl.php">DNSBL</a>', $notice);
		$GLOBALS['pfb']['dnsbl_block_log'] = TRUE;
		$this->assertStringContainsString('is <strong>On</strong>', pfb_dnsbl_override_notice());
		$GLOBALS['pfb']['dnsbl_global_mode'] = PfbDnsblGlobalMode::Default;
		$this->assertSame('', pfb_dnsbl_override_notice());
	}

	/** Issue #4053: with no block page, an event without a user agent is Unknown, not the removed VIP label. */
	public function testAlertsUnknownBlockingTypeIsLabelledUnknown(): void
	{
		require_once __DIR__ . '/AlertsPageLoader.php';
		require_once __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_stats.inc';
		pfb_test_load_alerts_page_functions();
		$panel = pfb_stats_panel('dnsblagent', ['', 'Found [ {count} ] Type(s)', FALSE, ''], ['Unknown' => 1], 'max', []);
		$this->assertStringContainsString('>Unknown</td>', $panel['html']);
	}
}
