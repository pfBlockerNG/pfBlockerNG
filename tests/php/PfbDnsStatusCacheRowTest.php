<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversFunction('pfb_dns_status_panel')]
#[CoversFunction('pfb_dns_status')]
#[CoversFunction('pfb_dns_proxy_applied_status')]
final class PfbDnsStatusCacheRowTest extends TestCase
{
	/** @var array<string,mixed> */
	private array $savedPfb = [];

	/** @var mixed */
	private mixed $savedCoreCall = NULL;

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		$this->savedCoreCall = $GLOBALS['pfb_test_core_call'] ?? NULL;
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		if ($this->savedCoreCall === NULL) {
			unset($GLOBALS['pfb_test_core_call']);
		} else {
			$GLOBALS['pfb_test_core_call'] = $this->savedCoreCall;
		}
	}

	private function parse(string $html): DOMXPath
	{
		$document = new DOMDocument();
		$previous = libxml_use_internal_errors(TRUE);
		$loaded = $document->loadXML('<root>' . $html . '</root>');
		$errors = array_map(static fn (LibXMLError $error): string => trim($error->message), libxml_get_errors());
		libxml_clear_errors();
		libxml_use_internal_errors($previous);
		$this->assertTrue($loaded, 'panel markup must be well-formed XML: ' . implode('; ', $errors));
		return new DOMXPath($document);
	}

	public function testCacheRowRendersEntriesSlashMaxAndPlacesClearActionInsideTheRow(): void
	{
		$form = '<form method="post" id="pfb-dns-clear-cache" class="form-inline"><button type="submit" name="pfb_dns_clear_cache" value="1" class="btn btn-warning btn-xs">Clear cache</button></form>';
		$html = pfb_dns_status_panel([
			'service'    => 'Running',
			'mode'       => 'On, without DNSBL: the proxy forwards every query',
			'transports' => NULL,
			'active'     => TRUE,
			'dnsbl'      => FALSE,
			'name'       => '',
			'cache'      => ['entries' => 42, 'max' => 10000],
		], $form);

		$xp = $this->parse($html);
		$this->assertSame('Cache', $xp->evaluate("string(//tr[@id='pfb-dns-status-cache']/th)"));
		$this->assertStringContainsString('42 / 10,000', $xp->evaluate("string(//tr[@id='pfb-dns-status-cache']/td)"));
		$this->assertSame(1, $xp->query("//tr[@id='pfb-dns-status-cache']/td/form[@id='pfb-dns-clear-cache']")->length,
			'Clear cache form must sit inside the Cache row cell, not below the table');
		$this->assertSame(0, $xp->query("//div[@id='pfb-dns-status-overview_panel-body']/form[@id='pfb-dns-clear-cache']")->length,
			'Clear cache form must no longer sit directly below the overview table');
	}

	/** @return array<string,array{array<string,mixed>,string}> */
	public static function cacheStateDisplayCases(): array
	{
		$base = ['service' => 'Running', 'mode' => 'm', 'transports' => NULL, 'dnsbl' => FALSE, 'name' => ''];
		return [
			'enabled with zero entries' => [$base + ['active' => TRUE, 'cache' => ['entries' => 0, 'max' => 10000]], '0 / 10,000'],
			'disabled cache (max 0)'    => [$base + ['active' => TRUE, 'cache' => ['entries' => 0, 'max' => 0]], 'Disabled'],
			'pfB-DNS off'               => [$base + ['active' => FALSE, 'cache' => NULL], 'Not in use'],
			'pfB-DNS on, status absent' => [$base + ['active' => TRUE, 'cache' => NULL], 'Unavailable'],
		];
	}

	/** @param array<string,mixed> $status */
	#[DataProvider('cacheStateDisplayCases')]
	public function testCacheRowDisplaysExpectedTextForEachState(array $status, string $expected): void
	{
		$xp = $this->parse(pfb_dns_status_panel($status));

		$this->assertSame('Cache', $xp->evaluate("string(//tr[@id='pfb-dns-status-cache']/th)"));
		$this->assertSame($expected, trim($xp->evaluate("string(//tr[@id='pfb-dns-status-cache']/td)")));
	}

	/** @return array<string,mixed> */
	private static function baseAppliedPayload(): array
	{
		return [
			'version'        => 1,
			'pid'            => 1234,
			'ready'          => TRUE,
			'dns_name'       => '',
			'listeners'      => [],
			'name_answers'   => [],
			'ddr'            => FALSE,
			'advertisements' => [],
			'degraded'       => [],
		];
	}

	public function testAppliedStatusAcceptsValidCacheStatsAndRejectsMalformedCacheStats(): void
	{
		$wrap = static fn (array $payload): array => [
			'status' => 200,
			'body'   => [
				'instance'   => str_repeat('a', 32),
				'generation' => 1,
				'outcome'    => ['state' => 'serving', 'generation' => 1],
				'status'     => $payload,
				'dnsbl'      => NULL,
			],
			'error'  => NULL,
		];

		$GLOBALS['pfb_test_core_call'] = static fn (): array => $wrap(self::baseAppliedPayload() + ['cache' => ['entries' => 17, 'max' => 10000]]);
		$applied = pfb_dns_proxy_applied_status();
		$this->assertIsArray($applied);
		$this->assertSame(['entries' => 17, 'max' => 10000], $applied['cache'] ?? NULL);

		foreach ([
			['entries' => -1, 'max' => 100],
			['entries' => 1, 'max' => -1],
			['entries' => '1', 'max' => 100],
			['entries' => 1],
			'not-an-object',
		] as $bad) {
			$GLOBALS['pfb_test_core_call'] = static fn (): array => $wrap(self::baseAppliedPayload() + ['cache' => $bad]);
			$this->assertNull(pfb_dns_proxy_applied_status(), 'malformed cache payload must fail closed: ' . json_encode($bad));
		}
	}

	public function testPfbDnsStatusForwardsAppliedCacheStats(): void
	{
		$savedConfig = $GLOBALS['config'] ?? NULL;
		try {
			$GLOBALS['pfb']['enable'] = PfbToggle::On;
			$GLOBALS['pfb']['pfb_dns'] = PfbToggle::On;
			$GLOBALS['pfb']['unbound_state'] = PfbToggle::On;
			$GLOBALS['pfb']['dnsbl'] = PfbToggle::Off;
			$GLOBALS['config']['installedpackages']['pfblockerngdns']['config'][0]['pfb_dns_mode'] = 'unbound';
			$GLOBALS['pfb_test_core_call'] = static fn (): array => [
				'status' => 200,
				'body'   => [
					'instance'   => str_repeat('a', 32),
					'generation' => 1,
					'outcome'    => ['state' => 'serving', 'generation' => 1],
					'status'     => self::baseAppliedPayload() + ['cache' => ['entries' => 17, 'max' => 10000]],
					'dnsbl'      => NULL,
				],
				'error'  => NULL,
			];

			$status = pfb_dns_status();
			$this->assertSame(['entries' => 17, 'max' => 10000], $status['cache']);
		} finally {
			if ($savedConfig === NULL) {
				unset($GLOBALS['config']);
			} else {
				$GLOBALS['config'] = $savedConfig;
			}
		}
	}
}
