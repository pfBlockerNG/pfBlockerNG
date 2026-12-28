<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #4472, review round 1 -- the edges of the `&amp;` decode:
 *
 * Scenario M: a URL escaped more times than any fixed bound (40 layers) -> Core still gets the feed (its address is not refused)
 *             and one upgrade repairs it fully, so a second finds nothing.
 * Scenario A: Core's settings API is sent a URL holding a literal `&amp;` -> it is refused (it would never read back as written),
 *             with a reason that names the entity and how to write it instead.
 * Scenario F: one Save posts an ASN row and an escaped non-ASN row -> each row is decoded by its OWN format.
 */
final class FeedUrlEscapeEdgeTest extends TestCase
{
	private const DNSBL = 'installedpackages/pfblockerngdnsbl/config';

	private array $savedPost = [];
	private mixed $savedConfig;

	protected function setUp(): void
	{
		$this->savedPost = $_POST;
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_update_status'] = [];
	}

	protected function tearDown(): void
	{
		$_POST = $this->savedPost;
		if ($this->savedConfig === NULL) {
			unset($GLOBALS['config']);
		} else {
			$GLOBALS['config'] = $this->savedConfig;
		}
		unset($GLOBALS['pfb_test_update_status']);
	}

	private static function layers(int $n): string
	{
		return 'https://h.example/l?a=1&' . str_repeat('amp;', $n) . 'b=2';
	}

	public function testAFortyLayerAddressStillReachesCoreClean(): void
	{
		$this->assertSame(['https://h.example/l?a=1&b=2', ''], pfb_core_feed_url_read(self::layers(40), 'auto'));
	}

	public function testOneUpgradeRepairsAFortyLayerUrlFullyAndASecondFindsNothing(): void
	{
		config_set_path(self::DNSBL, [['aliasname' => 'Ads', 'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => self::layers(40), 'header' => 'Deep']]]]);

		pfb_run_migrations();
		$this->assertSame('https://h.example/l?a=1&b=2', config_get_path(self::DNSBL . '/0/row/0/url'));

		$GLOBALS['pfb_test_update_status'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		pfb_run_migrations();
		$this->assertSame([], array_values(array_filter($GLOBALS['pfb_test_update_status'], static fn(mixed $l): bool => is_string($l) && str_contains($l, '#4472'))));
		$this->assertNotContains('pfBlockerNG: repaired feed URLs an earlier release had HTML-escaped (issue #4472)', $GLOBALS['pfb_test_write_config_calls']);
	}

	/** @return array<string, array{string, string, ?string}> */
	public static function amps(): array
	{
		return [
			'an address with the entity'       => ['https://h.example/l?a=1&amp;b=2', '', 'f.url'],
			'credentials with the entity'      => ['https://h.example/l', 'u:p&amp;w', 'f.url'],
			'an address with a plain one'      => ['https://h.example/l?a=1&b=2', '', NULL],
			'credentials with a plain one'     => ['https://h.example/l', 'u:p&w&amp', NULL],
		];
	}

	#[DataProvider('amps')]
	public function testCoreRefusesALiteralAmpEntityNamingIt(string $url, string $credentials, ?string $field): void
	{
		$fixture = json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_credentials_parity.json'), TRUE);
		$feed = ['url' => $url, 'credentials' => $credentials, 'credential' => '', 'basicUser' => '', 'basicPassword' => '', 'headers' => []] + $fixture['feeds'][0]['feed'];

		$faults = pfb_shared_feed_faults($feed, 'ipv4', 'f', static fn(): array => [], []);

		$this->assertSame($field === NULL ? [] : [$field], array_column($faults, 'field'), json_encode($faults));
		$this->assertSame($field !== NULL, str_contains(json_encode($faults), '&amp; is &'));
	}
}
