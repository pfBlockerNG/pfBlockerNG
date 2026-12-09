<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #4453: the category editor's ASN search and its GeoIP source list come from Core (SearchASN, GetGeoISOs), never
 * from the ASN table or the country folder Core writes. Core is answered through the pfb_core_call() seam.
 */
final class GeoCoreReadersTest extends TestCase
{
	/** @var list<array{0: string, 1: array}> */
	private array $calls = [];

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_core_call']);
	}

	private function answer(array $reply): void
	{
		$this->calls = [];
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params) use ($reply): array {
			$this->calls[] = [$method, $params];
			return $reply;
		};
	}

	public function testTheASNSearchAsksCoreForTheTerm(): void
	{
		$this->answer(['status' => 200, 'body' => ['asns' => ['AS15169 [ Google LLC ]']]]);

		$this->assertSame(['AS15169 [ Google LLC ]'], pfb_asn_search('goo'));
		$this->assertSame([['SearchASN', ['term' => 'goo']]], $this->calls);
	}

	public function testTheASNSearchFindsNothingWhenCoreDoesNotAnswer(): void
	{
		$this->answer(['status' => 0, 'body' => NULL]);
		$this->assertSame([], pfb_asn_search('goo'));

		$this->answer(['status' => 200, 'body' => ['asns' => 'AS1 [ x ]']]);
		$this->assertSame([], pfb_asn_search('goo'), 'an answer of another shape');

		$this->answer(['status' => 200, 'body' => ['asns' => ['AS1 [ x ]', 7]]]);
		$this->assertSame(['AS1 [ x ]'], pfb_asn_search('goo'), 'only the lines that are strings');
	}

	public function testTheISOListComesFromCore(): void
	{
		$this->answer(['status' => 200, 'body' => ['isos' => 'DE [ Germany ],DE_rep [ Germany ]']]);

		$this->assertSame('DE [ Germany ],DE_rep [ Germany ]', pfb_geoip_isos());
		$this->assertSame([['GetGeoISOs', []]], $this->calls);
	}

	public function testTheISOListIsEmptyWhenCoreDoesNotAnswer(): void
	{
		$this->answer(['status' => 503, 'body' => ['error' => ['code' => 'unavailable']]]);
		$this->assertSame('', pfb_geoip_isos());

		$this->answer(['status' => 200, 'body' => ['isos' => ['DE']]]);
		$this->assertSame('', pfb_geoip_isos(), 'an answer of another shape');
	}
}
