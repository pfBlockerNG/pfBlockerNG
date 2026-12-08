<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #4505: the resolve_host_addresses() fallback turns dns_get_record()'s
 * records into the ['type', 'data'] list core's version returns. The fallback is
 * read from pfblockerng_extra.inc and run in a namespace whose dns_get_record()
 * answers from fixtures, so no DNS is needed.
 */
final class ResolveHostAddressesRecordsTest extends TestCase
{
	private const EXTRA_INC = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_extra.inc';

	public static function setUpBeforeClass(): void
	{
		if (function_exists('PfbResolveFallback\resolve_host_addresses')) {
			return;
		}
		$src = (string) file_get_contents(self::EXTRA_INC);
		if (!preg_match('/^\tfunction resolve_host_addresses\(.*?^\t}$/ms', $src, $m)) {
			throw new RuntimeException('the resolve_host_addresses() fallback is not in pfblockerng_extra.inc');
		}
		eval('namespace PfbResolveFallback;'
		    . ' function dns_get_record($host, $type) { $GLOBALS["pfb_dns_asked"][] = [$host, $type]; return $GLOBALS["pfb_dns_records"][$type] ?? FALSE; }'
		    . $m[0]);
	}

	protected function setUp(): void
	{
		$GLOBALS['pfb_dns_asked'] = [];
		$GLOBALS['pfb_dns_records'] = [
			DNS_A     => [['type' => 'A', 'ip' => '192.0.2.1'], ['type' => 'A', 'ip' => '192.0.2.2']],
			DNS_AAAA  => [['type' => 'AAAA', 'ipv6' => '2001:db8::1']],
			DNS_CNAME => [['type' => 'CNAME', 'target' => 'feeds.example.net'], ['type' => 'MX', 'target' => 'mx.example.net']],
		];
	}

	public function testEachRecordGivesItsTypeAndAddressOrTarget(): void
	{
		$this->assertSame([
			['type' => 'A', 'data' => '192.0.2.1'],
			['type' => 'A', 'data' => '192.0.2.2'],
			['type' => 'AAAA', 'data' => '2001:db8::1'],
			['type' => 'CNAME', 'data' => 'feeds.example.net'],
		], \PfbResolveFallback\resolve_host_addresses('feeds.example.com.'));
		$this->assertSame([['feeds.example.com.', DNS_A], ['feeds.example.com.', DNS_AAAA], ['feeds.example.com.', DNS_CNAME]], $GLOBALS['pfb_dns_asked']);
	}

	public function testOnlyTheAskedTypesAreLookedUpInTheirOrder(): void
	{
		$this->assertSame([
			['type' => 'CNAME', 'data' => 'feeds.example.net'],
			['type' => 'A', 'data' => '192.0.2.1'],
			['type' => 'A', 'data' => '192.0.2.2'],
		], \PfbResolveFallback\resolve_host_addresses('feeds.example.com.', [DNS_CNAME, DNS_A]));
	}

	public function testWithoutIndexOnlyTheDataIsReturned(): void
	{
		$this->assertSame(['192.0.2.1', '192.0.2.2', '2001:db8::1', 'feeds.example.net'],
		    \PfbResolveFallback\resolve_host_addresses('feeds.example.com.', [DNS_A, DNS_AAAA, DNS_CNAME], FALSE));
	}

	public function testAFailedLookupOfOneTypeKeepsTheOthers(): void
	{
		$GLOBALS['pfb_dns_records'][DNS_A] = FALSE;
		$this->assertSame([['type' => 'AAAA', 'data' => '2001:db8::1'], ['type' => 'CNAME', 'data' => 'feeds.example.net']],
		    \PfbResolveFallback\resolve_host_addresses('feeds.example.com.'));
	}
}
