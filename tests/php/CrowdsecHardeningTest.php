<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4071 -- edge cases of the CrowdSec Settings save (docs/specs/crowdsec-integration.md, D2-D4).
 *
 *   - the page refuses every URL the bouncer's own check (go/pfb_core/crowdsec config.go) refuses, so a save
 *     never reports success for a config the bouncer will not start with;
 *   - a repeated interface is stored once.
 */
#[CoversFunction('pfb_crowdsec_validate')]
final class CrowdsecHardeningTest extends TestCase
{
	/** @return iterable<string, array{string}> URLs go/pfb_core/crowdsec's config check refuses */
	public static function daemonRefuses(): iterable
	{
		yield 'bad escape'            => ['http://lapi.example/%zz'];
		yield 'lone percent'          => ['http://lapi.example/%'];
		yield 'escape in the host'    => ['http://lapi%41.example/'];
		yield 'unclosed IPv6 bracket' => ['http://[::1/'];
		yield 'user without password' => ['https://user@lapi.example/'];
		yield 'IPv6 without brackets' => ['http://fd00::1:8080/'];
		yield 'IPv6 without port'     => ['http://fd00::1/'];
		yield 'port typo'             => ['http://10.0.0.1:8080x/'];
		yield 'letter in the port'    => ['http://lapi.example:8o80/'];
		yield 'doubled port'          => ['http://lapi.example:80:80/'];
		yield 'port 0'                => ['http://lapi.example:0/'];
		yield 'port past the last'    => ['http://10.0.0.1:65536/'];
		yield 'port of a long number' => ['http://[fd00::1]:99999999999999999999/'];
		yield 'no-break space'        => ["http://lapi.example\u{00A0}:8080/"];
		yield 'IPv4 in brackets'      => ['http://[1.2.3.4]:8080/'];
		yield 'name in brackets'      => ['http://[lapi]/'];
		yield 'bracket inside'        => ['http://lapi[.example/'];
	}

	#[DataProvider('daemonRefuses')]
	public function testAUrlTheBouncerRefusesIsRefusedOnSave(string $url): void
	{
		$out = pfb_crowdsec_validate(['enable' => 'on', 'lapi_url' => $url, 'api_key' => 'KEY-1', 'log_level' => 'info',
			'rules_all_interfaces' => 'on'], '', ['wan']);
		$this->assertCount(1, $out['errors'], $url);
		$this->assertStringContainsString('LAPI URL', $out['errors'][0]);
	}

	public function testAValidEscapeAndAnIpv6ZoneArePlainUrls(): void
	{
		foreach (['http://lapi.example/a%20b', 'http://[fe80::1%25em0]:8080/', 'http://[::ffff:1.2.3.4]:1/', 'http://lapi.example:/', 'http://10.0.0.1:65535/',
		    'http://[fd00::1]:08080/'] as $url) {
			$out = pfb_crowdsec_validate(['lapi_url' => $url, 'log_level' => 'info', 'rules_all_interfaces' => 'on'], '', ['wan']);
			$this->assertSame([], $out['errors'], $url);
		}
	}

	public function testARepeatedInterfaceIsStoredOnce(): void
	{
		$out = pfb_crowdsec_validate(['log_level' => 'info', 'rules_interfaces' => ['lan', 'wan', 'lan']], '', ['wan', 'lan']);
		$this->assertSame([], $out['errors']);
		$this->assertSame('lan,wan', $out['values']['rules_interfaces']);
	}
}
