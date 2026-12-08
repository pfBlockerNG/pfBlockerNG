<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #4505: pfSense 26.10 no longer defines resolve_host_addresses(), which
 * pfBlockerNG's feed-host validation calls, so every update with a named feed
 * host died with "Call to undefined function resolve_host_addresses()".
 *
 * The test bootstrap defines a resolve_host_addresses() double, so this test
 * loads pfblockerng_extra.inc in a child PHP process that has no pfSense
 * functions at all, as on 26.10.
 */
final class ResolveHostAddressesFallbackTest extends TestCase
{
	private const EXTRA_INC = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_extra.inc';

	public function testAHostResolvesWherePfSenseHasNoResolver(): void
	{
		// A .invalid name never resolves (RFC 6761), with or without network access.
		$code = 'require ' . var_export(self::EXTRA_INC, true) . ';'
		    . ' echo json_encode(resolve_host_addresses("pfb-4505.invalid."));';
		$out = [];
		exec(escapeshellarg(PHP_BINARY) . ' -d display_errors=stderr -r ' . escapeshellarg($code) . ' 2>&1', $out, $rc);

		$this->assertSame(0, $rc, implode("\n", $out));
		$this->assertSame(['[]'], $out, 'a name that does not resolve yields no records and no warning');
	}
}
