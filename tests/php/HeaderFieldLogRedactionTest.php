<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * A DNSBL feed row with an empty Header is skipped with a log line that names the row by its
 * URL. A feed URL can carry its subscriber's key, so that line logs the URL as
 * pfb_redact_url() renders it, like every other feed-URL log line.
 *
 * The line sits inside the DNSBL loop of sync_package_pfblockerng(); reaching it in a test
 * means running a whole update pass, so the line itself is pinned.
 */
final class HeaderFieldLogRedactionTest extends TestCase
{
	public function testTheEmptyHeaderSkipLogsTheRedactedUrl(): void
	{
		$source = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		$lines = array_values(preg_grep('/Header Field cannot be empty/', explode("\n", $source)) ?: []);

		$this->assertCount(1, $lines, 'the empty-Header skip line is found once');
		$this->assertStringContainsString("pfb_redact_url(\$row['url'])", $lines[0], 'the URL is logged redacted');
		$this->assertStringNotContainsString("\$row['url']", str_replace("pfb_redact_url(\$row['url'])", '', $lines[0]),
			'the URL appears only as the argument of pfb_redact_url()');
	}
}
