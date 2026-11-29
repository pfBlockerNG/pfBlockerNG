<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * #3977: a page message rides its redirect's query string. Interpolated raw, a '&', '#' or '+' in it cuts or changes the
 * message the next page shows, and a '&' can add a parameter of its own. Every page encodes it (urlencode()), as the Alerts
 * page does (AlertsCoreApplyWiringTest). Top-level page code has no callable seam: the redirects are pinned on
 * php_strip_whitespace() output.
 */
final class PageRedirectMessageEncodingTest extends TestCase
{
	/** @return array<string, array{string}> */
	public static function pages(): array
	{
		$out = [];
		foreach (glob(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/*.php') ?: [] as $page) {
			$out[basename($page)] = [$page];
		}
		return $out;
	}

	#[DataProvider('pages')]
	public function testNoRedirectCarriesARawMessage(string $page): void
	{
		$source = php_strip_whitespace($page);
		$this->assertSame(0, preg_match_all('~savemsg=(\{\$|\$|" \. \$)~', $source, $raw), 'a message interpolated raw into a redirect: ' . implode(', ', $raw[0]));
	}

	/** The pages whose redirects carried a raw message: each one now encodes it. */
	public function testTheFixedRedirectsEncodeTheirMessage(): void
	{
		$dir = dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng';
		foreach (['pfblockerng_blacklist.php' => 1, 'pfblockerng_category.php' => 2, 'pfblockerng_category_edit.php' => 2, 'pfblockerng_ip.php' => 1,
			'pfblockerng_safesearch.php' => 1] as $page => $count) {
			$this->assertGreaterThanOrEqual($count, substr_count(php_strip_whitespace("{$dir}/{$page}"), 'savemsg=" . urlencode($savemsg)'), $page);
		}
	}
}
