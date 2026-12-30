<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * The DNSBL page's check of the TLD Exclusion List's lines.
 *
 * The page carries top-level execution and cannot be require()d off-appliance, so the check is eval-extracted from the REAL source,
 * from its loop over the list to the statement that follows it.
 */
final class DnsblTldExclusionValidationTest extends TestCase
{
	private static string $region;

	private array $savedPost = [];

	public static function setUpBeforeClass(): void
	{
		$src = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php');
		if (!preg_match('/(foreach \(explode\("\\\\n", \$_POST\[\x27tld_wildcard_exclusion\x27\]\).*?\})\s*\$pfb_posted_policy = /s', $src, $m)) {
			throw new RuntimeException('test bootstrap: the check of the TLD Exclusion List was not found');
		}
		self::$region = $m[1];
	}

	protected function setUp(): void
	{
		$this->savedPost = $_POST;
	}

	protected function tearDown(): void
	{
		$_POST = $this->savedPost;
	}

	/** @return list<string> the errors for the posted list */
	private function validate(string $text): array
	{
		$_POST = ['tld_wildcard_exclusion' => $text];
		$input_errors = array();
		eval(self::$region);

		return $input_errors;
	}

	#[TestWith([''])]
	#[TestWith(['example.com'])]
	#[TestWith(['.example.com.'])]
	#[TestWith(['co.uk # a suffix'])]
	#[TestWith(["# a comment\n\nexample.com"])]
	#[TestWith(["0\nexample.com"])]
	public function testAListOfHostnamesIsAccepted(string $text): void
	{
		$this->assertSame([], $this->validate($text));
	}

	/** Issue #6385: pfSense escapes each error when it prints it, so a refused line is in the error as it was posted. */
	public function testARefusedLineIsInTheErrorAsItWasPosted(): void
	{
		$this->assertSame(['TLD Exclusion List: Invalid Hostname entry: [ bad..<b> ]', 'TLD Exclusion List: Invalid Hostname entry: [ 10.0.0.0/24 ]'],
			$this->validate("bad..<b>\nexample.com\n10.0.0.0/24"));
	}
}
