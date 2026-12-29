<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * pfb_sync_filter_password() — normalises an XMLRPC sync password for storage: whitespace of any kind at its two
 * ends is stripped (pfSense's config.xml parser drops or rejects it there), and everything else is kept verbatim.
 *
 * Bug pinned (issue #339): pfblockerng_sync.php ran varsyncpassword through
 * htmlspecialchars() on save, so a password containing & " ' < > was stored
 * HTML-escaped. pfblockerng.inc later read it back verbatim and handed the
 * escaped form to the XMLRPC client, so authentication to the peer failed and
 * repeated attempts tripped sshguard.
 *
 * Fix: the helper is the named, unit-tested storage contract. The Sync form's
 * Form_Input escapes the value attribute for display via Form_Element::__toString(),
 * so escaping at the storage boundary is wrong.
 *
 * Contracts pinned:
 *   1. A password containing & is stored verbatim (no &amp; corruption).
 *   2. A password containing " ' < > is stored verbatim.
 *   3. A plain alphanumeric password round-trips unchanged.
 *   4. An empty password returns empty.
 *   5. Before/after contrast: htmlspecialchars() corrupts; the helper does not.
 *   6. Whitespace, control and invisible characters at the ends are stripped (#6298); those inside stay, for the page to
 *      refuse; a password of nothing else becomes empty.
 *   7. Bytes that are not UTF-8 are returned unchanged, so the page's UTF-8 check refuses them.
 */
#[CoversFunction('pfb_sync_filter_password')]
final class PfbSyncPasswordTest extends TestCase
{
	/**
	 * A password containing & is stored verbatim — no &amp; introduced.
	 */
	public function testPasswordWithAmpersandStoredVerbatim(): void
	{
		$result = pfb_sync_filter_password('p@ss&word');

		$this->assertSame('p@ss&word', $result,
			'ampersand must be stored verbatim, not HTML-encoded');
		$this->assertStringNotContainsString('&amp;', $result,
			'no &amp; entity may appear in the stored password');
	}

	/**
	 * A password containing " ' < > is stored verbatim — no HTML entities introduced.
	 */
	public function testPasswordWithQuotesAndAnglesStoredVerbatim(): void
	{
		$result = pfb_sync_filter_password('a"b\'c<d>e');

		$this->assertSame('a"b\'c<d>e', $result,
			'quotes and angle brackets must be stored verbatim');
		$this->assertStringContainsString('"', $result, 'raw double-quote must be present');
		$this->assertStringContainsString('<', $result, 'raw less-than must be present');
		$this->assertStringContainsString('>', $result, 'raw greater-than must be present');
		$this->assertStringNotContainsString('&quot;', $result, 'no &quot; entity may appear');
		$this->assertStringNotContainsString('&lt;', $result, 'no &lt; entity may appear');
		$this->assertStringNotContainsString('&gt;', $result, 'no &gt; entity may appear');
		$this->assertStringNotContainsString('&#039;', $result, 'no &#039; entity may appear');
	}

	/**
	 * A plain alphanumeric password is stored unchanged.
	 */
	public function testPlainPasswordUnchanged(): void
	{
		$this->assertSame('S3cr3tPass', pfb_sync_filter_password('S3cr3tPass'));
	}

	/**
	 * An empty password returns empty — no error, no substitution.
	 */
	public function testEmptyPasswordReturnsEmpty(): void
	{
		$this->assertSame('', pfb_sync_filter_password(''));
	}

	/**
	 * Regression contrast: documents the corruption the fix removes.
	 *
	 * Before: htmlspecialchars() encodes & in the password, so 'p@ss&word' becomes
	 * 'p@ss&amp;word' in config.xml and that escaped form is sent to the XMLRPC peer.
	 *
	 * After: pfb_sync_filter_password() stores the literal secret unchanged, so the
	 * peer receives the real password and authentication succeeds.
	 */
	public function testRegressionContrastsOldHtmlspecialcharsCorruption(): void
	{
		$password = 'p@ss&word';

		// Before state: the old htmlspecialchars() call corrupts the password.
		$this->assertNotSame($password, htmlspecialchars($password),
			'htmlspecialchars() must encode & — proving the old code corrupted the password');

		// After state: the helper preserves the literal secret.
		$this->assertSame($password, pfb_sync_filter_password($password),
			'pfb_sync_filter_password() must return the password unchanged');
	}

	/** @return array<string, array{string, string}> */
	public static function endWhitespace(): array
	{
		return [
			'spaces at both ends'        => [' p@ss ', 'p@ss'],
			'no-break and em spaces'     => ["\u{A0}\u{2003}p@ss\u{A0}", 'p@ss'],
			'tab and line break'         => ["\tp@ss\r\n", 'p@ss'],
			'inner space kept'           => [' n3w pass ', 'n3w pass'],
			'inner no-break space kept'  => ["p\u{A0}w", "p\u{A0}w"],
			'control characters at the ends' => ["\0\x1B\tp@ss\x7F\u{85}", 'p@ss'],
			'invisible characters at the ends' => ["\u{FEFF}p@ss\u{200B}", 'p@ss'],
			'control characters and spaces mixed' => [" \x01 p@ss \x02 ", 'p@ss'],
			'inner tab kept, for the page to refuse' => ["p@\tss", "p@\tss"],
			'whitespace only'            => [" \u{A0}\t\u{3000} ", ''],
		];
	}

	/**
	 * Whitespace, control and invisible characters at the two ends are stripped; those inside the password stay.
	 */
	#[DataProvider('endWhitespace')]
	public function testWhitespaceAtTheEndsIsStripped(string $typed, string $stored): void
	{
		$this->assertSame($stored, pfb_sync_filter_password($typed));
	}

	/**
	 * Bytes that are not UTF-8 are returned unchanged (the strip cannot run on them), so the page's UTF-8 check
	 * refuses the password instead of storing a blank one.
	 */
	public function testBytesThatAreNotUtf8AreReturnedUnchanged(): void
	{
		$this->assertSame(" pa\xffss ", pfb_sync_filter_password(" pa\xffss "));
	}
}
