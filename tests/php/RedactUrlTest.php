<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * pfb_redact_url() — issue #890: a download URL logged verbatim can carry a
 * credential (query-string token, or 'user:pass@' userinfo), and pfBlockerNG's
 * logs ship inside pfSense support bundles. This pins that neither ever survives
 * into the string handed to a logger, while the scheme/host/port/path a
 * maintainer needs to diagnose a failed download are kept intact.
 */
#[CoversFunction('pfb_redact_url')]
final class RedactUrlTest extends TestCase
{
	public function testQueryStringIsRedacted(): void
	{
		$redacted = pfb_redact_url('https://h/p?token=SECRET');
		$this->assertStringNotContainsString('SECRET', $redacted);
		$this->assertSame('https://h/p?[redacted]', $redacted);
	}

	/** A fragment is marked as a query is, so the log still shows the URL had more text. */
	public function testFragmentIsMarkedRedacted(): void
	{
		$this->assertSame('https://h/p?[redacted]', pfb_redact_url('https://h/p#frag-SECRET'));
	}

	public function testUserinfoIsRedacted(): void
	{
		$redacted = pfb_redact_url('https://user:pass@h/p');
		$this->assertStringNotContainsString('pass', $redacted);
		$this->assertSame('https://h/p', $redacted);
	}

	public function testUserinfoAndQueryStringAreBothRedacted(): void
	{
		$redacted = pfb_redact_url('https://user:pass@h/p?token=SECRET');
		$this->assertStringNotContainsString('pass', $redacted);
		$this->assertStringNotContainsString('SECRET', $redacted);
		$this->assertSame('https://h/p?[redacted]', $redacted);
	}

	public function testMalformedUrlNeverLeaksTheSecret(): void
	{
		// parse_url() can't make sense of this as a URL (no host) -- the regex
		// fallback engages. Over-redacting is acceptable; leaking is not.
		$redacted = pfb_redact_url('not a url ?token=SECRET');
		$this->assertStringNotContainsString('SECRET', $redacted);
	}

	/**
	 * The fallback path's two escape hatches -- a fragment ('#...') and a
	 * userinfo password that itself contains '@' -- must not leak. Both landed
	 * here because the input has no parse_url-detectable host (the bare rsync
	 * '[user@]host::module' shorthand). A first-'@' split or a '?'-only truncate
	 * used to leak part of the secret.
	 *
	 * @return array<string,array{string,string}>
	 */
	public static function fallbackLeakProvider(): array
	{
		return [
			'password contains @'  => ['user:p@ss@host::module', 'host::module'],
			'fragment secret'      => ['user@host::module#token=SECRET', 'host::module?[redacted]'],
			'fragment no userinfo' => ['some garbage#token=SECRET', 'some garbage?[redacted]'],
		];
	}

	#[DataProvider('fallbackLeakProvider')]
	public function testFallbackDoesNotLeakFragmentOrAtInPassword(string $url, string $expected): void
	{
		$redacted = pfb_redact_url($url);
		$this->assertStringNotContainsString('SECRET', $redacted, 'a fragment secret must not survive');
		$this->assertStringNotContainsString('ss@', $redacted, 'an @-in-password must be fully stripped');
		$this->assertSame($expected, $redacted);
	}

	/** @return array<string, array{string, string}> */
	public static function unparseableProvider(): array
	{
		$e = "\u{2026}";
		return [
			'a password with a raw slash'        => ['https://alice:K3Y/PART@feed.example/mod/list.txt', "https://{$e}"],
			'an rsync password with a raw slash' => ['rsync://alice:K3Y/PART@feed.example/mod/list.txt', "rsync://{$e}"],
			'an empty host'                      => ['http:///data/K3Y/feed.txt', "http://{$e}"],
		];
	}

	/**
	 * A URL parse_url() cannot parse is logged as its scheme and '…' only: where the userinfo
	 * ends cannot be told.
	 */
	#[DataProvider('unparseableProvider')]
	public function testAUrlThatCannotBeParsedKeepsOnlyItsScheme(string $url, string $expected): void
	{
		$this->assertSame($expected, pfb_redact_url($url));
		$this->assertStringNotContainsString('K3Y', pfb_redact_url($url));
	}

	/** @return array<string, array{string, string, string}> url, expected, a part of the URL that must not be logged */
	public static function ambiguousUserinfoProvider(): array
	{
		$e = "\u{2026}";
		return [
			'a numeric password with a raw slash'        => ['https://alice:12345/PART@feed.example/mod/list.txt', "https://{$e}", '12345'],
			'a numeric password with a slash, no path'   => ['https://alice:12345/PART@feed.example', "https://{$e}", '12345'],
			'a numeric password with a raw question mark' => ['https://alice:12345?PART@feed.example/list.txt', "https://{$e}", '12345'],
			'a numeric password with a raw hash'         => ['https://alice:12345#PART@feed.example/list.txt', "https://{$e}", '12345'],
			'an rsync numeric password with a slash'     => ['rsync://alice:12345/PART@feed.example/mod/list.txt', "rsync://{$e}", '12345'],
			'an ftp numeric password with a slash'       => ['ftp://alice:12345/PART@feed.example/list.txt', "ftp://{$e}", '12345'],
			'a password holding an @ and a slash'        => ['https://alice:s3cret@K3Y/part@feed.example/mod/list.txt', "https://{$e}", 'K3Y'],
			'an rsync password holding an @ and a slash' => ['rsync://alice:s3cret@K3Y/part@feed.example/mod/list.txt', "rsync://{$e}", 'K3Y'],
			'shorthand with a slash in the password'     => ['user:K3Y/PART@feed.example::module/list.txt', $e, 'K3Y'],
			'shorthand, module only'                     => ['alice:K3Y/PART@feed.example::list.txt', $e, 'K3Y'],
			'an @ later in the path'                     => ['https://feed.example:8443/foo@bar/list.txt', "https://{$e}", 'foo@bar'],
			'an upper-case scheme'                       => ['HTTPS://alice:12345/PART@feed.example/list.txt', "HTTPS://{$e}", '12345'],
			'a scheme holding a plus sign'               => ['svn+ssh://alice:12345/PART@feed.example/list.txt', "svn+ssh://{$e}", '12345'],
		];
	}

	/**
	 * When an '@' follows a '/', '?' or '#', where the userinfo ends cannot be told even though
	 * parse_url() returns parts: the URL is logged as its scheme and '…' only.
	 */
	#[DataProvider('ambiguousUserinfoProvider')]
	public function testAnAtAfterAPathQueryOrFragmentKeepsOnlyTheScheme(string $url, string $expected, string $hidden): void
	{
		$this->assertStringContainsString($hidden, $url);
		$redacted = pfb_redact_url($url);
		$this->assertSame($expected, $redacted);
		$this->assertStringNotContainsString($hidden, $redacted);
	}

	/** Control: an '@' only inside the userinfo keeps the host and the last path segment. */
	public function testAnAtOnlyInTheUserinfoKeepsTheHost(): void
	{
		$this->assertSame("https://host/\u{2026}/b", pfb_redact_url('https://user:p@ss@host/a/b'));
		$this->assertSame("host::module/\u{2026}/list.txt", pfb_redact_url('user:pass@host::module/SECRET/list.txt'));
	}

	public function testPlainUrlWithNoQueryOrUserinfoRoundTripsUnchanged(): void
	{
		$this->assertSame('https://h/p', pfb_redact_url('https://h/p'));
	}

	#[DataProvider('rsyncShorthandProvider')]
	public function testBareRsyncShorthandUserinfoIsRedacted(string $url, string $expected): void
	{
		// pfBlockerNG's own '[user@]host::module' rsync source form has no scheme
		// and no '//', so parse_url() reports no host for it either -- same
		// fallback path, same guarantee: no userinfo survives.
		$this->assertSame($expected, pfb_redact_url($url));
	}

	public static function rsyncShorthandProvider(): array
	{
		return [
			'user@ only'       => ['user@host::module', 'host::module'],
			'user:pass@ form'  => ['user:pass@host::module/path?x=1', 'host::module/path?[redacted]'],
			'no userinfo'      => ['host::module', 'host::module'],
		];
	}
}
