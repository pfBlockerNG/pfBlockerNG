<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * pfb_dnsbl_extract_host() -- issue #1119 (folded into #1117) extraction of the DNSBL
 * download/parse loop's `if (!$lite)` host-munging branch into a pure, unit-testable
 * helper. Pins the pipeline's load-bearing ORDER (CIDR whole-or-reject -> scheme strip -> '/'/'#'/'?'
 * truncation -> ';'-truncation -> trailing-port strip -> IPv6-unbracket LAST -- issue #938) and the
 * FALSE-propagation contract when pfb_dnsbl_scheme_line() rejects a strict-mode URL path. Strict mode
 * keeps a domain only as '<host>' or '<host>/' (issue #4272, DnsblStrictHostGrammarTest), so the
 * truncation steps below cut hosts in lenient mode and are strict-mode skips.
 */
#[CoversFunction('pfb_dnsbl_extract_host')]
final class PfbDnsblExtractHostTest extends TestCase
{
	private const STRICT_SKIPPED_NEAR_MISS = [
		'example.com/24', '/24', 'cdn.example.com/v1.2/3', 'example.com/path/setup_1.0/1',
		'example.com/1.2.3.4/24', '2001:db8::1%em0/64',
	];

	private string $parseErr = '';

	protected function setUp(): void
	{
		$this->parseErr = tempnam(sys_get_temp_dir(), 'pfbextracthost');
		@unlink($this->parseErr);
	}

	protected function tearDown(): void
	{
		if ($this->parseErr !== '' && is_file($this->parseErr)) {
			unlink($this->parseErr);
		}
	}

	private function extract(string $line, bool $strict, int &$skipped = 0): string|false
	{
		$skipped = 0;
		return pfb_dnsbl_extract_host($line, $strict, 'hdr', $line, 5, $this->parseErr, $skipped);
	}

	// -- scheme strip -----------------------------------------------------------------

	public function testSchemeStripLenientPermitsAnySchemeShape(): void
	{
		// Lenient (strict=FALSE) strips through the scheme separator ('://' before any '/', '?', '#') unconditionally, even a
		// non-RFC-3986 leading-digit scheme.
		$this->assertSame('d.com', $this->extract('http://d.com/path', FALSE));
		$this->assertSame('d.com', $this->extract('123://d.com', FALSE));
	}

	public function testSchemeStripStrictAcceptsRfc3986SchemeWithNoPath(): void
	{
		$this->assertSame('d.com', $this->extract('https://d.com', TRUE));
	}

	public function testSchemeStripStrictRejectsNonRfc3986SchemeAndRecordsSideEffects(): void
	{
		// Given: a leading-digit scheme, invalid under RFC 3986.
		$skipped = 0;
		$result  = $this->extract('123://d.com', TRUE, $skipped);

		// Then: the helper returns FALSE and the by-ref parse-error/skip-counter sinks
		// are updated -- the caller's `continue` depends on this contract.
		$this->assertFalse($result, 'a non-RFC-3986 scheme must be rejected in strict mode');
		$this->assertSame(1, $skipped, 'the per-feed skip counter must be incremented');
		$this->assertStringContainsString(
			'123://d.com',
			(string) file_get_contents($this->parseErr),
			'the rejected line must be recorded in the parse-error log'
		);
	}

	public function testSchemeStripStrictRejectsUrlPathAndRecordsSideEffects(): void
	{
		// A URL path survives past the scheme check itself (valid scheme) but is
		// rejected by pfb_dnsbl_strip_scheme()'s strict path-detection.
		$skipped = 0;
		$result  = $this->extract('http://d.com/path', TRUE, $skipped);

		$this->assertFalse($result, 'a URL path must be rejected in strict mode');
		$this->assertSame(1, $skipped);
		$this->assertStringContainsString('http://d.com/path', (string) file_get_contents($this->parseErr));
	}

	// -- '/', '#', '?' truncation (lenient; strict skips the line, issue #4272) --

	public function testSlashTruncation(): void
	{
		$this->assertSame('d.com', $this->extract('d.com/a/b', FALSE));
		$this->assertFalse($this->extract('d.com/a/b', TRUE));
	}

	public function testHashTruncation(): void
	{
		$this->assertSame('d.com', $this->extract('d.com#frag', FALSE));
		$this->assertFalse($this->extract('d.com#frag', TRUE));
	}

	public function testQuestionMarkTruncation(): void
	{
		$this->assertSame('d.com', $this->extract('d.com?q=1', FALSE));
		$this->assertFalse($this->extract('d.com?q=1', TRUE));
	}

	// -- ';' strstr-only truncation (issue #1237: the parse_url host-pick branch was
	// dropped -- every ';' line now takes the plain strstr-before-';' path) -----------------

	public function testSemicolonWithoutParseUrlHostFallsBackToStrstr(): void
	{
		// parse_url('d.com;jsessionid=x') has no scheme/authority marker, so it never
		// set 'host' even under the old code -- this shape was already strstr-only.
		$this->assertSame('d.com', $this->extract('d.com;jsessionid=x', FALSE));
		$this->assertFalse($this->extract('d.com;jsessionid=x', TRUE));
	}

	public function testSemicolonParamWithPortLikeSuffixIsTruncatedNotParsed(): void
	{
		// issue #1237: 'host;param:digits' used to hit parse_url()'s isset('host') branch,
		// which mis-parsed the ';param' remainder AS the authority -- e.g.
		// 'd.com;jsessionid=1:80' resolved to 'd.com;jsessionid=1' (still containing ';',
		// so pfb_filter() drops the whole line downstream). Plain strstr-before-';' now
		// yields the clean domain instead.
		$this->assertSame('d.com', $this->extract('d.com;jsessionid=1:80', FALSE));
		$this->assertFalse($this->extract('d.com;jsessionid=1:80', TRUE));
	}

	public function testSemicolonParamWithPortLikeSuffixShorterLabels(): void
	{
		$this->assertSame('evilhost', $this->extract('evilhost;x:99', FALSE));
		$this->assertFalse($this->extract('evilhost;x:99', TRUE));
		$this->assertSame('a', $this->extract('a;b:2', FALSE));
		$this->assertFalse($this->extract('a;b:2', TRUE));
	}

	public function testSemicolonSlashCombinationsUnaffectedByTruncationOrder(): void
	{
		// '/' truncation (an earlier pipeline step) already empties or shortens these
		// before the ';' step ever runs -- must stay unchanged by this fix.
		$this->assertSame('', $this->extract('//d.com;jsessionid=x', FALSE));
		$this->assertFalse($this->extract('//d.com;jsessionid=x', TRUE));
		$this->assertSame('d.com', $this->extract('d.com;jsessionid=1/extra', FALSE));
		$this->assertFalse($this->extract('d.com;jsessionid=1/extra', TRUE));
	}

	public function testSemicolonEdgeShapesTrailingAndLeading(): void
	{
		$this->assertSame('d.com', $this->extract('d.com;', FALSE));
		$this->assertFalse($this->extract('d.com;', TRUE));
		// Leading ';' truncates to an empty STRING in lenient mode, never FALSE (FALSE is reserved
		// for the strict rejects).
		$this->assertSame('', $this->extract(';x', FALSE));
		$this->assertFalse($this->extract(';x', TRUE));
	}

	public function testBracketedIpv6WithSemicolonUnaffectedByThisStep(): void
	{
		// parse_url() never sets 'host' for a bracketed-v6-plus-';' shape (only 'path'),
		// so the isset branch was already dead here -- confirms the v6 axis is untouched.
		$this->assertSame('2604:2dc0::', $this->extract('[2604:2dc0::];x', FALSE));
		$this->assertSame('2604:2dc0::', $this->extract('[2604:2dc0::];x', TRUE));
	}

	// -- a ';' inside the host of a row that carries '://' is a parse error ---------------------

	public function testSemicolonInTheHostOfASchemeRowIsRefusedInBothModes(): void
	{
		foreach ([FALSE, TRUE] as $strict) {
			$this->assertFalse($this->extract('https://bank.example.org;.phish.example.net/', $strict));
			$this->assertFalse($this->extract('http://d.com;jsessionid=1:80', $strict));
		}
		$this->assertSame('d.com', $this->extract('http://d.com/a;b', FALSE));
	}

	public function testASchemeLessSemicolonRowStillCutsAtTheSemicolon(): void
	{
		$this->assertSame('other1.com', $this->extract('other1.com;2024-01-01;malware', FALSE));
		$this->assertSame('1.2.3.4', $this->extract('1.2.3.4;x', FALSE));
		$this->assertSame('1.2.3.4', $this->extract('1.2.3.4;x', TRUE));
	}

	public function testTheRefusedSemicolonRowIsLogged(): void
	{
		$this->extract('http://bank.example.org;.other.example.net/', FALSE);
		$this->assertStringContainsString('bank.example.org;.other.example.net', (string) file_get_contents($this->parseErr));
	}

	// -- trailing port (IPv6-safe) -------------------------------------------------------

	public function testTrailingPortIsStripped(): void
	{
		$this->assertSame('d.com', $this->extract('d.com:8080', FALSE));
		$this->assertFalse($this->extract('d.com:8080', TRUE));
	}

	public function testBareIpv6LiteralTrailingHextetIsNotMangled(): void
	{
		// is_ipaddrv6() gates pfb_strip_trailing_port() -- a bare v6 literal's final
		// hextet must survive, unlike a real ':<port>' suffix.
		$this->assertSame('2604:2dc0::', $this->extract('2604:2dc0::', FALSE));
		$this->assertSame('2604:2dc0::', $this->extract('2604:2dc0::', TRUE));
	}

	// -- IPv6 unbracket (LAST -- issue #938) ---------------------------------------------

	public function testBracketedIpv6IsUnwrappedLast(): void
	{
		$this->assertSame('2604:2dc0::', $this->extract('[2604:2dc0::]', FALSE));
		$this->assertSame('2604:2dc0::', $this->extract('[2604:2dc0::]', TRUE));
	}

	// -- scheme-less bare domain identity -------------------------------------------------

	public function testBareDomainIdentityAcrossHyphenUnderscoreDigitLabels(): void
	{
		foreach (['my-domain.com', 'my_domain-2_test.example.com', '123.example.com'] as $domain) {
			$this->assertSame($domain, $this->extract($domain, FALSE), "{$domain} lenient");
			$this->assertSame($domain, $this->extract($domain, TRUE), "{$domain} strict");
		}
	}

	// -- IDN raw bytes passthrough (no punycode conversion here) --------------------------

	public function testRawUtf8LabelIsPassedThroughUnconverted(): void
	{
		// idn_to_ascii() conversion happens LATER in the download loop, outside this
		// helper -- a raw non-ASCII UTF-8 label must survive byte-for-byte.
		$raw = "\xE4\xBE\x8B\xE3\x81\x88.com";
		$this->assertSame($raw, $this->extract($raw, FALSE));
		$this->assertSame($raw, $this->extract($raw, TRUE));
	}

	// -- empty result after truncation -----------------------------------------------------

	public function testTruncationToEmptyStringReturnsEmptyNotFalse(): void
	{
		// '?foo' truncates entirely at the '?' step -- the real (pinned) result is an
		// empty STRING, not FALSE (FALSE is reserved for the scheme-reject contract).
		$this->assertSame('', $this->extract('?foo', FALSE));
	}

	// -- ordering invariant: scheme -> trunc -> ';' -> port -> unbracket ------------------

	public function testOrderingInvariantSchemeBeforeTruncationBeforePortStrip(): void
	{
		$this->assertSame('d.com', $this->extract('https://d.com:8080/p#f?q', FALSE));
	}

	public function testOrderingInvariantHoldsUnderStrictRejection(): void
	{
		// The same shape, but strict mode: the scheme is valid, yet the '/p' remainder
		// after the port is a URL path -- rejected before any trunc/port/unbracket step
		// runs, proving scheme-check happens FIRST.
		$skipped = 0;
		$result  = $this->extract('https://d.com:8080/p#f', TRUE, $skipped);
		$this->assertFalse($result);
		$this->assertSame(1, $skipped);
	}

	public function testOptionsTailAtSignIsNotUserinfo(): void
	{
		// '@' after the first '^' is option text; it must not replace the host.
		foreach ([TRUE, FALSE] as $strict) {
			$this->assertSame('1.2.3.4', $this->extract('://1.2.3.4^$domain=a@9.9.9.9', $strict));
			$this->assertNotSame('9.9.9.9', $this->extract('://1.2.3.4^x@9.9.9.9', $strict));
		}
	}

	// -- issue #3366: scheme-less '<canonical IP>/<valid mask>' is returned whole; a bad mask or a
	// non-canonical numeric network is a parse error --

	/** @return array<string, array{string, bool, string}> */
	public static function plainCidrHonoredProvider(): array
	{
		$lines = [
			'192.168.1.0/24', '192.168.1.5/24', '192.168.1.0/32', '1.2.3.4/0', '2001:db8::/32',
			'2001:db8::1/128', '::/0', '::ffff:192.168.1.0/120',
		];
		// A leading-zero mask is returned with its canonical spelling.
		$lines = array_combine($lines, $lines) + [
			'192.168.1.0/024' => '192.168.1.0/24',
			'192.168.1.0/08' => '192.168.1.0/8',
			'2001:db8::/032' => '2001:db8::/32',
			// A zero-padded all-decimal dotted quad is read as decimal (the IP-feed rule).
			'192.168.001.0/24' => '192.168.1.0/24',
			'192.168.010.0/24' => '192.168.10.0/24',
			'010.0.0.0/8' => '10.0.0.0/8',
			'192.168.08.0/24' => '192.168.8.0/24',
			'192.168.010.5/024' => '192.168.10.5/24',
			'0192.168.1.0/24' => '192.168.1.0/24',
			// An empty-scheme anchor keeps its CIDR whole (a scheme-bearing URL's path is still cut).
			'://192.168.1.0/24' => '192.168.1.0/24',
			'://10.0.0.0/8^' => '10.0.0.0/8',
			'://192.168.010.0/24^$important' => '192.168.10.0/24',
			// issue #5640: a port at the very end of a scheme-less network row is a port, as after an address.
			'192.168.1.0/24:80' => '192.168.1.0/24',
			'192.168.1.0/24:1' => '192.168.1.0/24',
			'192.168.1.0/24:65535' => '192.168.1.0/24',
			'192.168.010.0/24:443' => '192.168.10.0/24',
			// A port is its digits as a number, as after an address: ':080' is port 80.
			'192.168.1.0/24:080' => '192.168.1.0/24',
			'2001:db8::/32:80' => '2001:db8::/32',
		];
		$rows = [];
		foreach ($lines as $line => $expected) {
			foreach ([TRUE, FALSE] as $strict) {
				$rows[$line . ($strict ? ' strict' : ' lenient')] = [$line, $strict, $expected];
			}
		}
		return $rows;
	}

	#[DataProvider('plainCidrHonoredProvider')]
	public function testPlainCidrLineIsReturnedWholeWithNoParseError(string $line, bool $strict, string $expected): void
	{
		$skipped = 0;
		$this->assertSame($expected, $this->extract($line, $strict, $skipped));
		$this->assertSame(0, $skipped);
		$this->assertFileDoesNotExist($this->parseErr);
	}

	/** @return array<string, array{string, bool}> */
	public static function plainCidrRejectProvider(): array
	{
		$lines = [
			'192.168.1.0/99', '192.168.1.0/' . str_repeat('9', 5000), '192.168.1.0/00000000000000000000024', 'fe80::1%em0/64', '2001:db8::/129', '::ffff:192.168.1.0/999',
			'192.168.256.0/24', '000.0.0.0/8', '0xc0.0xa8.1.0/24', '3232235876/24', '192.168.1/24', '999.1.1.1/24',
			// An empty-scheme anchor takes the same CIDR rules; the host is not collected without its mask.
			'://10.0.0.0/33^', '://192.168.1/24^',
			// issue #5640: a network row with an empty port or one that is no port, or a bad network before a port.
			'192.168.1.0/24:', '192.168.1.0/24:0', '192.168.1.0/24:65536', '192.168.1.0/24:99999',
			'192.168.1.0/33:80', '2001:db8::/129:80', '192.168.256.0/24:80',
		];
		$rows = [];
		foreach ($lines as $line) {
			foreach ([TRUE, FALSE] as $strict) {
				$rows[substr($line, 0, 40) . ($strict ? ' strict' : ' lenient')] = [$line, $strict];
			}
		}
		return $rows;
	}

	#[DataProvider('plainCidrRejectProvider')]
	public function testBadMaskOrNonCanonicalNetworkIsRejectedWithParseErrorAndNoSkipCount(string $line, bool $strict): void
	{
		$skipped = 0;
		$result  = $this->extract($line, $strict, $skipped);

		$this->assertFalse($result);
		$this->assertSame(0, $skipped, 'the strict-path skip counter must not be bumped');
		$this->assertStringContainsString(substr($line, 0, 40), (string) file_get_contents($this->parseErr));
	}

	/** @return array<string, array{string, string, bool}> */
	public static function plainCidrControlProvider(): array
	{
		$controls = [
			'192.168.1.0/' => '192.168.1.0', '192.168.1.0/abc' => '192.168.1.0', '192.168.1.0/24/' => '192.168.1.0',
			'192.168.1.0/24#x' => '192.168.1.0', '192.168.1.0/+24' => '192.168.1.0', '192.168.1.0//24' => '192.168.1.0',
			'192.168.1.0/24;x' => '192.168.1.0', '192.168.1.0/24?x' => '192.168.1.0',
			"192.168.1.0/2\u{FF14}" => '192.168.1.0', '192.168.1.0/24^' => '192.168.1.0', '192.168.1.0/-1' => '192.168.1.0',
			'192.168.1.0/ 24' => '192.168.1.0',
			'http://192.168.1.0/24' => '192.168.1.0',
			'192.168.1.0:80/24' => '192.168.1.0',
			'3232235876/' => '3232235876', '[2001:db8::]/32' => '2001:db8::',
			// issue #5640: only a port at the very end counts; in brackets, or after a scheme, '/<digits>' is a path.
			'192.168.1.0/24:8080/x' => '192.168.1.0', '192.168.1.0/24:80/' => '192.168.1.0', '192.168.1.0/24:80x' => '192.168.1.0',
			'[2001:db8::]/32:80' => '2001:db8::', 'http://192.168.1.0/24:80' => '192.168.1.0',
			// Two ports are no port: the network row is not honoured, with or without an empty scheme.
			'192.168.1.0/24:80:80' => '192.168.1.0', '://192.168.1.0/24:80:80' => '192.168.1.0',
			// Unchanged here: an empty-scheme anchor names the network, so a port outside 1-65535 still loads it.
			'://192.168.1.0/24:65536' => '192.168.1.0/24', '://192.168.1.0/24:0' => '192.168.1.0/24',
			'example.com/24' => 'example.com', '/24' => '',
			'cdn.example.com/v1.2/3' => 'cdn.example.com', 'example.com/path/setup_1.0/1' => 'example.com',
			'example.com/1.2.3.4/24' => 'example.com',
			'2001:db8::1%em0/64' => '2001:db8::1%em0',
		];
		$rows = [];
		foreach ($controls as $line => $expected) {
			foreach ([TRUE, FALSE] as $strict) {
				// issue #4272: strict skips a domain followed by a path (testStrictModeSkipsNearMissDomainShapes).
				if ($strict && in_array($line, self::STRICT_SKIPPED_NEAR_MISS, TRUE)) {
					continue;
				}
				$rows[$line . ($strict ? ' strict' : ' lenient')] = [$line, $expected, $strict];
			}
		}
		return $rows;
	}

	#[DataProvider('plainCidrControlProvider')]
	public function testNearMissCidrShapesKeepTodaysResult(string $line, string $expected, bool $strict): void
	{
		$skipped = 0;
		$this->assertSame($expected, $this->extract($line, $strict, $skipped));
		$this->assertSame(0, $skipped);
		$this->assertFileDoesNotExist($this->parseErr, 'the CIDR rules must not fire for a near-miss shape');
	}

	/** issue #4272: Allow Ports keeps a port only after a domain -- a bare ':<port>' is a skipped line. */
	public function testAllowPortsSkipsAPortWithNoDomain(): void
	{
		$skipped = 0;
		$this->assertFalse(pfb_dnsbl_extract_host(':65535', TRUE, 'hdr', ':65535', 5, $this->parseErr, $skipped, TRUE));
		$this->assertSame(1, $skipped, 'a bare port must be counted as a strict skip');
	}

	/** issue #4272: Allow Ports keeps only a real port, 1-65535. */
	public function testAllowPortsKeepsOnlyARealPort(): void
	{
		foreach (['example.com:1', 'example.com:65535'] as $line) {
			$skipped = 0;
			$this->assertSame('example.com', pfb_dnsbl_extract_host($line, TRUE, 'hdr', $line, 5, $this->parseErr, $skipped, TRUE), $line);
		}
		foreach (['example.com:0', 'example.com:00', 'example.com:65536', 'example.com:99999'] as $line) {
			$skipped = 0;
			$this->assertFalse(pfb_dnsbl_extract_host($line, TRUE, 'hdr', $line, 5, $this->parseErr, $skipped, TRUE), $line);
			$this->assertSame(1, $skipped, "{$line} must be counted as a strict skip");
		}
	}

	/** Issue #5448: Allow Ports keeps a bracketed IPv6 URL host and does not count a skip. */
	public function testAllowPortsKeepsABracketedIpv6UrlHost(): void
	{
		$line = 'http://[2001:db8::7]/a/b';
		$skipped = 0;
		$this->assertSame('2001:db8::7', pfb_dnsbl_extract_host($line, TRUE, 'hdr', $line, 5, $this->parseErr, $skipped, TRUE));
		$this->assertSame(0, $skipped);
	}

	public function testStrictModeSkipsNearMissDomainShapes(): void
	{
		foreach (self::STRICT_SKIPPED_NEAR_MISS as $line) {
			$skipped = 0;
			$this->assertFalse($this->extract($line, TRUE, $skipped), "strict {$line}");
			$this->assertSame(1, $skipped, "strict {$line} must be counted as a strict skip");
		}
	}

	// -- issue #3408: a trailing-dot IPv4 prefix is never short-form filled; an empty-scheme anchor
	// with exactly three octets lists its /24, every other prefix form is a parse error --

	/** @return array<string, array{string, bool, string}> */
	public static function emptySchemePrefixProvider(): array
	{
		$lines = [
			'://5.8.67.' => '5.8.67.0/24',
			'://199.191.50.' => '199.191.50.0/24',
			'://5.8.67.^' => '5.8.67.0/24',
			'://5.8.67.^$important' => '5.8.67.0/24',
			'://05.008.067.' => '5.8.67.0/24',
			'://255.255.255.' => '255.255.255.0/24',
			// A full quad keeps its trailing-dot spelling's address.
			'://1.2.3.4.' => '1.2.3.4',
		];
		$rows = [];
		foreach ($lines as $line => $expected) {
			foreach ([TRUE, FALSE] as $strict) {
				$rows[$line . ($strict ? ' strict' : ' lenient')] = [$line, $strict, $expected];
			}
		}
		return $rows;
	}

	#[DataProvider('emptySchemePrefixProvider')]
	public function testEmptySchemeTrailingDotPrefixIsItsSlash24(string $line, bool $strict, string $expected): void
	{
		$skipped = 0;
		$this->assertSame($expected, $this->extract($line, $strict, $skipped));
		$this->assertSame(0, $skipped);
		$this->assertFileDoesNotExist($this->parseErr);
	}

	/** @return array<string, array{string, bool}> */
	public static function trailingDotPrefixRejectProvider(): array
	{
		$rows = [];
		foreach (['://5.68.', '://5.', '://0x05.8.67.', '://256.8.67.', '://5.256.67.', '://5.8.256.', '://5.8.67.:80', '://0005.8.67.', '://000.000.000.'] as $line) {
			foreach ([TRUE, FALSE] as $strict) {
				$rows[$line . ($strict ? ' strict' : ' lenient')] = [$line, $strict];
			}
		}
		return $rows;
	}

	#[DataProvider('trailingDotPrefixRejectProvider')]
	public function testOtherTrailingDotPrefixesAreRejectedWithParseError(string $line, bool $strict): void
	{
		$skipped = 0;
		$this->assertFalse($this->extract($line, $strict, $skipped), "line {$line}");
		$this->assertSame(0, $skipped);
		$this->assertStringContainsString($line, (string) file_get_contents($this->parseErr));
	}

	/** The /24 rule needs the trailing dot: without it '5.8.67' stays the WHATWG short form. */
	public function testThreeOctetsWithoutTrailingDotKeepTheShortFormFill(): void
	{
		foreach ([TRUE, FALSE] as $strict) {
			$this->assertSame('5.8.0.67', $this->extract('://5.8.67', $strict), 'strict=' . var_export($strict, TRUE));
		}
	}

	/** @return array<string, array{string, string|false}> */
	public static function networkRowPortAllowPortsProvider(): array
	{
		return [
			'network, port'        => ['192.168.1.0/24:80', '192.168.1.0/24'],
			'IPv6 network, port'   => ['2001:db8::/32:80', '2001:db8::/32'],
			'network, empty port'  => ['192.168.1.0/24:', FALSE],
			'network, bad port'    => ['192.168.1.0/24:99999', FALSE],
			'bad prefix, port'     => ['192.168.1.0/33:80', FALSE],
			'network, port, path'  => ['192.168.1.0/24:8080/x', '192.168.1.0'],
			'bracketed IPv6, port' => ['[2001:db8::]/32:80', '2001:db8::'],
		];
	}

	/** issue #5640: Allow Ports reads a network row with a port as the other modes do. */
	#[DataProvider('networkRowPortAllowPortsProvider')]
	public function testAllowPortsReadsANetworkRowWithAPortAsTheOtherModes(string $line, string|false $expected): void
	{
		$skipped = 0;
		$this->assertSame($expected, pfb_dnsbl_extract_host($line, TRUE, 'hdr', $line, 5, $this->parseErr, $skipped, TRUE));
		$this->assertSame($expected === FALSE, is_file($this->parseErr), 'a refused row is logged, a loaded one is not');
	}
}
