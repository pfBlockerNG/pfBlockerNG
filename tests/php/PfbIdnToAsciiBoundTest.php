<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * idn_to_ascii() normalisation cost grows faster than the input, so a feed row
 * or network-supplied name of any length must be refused before ICU sees it.
 * One wrapper (pfb_idn_to_ascii) caps the input at PFB_IDN_MAX_BYTES and every
 * caller goes through it.
 */
#[CoversFunction('pfb_idn_to_ascii')]
#[CoversFunction('pfb_idn_to_ascii_wildcard')]
final class PfbIdnToAsciiBoundTest extends TestCase
{
	private static function combiningMarkHost(int $pairs): string
	{
		return 'x' . str_repeat("\u{0323}\u{0301}", $pairs) . '.com';
	}

	public function testTheCapIsWellAboveAnyValidName(): void
	{
		$this->assertSame(1024, PFB_IDN_MAX_BYTES);
	}

	public function testAnOrdinaryIdnConvertsLikeTheNativeCall(): void
	{
		$this->assertSame(idn_to_ascii("b\u{00FC}cher.example"), pfb_idn_to_ascii("b\u{00FC}cher.example"));
		$this->assertSame('xn--bcher-kva.example', pfb_idn_to_ascii("b\u{00FC}cher.example"));
	}

	public function testFlagsAndVariantReachTheNativeCall(): void
	{
		$flags = IDNA_CHECK_CONTEXTJ | IDNA_NONTRANSITIONAL_TO_ASCII;
		$this->assertSame(
			idn_to_ascii("fa\u{00DF}.de", $flags, INTL_IDNA_VARIANT_UTS46),
			pfb_idn_to_ascii("fa\u{00DF}.de", $flags, INTL_IDNA_VARIANT_UTS46)
		);
	}

	public function testAnOverlongInputIsRefusedWithTheNativeFailureValue(): void
	{
		$this->assertFalse(pfb_idn_to_ascii(self::combiningMarkHost(600)));
		$this->assertFalse(pfb_idn_to_ascii(str_repeat('a', PFB_IDN_MAX_BYTES + 1)));
		// Soft hyphens are ignored by the conversion, so a name of exactly the cap (and one byte more)
		// is one the native call accepts: the cap is the only difference between the two.
		$pad    = str_repeat("\u{00AD}", (PFB_IDN_MAX_BYTES - strlen('aexample.com')) / 2);
		$atCap  = $pad . 'aexample.com';
		$overCap = $pad . 'aaexample.com';
		$this->assertSame(PFB_IDN_MAX_BYTES, strlen($atCap));
		$this->assertSame(PFB_IDN_MAX_BYTES + 1, strlen($overCap));
		$this->assertSame('aexample.com', idn_to_ascii($atCap));
		$this->assertSame('aexample.com', pfb_idn_to_ascii($atCap), 'an input at the cap reaches the native call');
		$this->assertNotFalse(idn_to_ascii($overCap));
		$this->assertFalse(pfb_idn_to_ascii($overCap), 'one byte over the cap is refused');
	}

	/** The native call raises on an empty name; a feed row can leave one, and an update pass must go on. */
	public function testAnEmptyNameGetsTheNativeFailureValue(): void
	{
		$this->assertFalse(pfb_idn_to_ascii(''));
		$this->assertFalse(pfb_idn_to_ascii('', IDNA_NONTRANSITIONAL_TO_ASCII));
	}

	public function testAnOverlongFeedRowIsDroppedByTheWildcardHelper(): void
	{
		// Soft hyphens are ignored by the conversion, so a row just over the cap converts to a name when
		// the native call sees it: only the cap makes the helper answer an empty string.
		$pad  = str_repeat("\u{00AD}", (PFB_IDN_MAX_BYTES - strlen('aexample.com')) / 2);
		$this->assertNotFalse(idn_to_ascii($pad . 'aaexample.com'), 'the native call would accept the row');
		$this->assertSame('', pfb_idn_to_ascii_wildcard('.' . $pad . 'aaexample.com'), 'one byte over the cap is dropped');
		$this->assertNotSame('', pfb_idn_to_ascii_wildcard('.' . $pad . 'aexample.com'), 'a row at the cap still converts');
		$this->assertSame('', pfb_idn_to_ascii_wildcard('.' . self::combiningMarkHost(131072)));
	}

	public function testNoCallerBypassesTheWrapper(): void
	{
		$root  = dirname(__DIR__, 2) . '/src';
		$bad   = [];
		$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS));
		foreach ($files as $f) {
			if (!preg_match('/\.(php|inc)$/', $f->getFilename())) {
				continue;
			}
			foreach (file($f->getPathname()) ?: [] as $i => $line) {
				if (preg_match('/(?<![\w])idn_to_ascii\s*\(/', $line) && !preg_match('/^\s*(\/\/|\*|#)/', $line)
				    && !str_contains($line, 'function pfb_idn_to_ascii')) {
					$bad[] = $f->getPathname() . ':' . ($i + 1);
				}
			}
		}
		// the wrapper's own native call is the single allowed one
		$this->assertCount(1, $bad, 'only the wrapper may call idn_to_ascii(): ' . implode(', ', $bad));
	}
}
