<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * pfb_to_utf8() -- the one converter for untrusted text of unknown encoding:
 * fixed encoding allow-list, strict detection, and an embedded NUL byte fails
 * closed (NULL, the caller skips the item).
 */
#[CoversFunction('pfb_to_utf8')]
final class PfbToUtf8Test extends TestCase
{
	public function testRejectsEmbeddedNul(): void
	{
		$this->assertNull(pfb_to_utf8("b\xC3\xBC\0cher.de"));
		$this->assertNull(pfb_to_utf8("exa\0mple.com"));
		$this->assertNull(pfb_to_utf8("\0"));
	}

	/** @return array<string, array{string}> */
	public static function nulFreeProvider(): array
	{
		return [
			'ascii' => ['example.com'],
			'utf8' => ["b\xC3\xBCcher.de"],
			'latin1' => ["b\xFCcher.de"],
			'invalid utf8' => ["\xC3\x28.com"],
			'empty' => [''],
			'control' => ["\t x"],
		];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('nulFreeProvider')]
	public function testMatchesLegacyConversionForNulFreeInput(string $in): void
	{
		$legacy = mb_convert_encoding($in, 'UTF-8', mb_detect_encoding($in, 'UTF-8, ASCII, ISO-8859-1'));
		$this->assertSame($legacy, pfb_to_utf8($in));
	}

	public function testLatin1IsConvertedToUtf8(): void
	{
		$this->assertSame("b\xC3\xBCcher.de", pfb_to_utf8("b\xFCcher.de"));
	}

	public function testOutputIsValidUtf8(): void
	{
		$out = pfb_to_utf8("\xFF\xFE");
		$this->assertNotNull($out);
		$this->assertTrue(mb_check_encoding($out, 'UTF-8'));
	}
}
