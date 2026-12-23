<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5249: pfb_hsc() takes the soft hyphen (U+00AD) out of a Reports cell. Reports shows it as nothing, so a
 * value holding one would look like a different value (`NX<U+00AD>DOMAIN` next to `NXDOMAIN`).
 */
#[CoversFunction('pfb_hsc')]
final class AlertsSoftHyphenStripTest extends TestCase
{
	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/AlertsPageLoader.php';
		pfb_test_load_alerts_page_functions();
	}

	/** @return array<string, array{0: string, 1: string}> logged value => rendered cell */
	public static function softHyphenValues(): array
	{
		return [
			'record text'          => ["NX\u{00AD}DOMAIN", 'NXDOMAIN'],
			'query name'           => ["ex\u{00AD}ample.com", 'example.com'],
			'leading and trailing' => ["\u{00AD}a.example\u{00AD}", 'a.example'],
			'next to HTML'         => ["<b>\u{00AD}&", '&lt;b&gt;&amp;'],
		];
	}

	#[DataProvider('softHyphenValues')]
	public function testSoftHyphenIsStripped(string $logged, string $cell): void
	{
		$this->assertSame($cell, pfb_hsc($logged));
	}

	/** Its Latin-1 neighbours are text, and stay. */
	public function testNeighbouringCharactersStay(): void
	{
		$this->assertSame("a\u{00AC}b\u{00AE}c", pfb_hsc("a\u{00AC}b\u{00AE}c"));
	}
}
