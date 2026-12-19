<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * drill prints a CNAME target in RFC 1035 presentation format: a byte outside printable ASCII as '\DDD' (three decimal
 * digits) and a special character as '\X'. The Alerts whitelist reads each target back as the name it is
 * (pfb_alerts_cname_target()): the escapes of each label decode to its bytes, and a Unicode name is given in the punycode
 * form the whitelist and the TLD Exclusion list hold once read. A target that is not a usable name has no name; the page
 * and the log show every target only in an escaped form made of ASCII letters, digits, '_', '-', '.' and '\DDD'.
 * A fullwidth character the punycode conversion maps to ASCII punctuation ('<', '&', '"', '#', '=') leaves no usable name, so
 * such a target is only ever shown escaped, whatever the Public Suffix List says or whether it can be read.
 */
#[CoversFunction('pfb_alerts_cname_target')]
final class AlertsCnameTargetPresentationTest extends TestCase
{
	/** @return array<string, array{string, ?string, string}> drill's text, the name read back (NULL: not usable), the shown form */
	public static function targets(): array
	{
		return [
			'plain ASCII is unchanged'              => ['cdn.example.net', 'cdn.example.net', 'cdn.example.net'],
			'plain ASCII keeps its case'            => ['CDN.Example.net', 'CDN.Example.net', 'CDN.Example.net'],
			'a decimal escape of an ASCII letter'   => ['a\098c.example', 'abc.example', 'abc.example'],
			'UTF-8 bytes become punycode'           => ['b\195\188cher.example', 'xn--bcher-kva.example', 'b\195\188cher.example'],
			'upper-case UTF-8 becomes lower case'   => ['B\195\156CHER.example', 'xn--bcher-kva.example', 'B\195\156CHER.example'],
			'an escaped dot inside a label'         => ['a\.b.example', NULL, 'a\046b.example'],
			'an escaped dot as a decimal escape'    => ['a\046b.example', NULL, 'a\046b.example'],
			'a Unicode full stop inside a label'    => ['a\239\188\142b.example', NULL, 'a\239\188\142b.example'],
			'bytes that are not UTF-8'              => ['b\255cher.example', NULL, 'b\255cher.example'],
			'an escaped special character'          => ['a\(b.example', NULL, 'a\040b.example'],
			'a space'                               => ['a\032b.example', NULL, 'a\032b.example'],
			'text that is not a name'               => ['bad&savemsg=x', NULL, 'bad\038savemsg\061x'],
			'a decimal escape above 255'            => ['a\256.example', NULL, 'a\092256.example'],
			'a decimal escape short of 3 digits'    => ['a\12.example', NULL, 'a\09212.example'],
			'a backslash at the end'                => ['example\\', NULL, 'example\092'],
			'fullwidth < in one label'              => ['a\239\188\156b', NULL, 'a\239\188\156b'],
			'fullwidth < in a longer name'          => ['a\239\188\156b.example', NULL, 'a\239\188\156b.example'],
			'fullwidth & in one label'              => ['a\239\188\134b', NULL, 'a\239\188\134b'],
			'fullwidth & in a longer name'          => ['a\239\188\134b.example', NULL, 'a\239\188\134b.example'],
			'fullwidth " in one label'              => ['a\239\188\130b', NULL, 'a\239\188\130b'],
			'fullwidth " in a longer name'          => ['a\239\188\130b.example', NULL, 'a\239\188\130b.example'],
			'fullwidth # in one label'              => ['a\239\188\131b', NULL, 'a\239\188\131b'],
			'fullwidth # in a longer name'          => ['a\239\188\131b.example', NULL, 'a\239\188\131b.example'],
			'fullwidth = in one label'              => ['a\239\188\157b', NULL, 'a\239\188\157b'],
			'fullwidth = in a longer name'          => ['a\239\188\157b.example', NULL, 'a\239\188\157b.example'],
		];
	}

	#[DataProvider('targets')]
	public function testDrillsTextIsReadBackAsTheNameItIs(string $presented, ?string $name, string $shown): void
	{
		$this->assertSame(['name' => $name, 'shown' => $shown], pfb_alerts_cname_target($presented), $presented);
	}

	/**
	 * Given  a target whose bytes are a Unicode name with no punycode form (a joiner the context rules refuse)
	 * When   it is read back
	 * Then   it stays the Unicode name, for the suffix check to name as one that cannot be checked
	 */
	public function testAUnicodeNameWithNoPunycodeFormStaysUnicode(): void
	{
		$noPunycode = "a\u{200D}b.com";
		$this->assertFalse(idn_to_ascii($noPunycode, IDNA_CHECK_CONTEXTJ | IDNA_NONTRANSITIONAL_TO_ASCII), 'fixture: conversion fails');

		$this->assertSame(['name' => $noPunycode, 'shown' => 'a\226\128\141b.com'], pfb_alerts_cname_target('a\226\128\141b.com'));
	}
}
