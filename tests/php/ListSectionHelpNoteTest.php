<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Toggle-to-list pointers: DNSBL lists are JS-hidden until enabled; IP suppression is not.
 */
final class ListSectionHelpNoteTest extends TestCase
{
	public function testHiddenUntilEnabledUsesAppearsWhenEnabled(): void
	{
		$note = pfb_text_html('dnsbl.list_section.help', ['section' => 'Regex List']);
		$this->assertStringContainsString('<strong>Regex List</strong> section below', $note);
		$this->assertStringContainsString('appears when this is enabled', $note);
	}

	/** @return array<string, array{string, string}> the control, and the title of the section that its script shows */
	public static function toggles(): array
	{
		return [
			'No AAAA'       => ['pfb_noaaaa', 'No AAAA List'],
			'TLD Allow'     => ['tld_allow', 'TLD Allow List'],
			'TLD wildcards' => ['tld_wildcard', 'TLD Exclusion List'],
		];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('toggles')]
	public function testDnsblTogglesNameTheSectionsTheJsShows(string $id, string $title): void
	{
		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php');
		$this->assertSame(
			1,
			preg_match("/(?:new Form_Checkbox\(\s*'{$id}',|\\\${$id}_text = )(?:(?!new Form_).)*?pfb_text_html\('dnsbl\.list_section\.help', \['section' => pfb_text\('([^']+)'\)\]\)/s", $source, $note),
			"{$id} must point at its list section"
		);
		$this->assertSame($title, pfb_text($note[1]));
		$this->assertStringContainsString("new Form_Section(pfb_text('{$note[1]}')", $source, 'the note must name a section of the same page');
	}

	public function testNoOtherControlNamesASection(): void
	{
		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php');
		$this->assertSame(count(self::toggles()), substr_count($source, 'dnsbl.list_section.help'));
	}
}
