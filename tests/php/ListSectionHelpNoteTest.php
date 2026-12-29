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
		$note = pfb_list_section_help_note(['Regex List']);
		$this->assertStringContainsString('<strong>Regex List</strong> section below', $note);
		$this->assertStringContainsString('appears when this is enabled', $note);
	}

	public function testTwoSectionsUseAppearAndAnd(): void
	{
		$note = pfb_list_section_help_note(['TLD Exclusion List', 'TLD Blacklist']);
		$this->assertStringContainsString('<strong>TLD Exclusion List</strong>', $note);
		$this->assertStringContainsString('and <strong>TLD Blacklist</strong> sections below', $note);
		$this->assertStringContainsString('appear when this is enabled', $note);
	}

	public function testDnsblTogglesNameTheSectionsTheJsShows(): void
	{
		$source = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php');
		$this->assertNotFalse($source);
		$pairs = [
			'pfb_regex' => "pfb_list_section_help_note(['Regex List'])",
			'pfb_noaaaa' => "pfb_list_section_help_note(['no-AAAA List'])",
			'tld_allow' => "pfb_list_section_help_note(['TLD Allow list'])",
			'tld_wildcard' => "pfb_list_section_help_note(['TLD Exclusion List', 'TLD Blacklist'])",
		];
		foreach ($pairs as $id => $call) {
			$this->assertStringContainsString($call, $source, "{$id} must point at its list section(s)");
		}
	}

	public function testEveryNotedTitleIsAFormSectionOnTheSamePage(): void
	{
		$pages = [
			dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php',
		];
		$titles = [];
		foreach ($pages as $path) {
			$source = file_get_contents($path);
			$this->assertNotFalse($source, $path);
			$this->assertGreaterThan(
				0,
				preg_match_all(
					"/pfb_list_section_help_note\(\[(.*?)\]\)/s",
					$source,
					$calls
				),
				basename($path) . ' must call pfb_list_section_help_note'
			);
			foreach ($calls[1] as $inner) {
				// a title is a literal, or the key of a text
				preg_match_all("/pfb_text\('[^']+'\)|'[^']+'/", $inner, $named);
				foreach ($named[0] as $title) {
					$titles[$path][] = $title;
					$this->assertStringContainsString(
						"new Form_Section({$title}",
						$source,
						"note title {$title} must be a Form_Section on " . basename($path)
					);
				}
			}
		}
		$flat = array_merge(...array_values($titles));
		$this->assertCount(5, $flat, 'four toggles name five sections');
	}
}
