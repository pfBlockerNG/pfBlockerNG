<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/** Issue #6676 -- the actions of a row of the Feeds page are icons of one width, with their words for a mouse and for a screen reader. */
#[CoversFunction('pfb_feeds_rows_html')]
final class FeedsPageActionsTest extends TestCase
{
	private array $prior;

	protected function setUp(): void
	{
		$this->prior = $GLOBALS['config'] ?? [];
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->prior;
	}

	public function testTheActionsAreIconsWithTheirWordsForThoseWhoNeedThem(): void
	{
		config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS['ipv4'] . '/config',
			[['id' => '11111111-1111-4111-8111-111111111111', 'name' => 'Mine', 'url' => 'https://mine.example/l', 'format' => 'auto', 'state' => 'Enabled', 'cron' => 'EveryDay']]);
		$dom = Dom\HTMLDocument::createFromString('<!DOCTYPE html><table>' . pfb_feeds_rows_html('ipv4') . '</table>', LIBXML_NOERROR);
		$actions = $dom->querySelectorAll('td:last-child .btn');
		$this->assertSame(['Edit Mine', 'Delete Mine'], array_map(static fn($b): string => $b->getAttribute('title'), iterator_to_array($actions)));
		foreach ($actions as $action) {
			$this->assertSame($action->getAttribute('title'), $action->getAttribute('aria-label'));
			$this->assertNotNull($action->querySelector('i.fa-fw[aria-hidden=true]'));
			// pfSense asks "Are you sure you wish to ...?" with the text of the button, and without one with its value, the ID.
			$this->assertSame($action->textContent, $action->querySelector('.sr-only')?->textContent);
			$this->assertNotSame('', $action->textContent);
		}
	}
}
