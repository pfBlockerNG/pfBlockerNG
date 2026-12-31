<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/** Issue #6676 -- the actions of a row of the Feeds page are plain icons, with their words for a mouse and for a screen reader. */
#[CoversFunction('pfb_feeds_rows_html')]
#[CoversFunction('pfb_feeds_add_html')]
#[CoversFunction('pfb_feeds_finder_html')]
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
		$actions = iterator_to_array($dom->querySelectorAll('td:last-child .pfb-action'));
		$this->assertSame(['Edit Mine', 'Delete Mine'], array_map(static fn($action): ?string => $action->getAttribute('title'), $actions));	// pfSense asks "Are you sure you wish to ...?" with the title
		foreach (array_combine(['fa-pencil', 'fa-trash-can'], $actions) as $icon => $action) {
			$this->assertSame($action->getAttribute('title'), $action->getAttribute('aria-label'));
			$this->assertSame(['pfb-action', 'fa-solid', $icon], explode(' ', $action->className), 'pfSense asks on a click on .fa-trash-can that is not .no-confirm');
		}
	}

	public function testAPredefinedFeedIsAddedWithAnIconToo(): void
	{
		$link = Dom\HTMLDocument::createFromString('<!DOCTYPE html>' . pfb_feeds_add_html('ipv4', 'id', 'cat', 'Add X to a group'), LIBXML_NOERROR)->querySelector('a');
		$this->assertSame(['pfb-action fa-solid fa-plus', 'Add X to a group', 'Add X to a group'], [$link->className, $link->getAttribute('title'), $link->getAttribute('aria-label')]);
	}

	/** pfSense's form rows have a <label> without `for`, which names nothing for a screen reader. */
	public function testTheSearchFieldsHaveTheNameOfTheirLabel(): void
	{
		$finder = Dom\HTMLDocument::createFromString('<!DOCTYPE html>' . pfb_feeds_finder_html(), LIBXML_NOERROR);
		$text = static fn(string $selector, callable $of): array => array_map($of, iterator_to_array($finder->querySelectorAll($selector)));
		$this->assertCount(6, $finder->querySelectorAll('label'));
		$this->assertSame($text('label', static fn($l): string => $l->textContent), $text('input, select', static fn($f): ?string => $f->getAttribute('aria-label')));
	}
}
