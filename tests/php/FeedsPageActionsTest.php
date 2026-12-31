<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/** Issue #6676 -- the actions of a row of the Feeds page are plain icons, with their words for a mouse and for a screen reader. */
#[CoversFunction('pfb_feeds_rows_html')]
#[CoversFunction('pfb_feed_title')]
#[CoversFunction('pfb_feed_name_line_html')]
#[CoversFunction('pfb_feed_account_html')]
#[CoversFunction('pfb_feed_address_html')]
#[CoversFunction('pfb_feeds_add_html')]
#[CoversFunction('pfb_feeds_finder_html')]
final class FeedsPageActionsTest extends TestCase
{
	private const KEY = '22222222-2222-4222-8222-222222222222';
	private const CUT = '55555555-5555-4555-8555-555555555555';
	private const DEAD = '66666666-6666-4666-8666-666666666666';
	private const DEAD_CUT = '77777777-7777-4777-8777-777777777777';
	private const ENDED_CUT = '88888888-8888-4888-8888-888888888888';
	private const NOTED_CUT = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
	private array $prior;

	protected function setUp(): void
	{
		$this->prior = array_intersect_key($GLOBALS, ['config' => 1, 'pfb' => 1]);
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['feeds'] = (string) tempnam(sys_get_temp_dir(), 'pfb_feeds_');
		file_put_contents($GLOBALS['pfb']['feeds'], pfb_test_feeds_bundle(['credentials' => ['paid' => ['label' => ['i18n' => 'd'], 'register' => 'https://paid.example/', 'fields' => ['token' => ['label' => ['i18n' => 'd'], 'secret' => TRUE]]]],
			'ipv4' => ['G' => ['description' => ['i18n' => 'd'], 'cron' => 'EveryDay', 'feeds' => [
				['id' => self::KEY, 'header' => 'Key', 'url' => 'https://key.example/?k=_API_KEY_', 'feed' => 'Key', 'register' => 'https://key.example/register',
					'alternate' => [['id' => self::CUT, 'header' => 'Key_30d', 'url' => 'https://key.example/30d'], ['id' => self::ENDED_CUT, 'header' => 'Key_7d', 'url' => 'https://key.example/7d', 'status' => 'discontinued']]],
				['id' => self::DEAD, 'header' => 'Dead', 'url' => 'https://dead.example/', 'feed' => 'Dead', 'status' => 'discontinued', 'info' => [['i18n' => 'gone']],
					'alternate' => [['id' => self::DEAD_CUT, 'header' => 'Dead_30d', 'url' => 'https://dead.example/30d'], ['id' => self::NOTED_CUT, 'header' => 'Dead_7d', 'url' => 'https://dead.example/7d', 'info' => [['i18n' => 'own']]]]]]]], 'ipv6' => [], 'dnsbl' => []], ['en' => ['d' => 'D', 'gone' => 'Its <provider> closed.', 'own' => 'Its own note.']]));
	}

	protected function tearDown(): void
	{
		unlink($GLOBALS['pfb']['feeds']);
		$GLOBALS['config'] = $this->prior['config'] ?? [];
		$GLOBALS['pfb'] = $this->prior['pfb'];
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

	/** Issue #4232: the download of such a feed goes on, so the page has to say it. */
	public function testAFeedThatTheCatalogCallsDiscontinuedIsMarked(): void
	{
		config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS['ipv4'] . '/config', array_map(static fn(array $feed): array => $feed + ['format' => 'auto', 'state' => 'Enabled', 'cron' => 'EveryDay'], [
			['id' => self::DEAD, 'name' => 'A', 'url' => 'https://dead.example/'], ['id' => self::DEAD_CUT, 'name' => 'B', 'url' => 'https://dead.example/30d'],
			['id' => '11111111-1111-4111-8111-111111111111', 'catalog_feed' => self::DEAD, 'name' => 'C', 'url' => 'http://dead.example/'],
			['id' => '44444444-4444-4444-8444-444444444444', 'catalog_feed' => self::DEAD, 'name' => 'F', 'url' => 'https://mirror.example/'],
			['id' => self::CUT, 'catalog_feed' => self::DEAD, 'name' => 'D', 'url' => 'https://key.example/30d'], ['id' => '33333333-3333-4333-8333-333333333333', 'name' => 'E', 'url' => 'https://dead.example/own'],
			['id' => self::ENDED_CUT, 'name' => 'G', 'url' => 'https://key.example/7d'], ['id' => self::NOTED_CUT, 'name' => 'H', 'url' => 'https://dead.example/7d']]));
		$found = [];
		foreach (Dom\HTMLDocument::createFromString('<!DOCTYPE html><table>' . pfb_feeds_rows_html('ipv4') . '</table>', LIBXML_NOERROR)->querySelectorAll('td:first-child') as $cell) {
			$found[$cell->querySelector('code')?->textContent ?? $cell->querySelector('a')->textContent] = [$cell->querySelector('.label-warning')?->textContent, $cell->querySelector('.pfb-notes')?->textContent];
		}
		ksort($found);
		$this->assertSame(['A' => ['Discontinued', 'Its <provider> closed.'], 'B' => ['Discontinued', 'Its <provider> closed.'], 'C' => ['Discontinued', 'Its <provider> closed.'], 'D' => [NULL, NULL], 'E' => [NULL, NULL], 'F' => [NULL, NULL],
			'G' => ['Discontinued', NULL], 'H' => ['Discontinued', 'Its own note.']], $found, 'F has an address of its own now');
	}

	/** The links and icons in the address cell of the stored $feed. */
	private static function address(array $feed): array
	{
		config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS['ipv4'] . '/config', [$feed + ['id' => '11111111-1111-4111-8111-111111111111', 'name' => 'Mine', 'format' => 'auto', 'state' => 'Enabled', 'cron' => 'EveryDay']]);
		$cell = Dom\HTMLDocument::createFromString('<!DOCTYPE html><table>' . pfb_feeds_rows_html('ipv4') . '</table>', LIBXML_NOERROR)->querySelector('td:nth-child(3)');
		return array_map(static function ($icon): array {
			self::assertSame($icon->getAttribute('title'), $icon->getAttribute('aria-label'));
			self::assertSame($icon->hasAttribute('href') ? NULL : 'img', $icon->getAttribute('role'));
			self::assertSame(str_starts_with((string) $icon->getAttribute('href'), 'http') ? ['_blank', 'noopener noreferrer'] : [NULL, NULL], [$icon->getAttribute('target'), $icon->getAttribute('rel')]);
			self::assertStringStartsWith('pfb-action fa-solid fa-', $icon->className);
			return [substr($icon->className, 23), $icon->getAttribute('href'), $icon->getAttribute('title')];
		}, iterator_to_array($cell->querySelectorAll('a, i')));
	}

	/** One icon stands for the address: a link when the browser can open it, else a plain icon that names it. */
	#[TestWith(['https://mine.example/l?a=1&b=2', 'globe', 'Open https://mine.example/l?a=1&b=2'])]
	#[TestWith(['http://mine.example/l', 'globe', 'Open http://mine.example/l'])]
	#[TestWith(['/var/db/pfblockerng/list.txt', 'file-lines', '/var/db/pfblockerng/list.txt'])]
	#[TestWith(['file:///var/db/list.txt', 'file-lines', 'file:///var/db/list.txt'])]
	#[TestWith(['ftp://mirror.example/l', 'server', 'ftp://mirror.example/l'])]
	#[TestWith(['rsync://mirror.example/lists/l', 'server', 'rsync://mirror.example/lists/l'])]
	#[TestWith(['mirror.example::lists/l', 'server', 'mirror.example::lists/l'])]
	public function testTheAddressIsAnIconThatNamesIt(string $url, string $icon, string $words): void
	{
		$this->assertSame([[$icon, $icon === 'globe' ? $url : NULL, $words]], self::address(['url' => $url]));
	}

	/** A feed that needs an account has a second icon: to the page where one gets it, or for a set of the user's own, to that set. */
	public function testAFeedThatNeedsAnAccountLinksToIt(): void
	{
		$token = 'https://mine.example/{token}';
		$globe = ['globe', $token, "Open {$token}"];
		$this->assertSame([$globe, ['user', '/pfblockerng/pfblockerng_credentials.php?act=edit&id=office', 'Credential set: office']], self::address(['url' => $token, 'credential' => 'office']));
		$this->assertSame([$globe, ['user', 'https://paid.example/', 'Get an account: https://paid.example/']], self::address(['url' => $token, 'credential' => 'paid']));
	}

	/** The user types the key of such a feed into its address: the page shows the catalog's address, without the key. */
	public function testTheKeyInTheAddressOfAPredefinedFeedIsNotShown(): void
	{
		$this->assertSame([['globe', 'https://key.example/?k=_API_KEY_', 'Open https://key.example/?k=_API_KEY_'], ['user', 'https://key.example/register', 'Get an account: https://key.example/register']],
			self::address(['id' => self::KEY, 'url' => 'https://key.example/?k=secret']));
	}

	/** A feed of the catalog, and an own version of one, has the provider's name before the stored name; both are in the words of its actions. */
	public function testAStoredFeedHasItsProvidersNameToo(): void
	{
		$own = static fn(string $id, string $name, array $more = []): array => $more + ['id' => $id, 'name' => $name, 'url' => 'https://mine.example/l', 'format' => 'auto', 'state' => 'Enabled', 'cron' => 'EveryDay'];
		$rows = static function (array ...$feeds): array {
			config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS['ipv4'] . '/config', $feeds);
			return array_map(static fn($r): array => [$r->querySelector('td a')->textContent, $r->querySelector('td code')?->textContent, $r->querySelector('.fa-pencil')->getAttribute('title'), $r->querySelector('.fa-trash-can')->getAttribute('title')],
				iterator_to_array(Dom\HTMLDocument::createFromString('<!DOCTYPE html><table>' . pfb_feeds_rows_html('ipv4') . '</table>', LIBXML_NOERROR)->querySelectorAll('tr')));
		};
		$this->assertSame([['Alpha', NULL, 'Edit Alpha', 'Delete Alpha'], ['Key', 'Mirror', 'Edit Key (Mirror)', 'Delete Key (Mirror)'], ['Key', 'Zulu', 'Edit Key (Zulu)', 'Delete Key (Zulu)'], ['Lone', NULL, 'Edit Lone', 'Delete Lone']],
			$rows($own(self::KEY, 'Zulu'), $own('11111111-1111-4111-8111-111111111111', 'Lone', ['catalog_feed' => '99999999-9999-4999-8999-999999999999']),
				$own('33333333-3333-4333-8333-333333333333', 'Mirror', ['catalog_feed' => self::KEY]), $own('44444444-4444-4444-8444-444444444444', 'Alpha')), 'in the order of what one reads first');
		$this->assertSame([['Key', NULL, 'Edit Key', 'Delete Key']], $rows($own(self::KEY, 'Key')));
		$this->assertSame([['Key', 'Key_30d', 'Edit Key (Key_30d)', 'Delete Key (Key_30d)']], $rows($own(self::CUT, 'Key_30d')), 'an alternative has the provider of its feed');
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
