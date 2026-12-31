<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/** Issue #6106 -- the Feeds page shows the feeds of the catalog by what they block, with what is known of each. */
#[CoversFunction('pfb_feeds_catalog')]
#[CoversFunction('pfb_catalog_offers')]
#[CoversFunction('pfb_feed_offer_html')]
#[CoversFunction('pfb_feed_info_html')]
#[CoversFunction('pfb_feed_method_html')]
#[CoversFunction('pfb_feed_updates_html')]
#[CoversFunction('pfb_feed_license_html')]
#[CoversFunction('pfb_feeds_finder_html')]
#[CoversFunction('pfb_feeds_by_category_html')]
#[CoversFunction('pfb_feeds_add_html')]
final class FeedsByCategoryTest extends TestCase
{
	private const UNKNOWN = '<i class="fa-solid fa-question" role="img" aria-label="Unknown" title="Unknown"></i>';
	private const FULL = '11111111-1111-4111-8111-111111111111';
	private const OTHER_CUT = '22222222-2222-4222-8222-222222222222';
	private const BARE = '33333333-3333-4333-8333-333333333333';
	private const FACTS = ['categories' => ['cat.ip.attackers', 'cat.ip.spam'], 'method' => 'honeypot', 'first_published' => 'ca. 2010', 'first_published_url' => 'https://full.example/since',
		'update_frequency' => 'PT30M', 'license' => 'custom', 'license_url' => 'https://full.example/terms?a&b', 'commercial_use' => 'yes', 'languages' => ['nb', 'da']];

	private array $prior;
	private string $bundle;

	protected function setUp(): void
	{
		$this->prior = [$GLOBALS['config'] ?? [], $GLOBALS['pfb']];
		$this->bundle = (string) tempnam(sys_get_temp_dir(), 'pfb_bundle');
		$text = static fn(string $key): array => ['i18n' => $key];
		$category = static fn(string $id): array => ['id' => $id, 'label' => $text("{$id}.l"), 'description' => $text("{$id}.d")];
		file_put_contents($this->bundle, pfb_test_feeds_bundle([
			'credentials' => ['paid' => ['label' => $text('d'), 'register' => 'https://paid.example/', 'fields' => ['token' => ['label' => $text('d'), 'secret' => TRUE]]]],
			'ipv4' => [
				'PRI9' => ['description' => $text('d'), 'action' => 'block', 'cron' => 'EveryDay', 'feeds' => [
					['id' => self::FULL, 'header' => 'Full', 'url' => 'https://full.example/l', 'feed' => 'Full <list>', 'website' => 'https://full.example/', 'status' => 'experimental', 'info' => [$text('try'), $text('d')],
						'script' => 'ip_pre_pfB_Full.star', 'included_in' => [self::BARE, self::OTHER_CUT], 'alternate' => [
							['id' => self::OTHER_CUT, 'feed' => 'Full <list> (30 days)', 'header' => 'Full_30d', 'url' => 'https://full.example/30', 'credential' => 'paid'],
							['id' => '55555555-5555-4555-8555-555555555555', 'header' => 'Full_dead', 'url' => 'https://full.example/dead', 'status' => 'discontinued']]] + self::FACTS,
					['id' => '66666666-6666-4666-8666-666666666666', 'header' => 'Dead', 'url' => 'https://dead.example/', 'feed' => 'Dead', 'status' => 'discontinued', 'categories' => ['cat.ip.spam']]]],
				'SPAM' => ['description' => $text('d'), 'action' => 'block', 'cron' => 'EveryDay', 'feeds' => [
					['id' => self::BARE, 'header' => 'Bare', 'url' => 'https://bare.example/', 'feed' => 'A bare list', 'included_in' => [self::OTHER_CUT], 'website' => 'https://bare.example/', 'categories' => ['cat.ip.spam']]]]],
			'ipv6' => [], 'dnsbl' => []],
			['en' => ['d' => 'D', 'try' => 'Not proven yet.', 'cat.ip.attackers.l' => 'Attackers', 'cat.ip.attackers.d' => 'They attack.', 'cat.ip.spam.l' => 'Spam & co', 'cat.ip.spam.d' => 'They send.',
				'cat.ip.empty.l' => 'Empty', 'cat.ip.empty.d' => 'None.'], 'fr' => ['cat.ip.attackers.l' => 'Attaquants']],
			['ip' => [$category('cat.ip.attackers'), $category('cat.ip.empty'), $category('cat.ip.spam')], 'dnsbl' => []]));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb'] = ['feeds' => $this->bundle] + $this->prior[1];
		$GLOBALS['pfb_test_core_call'] = static fn(): array => ['status' => 0, 'body' => NULL, 'error' => 'no service'];
	}

	protected function tearDown(): void
	{
		[$GLOBALS['config'], $GLOBALS['pfb']] = $this->prior;
		unset($GLOBALS['pfb_test_core_call']);
		unlink($this->bundle);
	}

	private static function page(string $gtype = 'ipv4'): Dom\HTMLDocument
	{
		return Dom\HTMLDocument::createFromString('<!DOCTYPE html>' . pfb_feeds_by_category_html($gtype), LIBXML_NOERROR);
	}

	/** @return list<string> the text of each cell of $row */
	private static function cells(Dom\Element $row): array
	{
		return array_map(static fn($c): string => trim((string) preg_replace('/\s+/u', ' ', $c->textContent)), iterator_to_array($row->querySelectorAll('td')));
	}

	public function testAFeedIsInEachOfItsCategoriesAndNoGroupIsShown(): void
	{
		$found = [];
		$page = self::page();
		foreach ($page->querySelectorAll('details') as $category) {
			$found[$category->querySelector('summary strong')->textContent] = [$category->querySelector('.pfb-count')->textContent, $category->querySelector('summary > .infoblock')->textContent,
				array_map(static fn($r): string => $r->getAttribute('data-name'), iterator_to_array($category->querySelectorAll('tbody tr')))];
		}
		$this->assertSame(['Attackers' => ['2', 'They attack.', ['Full <list>', 'Full <list> (30 days)']],
			'Spam & co' => ['3', 'They send.', ['Full <list>', 'Full <list> (30 days)', 'A bare list']]], $found, 'in the order of the catalog, without an empty category or a discontinued feed');
		$this->assertStringNotContainsString('PRI9', $page->body->textContent);
	}

	public function testAFeedShowsItsFactsAndAnAlternativeHasThoseOfItsFeed(): void
	{
		[$full, $other] = iterator_to_array(self::page()->querySelectorAll('tbody tr'));
		$this->assertSame(['Full <list> Short Name: FullDescription: Not proven yet. DPre-Process Script: ip_pre_pfB_Full.starIncluded In: Full <list> (30 days), A bare list Experimental Norwegian Bokmål, Danish', 'https://full.example/l', 'Honeypots',
			'Every 30 minutes', 'ca. 2010', "Provider's own terms", '', '', ''], self::cells($full));
		$this->assertSame(['Full <list> (30 days) Short Name: Full_30dDescription: Not proven yet. D Alternative Norwegian Bokmål, Danish', 'https://full.example/30', 'Honeypots', 'Every 30 minutes', 'ca. 2010', "Provider's own terms", '', '', ''], self::cells($other));
		$facts = ['data-first' => 'ca. 2010', 'data-license' => 'custom', 'data-commercial' => 'yes', 'data-languages' => 'nb da'];
		foreach ([[$full, 'no', self::FULL], [$other, 'yes', self::OTHER_CUT]] as [$row, $account, $id]) {
			foreach ($facts + ['data-account' => $account, 'data-id' => $id] as $name => $value) {
				$this->assertSame($value, $row->getAttribute($name), $name);
			}
		}
		$links = static fn(Dom\Element $row): array => array_map(static fn($a): string => $a->getAttribute('href'), iterator_to_array($row->querySelectorAll('a')));
		$this->assertSame(['https://full.example/', 'https://full.example/l', 'https://full.example/since', 'https://full.example/terms?a&b', '/pfblockerng/pfblockerng_category_edit.php?type=ipv4&act=add&atype=' . self::FULL . '&category=cat.ip.attackers'],
			$links($full));
		$icons = array_map(static fn($a): array => [$a->className, $a->getAttribute('href'), $a->getAttribute('title')], iterator_to_array($other->querySelectorAll('td:nth-child(2) a')));
		$this->assertSame([['pfb-action fa-solid fa-globe', 'https://full.example/30', 'Open https://full.example/30'],
			['pfb-action fa-solid fa-user', 'https://paid.example/', 'Get an account: https://paid.example/']], $icons, 'as in Your Feeds');
		$this->assertSame('Add Full <list> (30 days) to a group', $other->querySelector('td:last-child a')->getAttribute('title'));
	}

	/** Issue #6734: a row shows the name alone. A button after it opens all else that the catalog says of the feed, as a list; the search has the short name too. */
	public function testAButtonOpensTheShortNameAndTheNotesOfAFeed(): void
	{
		$rows = iterator_to_array(self::page()->querySelectorAll('tbody tr'));
		$boxes = [];
		foreach ($rows as $row) {
			[$button, $box] = [$row->querySelector('td:first-child button'), $row->querySelector('td:first-child [popover]')];
			$this->assertSame([$box->id, 'button'], [$button->getAttribute('popovertarget'), $button->getAttribute('type')]);
			$this->assertSame('About ' . $row->querySelector('td a')->textContent, $button->getAttribute('aria-label'));
			$boxes[$box->id] = array_map(static fn($item): string => $item->textContent, iterator_to_array($box->querySelectorAll('li')));
		}
		$this->assertSame(['Full', 'Full_30d', 'Full', 'Full_30d', 'Bare'], array_map(static fn($row): ?string => $row->getAttribute('data-short'), $rows), 'for the search');
		$this->assertCount(5, $boxes, 'a feed in two categories has a box in each');
		$this->assertSame(['Short Name: Full', "Description: Not proven yet.\nD", 'Pre-Process Script: ip_pre_pfB_Full.star', 'Included In: Full <list> (30 days), A bare list'], reset($boxes));
		$this->assertSame(['Short Name: Bare', 'Included In: Full <list> (30 days)'], end($boxes));
	}

	/** A fact that the catalog does not have shows as the same icon in every column (issue #6627). */
	public function testAFactThatIsNotKnownSaysSo(): void
	{
		$bare = self::page()->querySelector('[data-name="A bare list"]');
		$this->assertSame(['A bare list Short Name: BareIncluded In: Full <list> (30 days)', 'https://bare.example/', '', '', '', '', '', '', ''], self::cells($bare));
		foreach ([2, 3, 4, 5] as $column) {
			$this->assertSame(self::UNKNOWN, $bare->querySelectorAll('td')->item($column)->innerHTML);
		}
		$this->assertSame(['', 'unknown', 'unknown', 'no', ''], array_map(static fn(string $n): ?string => $bare->getAttribute("data-{$n}"), ['first', 'license', 'commercial', 'account', 'languages']));
	}

	/** Three shapes, so that nobody has to tell the colours apart, and the same words for a mouse and for a screen reader. */
	public function testCommercialUseIsAnIconInAColumnOfItsOwn(): void
	{
		$headings = array_map(static fn($h): string => $h->textContent, iterator_to_array(self::page()->querySelector('thead')->querySelectorAll('th')));
		$this->assertSame(['Feed', 'Address', 'Method', 'Update Frequency', 'First Published', 'License', 'Commercial Use'], array_slice($headings, 0, 7));
		$rows = self::page()->querySelectorAll('tbody tr');
		$this->assertCount(count($headings), $rows->item(0)->querySelectorAll('td'));
		$this->assertStringContainsString('fa-check ', $rows->item(0)->querySelectorAll('td')->item(6)->innerHTML);
		foreach (['yes' => ['fa-check text-success', 'allowed'], 'no' => ['fa-times text-danger', 'not allowed'], 'unknown' => ['fa-question', 'unknown'], '' => ['fa-question', 'unknown'], 'new' => ['fa-question', 'unknown']] as $use => [$class, $words]) {
			$this->assertSame("<i class=\"fa-solid {$class}\" role=\"img\" aria-label=\"Commercial use: {$words}\" title=\"Commercial use: {$words}\"></i>", pfb_feed_commercial_html(['commercial_use' => $use]));
		}
		$this->assertStringContainsString('fa-question', pfb_feed_commercial_html([]));
	}

	/** By its ID alone, whatever the group is called. */
	public function testAFeedOfAGroupIsShownAsPresent(): void
	{
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['ipv4'] . '/config', [['aliasname' => 'Mine', 'action' => 'Deny_Both', 'item' => [['kind' => 'feed', 'feed' => self::OTHER_CUT, 'state' => 'Enabled']]]]);
		$uses = array_map(static fn($r): string => self::cells($r)[7], iterator_to_array(self::page()->querySelectorAll('tbody tr')));
		$this->assertSame(['', 'Mine', '', 'Mine', ''], $uses);
	}

	public function testTheWordsOfAMethodAFrequencyAndALicense(): void
	{
		$this->assertSame(['Honeypots', 'Curated by hand', 'Automatic', 'Compiled from other lists', self::UNKNOWN, self::UNKNOWN], array_map('pfb_feed_method_html', ['honeypot', 'curated', 'automatic', 'compiled', '', 'new']));
		$this->assertSame(['Every 5 minutes', 'Every hour', 'Every 12 hours', 'Every day', 'Every 2 days', 'Every week', 'Every 2 weeks', 'Every month', 'Every 3 months', 'Irregular', self::UNKNOWN, self::UNKNOWN],
			array_map('pfb_feed_updates_html', ['PT5M', 'PT1H', 'PT12H', 'P1D', 'P2D', 'P1W', 'P2W', 'P1M', 'P3M', 'irregular', '', 'P1Y']));
		$this->assertSame('<a target="_blank" rel="noopener noreferrer" href="https://a.example/&quot;">MIT OR Apache-2.0</a>', pfb_feed_license_html(['license' => 'MIT OR Apache-2.0', 'license_url' => 'https://a.example/"']));
		$this->assertSame(['MIT', self::UNKNOWN, self::UNKNOWN], array_map('pfb_feed_license_html', [['license' => 'MIT'], ['license' => 'unknown'], []]));
	}

	public function testTheCategoriesAreInTheLanguageOfTheInterfaceAndATypeCanHaveNone(): void
	{
		$this->assertStringContainsString('No predefined feeds', pfb_feeds_by_category_html('dnsbl'));
		config_set_path('system/language', 'fr');
		$this->assertSame('Attaquants', self::page()->querySelector('summary strong')->textContent);
	}

	public function testCoreServesTheCategories(): void
	{
		$GLOBALS['pfb_test_core_call'] = static fn(): array => ['status' => 200, 'error' => NULL, 'body' => ['version' => 'v2027-01-01.1.aaaaaaa', 'catalog' => ['ipv4' => []], 'texts' => ['l' => 'New'],
			'categories' => ['ip' => [['id' => 'cat.ip.new', 'label' => ['i18n' => 'l']]]]]];
		pfb_feeds_catalog($state);
		$this->assertTrue($state['core']);
		$this->assertSame(['ip' => [['id' => 'cat.ip.new', 'label' => 'New']]], $state['categories']);
	}

	/** A Core from before the categories answers while the package is upgraded, and a page of its catalog would show no feed. */
	public function testACatalogOfCoreWithoutCategoriesIsNotUsed(): void
	{
		$GLOBALS['pfb_test_core_call'] = static fn(): array => ['status' => 200, 'error' => NULL, 'body' => ['version' => 'v2026-12-01.1.aaaaaaa', 'catalog' => ['ipv4' => []], 'texts' => []]];
		$this->assertCount(2, self::page()->querySelectorAll('details'), 'those of the package');
		pfb_feeds_catalog($state);
		$this->assertSame([FALSE, 'v2026-12-23.1.aaaaaaa'], [$state['core'], $state['version']]);
	}

	public function testNothingOfTheCatalogBecomesMarkup(): void
	{
		$evil = '"><b>x</b>';
		$i18n = ['i18n' => 'evil'];
		$feed = ['id' => self::BARE, 'header' => 'Bare', 'feed' => $evil, 'info' => [$i18n], 'categories' => ['c'], 'donate' => 'https://bare.example/give?a&b'];
		foreach (['url', 'website', 'license_url', 'first_published', 'first_published_url', 'license', 'commercial_use', 'method', 'update_frequency', 'status', 'script'] as $key) {
			$feed[$key] = $evil;
		}
		file_put_contents($this->bundle, pfb_test_feeds_bundle(['ipv4' => ['G' => ['description' => $i18n, 'feeds' => [$feed, ['id' => self::FULL, 'first_published_url' => NULL, 'license_url' => NULL] + $feed]]],
			'ipv6' => [], 'dnsbl' => []], ['en' => ['evil' => $evil]], ['ip' => [['id' => 'c', 'label' => $i18n, 'description' => $i18n]]]));
		$page = self::page();
		$this->assertCount(0, $page->querySelectorAll('b'));
		$this->assertSame($evil, $page->querySelector('summary strong')->textContent);
		$this->assertSame($evil, $page->querySelector('summary > .infoblock')->textContent);
		foreach ($page->querySelectorAll('tbody tr') as $row) {
			$this->assertSame([$evil, $evil, $evil, $evil], array_map(static fn(string $n): ?string => $row->getAttribute("data-{$n}"), ['name', 'first', 'license', 'commercial']));
			$this->assertStringContainsString("Description: {$evil}", $row->querySelector('[popover]')->textContent);
			$this->assertStringStartsWith($evil, $row->querySelector('.pfb-first')->textContent);
		}
		$this->assertNotNull($page->querySelector('a[href="https://bare.example/give?a&b"] i[aria-label="Donate"]'));
	}

	/** What pfblockerng_feeds_catalog.js looks for: it filters by the data attributes of the rows, and a filter's first choice changes nothing. */
	public function testTheFindersFieldsFitTheRows(): void
	{
		$finder = Dom\HTMLDocument::createFromString('<!DOCTYPE html>' . pfb_feeds_finder_html(), LIBXML_NOERROR);
		$row = self::page()->querySelector('tbody tr');
		$options = [];
		foreach ($finder->querySelectorAll('select[data-filter]') as $filter) {
			$fact = $filter->getAttribute('data-filter');
			$this->assertTrue($row->hasAttribute("data-{$fact}"), $fact);
			$options[$fact] = array_map(static fn($o): string => $o->getAttribute('value'), iterator_to_array($filter->querySelectorAll('option')));
		}
		$this->assertSame(['languages' => [''], 'license' => ['', 'custom', 'unknown'], 'commercial' => ['', 'yes', 'no', 'unknown'], 'account' => ['', 'no', 'yes']], $options);
		$this->assertSame(['name', 'first'], array_map(static fn($o): string => $o->getAttribute('value'), iterator_to_array($finder->querySelectorAll('select[data-sort] option'))));
		foreach (['.pfb-finder[hidden]', 'input[type=search][data-find]'] as $part) {
			$this->assertNotNull($finder->querySelector($part), $part);
		}
	}

	/** Every feed that the package's own catalog offers is in a category, with a word for each fact. */
	public function testTheShippedCatalog(): void
	{
		$GLOBALS['pfb'] = ['feeds' => dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/core/share/feeds.bundle'] + $GLOBALS['pfb'];
		foreach (['ipv4', 'ipv6', 'dnsbl'] as $gtype) {
			$page = self::page($gtype);
			$rows = iterator_to_array($page->querySelectorAll('tbody tr'));
			$names = array_map(static fn($r): string => mb_strtolower($r->querySelector('button')->getAttribute('aria-label')), $rows);
			$shown = array_unique(array_map(static fn($r): string => $r->getAttribute('data-id'), $rows));
			$this->assertCount(count($shown), array_unique($names), "{$gtype}: two feeds have the same name");
			$offers = array_column(pfb_catalog_offers($gtype), 'id');
			sort($shown);
			sort($offers);
			$this->assertNotSame([], $offers);
			$this->assertSame($offers, $shown, $gtype);
			$this->assertStringNotContainsString('i18n', $page->body->textContent);
		}
	}
}
