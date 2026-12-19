<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The Feeds page prints each feed group's alias name, which an XMLRPC sync peer can override
 * with a stored `feed_<alias>` value, and the group's info text. They are encoded where they
 * are printed: as text, in the add-group link's query string and in title attributes.
 */
final class FeedsAliasEncodingTest extends TestCase
{
	private const MARKUP = '"><img src=x title=t>';

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/FeedsPredefinedTypeLoader.php';
		pfb_test_load_feeds_predefined_type_functions();
	}

	/** @param list<array<string,mixed>>|null $rows configured groups; default is one group no feed matches */
	private function render(string $alias, string $info, ?array $rows = null, string $feedInfo = ''): string
	{
		// One configured group of another name: the add-group link appears for a feed group that no
		// configured group carries.
		$GLOBALS['ex_feeds']          = ['ipv4' => $rows ?? [[
			'aliasname' => 'OtherGroup',
			'url'       => 'https://other.example/list.txt',
			'header'    => 'other',
			'rowid'     => 1,
			'state'     => 'Enabled',
		]]];
		$GLOBALS['alt_feeds']         = [];
		$GLOBALS['fconfig']           = [];
		$GLOBALS['feed_alt_selected'] = [];
		$GLOBALS['alt_selected']      = '';
		$GLOBALS['feed_info_row']     = 0;
		$GLOBALS['aliasname_found']   = [];

		$info = [$alias => [
			'action' => 'block',
			'info'   => $info,
			'feeds'  => [[
				'feed'     => 'f1',
				'website'  => 'https://f1.example/',
				'url'      => 'https://f1.example/list.txt',
				'header'   => 'f1',
				'register' => '',
				'info'     => $feedInfo,
			], [
				'feed'     => 'f2',
				'website'  => 'https://f2.example/',
				'url'      => 'https://f2.example/list.txt',
				'header'   => 'f2',
				'register' => '',
			]],
		]];

		ob_start();
		pfb_feeds_render_predefined_type('ipv4', $info);
		return (string) ob_get_clean();
	}

	public function testAliasNameIsEncodedInTextHrefAndTitle(): void
	{
		$html = $this->render(self::MARKUP, 'plain info');

		$this->assertStringNotContainsString('<img', $html);
		$this->assertStringContainsString('atype=' . rawurlencode(self::MARKUP), $html, 'the link carries the name URL-encoded');
		$this->assertStringContainsString('&quot;&gt;&lt;img src=x title=t&gt;', $html, 'the name is shown as text');
	}

	public function testInfoTextIsEncodedInTheTitle(): void
	{
		$html = $this->render('SafeAlias', self::MARKUP);

		$this->assertStringNotContainsString('<img', $html);
		$this->assertStringContainsString('title="&quot;&gt;&lt;img src=x title=t&gt;"', $html);
	}

	public function testInfoLineBreakMarkerStillMakesALineBreak(): void
	{
		$html = $this->render('SafeAlias', 'one-LB-two');

		$this->assertStringContainsString("one\n&emsp;&#9679;&emsp;two", $html);
	}

	public function testOrdinaryAliasRendersAsBefore(): void
	{
		$html = $this->render('Plain_Alias1', 'about it');

		$this->assertStringContainsString('atype=Plain_Alias1', $html);
		$this->assertStringContainsString('Add IP alias or DNSBL group: Plain_Alias1', $html);
		$this->assertStringContainsString('title="about it"', $html);
	}

	/** @return list<array{string}> */
	public static function states(): array
	{
		return [['Enabled'], ['Disabled']];
	}

	/** A configured group that already carries a feed names its own alias in the feed's marker title. */
	#[\PHPUnit\Framework\Attributes\DataProvider('states')]
	public function testConfiguredGroupNameIsEncodedInTheFeedMarker(string $state): void
	{
		$html = $this->render('SafeAlias', 'plain', [[
			'aliasname' => self::MARKUP,
			'url'       => 'https://f1.example/list.txt',
			'header'    => 'f1',
			'rowid'     => 1,
			'state'     => $state,
		]]);

		$this->assertStringNotContainsString('<img', $html);
		$this->assertStringContainsString('Feed exists in [ &quot;&gt;&lt;img src=x title=t&gt; ]', $html, "the {$state} marker shows the name as text");
	}

	public function testFeedInfoIsEncodedInTheTitle(): void
	{
		$html = $this->render('SafeAlias', 'plain', null, self::MARKUP);

		$this->assertStringNotContainsString('<img', $html);
		$this->assertStringContainsString('title="&quot;&gt;&lt;img src=x title=t&gt;"', $html);
	}
}
