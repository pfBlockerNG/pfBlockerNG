<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * What a row of the Feeds page's table says of a catalog feed: the script it needs, and nothing of the catalog as markup.
 * FeedCatalogLinksTest has which groups have a feed, and the choice of an alternate.
 */
final class FeedsPredefinedTypeRenderTest extends TestCase
{
	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/FeedsPredefinedTypeLoader.php';
		pfb_test_load_feeds_predefined_type_functions();
	}

	/** @param array<string, mixed> $extra */
	private function buildFeed(string $header, string $url, string $website, array $extra = []): array
	{
		return array_merge([
			'feed'     => $header,
			'website'  => $website,
			'url'      => $url,
			'header'   => $header,
			'register' => '',
		], $extra);
	}

	/**
	 * The rendered table of one $ftype/$info pair, for the stored feeds $exFeedsForType.
	 *
	 * @param array<string, mixed>       $info
	 * @param list<array<string, mixed>> $exFeedsForType
	 */
	private function renderType(string $ftype, array $info, array $exFeedsForType): string
	{
		$GLOBALS['ex_feeds']        = [$ftype => $exFeedsForType];
		$GLOBALS['fconfig']         = [];
		$GLOBALS['feed_info_row']   = 0;
		$GLOBALS['aliasname_found'] = [];

		ob_start();
		pfb_feeds_render_predefined_type($ftype, $info);
		return (string) ob_get_clean();
	}

	// Issue #5136: each row names the script of its own feed, and the text is escaped.
	public function testAnAlternateRowNamesItsOwnScriptOnly(): void
	{
		$info = ['ScriptAlias' => ['action' => 'block', 'info' => 'x', 'feeds' => [
			$this->buildFeed('Primary', 'https://example.test/primary', 'https://example.test/', [
				'donate' => 'https://example.test/donate', 'info' => 'A "quoted" <text>', 'script' => 'ip_pre_primary.star', 'alternate' => [
					['url' => 'https://example.test/plain', 'header' => 'Plain'],
					['url' => 'https://example.test/other', 'header' => 'Other', 'info' => 'Other info.', 'script' => 'ip_pre_other.star'],
				]]),
		]]];
		$html = $this->renderType('ipv4', $info, []);
		preg_match_all('/<tr[^>]*>.*?<\/tr>/s', $html, $rows);
		$this->assertCount(3, $rows[0]);
		[$primary, $plain, $other] = $rows[0];
		$this->assertStringContainsString('title="A &quot;quoted&quot; &lt;text&gt; This feed needs the Pre-process Script ip_pre_primary.star.', $primary);
		$this->assertStringNotContainsString('Pre-process Script', $plain);
		$this->assertStringContainsString('href="https://example.test/"', $plain, 'the website of its feed');
		$this->assertStringContainsString('href="https://example.test/donate"', $plain);
		$this->assertStringContainsString('title="Other info. This feed needs the Pre-process Script ip_pre_other.star.', $other);
		$this->assertStringNotContainsString('ip_pre_primary.star', $other);
	}

	// Issue #5692: the catalog may come from a download, so nothing of it reaches the page as markup.
	public function testNothingOfTheCatalogIsMarkup(): void
	{
		$evil = static fn(string $part): string => "{$part}'\"><b>&";
		$feed = $this->buildFeed($evil('header'), 'https://example.test/' . $evil('url'), 'https://example.test/' . $evil('website'), ['id' => $evil('id'), 'feed' => $evil('feed'),
			'register' => 'https://example.test/' . $evil('register'), 'donate' => 'https://example.test/' . $evil('donate'), 'info' => $evil('info'), 'status' => $evil('status'),
			'alternate' => [['id' => $evil('other'), 'header' => $evil('alternate'), 'url' => 'https://example.test/' . $evil('alternate'), 'info' => $evil('note'), 'register' => 'https://example.test/' . $evil('join')]]]);
		$info = [$evil('group') => ['action' => 'block', 'info' => $evil('about'), 'feeds' => [$feed]]];
		$row = ['action' => 'block', 'rowid' => 1, 'state' => 'Enabled'];
		foreach ([
			'nothing stored' => ['aliasname' => 'Mine'],
			'the alternate stored' => ['aliasname' => $evil('group'), 'catalog_feed' => $evil('other')],
			'the feed stored and disabled' => ['aliasname' => $evil('group'), 'catalog_feed' => $evil('id'), 'state' => 'Disabled', 'action' => 'Disabled'],
		] as $case => $stored) {
			$html = $this->renderType('ipv4', $info, [$stored + $row]);
			$this->assertStringNotContainsString('<b>', $html, $case);
			$this->assertDoesNotMatchRegularExpression('/&(?!amp;|emsp;|quot;|lt;|gt;|#039;|rowid=|act=|atype=)/', $html, $case);
			foreach (['feed', 'website', 'header', 'url', 'info', 'about', 'group', 'register', 'donate', 'alternate', 'note', 'join', 'id', 'other'] as $part) {
				$this->assertStringContainsString("{$part}&#039;&quot;&gt;&lt;b&gt;&amp;", $html, "{$case}: {$part}");
			}
			// the message of the download's question is a JavaScript string that holds the address as it is
			$this->assertGreaterThan(0, preg_match_all('/onclick="return confirm\((.*?)\)"/', $html, $asked));
			foreach ($asked[1] as $message) {
				$this->assertStringStartsWith('Download feed [ https://example.test/', json_decode(html_entity_decode($message, ENT_QUOTES), FALSE, 2, JSON_THROW_ON_ERROR));
			}
		}
	}
}
