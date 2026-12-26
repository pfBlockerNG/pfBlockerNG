<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * The Feeds page's save of the chosen alternates (issues #1076 and #6119): a choice is stored as the ID of an alternate under the ID of its
 * feed. The keys come from the catalog, so nothing that a request names becomes a path of the configuration.
 */
final class FeedsAltSelectedKeyTest extends TestCase
{
	private const GLOBAL = 'installedpackages/pfblockerngglobal';

	private array $priorPost;
	private array $priorConfig;
	private array $priorPfb;
	private string $dir;

	protected function setUp(): void
	{
		$this->priorPost = $_POST;
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_alternates_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['feeds'] = "{$this->dir}/feeds.bundle";
		$feed = static fn(string $id, array ...$alternates): array => ['id' => $id, 'header' => "H_{$id}", 'url' => "https://{$id}.example/"] + ($alternates === [] ? [] : ['alternate' => $alternates]);
		file_put_contents($GLOBALS['pfb']['feeds'], pfb_test_feeds_bundle([
			'ipv4' => ['G' => ['description' => ['i18n' => 'd'], 'feeds' => [$feed('one-1', $feed('one-2'), $feed('one-3')), $feed('two-1', $feed('two-2')), $feed('plain')]]],
			'ipv6' => ['G6' => ['description' => ['i18n' => 'd'], 'feeds' => [$feed('six-1', $feed('six-2'))]]],
			'dnsbl' => []], ['en' => ['d' => 'D']]));
	}

	protected function tearDown(): void
	{
		$_POST = $this->priorPost;
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		rmdir_recursive($this->dir);
	}

	/** @return array<string, array{0: array<string, mixed>, 1: array<string, string>, 2: bool, 3: int}> the posted fields, the section afterwards, whether it is to be written, the number of errors */
	public static function posts(): array
	{
		$stored = ['feed_alt_two-1' => 'two-2'];
		return [
			'an alternate'                     => [['alt_one-1' => 'one-3'], ['feed_alt_one-1' => 'one-3'] + $stored, TRUE, 0],
			'the feed itself again'            => [['alt_two-1' => 'two-1'], ['feed_alt_two-1' => 'two-1'], TRUE, 0],
			'what is chosen already'           => [['alt_one-1' => 'one-1', 'alt_two-1' => 'two-2'], $stored, FALSE, 0],
			'an alternate of another feed'     => [['alt_one-1' => 'two-2'], $stored, FALSE, 1],
			'a name'                           => [['alt_one-1' => 'H_one-3'], $stored, FALSE, 1],
			'a list'                           => [['alt_one-1' => ['one-3']], $stored, FALSE, 1],
			'a feed without alternates'        => [['alt_plain' => 'plain'], $stored, FALSE, 0],
			'a feed of another type'           => [['alt_six-1' => 'six-2'], $stored, FALSE, 0],
			'a path'                           => [['alt_a/b' => 'one-3', 'alt_selected' => 'a/b'], $stored, FALSE, 0],
			'nothing'                          => [[], $stored, FALSE, 0],
		];
	}

	#[DataProvider('posts')]
	public function testAChoiceIsStoredByIdAlone(array $post, array $want, bool $write, int $errors): void
	{
		config_set_path(self::GLOBAL, ['feed_alt_two-1' => 'two-2']);
		$_POST = $post;
		$page = pfb_test_page_eval(pfb_test_page_region('src/usr/local/www/pfblockerng/pfblockerng_feeds.php', 'foreach (pfb_catalog_feeds($gtype) as $id => $feed) {', '		if ($config_mod) {'),
			['gtype' => 'ipv4', 'fconfig' => config_get_path(self::GLOBAL), 'input_errors' => [], 'config_mod' => FALSE]);

		$this->assertEquals($want, config_get_path(self::GLOBAL));
		$this->assertEquals($want, $page['fconfig'], 'the page shows the same after a refused save');
		$this->assertSame($write, $page['config_mod']);
		$this->assertCount($errors, $page['input_errors']);
	}
}
