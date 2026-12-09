<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4510: the feed edit page asks Core (CheckFeedURL) whether a feed's download would accept its source, so no PHP
 * resolves a feed host. pfb_feed_url_core_refusal() sends the source as Core reads it from the settings
 * (pfb_core_feed_url_read(): a local path as a file:// URL, the userinfo split off) and answers NULL only when Core
 * allowed it; a refusal carries Core's reason, and a Core that does not answer refuses too, as the download would not run.
 */
#[CoversFunction('pfb_feed_url_core_refusal')]
final class FeedUrlCoreCheckTest extends TestCase
{
	/** @var list<array{0: string, 1: array<string, mixed>, 2: int}> */
	private array $calls = [];

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_core_call']);
	}

	/** Core answers $reply to every call, which is recorded. */
	private function core(array $reply): void
	{
		$this->calls = [];
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params, int $timeout) use ($reply): array {
			$this->calls[] = [$method, $params, $timeout];
			return $reply;
		};
	}

	private static function answered(array $body): array
	{
		return ['status' => 200, 'body' => $body, 'error' => NULL];
	}

	public function testAnAllowedSourceIsNoRefusalAndCoreWasAskedWithinThePageTimeout(): void
	{
		$this->core(self::answered(['allowed' => TRUE]));
		$this->assertNull(pfb_feed_url_core_refusal('https://feeds.example.com/list.txt', 'auto'));
		$this->assertSame([['CheckFeedURL', ['url' => 'https://feeds.example.com/list.txt', 'rsync' => FALSE], PFB_CORE_PAGE_TIMEOUT]], $this->calls);
	}

	public function testTheSourceGoesToCoreAsCoreReadsItFromTheSettings(): void
	{
		$this->core(self::answered(['allowed' => TRUE]));
		pfb_feed_url_core_refusal('/var/db/pfblockerng/mylist.txt', 'auto');
		pfb_feed_url_core_refusal('https://user:secret@feeds.example.com/list.txt?a=1&amp;b=2', 'regex');
		pfb_feed_url_core_refusal('rsync.example.com::module/list.txt', 'rsync');
		$this->assertSame([
			['url' => 'file:///var/db/pfblockerng/mylist.txt', 'rsync' => FALSE],
			['url' => 'https://feeds.example.com/list.txt?a=1&b=2', 'rsync' => FALSE],
			['url' => 'rsync.example.com::module/list.txt', 'rsync' => TRUE],
		], array_column($this->calls, 1), 'a local path as file://, no credentials sent, rsync for the rsync format');
	}

	public function testARefusalCarriesCoresReason(): void
	{
		$this->core(self::answered(['allowed' => FALSE, 'reason' => 'feed host resolves to a non-permitted address']));
		$this->assertSame('pfBlockerNG Core refused the source: feed host resolves to a non-permitted address',
		    pfb_feed_url_core_refusal('http://intranet.example.com/list.txt', 'auto'));
	}

	public function testACoreThatDoesNotAnswerOrAnswersWithoutAVerdictRefuses(): void
	{
		$cannot = 'pfBlockerNG Core could not check the source (Core is not running, or the check timed out); save again to retry';
		foreach ([
			['status' => 0, 'body' => NULL, 'error' => 'the Core API is not listening'],
			['status' => 503, 'body' => ['error' => ['code' => 'unavailable', 'message' => 'x']], 'error' => NULL],
			self::answered(['reason' => 'no verdict']),
			self::answered(['allowed' => 'yes']),
		] as $reply) {
			$this->core($reply);
			$this->assertSame($cannot, pfb_feed_url_core_refusal('https://feeds.example.com/list.txt', 'auto'), json_encode($reply));
		}
	}

	public function testNoPackageCodeResolvesAFeedHost(): void
	{
		$src = dirname(__DIR__, 2) . '/src';
		$hits = [];
		foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($src, FilesystemIterator::SKIP_DOTS)) as $file) {
			if (preg_match('/\.(php|inc)$/', $file->getFilename()) === 1 && str_contains((string) file_get_contents($file->getPathname()), 'resolve_host_addresses')) {
				$hits[] = substr($file->getPathname(), strlen($src));
			}
		}
		$this->assertSame([], $hits, 'Core vets feed hosts (CheckFeedURL); no PHP resolves one');
	}
}
