<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * pfb_outpost_issues(): two of Core's issues on one feed and stage (a feed refused at the regex cap keeps its previous version,
 * which may itself be warned of for its regex cost) are both filed. Each issue code fires its own GUI notice the first time
 * it appears, and the feed's ledger entry carries every open code; an entry closes only when no code names it.
 */
#[CoversFunction('pfb_outpost_issues')]
final class OutpostIssuesSameResourceTest extends TestCase
{
	private array $priorPfb;
	private string $dir;

	protected function setUp(): void
	{
		$this->priorPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_outpost_issues_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['pfb']['outpostdir'] = $this->dir;
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb_test_file_notices'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->priorPfb;
		unset($GLOBALS['pfb_test_file_notices']);
		rmdir_recursive($this->dir);
	}

	/** @return array{resource: string, stage: string, code: string, message: string} */
	private static function issue(string $code, string $resource = 'feed/dnsbl:A'): array
	{
		return ['resource' => $resource, 'stage' => 'parse', 'code' => $code, 'message' => "{$code} message"];
	}

	/** The notices filed since the last call, by the issue code each names. @return list<string> */
	private function notices(): array
	{
		$codes = [];
		foreach ($GLOBALS['pfb_test_file_notices'] as $notice) {
			$codes[] = preg_match('/ (\w+): \w+ message$/', $notice['notice'], $m) === 1 ? $m[1] : $notice['notice'];
		}
		$GLOBALS['pfb_test_file_notices'] = [];
		return $codes;
	}

	private function entry(string $facility, string $item): ?string
	{
		return pfb_sync_status_read_all($this->dir)[$facility][$item]['parse']['message'] ?? NULL;
	}

	public function testEachCodeOnOneFeedFiresItsNoticeAndStaysInTheLedger(): void
	{
		pfb_outpost_issues([self::issue('regex_feed_heavy')]);
		$this->assertSame(['regex_feed_heavy'], $this->notices());

		pfb_outpost_issues([self::issue('regex_cap_exceeded'), self::issue('regex_feed_heavy')]);
		$this->assertSame(['regex_cap_exceeded'], $this->notices(), 'the refusal is new: its notice fires; the warning is not');
		$message = (string) $this->entry('dnsbl', 'feed/dnsbl:A');
		$this->assertStringContainsString('regex_cap_exceeded: regex_cap_exceeded message', $message);
		$this->assertStringContainsString('regex_feed_heavy: regex_feed_heavy message', $message);

		pfb_outpost_issues([self::issue('regex_feed_heavy')]);
		$this->assertSame([], $this->notices());
		$message = (string) $this->entry('dnsbl', 'feed/dnsbl:A');
		$this->assertStringContainsString('regex_feed_heavy', $message, 'the warning still names the feed');
		$this->assertStringNotContainsString('regex_cap_exceeded', $message);

		pfb_outpost_issues([]);
		$this->assertNull($this->entry('dnsbl', 'feed/dnsbl:A'), 'no code names the feed: its entry closes');
	}

	public function testTwoCodesFiledTogetherFireTwoNotices(): void
	{
		pfb_outpost_issues([self::issue('regex_cap_exceeded'), self::issue('regex_feed_heavy')]);
		$this->assertSame(['regex_cap_exceeded', 'regex_feed_heavy'], $this->notices());
	}

	public function testACustomListOfADNSBLGroupIsFiledUnderDNSBL(): void
	{
		pfb_outpost_issues([self::issue('regex_cap_exceeded', 'feed/custom:dnsbl:Ads')]);
		$this->assertNotNull($this->entry('dnsbl', 'feed/custom:dnsbl:Ads'));
		$this->assertNull($this->entry('ip', 'feed/custom:dnsbl:Ads'));
	}
}
