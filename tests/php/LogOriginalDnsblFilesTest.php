<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * #3977: the Core Updater keeps each DNSBL feed's download, <feed>.orig, in the DNSBL feed folder (<db>/dnsbl), and the
 * cutover's first Update moves PHP's downloads there out of <db>/dnsblorig (update.moveDNSBLDownloads), which no writer fills
 * again. The Log browser's "Original DNSBL Files" tab lists the downloads where they are now.
 */
final class LogOriginalDnsblFilesTest extends TestCase
{
	/** The page's $pfb_logtypes table, evaluated over a $pfb whose folders are all distinct. */
	private static function logtypes(): array
	{
		$src = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_log.php');
		self::assertSame(1, preg_match('~\$pfb_logtypes = array\(.*?\n\t\t\);~s', $src, $m), 'the logtypes table');
		$pfb = [];
		foreach (['logdir', 'corelogdir', 'dbdir', 'outpostdir', 'origdir', 'dnsorigdir', 'denydir', 'dnsdir', 'permitdir', 'matchdir', 'matchgendir', 'nativedir',
			'aliasdir', 'etdir', 'ccdir', 'dnsbldir'] as $key) {
			$pfb[$key] = "/test/{$key}";
		}
		$pfb_logtypes = NULL;
		eval($m[0]);
		return $pfb_logtypes;
	}

	public function testTheOriginalDnsblFilesTabListsTheDownloadsInTheDnsblFeedFolder(): void
	{
		$tab = self::logtypes()['origdnslogs'];
		$this->assertSame('Original DNSBL Files', $tab['name']);
		$this->assertSame('/test/dnsdir/', $tab['logdir'], 'the downloads live in the DNSBL feed folder now');
		$this->assertContains('orig', (array) $tab['ext']);
	}
}
