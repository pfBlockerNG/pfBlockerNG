<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/** Issue #5857 -- the help of a feed's HOLD state names the one Update that downloads such a feed again. */
final class CategoryEditHoldHelpTest extends TestCase
{
	public function testTheHoldHelpNamesTheForcedDownload(): void
	{
		$page = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_category_edit.php');
		$this->assertSame(1, preg_match('~<dt><strong>HOLD</strong></dt><dd>(.*?)</dd>~', $page, $help), 'the HOLD help was not found');
		$this->assertSame('Download List only once. To download it again, use Force: Download or Both on Update.', strip_tags($help[1]));
	}
}
