<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4454: the IP and DNSBL list pages offer the pre- and post-scripts Core lists for their kind. The page drops a posted
 * value it does not offer, so it always offers the list's own saved scripts too, whether Core does not answer or does not have
 * them yet (4.0's scripts not imported): a save then keeps them.
 */
#[CoversFunction('pfb_list_script_options')]
final class ListScriptOptionsTest extends TestCase
{
	private const SCRIPTS = ['ip_pre_pfB_AWS_EU.star' => TRUE, 'ip_pre_mine.sh' => FALSE, 'ip_post_mine.star' => FALSE,
		'dnsbl_pre_mine.star' => FALSE];

	public function testTheListOffersTheScriptsCoreListsForItsKind(): void
	{
		$this->assertSame(['pre' => ['ip_pre_pfB_AWS_EU.star' => 'ip_pre_pfB_AWS_EU.star', 'ip_pre_mine.sh' => 'ip_pre_mine.sh'],
			'post' => ['ip_post_mine.star' => 'ip_post_mine.star']], pfb_list_script_options('ip', self::SCRIPTS, ['script_pre' => 'ip_pre_mine.sh']));
		$this->assertSame(['pre' => ['dnsbl_pre_mine.star' => 'dnsbl_pre_mine.star'], 'post' => []],
			pfb_list_script_options('dnsbl', self::SCRIPTS, []));
	}

	/** WHEN Core answers but does not list the list's saved scripts THEN they are offered beside the ones it lists. */
	public function testASavedScriptCoreDoesNotListStaysOnOffer(): void
	{
		$options = pfb_list_script_options('ip', self::SCRIPTS, ['script_pre' => 'ip_pre_old.sh', 'script_post' => 'ip_post_old.py']);
		$this->assertSame(['ip_pre_pfB_AWS_EU.star', 'ip_pre_mine.sh', 'ip_pre_old.sh'], array_keys($options['pre']));
		$this->assertSame(['ip_post_mine.star', 'ip_post_old.py'], array_keys($options['post']));
	}

	/** WHEN Core does not answer THEN the list's saved scripts are still offered, so saving the list does not clear them. */
	public function testWhileCoreDoesNotAnswerTheSavedScriptsStayOnOffer(): void
	{
		$this->assertSame(['pre' => ['ip_pre_mine.sh' => 'ip_pre_mine.sh'], 'post' => ['ip_post_mine.star' => 'ip_post_mine.star']],
			pfb_list_script_options('ip', NULL, ['script_pre' => 'ip_pre_mine.sh', 'script_post' => 'ip_post_mine.star']));
		$this->assertSame(['pre' => [], 'post' => []], pfb_list_script_options('ip', NULL, ['script_pre' => '', 'script_post' => '']));
	}
}
