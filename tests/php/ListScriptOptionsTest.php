<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4454: the IP and DNSBL list pages offer the pre- and post-scripts Core lists for their kind. The page drops a posted
 * value it does not offer, so while Core does not answer it still offers the list's own saved scripts: a save then keeps them.
 */
#[CoversFunction('pfb_list_script_options')]
final class ListScriptOptionsTest extends TestCase
{
	private const SCRIPTS = ['ip_pre_AWS_EU.star' => TRUE, 'ip_pre_mine.sh' => FALSE, 'ip_post_mine.star' => FALSE,
		'dnsbl_pre_mine.star' => FALSE];

	public function testTheListOffersTheScriptsCoreListsForItsKind(): void
	{
		$this->assertSame(['pre' => ['ip_pre_AWS_EU.star' => 'ip_pre_AWS_EU.star', 'ip_pre_mine.sh' => 'ip_pre_mine.sh'],
			'post' => ['ip_post_mine.star' => 'ip_post_mine.star']], pfb_list_script_options('ip', self::SCRIPTS, ['script_pre' => 'ip_pre_gone.sh']));
		$this->assertSame(['pre' => ['dnsbl_pre_mine.star' => 'dnsbl_pre_mine.star'], 'post' => []],
			pfb_list_script_options('dnsbl', self::SCRIPTS, []));
	}

	/** WHEN Core does not answer THEN the list's saved scripts are still offered, so saving the list does not clear them. */
	public function testWhileCoreDoesNotAnswerTheSavedScriptsStayOnOffer(): void
	{
		$this->assertSame(['pre' => ['ip_pre_mine.sh' => 'ip_pre_mine.sh'], 'post' => ['ip_post_mine.star' => 'ip_post_mine.star']],
			pfb_list_script_options('ip', NULL, ['script_pre' => 'ip_pre_mine.sh', 'script_post' => 'ip_post_mine.star']));
		$this->assertSame(['pre' => [], 'post' => []], pfb_list_script_options('ip', NULL, ['script_pre' => '', 'script_post' => '']));
	}
}
