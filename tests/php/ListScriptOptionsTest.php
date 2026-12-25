<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4454: the IP and DNSBL list pages offer the pre- and post-scripts Core lists for their kind. The page refuses a posted
 * script it does not offer, so it always offers the ones the group's feeds have too (issue #5976: each feed has its own), whether
 * Core does not answer or does not have them yet (4.0's scripts not imported): a save then keeps them.
 */
#[CoversFunction('pfb_list_script_options')]
#[CoversFunction('pfb_feed_script_errors')]
final class ListScriptOptionsTest extends TestCase
{
	private const SCRIPTS = ['ip_pre_pfB_AWS_EU.star' => TRUE, 'ip_pre_mine.sh' => FALSE, 'ip_post_mine.star' => FALSE,
		'dnsbl_pre_mine.star' => FALSE];

	public function testTheListOffersTheScriptsCoreListsForItsKind(): void
	{
		$this->assertSame(['pre' => ['ip_pre_pfB_AWS_EU.star' => 'ip_pre_pfB_AWS_EU.star', 'ip_pre_mine.sh' => 'ip_pre_mine.sh'],
			'post' => ['ip_post_mine.star' => 'ip_post_mine.star']], pfb_list_script_options('ip', self::SCRIPTS, ['row' => [['script_pre' => 'ip_pre_mine.sh']]]));
		$this->assertSame(['pre' => ['dnsbl_pre_mine.star' => 'dnsbl_pre_mine.star'], 'post' => []],
			pfb_list_script_options('dnsbl', self::SCRIPTS, []));
	}

	/** WHEN Core answers but does not list the list's saved scripts THEN they are offered beside the ones it lists. */
	public function testASavedScriptCoreDoesNotListStaysOnOffer(): void
	{
		$options = pfb_list_script_options('ip', self::SCRIPTS, ['row' => [['script_pre' => 'ip_pre_old.sh', 'script_post' => 'ip_post_old.py']]]);
		$this->assertSame(['ip_pre_pfB_AWS_EU.star', 'ip_pre_mine.sh', 'ip_pre_old.sh'], array_keys($options['pre']));
		$this->assertSame(['ip_post_mine.star', 'ip_post_old.py'], array_keys($options['post']));
	}

	/** WHEN Core does not answer THEN the list's saved scripts are still offered, so saving the list does not clear them. */
	public function testWhileCoreDoesNotAnswerTheSavedScriptsStayOnOffer(): void
	{
		$this->assertSame(['pre' => ['ip_pre_mine.sh' => 'ip_pre_mine.sh'], 'post' => ['ip_post_mine.star' => 'ip_post_mine.star']],
			pfb_list_script_options('ip', NULL, ['row' => [['script_pre' => 'ip_pre_mine.sh', 'script_post' => 'ip_post_mine.star']]]));
		$this->assertSame(['pre' => [], 'post' => []], pfb_list_script_options('ip', NULL, ['script_pre' => '', 'script_post' => '']));
	}

	/**
	 * Issues #5136, #5692: WHEN Core does not answer, or answers without a built-in script the form has selected, THEN that script is
	 * offered too, and no other name is: without it the list would be saved with no script and take the raw download.
	 */
	public function testASelectedBuiltInScriptCoreDoesNotListIsOnOffer(): void
	{
		$mine = ['row' => [['script_pre' => 'ip_pre_mine.sh']]];
		foreach ([NULL, [], ['ip_pre_mine.sh' => FALSE]] as $scripts) {
			$this->assertSame(['ip_pre_mine.sh', 'ip_pre_pfB_ProjectHoneyPot.star'],
				array_keys(pfb_list_script_options('ip', $scripts, $mine, ['', 'ip_pre_pfB_ProjectHoneyPot.star'])['pre']));
		}
		foreach (['', 'ip_pre_other.sh', 'dnsbl_pre_pfB_X.star', 'ip_post_pfB_X.star', '../ip_pre_pfB_X.star', "ip_pre_pfB_X.star\n", ['ip_pre_pfB_X.star']] as $selected) {
			$this->assertSame(['pre' => ['ip_pre_mine.sh' => 'ip_pre_mine.sh'], 'post' => []], pfb_list_script_options('ip', NULL, $mine, [$selected]));
			$this->assertSame(['pre' => ['ip_pre_mine.sh' => 'ip_pre_mine.sh'], 'post' => []], pfb_list_script_options('ip', [], $mine, [$selected]));
		}
	}

	/** Each feed's own scripts are offered, and so is one that an earlier release stored on the group. */
	public function testTheScriptsOfEveryFeedOfTheGroupAreOnOffer(): void
	{
		$group = ['script_post' => 'ip_post_group.sh', 'row' => [['script_pre' => 'ip_pre_a.sh'], ['script_pre' => 'ip_pre_b.star', 'script_post' => ''], '']];
		$this->assertSame(['pre' => ['ip_pre_a.sh' => 'ip_pre_a.sh', 'ip_pre_b.star' => 'ip_pre_b.star'], 'post' => ['ip_post_group.sh' => 'ip_post_group.sh']],
			pfb_list_script_options('ip', NULL, $group));
	}

	/** Issue #5976: a posted script that is not on offer is refused, naming its feed, and never saved as none. */
	public function testAPostedScriptThatIsNotOnOfferIsRefused(): void
	{
		$offered = ['pre' => ['ip_pre_a.sh' => 'ip_pre_a.sh'], 'post' => []];
		$this->assertSame([], pfb_feed_script_errors(['script_pre-0' => 'ip_pre_a.sh', 'script_post-0' => '', 'script_pre-1' => '', 'header-0' => 'x', 'script_pre' => 'y'], $offered));
		$this->assertSame(['Feed [ A&lt;b ]: the script [ ip_pre_&lt;x&gt;.sh ] is not available. Choose another one, or none.',
			'Feed [  ]: the script [ ip_pre_a.sh ] is not available. Choose another one, or none.'],
			pfb_feed_script_errors(['header-7' => 'A<b', 'script_pre-7' => 'ip_pre_<x>.sh', 'script_post-8' => 'ip_pre_a.sh'], $offered));
	}
}
