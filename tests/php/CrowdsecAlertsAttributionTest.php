<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4164 -- the Alerts and Reports pipeline attributes drops by the CrowdSec bouncer's rules, by their fixed trackers
 * (#4159), as it attributes pfBlockerNG's own rules.
 *
 * pfb_filterrules() lists each of the bouncer's loaded rules under its table, as it lists a pfB rule under its alias; a rule on the
 * tables with another tracker, or one of the trackers on another table, stays someone else's; the bouncer's rules add no interface to
 * Kill States' list. Core attributes the drops themselves (go/pfb_core/eventlog).
 */
#[CoversFunction('pfb_filterrules')]
#[CoversFunction('pfb_crowdsec_rule_table')]
final class CrowdsecAlertsAttributionTest extends TestCase
{
	// What `pfctl -vvsr` prints for the bouncer's four rules (D5, "all interfaces" off, logging on) and one pfB rule, on
	// different interfaces
	private const RULES = <<<'RULES'
		@3(0) block drop in log quick on vtnet2 inet from <crowdsec_v4:2> to any label "CrowdSec IPv4" label "descr=CrowdSec IPv4" ridentifier 177400401
		  [ Evaluations: 10        Packets: 0         Bytes: 0           States: 0     ]
		@4(0) block drop out log quick on vtnet2 inet from any to <crowdsec_v4:2> label "CrowdSec IPv4 out" label "descr=CrowdSec IPv4 out" ridentifier 177400402
		@5(0) block drop in log quick on vtnet2 inet6 from <crowdsec_v6:1> to any label "CrowdSec IPv6" label "descr=CrowdSec IPv6" ridentifier 177400601
		@6(0) block drop out log quick on vtnet2 inet6 from any to <crowdsec_v6:1> label "CrowdSec IPv6 out" label "descr=CrowdSec IPv6 out" ridentifier 177400602
		@7(0) block drop in log quick on vtnet0 inet from <pfB_Test_v4:1> to any label "USER_RULE: pfB_Test_v4" ridentifier 1770000001
		RULES;

	private string $root;
	private mixed $savedPfb;

	protected function setUp(): void
	{
		$this->root = sys_get_temp_dir() . '/pfb_crowdsec_alerts_' . getmypid() . '_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->root), 'test setup: sandbox');
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
		$GLOBALS['pfb']['pfctl'] = __DIR__ . '/fixtures/fake_pfctl.sh';
		putenv("PFB_FAKE_RULES={$this->root}/rules.txt");
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		putenv('PFB_FAKE_RULES');
		rmdir_recursive($this->root);
	}

	private function rules(string $rules): void
	{
		file_put_contents("{$this->root}/rules.txt", $rules . "\n");
	}

	public function testFilterrulesListsEachOfTheBouncersRulesUnderItsTable(): void
	{
		$this->rules(self::RULES);
		$list = pfb_filterrules();

		foreach (['177400401' => 'crowdsec_v4', '177400402' => 'crowdsec_v4', '177400601' => 'crowdsec_v6',
		    '177400602' => 'crowdsec_v6', '1770000001' => 'pfB_Test_v4'] as $tracker => $name) {
			$this->assertSame(['name' => $name, 'type' => 'block'], $list[$tracker] ?? NULL, "tracker {$tracker}");
			$this->assertArrayNotHasKey($tracker, $list['other'], "tracker {$tracker} is no other rule");
		}
		$this->assertSame(['vtnet0' => ''], $list['int'], 'only the pfB rule lists its interface for Kill States');
	}

	public function testOtherRulesOnTheTablesAndTheTrackersOnOtherTablesStaySomeoneElses(): void
	{
		$this->rules(implode("\n", [
			// A user's rule on the bouncer's table
			'@1(0) block drop in quick inet from <crowdsec_v4:2> to any label "USER_RULE" ridentifier 1700000123',
			// The IPv4 tracker on the IPv6 table, and the IPv6 tracker on no table
			'@2(0) block drop in quick inet6 from <crowdsec_v6:1> to any label "x" ridentifier 177400401',
			'@3(0) block drop in quick inet6 from any to any label "y" ridentifier 177400601',
			// A table whose name only starts like the bouncer's
			'@4(0) block drop in quick inet from <crowdsec_v4_old:1> to any label "z" ridentifier 177400402',
		]));
		$list = pfb_filterrules();

		foreach (['1700000123', '177400401', '177400601', '177400402'] as $tracker) {
			$this->assertArrayNotHasKey($tracker, $list, "tracker {$tracker} is no pfBlockerNG rule");
			$this->assertArrayHasKey($tracker, $list['other'], "tracker {$tracker} is someone else's");
		}
	}

	public function testATableNotLoadedYetStillNamesTheRule(): void
	{
		// pfSense kills the tables on a filter reload (#4070) until the bouncer refills them: pfctl then prints no count
		$this->rules('@3(0) block drop in quick inet from <crowdsec_v4> to any label "CrowdSec IPv4" ridentifier 177400401');
		$this->assertSame(['name' => 'crowdsec_v4', 'type' => 'block'], pfb_filterrules()['177400401'] ?? NULL);
	}
}
