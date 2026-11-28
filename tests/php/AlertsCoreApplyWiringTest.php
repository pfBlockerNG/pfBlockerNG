<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * #3977 (owner, 2026-11-27): after the cutover the Alerts page reaches pfB-DNS through Core alone. Its whitelist, TLD
 * Exclusion and custom-list edits ask Core for an `apply` Update (pfb_apply_update_start()), and Lock and Unlock change Core's
 * set of temporary unlocks (pfb_dnsbl_unlock_toggle()). pfB-DNS takes either on its next poll of Core and clears its own
 * decision cache then; it answers every query before Unbound does, so the page flushes no resolver cache and reloads nothing.
 * The page dispatch is top-level with no callable seam, so the wiring is pinned on php_strip_whitespace() output.
 */
final class AlertsCoreApplyWiringTest extends TestCase
{
	private static string $source;

	public static function setUpBeforeClass(): void
	{
		self::$source = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php');
	}

	private function handler(string $post, string $next): string
	{
		$start = strpos(self::$source, "elseif (isset(\$_POST['{$post}'])");
		$end = strpos(self::$source, "elseif (isset(\$_POST['{$next}'])", $start === FALSE ? 0 : $start);
		$this->assertNotFalse($start, "{$post} handler");
		$this->assertNotFalse($end, "{$next} follows {$post}");
		return substr(self::$source, $start, $end - $start);
	}

	public function testNoResolverReloadFlushOrManifestPatchIsLeft(): void
	{
		foreach (['pfb_reload_unbound(', 'pfb_unbound_py_ccache_flush(', 'flush_zone', 'pfb_unbound_python_sources',
			'pfb_unbound_python_whitelist(', "pfb_unlock('lock', 'dnsbl'", "pfb_unlock(\$ua['mode'], 'dnsbl'"] as $gone) {
			$this->assertStringNotContainsString($gone, self::$source, "{$gone} is gone with the cutover");
		}
	}

	public function testTheEditsStartAnApplyUpdate(): void
	{
		foreach ([['dnsbl_add', 'addwhitelistdom'], ['addwhitelistdom', 'entry_delete'], ['entry_delete', 'dnsbl_remove']] as [$post, $next]) {
			$this->assertStringContainsString("pfb_apply_update_start('pfb_core_call')", $this->handler($post, $next), $post);
		}
	}

	public function testLockAndUnlockChangeCoresSet(): void
	{
		$region = $this->handler('dnsbl_remove', 'ip_remove');
		$this->assertStringContainsString("pfb_dnsbl_unlock_toggle('pfb_core_call', \$ua['mode'], \$domain, \$dnsbl_type)", $region);
		$this->assertStringContainsString("pfb_dnsbl_unlocks('pfb_core_call'", self::$source, 'the page reads Core\'s set');
	}

	/** A durable whitelist or TLD Exclusion entry drops the domain's temporary unlocks; a Core that does not take that is said. */
	public function testAnUnlockDropCoreDidNotTakeIsSaidToThePerson(): void
	{
		$region = $this->handler('addwhitelistdom', 'entry_delete');
		$this->assertMatchesRegularExpression('~if \(\(\$unlock_error = pfb_dnsbl_unlocks_drop\(\'pfb_core_call\', \$unlock_drop\)\) !== NULL\) \{\s*\$savemsg \.=~',
			$region, 'the drop\'s error reaches the page message');
	}

	/** #3977: a TLD Exclusion add changes the DNSBL data as a whitelist add does, so both reach the one apply Update. */
	public function testTheTldExclusionAddStartsTheApplyUpdateToo(): void
	{
		$region = $this->handler('addwhitelistdom', 'entry_delete');
		$written = strpos($region, 'to DNSBL TLD Exclusion customlist.');
		$this->assertNotFalse($written, 'the TLD Exclusion write');
		$this->assertSame(1, substr_count($region, "pfb_apply_update_start('pfb_core_call')"), 'one apply Update for either branch');
		$this->assertGreaterThan($written, strpos($region, "pfb_apply_update_start('pfb_core_call')"), 'the apply Update is asked for after the TLD Exclusion write too');
	}

	/**
	 * #3977: the durable entry replaces the temporary unlock only once an Update applies it. When Core did not admit that
	 * Update, dropping the unlock would block the domain until some later Update: the unlock stays, and the page says so.
	 */
	public function testTheUnlockIsDroppedOnlyOnceCoreAdmittedTheApplyUpdate(): void
	{
		$region = $this->handler('addwhitelistdom', 'entry_delete');
		$this->assertTrue(str_contains($region, "\$apply_error = pfb_apply_update_start('pfb_core_call');"), 'the apply Update\'s answer is kept');
		$this->assertSame(1, preg_match('~if \(\$apply_error !== NULL\) \{\s*\$savemsg \.= [^;]*not removed[^;]*;\s*\} elseif \(\(\$unlock_error = pfb_dnsbl_unlocks_drop\(~',
			$region), 'the drop runs only when the apply Update was admitted');
	}

	/** A page message rides the redirect's query string: it is encoded, or a '&', '#' or '+' in it cuts or changes it. */
	public function testEveryRedirectEncodesItsMessage(): void
	{
		$this->assertSame(0, preg_match_all('~\?savemsg=\{~', self::$source), 'a message interpolated raw into a redirect');
		$this->assertGreaterThan(10, substr_count(self::$source, '?savemsg=" . urlencode('));
	}
}
