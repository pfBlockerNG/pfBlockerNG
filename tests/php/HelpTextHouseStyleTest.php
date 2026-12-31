<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4855: the help an administrator sees without opening the info block is short, and no help names how pfBlockerNG works inside
 * (a chroot, a tree in memory, the socket API). Each help is read from the page's source, its string literals joined in order, the key of
 * a text replaced by the text.
 */
#[CoversNothing]
final class HelpTextHouseStyleTest extends TestCase
{
	private const WWW = __DIR__ . '/../../src/usr/local/www/pfblockerng/';

	/** A help longer than this belongs in the info block: two ordinary sentences fit. A warning paragraph does not count. */
	private const VISIBLE_MAX = 220;

	/** The pages whose whole help follows the length rule; the IP page still has older, longer help. */
	#[TestWith(['pfblockerng_dns_general.php'])]
	#[TestWith(['pfblockerng_crowdsec.php'])]
	public function testVisibleHelpIsShort(string $page): void
	{
		$long = [];
		foreach (self::helps($page) as $line => $html) {
			$visible = (string) preg_replace('~<p>(?:<span class="text-danger">)?<strong>(?:Warning|Privacy):</strong>.*?</p>~s', '', explode('<div class="infoblock">', $html)[0]);
			$text = trim(html_entity_decode(strip_tags($visible)));
			if (mb_strlen($text) > self::VISIBLE_MAX) {
				$long[] = "{$page}:{$line}: {$text}";
			}
		}
		$this->assertSame([], $long);
	}

	#[TestWith(['pfblockerng_dns_general.php'])]
	#[TestWith(['pfblockerng_crowdsec.php'])]
	#[TestWith(['pfblockerng_ip.php'])]
	public function testHelpNamesNoInternals(string $page): void
	{
		foreach (self::helps($page) as $line => $html) {
			$this->assertDoesNotMatchRegularExpression('/chroot|radix|Unix socket|hot-swapped|pfb-core|Package-owned|the proxy|gateway logs/i', $html, "{$page}:{$line}");
		}
	}

	public function testTheAppSecChoiceNamesTheStatusHaproxyAnswers(): void
	{
		$this->assertStringContainsString('403', pfb_text('crowdsec.appsec_failure_action.deny'), 'the choice says it');
		$this->assertStringContainsString("'deny' => pfb_text('crowdsec.appsec_failure_action.deny')", (string) file_get_contents(self::WWW . 'pfblockerng_crowdsec.php'), 'the page offers it');
		$this->assertStringNotContainsString('503', implode("\n", self::helps('pfblockerng_crowdsec.php')));
	}

	/** #6581: the same field on three pages: which aliases it takes, and that it takes no address. */
	#[TestWith(['pfblockerng_category_edit.php'])]
	#[TestWith(['pfblockerng_dnsbl.php'])]
	#[TestWith(['../../pkg/pfblockerng/pfblockerng_geoip_page.inc'])]
	public function testTheCustomAddressHelpSaysWhatItTakes(string $page): void
	{
		$this->assertNotSame('', self::helpWith($page, 'Enter the name of a pfSense address alias. Do not enter an address directly.'));
	}

	/** #6581: the three pages have the same advanced rule fields, so each text about them is one key. */
	#[TestWith(['pfblockerng_category_edit.php'])]
	#[TestWith(['pfblockerng_dnsbl.php'])]
	#[TestWith(['../../pkg/pfblockerng/pfblockerng_geoip_page.inc'])]
	public function testTheThreePagesSayTheSameAboutPortAndProtocol(string $page): void
	{
		$source = (string) file_get_contents(self::WWW . $page);
		foreach (['rules.advanced.port.help', 'rules.advanced.port.help.name', 'rules.advanced.in.protocol.help.warning', 'rules.advanced.out.protocol.help.warning'] as $key) {
			$this->assertStringContainsString("pfb_text_html('{$key}')", $source);
		}
		$this->assertStringContainsString("pfb_text_html('common.default', ['value' => pfb_text('rules.protocol.any')])", $source);
	}

	#[TestWith(['pfblockerng_category_edit.php'])]
	#[TestWith(['pfblockerng_dnsbl.php'])]
	#[TestWith(['../../pkg/pfblockerng/pfblockerng_geoip_page.inc'])]
	public function testTheThreePagesSayTheSameAboutInvert(string $page): void
	{
		$source = (string) file_get_contents(dirname(__DIR__, 2) . "/src/usr/local/www/pfblockerng/{$page}");
		foreach (['in', 'out'] as $dir) {
			$this->assertSame(["rules.advanced.{$dir}.address.help.invert"], array_values(array_unique(preg_match_all("~pfb_text_html\\('([a-z.]+\\.advanced\\.{$dir}\\.address\\.help\\.invert)'\\)~", $source, $keys) ? $keys[1] : [])));
		}
		$this->assertSame(2, substr_count($source, "pfb_text_html('rules.advanced.aliases')"), 'the port and the address field link to the aliases');
	}

	public function testTheSpoaHelpListsItsVariables(): void
	{
		$help = self::helpWith('pfblockerng_ip.php', 'txn.pfb.remediation');
		[$visible, $block] = explode('<div class="infoblock">', $help) + [1 => ''];
		$this->assertStringContainsString('<p><strong>Warning:</strong>Enable this before you add', $visible, 'the warning to read before enabling is visible');
		foreach (['remediation', 'blocked', 'alias', 'feed', 'action', 'crowdsec.remediation', 'crowdsec.origin', 'crowdsec.scenario'] as $variable) {
			$this->assertMatchesRegularExpression('~<li>(?:(?!</li>).)*<code>txn\.pfb\.' . preg_quote($variable, '~') . '</code>~s', $block);
		}
	}

	public function testTheSyncScopeHelpSaysWhatEveryScopeCopies(): void
	{
		// Given the sections every scope sends
		$help = self::helpWith('pfblockerng_sync.php', 'Policy and lists (local settings stay local)');
		foreach (['pfblockerngreputation', 'pfblockerngeurope', 'pfblockerngblacklist', 'pfblockerngsafesearch', 'pfblockerngglobal'] as $section) {
			$this->assertContains($section, pfb_sync_legacy_sections(FALSE));
			$this->assertContains($section, pfb_sync_policy_sections());
		}
		$this->assertSame(['feed_'], pfb_sync_local_paths()['policy_only']['pfblockerngglobal'], 'the policy scope sends the Feeds choices of that section');

		// Then the help names them once, as what every scope copies, not as an addition of one scope
		$this->assertSame(1, preg_match('~<p>Every scope copies:</p><ul>(.*?)</ul>~s', $help, $every));
		foreach (['GeoIP', 'Reputation', 'DNSBL Category', 'DNSBL SafeSearch', 'Feeds'] as $name) {
			$this->assertStringContainsString("<strong>{$name}</strong>", $every[1]);
			$this->assertSame(1, substr_count($help, "<strong>{$name}</strong>"), $name);
		}

		// And the DoT warning names the only scope that sends the DoT settings
		$this->assertNotContains('pfblockerngdnssettings', pfb_sync_policy_sections());
		$this->assertMatchesRegularExpression('~Warning:</strong></span> With <strong>All settings \(legacy\)</strong>, [^<]*DoT~', $help);
	}

	#[TestWith(['dnsbl', 1])]
	#[TestWith(['ip', 0])]
	public function testThePreProcessScriptHelpWarnsOnlyAboutDnsblGroups(string $listPrefix, int $warnings): void
	{
		$help = pfb_category_script_help($listPrefix);
		$this->assertSame($warnings, substr_count($help['warning'], 'must not remove lines with IP addresses or Adblock rules'), 'shown without opening the Guidelines');
		$this->assertStringContainsString('<code>transform(text, family)</code> returns the lines to keep', $help['guide']);
	}

	public function testThePostProcessScriptHelpSaysWhatAStarlarkScriptReturns(): void
	{
		$this->assertStringContainsString('returns its rows', pfb_category_script_help('ip')['guide']);
	}

	public function testTheDnsHelpSaysWhatReplyLoggingNeedsAndNamesNoResolverThatStandaloneModeDoesNotUse(): void
	{
		$page = 'pfblockerng_dns_general.php';
		$this->assertStringContainsString('Works only while <strong>pfB-DNS</strong> is enabled, with or without <strong>DNSBL</strong>', self::helpWith($page, 'Log the DNS replies'));
		$this->assertStringNotContainsString('<strong>DNS Resolver</strong> answers', self::helpWith($page, 'discover this firewall'));
	}

	/** Issue #6581: the help said "Fall through" after the choice had another name. */
	#[TestWith(['en'])]
	#[TestWith(['fr'])]
	#[TestWith(['pt_BR'])]
	public function testTheNoAaaaHelpNamesTheChoicesAsTheListShowsThem(string $language): void
	{
		$texts = json_decode((string) file_get_contents(__DIR__ . "/../../src/usr/local/pkg/pfblockerng/i18n/{$language}.json"), TRUE);
		if (!isset($texts['policy.feature.fallthrough'], $texts['policy.no_aaaa.help'], $texts['common.off'])) {
			$this->expectNotToPerformAssertions();	// not translated yet (issue #6689)
			return;
		}
		$this->assertStringStartsWith("**{$texts['policy.feature.fallthrough']}**", $texts['policy.no_aaaa.help']);
		$this->assertStringContainsString("**{$texts['common.off']}**", $texts['policy.no_aaaa.help']);
	}

	/** The help of $page that contains $needle. */
	private static function helpWith(string $page, string $needle): string
	{
		return implode("\n", array_filter(self::helps($page), static fn (string $h): bool => str_contains($h, $needle)));
	}

	/** @return array<int, string> line of each setHelp() call => its string literals, texts and Warning label, joined */
	private static function helps(string $page): array
	{
		$tokens = array_values(array_filter(PhpToken::tokenize((string) file_get_contents(self::WWW . $page)), static fn(PhpToken $token): bool => !$token->isIgnorable()));
		$helps = [];
		foreach ($tokens as $i => $token) {
			if (!$token->is(T_STRING) || strcasecmp($token->text, 'sethelp') !== 0) {
				continue;
			}
			$text = '';
			$depth = 0;
			for ($j = $i + 1; isset($tokens[$j]); $j++) {
				$depth += $tokens[$j]->text === '(' ? 1 : ($tokens[$j]->text === ')' ? -1 : 0);
				if ($tokens[$j]->is(T_CONSTANT_ENCAPSED_STRING)) {
					$literal = stripslashes(substr($tokens[$j]->text, 1, -1));
					$text .= $tokens[$j - 2]->is('pfb_text_html') ? pfb_text_html($literal) : $literal;
				} elseif ($tokens[$j]->is('$warning')) {
					$text .= pfb_text_html('common.warning');
				}
				if ($depth === 0 && $tokens[$j]->text === ')') {
					break;
				}
			}
			$helps[$token->line] = $text;
		}
		return $helps;
	}
}
