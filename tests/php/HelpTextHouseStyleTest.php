<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4855: the help an administrator sees without opening the info block is short, and no help names how pfBlockerNG works inside
 * (a chroot, a tree in memory, the socket API). Each help is read from the page's source, its string literals joined in order.
 */
#[CoversNothing]
final class HelpTextHouseStyleTest extends TestCase
{
	private const WWW = __DIR__ . '/../../src/usr/local/www/pfblockerng/';

	/** A help longer than this belongs in the info block: two ordinary sentences fit. A warning paragraph does not count. */
	private const VISIBLE_MAX = 220;

	/** @return array<string, array{string}> */
	public static function pages(): array
	{
		return ['DNS General' => ['pfblockerng_dns_general.php'], 'CrowdSec' => ['pfblockerng_crowdsec.php'], 'IP' => ['pfblockerng_ip.php']];
	}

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

	#[DataProvider('pages')]
	public function testHelpNamesNoInternals(string $page): void
	{
		foreach (self::helps($page) as $line => $html) {
			$this->assertDoesNotMatchRegularExpression('/chroot|radix|Unix socket|hot-swapped|pfb-core|Package-owned|the proxy|gateway logs/i', $html, "{$page}:{$line}");
		}
	}

	public function testTheAppSecHelpNamesTheStatusHaproxyAnswers(): void
	{
		$help = implode("\n", array_filter(self::helps('pfblockerng_crowdsec.php'), static fn (string $h): bool => str_contains($h, 'AppSec does not answer')));
		$this->assertStringContainsString('<code>403</code>', $help);
		$this->assertStringNotContainsString('503', implode("\n", self::helps('pfblockerng_crowdsec.php')));
	}

	public function testTheSpoaHelpListsItsVariables(): void
	{
		$help = implode("\n", array_filter(self::helps('pfblockerng_ip.php'), static fn (string $h): bool => str_contains($h, 'txn.pfb.remediation')));
		[$visible, $block] = explode('<div class="infoblock">', $help) + [1 => ''];
		$this->assertStringContainsString('Warning:', $visible, 'the warning to read before enabling is visible');
		foreach (['remediation', 'blocked', 'alias', 'feed', 'action', 'crowdsec.remediation', 'crowdsec.origin', 'crowdsec.scenario'] as $variable) {
			$this->assertMatchesRegularExpression('~<li>(?:(?!</li>).)*<code>txn\.pfb\.' . preg_quote($variable, '~') . '</code>~s', $block);
		}
	}

	/** @return array<int, string> line of each setHelp() call => its string literals, joined */
	private static function helps(string $page): array
	{
		$tokens = PhpToken::tokenize((string) file_get_contents(self::WWW . $page));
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
					$text .= stripslashes(substr($tokens[$j]->text, 1, -1));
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
