<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * A hand-written rule must not name the automatic rules (issue #6259).
 * A box that already has the wrong suffix is renamed once, in one Update.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class AutoruleSuffixUpdateTest extends TestCase
{
	use UpdatePassTrait;

	private const SAVED = 'pfBlockerNG: saving Firewall rules';

	private static function ruleWrites(): int
	{
		return count(array_keys($GLOBALS['pfb_test_write_config_calls'], self::SAVED, TRUE));
	}

	public function testAWrongSuffixIsCorrectedOnce(): void
	{
		$group = self::group('Watch', 'Deny_Both');
		$this->updatePass(TRUE, $group);
		$clean = config_get_path('filter/rule', []);
		$this->assertNotSame([], $clean);
		foreach ($clean as $rule) {
			$this->assertStringEndsWith(' auto rule', (string) ($rule['descr'] ?? ''));
		}

		$user = ['type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''],
			'destination' => ['address' => '198.51.100.9'], 'descr' => 'user pass', 'tracker' => '1700000201'];
		$hand = ['type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''],
			'destination' => ['any' => ''], 'descr' => 'pfB_mine allow the printer', 'tracker' => '1700000202'];
		$renamed = [];
		foreach ($clean as $rule) {
			$rule['descr'] = preg_replace('/ auto rule$/', ' allow the printer', (string) $rule['descr']);
			$renamed[] = $rule;
		}
		config_set_path('filter/rule', [$user, $hand, ...$renamed]);
		$writes = self::ruleWrites();

		$this->updatePass(TRUE, $group);

		$rules = config_get_path('filter/rule', []);
		$descrs = array_map(static fn ($descr): string => (string) $descr, array_column($rules, 'descr'));
		$this->assertSame(
			array_map(static fn (array $rule): string => (string) $rule['descr'], $clean),
			array_values(array_filter($descrs, static fn (string $descr): bool => str_starts_with($descr, 'pfB_')))
		);
		$this->assertSame(['user pass'], array_values(array_filter($descrs, static fn (string $descr): bool => !str_starts_with($descr, 'pfB_'))));
		$this->assertCount(count($clean) + 1, $rules);
		$this->assertSame($writes + 1, self::ruleWrites());

		$made = array_values(array_filter($rules, 'pfb_rule_is_pfb_made'));
		$this->assertNotSame([], $made);
		$counted = pfb_rule_alias_packets($rules, [['tracker' => $made[0]['tracker'], 'packets' => 4]]);
		$this->assertSame(4, $counted['pfB_Watch_v4']['packets'] ?? NULL);

		$once = config_get_path('filter/rule', []);
		$this->updatePass(TRUE, $group);
		$this->assertSame($once, config_get_path('filter/rule', []));
		$this->assertSame($writes + 1, self::ruleWrites());
	}
}
