<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #3938 (map #3813): replays the schedule evaluation parity corpus, go/pfb_core/schedule/testdata/schedule.json
 * (schema: that directory's README.md), through the REAL old-path functions. Core's Go port (package schedule) replays
 * the same file and must give the same answers: a case that diverges fails on one side or the other.
 *
 * Issue #3941: Core owns the scheduler now, so the PHP functions behind the `next_occurrence`, `plan`, `extra_plan`, `next_due`,
 * `state_valid`, `set_pending` and `record_outcome` sections are gone (RETIRED): the corpus keeps them, Go replays them alone.
 * Issue #4614: the `model` and `blacklist` sections retired with pfb_schedule_runtime_model() and pfb_schedule_runtime_config(),
 * whose last production caller was the tick (retired in #4599). The PHP section left is the one a function of the Outpost still answers:
 * `quiet_hours`.
 */
#[CoversFunction('pfb_quiet_hours_in_window')]
final class ScheduleCorpusTest extends TestCase
{
	public const CORPUS = __DIR__ . '/../../go/pfb_core/schedule/testdata/schedule.json';
	/** Section => the input keys of its cases (besides id, description and expect), all required. */
	public const SECTIONS = [
		'next_occurrence' => ['timezone', 'cadence', 'weekday', 'hour', 'minute', 'reference'],
		'plan'            => ['timezone', 'default', 'now', 'groups'],
		'extra_plan'      => ['timezone', 'default', 'now', 'entries', 'state', 'cache', 'geoip_ready'],
		'next_due'        => ['timezone', 'scheduled', 'default', 'now', 'entries', 'state'],
		'quiet_hours'     => ['timezone', 'now', 'window'],
		'state_valid'     => ['input'],
		'set_pending'     => ['state', 'occurrences'],
		'record_outcome'  => ['state', 'item', 'outcome', 'now', 'expected_occurrence'],
		'model'           => ['general', 'sections', 'extras'],
		'blacklist'       => ['blacklist'],
	];
	/** Sections whose PHP function is gone (the cutover, #3941; the tick's retirement, #4614); the corpus still holds them for Core's runner. */
	private const RETIRED = ['next_occurrence', 'plan', 'extra_plan', 'next_due', 'state_valid', 'set_pending', 'record_outcome', 'model', 'blacklist'];
	private const JSON_FLAGS = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR;

	private string $originalZone = '';

	protected function setUp(): void
	{
		$this->originalZone = date_default_timezone_get();
	}

	protected function tearDown(): void
	{
		date_default_timezone_set($this->originalZone);
	}

	/** @return array<string, array{string, array<string, mixed>}> */
	public static function cases(): array
	{
		$doc = json_decode((string) file_get_contents(self::CORPUS), TRUE, 64, JSON_THROW_ON_ERROR);
		$keys = array_merge(['schema'], array_keys(self::SECTIONS));
		if (!is_array($doc) || array_keys($doc) !== $keys || $doc['schema'] !== 1) {
			throw new RuntimeException('schedule.json must be {"schema": 1, ' . implode(', ', array_keys(self::SECTIONS)) . '} in that order');
		}
		$out = [];
		foreach (self::SECTIONS as $section => $inputs) {
			if (!is_array($doc[$section]) || $doc[$section] === [] || !array_is_list($doc[$section])) {
				throw new RuntimeException("schedule.json: {$section} must be a non-empty list");
			}
			$wanted = array_merge(['id', 'description'], $inputs, ['expect']);
			foreach ($doc[$section] as $i => $case) {
				if (!is_array($case) || array_keys($case) !== $wanted) {
					throw new RuntimeException("schedule.json: {$section}[{$i}] must hold exactly " . implode(', ', $wanted) . ' in that order');
				}
				if (!is_string($case['id']) || $case['id'] === '' || !is_string($case['description']) || $case['description'] === '') {
					throw new RuntimeException("schedule.json: {$section}[{$i}] needs a non-empty id and description");
				}
				$name = "{$section}/{$case['id']}";
				if (isset($out[$name])) {
					throw new RuntimeException("schedule.json: duplicate id {$name}");
				}
				if (!in_array($section, self::RETIRED, TRUE)) {
					$out[$name] = [$section, $case];
				}
			}
		}
		return $out;
	}

	/** @param array<string, mixed> $case */
	#[DataProvider('cases')]
	public function testOldPathMatchesCorpus(string $section, array $case): void
	{
		$expect = self::canon($case['expect']);
		$actual = self::canon(self::evaluate($section, $case));
		$this->assertSame(
			$expect,
			$actual,
			"{$section}/{$case['id']}: {$case['description']}\nexpected " . json_encode($expect, self::JSON_FLAGS)
				. "\nactual   " . json_encode($actual, self::JSON_FLAGS)
		);
	}

	/**
	 * The old path's answer for one case, in the corpus's `expect` shape (objects as arrays).
	 *
	 * @param array<string, mixed> $case
	 */
	public static function evaluate(string $section, array $case): mixed
	{
		if ($section !== 'quiet_hours') {
			throw new RuntimeException("unknown section {$section}");
		}
		date_default_timezone_set($case['timezone']);
		return pfb_quiet_hours_in_window($case['now'], $case['window']);
	}

	/** Key order of JSON objects is not part of an answer; list order is. */
	public static function canon(mixed $value): mixed
	{
		if (!is_array($value)) {
			return $value;
		}
		$value = array_map(self::canon(...), $value);
		if (!array_is_list($value)) {
			ksort($value, SORT_STRING);
		}
		return $value;
	}
}
