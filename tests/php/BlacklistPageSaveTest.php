<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/ProcessRunner.php';

/**
 * issue #3980 -- the DNSBL Category page (pfblockerng_blacklist.php) writes the pfblockerngblacklist section of config.xml with
 * write_config(), which writes the whole copy of config.xml the request read when it started; it takes no lock and reads nothing again
 * (issue #5330). Both of the page's writes, the Save button and the Enable/Language auto-submit, write once, and only after a write that
 * was made tell Core and mark the Update pending:
 *   - a write pfSense refuses (FALSE) or fails (-1) is an input error: no redirect, nothing pending, Core is not told;
 *   - a save the validation refuses writes nothing.
 *
 * Each case runs the page's real code in a child process (support/GroupsPageWorker.php), because the page ends with exit().
 */
final class BlacklistPageSaveTest extends TestCase
{
	private const WRITE = '[ pfBlockerNG ] save DNSBL Category settings';

	private string $dir;
	/** @var ?array{0: resource, 1: array<int, resource>, 2: string} */
	private ?array $standIn = NULL;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_blacklist_save_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
	}

	protected function tearDown(): void
	{
		if ($this->standIn !== NULL) {
			[$process, $pipes] = $this->standIn;
			proc_terminate($process);
			fclose($pipes[1]);
			fclose($pipes[2]);
			proc_close($process);
		}
		rmdir_recursive($this->dir);
	}

	/**
	 * @param array<string, mixed> $case the worker's case
	 * @return array<string, mixed> the worker's result
	 */
	private function worker(string $scenario, array $case = []): array
	{
		$result = "{$this->dir}/result.json";
		@unlink($result);
		$process = pfb_test_run_process([PHP_BINARY, __DIR__ . '/support/GroupsPageWorker.php', 'blacklist', $scenario, $result, json_encode($case, JSON_THROW_ON_ERROR)], 60.0);
		$this->assertFileExists($result, "the worker reported nothing (exit {$process['exit']}): {$process['stderr']}{$process['stdout']}");
		return json_decode((string) file_get_contents($result), TRUE, 512, JSON_THROW_ON_ERROR);
	}

	/** @return array<string, mixed> the DNSBL Category section of a config.xml */
	private static function blacklist(array $config): array
	{
		return $config['installedpackages']['pfblockerngblacklist'] ?? [];
	}

	/** @return list<string> the names of the events (read, write) in order */
	private static function eventNames(array $result): array
	{
		return array_map(static fn (array $event): string => $event[0], $result['events']);
	}

	/** A refused save: nothing is marked pending, Core is told nothing, and the page comes back with its one error instead of redirecting. */
	private function assertRefused(array $result, string $reason): void
	{
		$this->assertFalse($result['pendingMarked'], 'no Update is pending');
		$this->assertNull($result['settingsFailed'], 'Core is not told');
		$this->assertSame($result['before'], $result['disk'], 'nothing is saved');
		$this->assertCount(1, $result['inputErrors'], 'the form comes back with one error');
		$this->assertStringContainsString($reason, $result['inputErrors'][0]);
		$this->assertTrue($result['returned'], 'the form is rendered again, not redirected as saved');
	}

	// ----- the Save button -----

	public function testASaveWritesOnceAndThenTellsCore(): void
	{
		// Given a stored schedule of Never and a Core that answers
		$socket = $this->core();

		$result = $this->worker('plain', ['core' => ['socket' => $socket], 'timeline' => "{$this->dir}/timeline"]);

		$this->assertSame('Never', self::blacklist($result['before'])['blacklist_freq'], 'before-state: the stored schedule is Never');
		$this->assertSame([], $result['inputErrors']);
		$this->assertSame([self::WRITE], $result['writes'], 'one write');
		$this->assertSame(['write', 'SettingsChanged'], $this->timeline(), 'one write, then Core is told once');
		$this->assertSame('EveryDay', self::blacklist($result['disk'])['blacklist_freq'], 'the posted schedule is saved');
		$this->assertTrue($result['pendingMarked'], 'the Update is pending');
		$this->assertFalse($result['returned'], 'redirected as saved');
		$this->assertNull($result['settingsFailed']);
	}

	/** @return array<string, array{string}> the worker's scenario: pfSense's write_config() answers FALSE (refused) or -1 (not written) */
	public static function refusedWrites(): array
	{
		return ['the write is refused' => ['write_refused'], 'config.xml could not be written' => ['write_failed']];
	}

	#[DataProvider('refusedWrites')]
	public function testASaveWhoseWriteFailsSaysSoAndTellsCoreNothing(string $scenario): void
	{
		$result = $this->worker($scenario);

		$this->assertRefused($result, 'the configuration could not be written');
		$this->assertSame([self::WRITE], $result['writes'], 'the page tried to write');
		$this->assertSame(['write', 'read'], self::eventNames($result), 'config.xml is read again after the failed write');
	}

	public function testASaveTheValidationRefusesWritesNothing(): void
	{
		$result = $this->worker('plain', ['post' => ['blacklist_ut1' => ['not-a-category']]]);

		$this->assertSame([], $result['writes'], 'nothing is written');
		$this->assertRefused($result, '[ not-a-category ] is not a valid Selection!');
		$this->assertSame([], self::eventNames($result), 'never written');
	}

	// ----- the Enable/Language auto-submit -----

	public function testAnAutoSubmitWritesOnceAndThenTellsCore(): void
	{
		$socket = $this->core();

		$result = $this->worker('plain', ['arm' => 'auto', 'core' => ['socket' => $socket], 'timeline' => "{$this->dir}/timeline"]);

		$this->assertSame('Disable', self::blacklist($result['before'])['blacklist_enable'], 'before-state: the category updates are off');
		$this->assertSame([], $result['inputErrors']);
		$this->assertSame([self::WRITE], $result['writes']);
		$this->assertSame(['write', 'SettingsChanged'], $this->timeline());
		$saved = self::blacklist($result['disk']);
		$this->assertSame('Enable', $saved['blacklist_enable'], 'the posted select is saved');
		$this->assertSame(['Never', 'EN'], [$saved['blacklist_freq'], $saved['blacklist_lang']], 'the fields it did not post are as they were');
		$this->assertTrue($result['pendingMarked']);
		$this->assertFalse($result['returned'], 'redirected as saved');
	}

	/** @return array<string, array{?string, string, string, ?string}> stored switch, stored frequency ('' none), posted switch, frequency saved */
	public static function firstUses(): array
	{
		return [
			'turned on for the first time'          => [NULL, '', 'Enable', 'EveryDay'],
			'turned on, once saved without it'      => ['Disable', '', 'Enable', 'EveryDay'],
			'already on without one keeps Never'    => ['Enable', '', 'Enable', 'Never'],
			'turned on with Never stored'           => ['Disable', 'Never', 'Enable', 'Never'],
			'turned on with Weekly stored'          => ['Disable', 'Weekly', 'Enable', 'Weekly'],
			'turned off without one keeps Never'    => ['Enable', '', 'Disable', 'Never'],
			'left off'                              => ['Disable', '', 'Disable', ''],
		];
	}

	/** Issue #6101: the select saves alone, so the frequency of a first use is saved with it: once a day. A stored one stays. */
	#[DataProvider('firstUses')]
	public function testTurningTheCategoriesOnSavesAFrequencyWhenNoneIsStored(?string $enable, string $stored, string $posted, string $saved): void
	{
		$root = 'installedpackages/pfblockerngblacklist';
		$config = ["{$root}/blacklist_enable" => (string) $enable, "{$root}/blacklist_freq" => $stored];

		$result = $this->worker('plain', ['arm' => 'auto', 'post' => ['blacklist_enable' => $posted], 'config' => $config]);

		$this->assertSame([], $result['inputErrors']);
		$section = self::blacklist($result['disk']);
		$this->assertSame([$posted, $saved], [$section['blacklist_enable'], $section['blacklist_freq']]);
	}

	/** Issue #6101: the select posts the whole form, so the frequency chosen before the categories are turned on is the one saved. */
	public function testTurningTheCategoriesOnSavesTheFrequencyChosenWithThem(): void
	{
		$root = 'installedpackages/pfblockerngblacklist';
		foreach (['Never' => 'Never', '06hours' => '06hours', 'Daily' => 'EveryDay'] as $posted => $saved) {
			$result = $this->worker('plain', ['arm' => 'auto', 'post' => ['blacklist_enable' => 'Enable', 'blacklist_freq' => $posted],
				'config' => ["{$root}/blacklist_enable" => 'Disable', "{$root}/blacklist_freq" => '']]);
			$this->assertSame($saved, self::blacklist($result['disk'])['blacklist_freq'], $posted);
		}
	}

	/** Issue #6101: the form shows a first use once a day, and an installation that has the categories on without a frequency as it runs: Never. */
	public function testTheFormShowsTheFrequencyThatApplies(): void
	{
		$this->assertSame('EveryDay', pfb_dnsbl_blacklist_frequency([]));
		$this->assertSame('EveryDay', pfb_dnsbl_blacklist_frequency(['blacklist_enable' => 'Disable', 'blacklist_freq' => '']));
		$this->assertSame('Never', pfb_dnsbl_blacklist_frequency(['blacklist_enable' => 'Enable']));
		$this->assertSame('Never', pfb_dnsbl_blacklist_frequency(['blacklist_enable' => 'Disable', 'blacklist_freq' => 'Never']));
		$this->assertSame('06hours', pfb_dnsbl_blacklist_frequency(['blacklist_enable' => 'Enable', 'blacklist_freq' => '06hours']));
	}

	public function testASaveTakesEveryUpdateFrequencyOfAGroup(): void
	{
		foreach (PFB_CORE_FEED_CRON as $frequency) {
			$result = $this->worker('plain', ['post' => ['blacklist_freq' => $frequency]]);

			$this->assertSame($frequency, self::blacklist($result['disk'])['blacklist_freq']);
		}
	}

	public function testALanguageOnlyPostIsWritten(): void
	{
		// Given a POST carrying the Language select alone (the form always sends Enable with it; a crafted request need not)
		$result = $this->worker('plain', ['arm' => 'auto', 'post' => ['blacklist_enable' => NULL, 'blacklist_lang' => 'DE']]);

		$this->assertSame('EN', self::blacklist($result['before'])['blacklist_lang'], 'before-state: the language is EN');
		$this->assertSame(['write'], self::eventNames($result));
		$this->assertSame([self::WRITE], $result['writes']);
		$this->assertSame('DE', self::blacklist($result['disk'])['blacklist_lang'], 'the posted language is saved');
	}

	public function testARequestThatPostsNoneOfThePagesFieldsWritesNothing(): void
	{
		$result = $this->worker('plain', ['arm' => 'auto', 'post' => ['blacklist_enable' => NULL, 'unrelated' => 'x']]);

		$this->assertSame([], $result['events'], 'no read, no write');
		$this->assertSame([], $result['writes']);
		$this->assertSame([], $result['inputErrors']);
		$this->assertTrue($result['returned']);
		$this->assertFalse($result['pendingMarked']);
	}

	// ----- a crafted request shape (issue #4000) -----

	/** @return array<string, array{0: string, 1: string, 2: array<string, mixed>}> arm, refused field, posted fields */
	public static function malformedPosts(): array
	{
		return [
			'Enable posted as a list'          => ['save', 'blacklist_enable', ['blacklist_enable' => ['Enable']]],
			'Enable auto-submit as a list'     => ['auto', 'blacklist_enable', ['blacklist_enable' => ['Enable']]],
			'Language posted as a list'        => ['save', 'blacklist_lang', ['blacklist_lang' => ['DE']]],
			'provider list with a nested list' => ['save', 'blacklist_selected', ['blacklist_selected' => ['ut1', ['x']]]],
			'category list with a nested list' => ['save', 'blacklist_ut1', ['blacklist_ut1' => ['adult', ['x']]]],
		];
	}

	/** A crafted array where the page reads one value, or a list nesting a list, is an input error, not a 500: nothing is saved. */
	#[DataProvider('malformedPosts')]
	public function testAMalformedPostIsAnInputErrorAndSavesNothing(string $arm, string $field, array $post): void
	{
		$result = $this->worker('plain', ['arm' => $arm, 'post' => $post]);

		$this->assertRefused($result, "the {$field} selection is invalid");
		$this->assertSame([], $result['writes'], 'nothing is written');
	}

	/** One category posted as a plain string (not a list) is a valid selection: it is saved and its large-category notice is shown. */
	public function testACategoryPostedAsOneStringIsSavedWithItsNotice(): void
	{
		$result = $this->worker('plain', ['post' => ['blacklist_ut1' => 'adult']]);

		$this->assertSame([], $result['inputErrors']);
		$this->assertSame([self::WRITE], $result['writes']);
		$this->assertSame(['adult', 'ads'], array_column(self::blacklist($result['disk'])['item'], 'selected'));
		$this->assertStringContainsString('ut1 category [ Adult ] enabled.', (string) $result['savemsg']);
		$this->assertFalse($result['returned'], 'redirected as saved');
	}

	// ----- Core's notice -----

	/** Start a Core stand-in on a socket that records into the timeline file; returns the socket. */
	private function core(): string
	{
		$socket = "{$this->dir}/api.sock";
		$script = ['SettingsChanged' => [200, ['initialized' => TRUE, 'revision' => 4, 'projections' => []]]];
		$this->standIn = pfb_test_start_process([PHP_BINARY, __DIR__ . '/support/CoreSettingsStandIn.php', $socket, "{$this->dir}/timeline", json_encode($script, JSON_THROW_ON_ERROR)]);
		$deadline = hrtime(TRUE) + 10_000_000_000;
		for ($out = ''; !str_contains($out, 'ready'); usleep(1000)) {
			$out .= (string) stream_get_contents($this->standIn[1][1]);
			if (hrtime(TRUE) > $deadline) {
				throw new RuntimeException('STUCK/ENVIRONMENT: the stand-in never listened');
			}
		}
		return $socket;
	}

	/** @return list<string> the read/write events of the page and the requests Core got, as they happened */
	private function timeline(): array
	{
		$lines = @file("{$this->dir}/timeline", FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
		return array_map(static fn (string $line): string => ($entry = json_decode($line, TRUE, 512, JSON_THROW_ON_ERROR))['event'] ?? $entry['method'], $lines);
	}
}
