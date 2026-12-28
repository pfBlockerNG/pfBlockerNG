<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/DnsblUpdatePassTrait.php';

/**
 * Whole scheduled Updates in which no feed is due, with a group that has a pre-script and a post-script (issue #6196). When the
 * Update builds all lists again, it parses that feed too: each script runs once. An Update without a change runs neither.
 *
 * The list-script folders are a constant of the package, so the Updates run in a PHP process of their own that has the
 * constant defined first, with a folder of the test.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class DnsblScheduledScriptsPassTest extends TestCase
{
	use DnsblUpdatePassTrait;

	/** @return array<string, array{string, list<string>, string}> what is lost => the scripts that run, the line in the log */
	public static function updates(): array
	{
		return [
			'the statistics are missing' => ['dnsbl_info', ['pre', 'post'], 'Rebuilding'],
			'the manifest is missing'    => ['unbound_py_sources', ['pre', 'post'], 'Rebuilding'],
			'nothing has changed'        => ['', [], ' exists.'],
		];
	}

	/** @param list<string> $runs */
	#[DataProvider('updates')]
	public function testEachScriptRunsOnceForAFeedThatIsParsed(string $lost, array $runs, string $line): void
	{
		$scripts = "{$this->dir}/list_scripts";
		mkdir($scripts);
		// The pre-script adds a name; each script notes its run.
		file_put_contents("{$scripts}/dnsbl_pre_note.sh", "#!/bin/sh\necho pre >> '{$scripts}/runs'\necho added.feed.example >> \"\$1\"\n");
		file_put_contents("{$scripts}/dnsbl_post_note.sh", "#!/bin/sh\necho post >> '{$scripts}/runs'\n");
		chmod("{$scripts}/dnsbl_pre_note.sh", 0755);
		chmod("{$scripts}/dnsbl_post_note.sh", 0755);

		$code = 'define("PFB_TEST_ARGS", $argv); define("PFB_LIST_SCRIPT_DIRS", [$argv[1]]); set_error_handler(static fn (int $no, string $text): bool => str_contains($text, "PFB_LIST_SCRIPT_DIRS"));'
			. ' require dirname(PFB_TEST_ARGS[2], 3) . "/vendor/autoload.php"; require PFB_TEST_ARGS[2]; restore_error_handler(); require PFB_TEST_ARGS[3]; ' . self::class . '::scheduledUpdate(PFB_TEST_ARGS[1], PFB_TEST_ARGS[4]);';
		exec(implode(' ', array_map('escapeshellarg', [PHP_BINARY, '-r', $code, '--', $scripts, __DIR__ . '/bootstrap.php', __FILE__, $lost])) . ' 2>&1', $output, $status);

		$said = implode("\n", $output);
		$this->assertSame(0, $status, $said);
		$result = json_decode((string) @file_get_contents("{$scripts}/result"), TRUE);
		$this->assertIsArray($result, $said);
		$this->assertSame('old.feed.example,added.feed.example', $result['before'], 'given: the pre-script of a full Update added its name');
		$this->assertStringContainsString($line, $result['log'], 'given: the kind of Update');
		$this->assertStringNotContainsString('Downloading', $result['log'], 'given: the feed is not due');
		$this->assertSame($runs, $result['runs'], $result['log']);
		$this->assertSame('old.feed.example,added.feed.example', $result['after'], $result['log']);
	}

	/** In the process of its own: a full Update with the scripts, then a scheduled one after $lost was removed. */
	public static function scheduledUpdate(string $scripts, string $lost): void
	{
		$test = new self('scheduledUpdate');
		$test->setUp();
		try {
			$test->loadFeeds('Feed', 'Other');
			config_set_path('installedpackages/pfblockerngdnsbl/config/0/script_pre', 'dnsbl_pre_note.sh');
			config_set_path('installedpackages/pfblockerngdnsbl/config/0/script_post', 'dnsbl_post_note.sh');
			$test->pass(self::PARSE);
			$test->pass();
			$before = $test->published('Feed');
			@unlink("{$scripts}/runs");
			$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;
			$GLOBALS['pfb']['scheduled_selected_ids'] = [];
			if ($lost !== '') {
				unlink($GLOBALS['pfb'][$lost]);
			}

			$log = $test->pass();

			file_put_contents("{$scripts}/result", json_encode(['before' => $before, 'after' => $test->published('Feed'), 'log' => $log,
				'runs' => is_file("{$scripts}/runs") ? file("{$scripts}/runs", FILE_IGNORE_NEW_LINES) : []], JSON_THROW_ON_ERROR));
		} finally {
			$test->tearDown();
		}
	}
}
