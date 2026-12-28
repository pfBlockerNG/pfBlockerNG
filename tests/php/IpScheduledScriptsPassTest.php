<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * Whole scheduled Updates in which no feed is due, with an IPv4 group that has a pre-script and a post-script. With the
 * Force Reload mode set, the Update parses that feed too: each script runs once. Without it, the feed is left as it is and
 * neither runs. DnsblScheduledScriptsPassTest covers the DNSBL side.
 *
 * The list-script folders are a constant of the package, so the Updates run in a PHP process of their own that has the
 * constant defined first, with a folder of the test.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class IpScheduledScriptsPassTest extends TestCase
{
	use UpdatePassTrait;

	/** @return array<string, array{string, list<string>, string}> the Force Reload mode => the scripts that run, the line in the log */
	public static function updates(): array
	{
		return [
			'every list is built again' => ['on', ['pre', 'post'], '/\[ Feed_v4 \]\s+Reload/'],
			'nothing has changed'       => ['', [], '/\[ Feed_v4 \]\s+exists\./'],
		];
	}

	/** @param list<string> $runs */
	#[DataProvider('updates')]
	public function testEachScriptRunsOnceForAFeedThatIsParsed(string $reuse, array $runs, string $line): void
	{
		$scripts = "{$this->dir}/list_scripts";
		mkdir($scripts);
		// The pre-script adds an address; each script notes its run.
		file_put_contents("{$scripts}/ip_pre_note.sh", "#!/bin/sh\necho pre >> '{$scripts}/runs'\necho 203.0.113.9 >> \"\$1\"\n");
		file_put_contents("{$scripts}/ip_post_note.sh", "#!/bin/sh\necho post >> '{$scripts}/runs'\n");
		chmod("{$scripts}/ip_pre_note.sh", 0755);
		chmod("{$scripts}/ip_post_note.sh", 0755);

		$code = 'define("PFB_TEST_ARGS", $argv); define("PFB_LIST_SCRIPT_DIRS", [$argv[1]]); set_error_handler(static fn (int $no, string $text): bool => str_contains($text, "PFB_LIST_SCRIPT_DIRS"));'
			. ' require dirname(PFB_TEST_ARGS[2], 3) . "/vendor/autoload.php"; require PFB_TEST_ARGS[2]; restore_error_handler(); require PFB_TEST_ARGS[3]; ' . self::class . '::scheduledUpdate(PFB_TEST_ARGS[1], PFB_TEST_ARGS[4]);';
		exec(implode(' ', array_map('escapeshellarg', [PHP_BINARY, '-r', $code, '--', $scripts, __DIR__ . '/bootstrap.php', __FILE__, $reuse])) . ' 2>&1', $output, $status);

		$said = implode("\n", $output);
		$this->assertSame(0, $status, $said);
		$result = json_decode((string) @file_get_contents("{$scripts}/result"), TRUE);
		$this->assertIsArray($result, $said);
		$this->assertSame("198.51.100.1\n203.0.113.9\n", $result['before'], 'given: the pre-script of a full Update added its address');
		$this->assertMatchesRegularExpression($line, $result['log'], 'given: the kind of Update');
		$this->assertStringNotContainsString('Downloading', $result['log'], 'given: the feed is not due');
		$this->assertSame($runs, $result['runs'], $result['log']);
		$this->assertSame("198.51.100.1\n203.0.113.9\n", $result['after'], $result['log']);
	}

	/** In the process of its own: a full Update with the scripts, then a scheduled one with the given Force Reload mode. */
	public static function scheduledUpdate(string $scripts, string $reuse): void
	{
		$test = new self('scheduledUpdate');
		$test->setUp();
		try {
			$GLOBALS['pfb']['snapdir'] = "{$test->dir}/snap";
			mkdir($GLOBALS['pfb']['snapdir']);
			file_put_contents("{$test->dir}/Feed.source.txt", "198.51.100.1\n");
			$group = ['custom' => '', 'script_pre' => 'ip_pre_note.sh', 'script_post' => 'ip_post_note.sh',
				'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => "{$test->dir}/Feed.source.txt", 'header' => 'Feed']]]
				+ self::group('Probe', 'Deny_Inbound');
			$list = "{$GLOBALS['pfb']['denydir']}/Feed_v4.txt";
			$test->updatePass(TRUE, $group);
			$before = (string) @file_get_contents($list);
			@unlink("{$scripts}/runs");
			$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;
			$GLOBALS['pfb']['scheduled_selected_ids'] = [];
			config_set_path('installedpackages/pfblockerng/config/0/pfb_reuse', $reuse);

			$test->updatePass(TRUE, $group);

			file_put_contents("{$scripts}/result", json_encode(['before' => $before, 'after' => (string) @file_get_contents($list),
				'log' => (string) @file_get_contents($GLOBALS['pfb']['log']),
				'runs' => is_file("{$scripts}/runs") ? file("{$scripts}/runs", FILE_IGNORE_NEW_LINES) : []], JSON_THROW_ON_ERROR));
		} finally {
			$test->tearDown();
		}
	}
}
