<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The Log Browser Clear action touches only the file it was asked about.
 *
 * Clear used to unlink the path through unlink_if_exists() (which treats its argument as a
 * glob PATTERN), then touch and chown a re-created copy of the DNS logs by name. A glob
 * character in the name removed siblings; a path that merely CONTAINED a DNS log name was
 * re-created; a link placed at the name steered the touch and the chown at its target;
 * and unlinking a log the DNSBL writer holds open left a window in which the writer's
 * reopen failed and logging stopped until Unbound restarted.
 *
 * Intent pinned here: a plain file is removed by its exact name; a log the DNSBL writer
 * owns is emptied in place (same inode, same owner) and never re-created; a link, a
 * directory or an absent name is left alone.
 */
final class LogClearFileSafetyTest extends TestCase
{
	private string $dir;

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/LogPageLoader.php';
		pfb_test_load_log_page_functions();
	}

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_clear_' . getmypid() . '_' . bin2hex(random_bytes(4));
		mkdir($this->dir, 0700, TRUE);
	}

	protected function tearDown(): void
	{
		foreach (glob($this->dir . '/{,.}*', GLOB_BRACE) ?: [] as $path) {
			if (is_link($path) || !is_dir($path)) {
				@unlink($path);
			}
		}
		@rmdir($this->dir);
	}

	public function testPlainFileIsRemovedByExactName(): void
	{
		$file = "{$this->dir}/list.orig";
		file_put_contents($file, "1.2.3.4\n");
		file_put_contents("{$this->dir}/other.orig", "5.6.7.8\n");

		$this->assertFileExists($file, 'before-state: the file exists');
		pfb_clear_logfile($file);

		$this->assertFileDoesNotExist($file);
		$this->assertFileExists("{$this->dir}/other.orig", 'a sibling must survive');
	}

	public function testGlobCharactersInTheNameDoNotRemoveSiblings(): void
	{
		file_put_contents("{$this->dir}/keep1.orig", "1\n");
		file_put_contents("{$this->dir}/keep2.orig", "2\n");
		file_put_contents("{$this->dir}/*.orig", "3\n");

		pfb_clear_logfile("{$this->dir}/*.orig");

		$this->assertFileDoesNotExist("{$this->dir}/*.orig");
		$this->assertFileExists("{$this->dir}/keep1.orig");
		$this->assertFileExists("{$this->dir}/keep2.orig");
	}

	public function testLogsTheDnsblWriterOwnsAreEmptiedInPlace(): void
	{
		foreach (['dnsbl.log', 'unified.log', 'dns_reply.log', 'py_error.log'] as $name) {
			$file = "{$this->dir}/{$name}";
			file_put_contents($file, "row 1\nrow 2\n");
			// The DNSBL writer keeps its append handle open across the Clear.
			$writer = fopen($file, 'a');
			$this->assertNotFalse($writer);

			pfb_clear_logfile($file);
			fwrite($writer, "after\n");
			fclose($writer);

			$this->assertSame("after\n", file_get_contents($file),
				"{$name} must be emptied in place: the writer's next row lands in the file at that path");
		}
	}

	public function testAbsentDnsLogIsNotCreated(): void
	{
		pfb_clear_logfile("{$this->dir}/dnsbl.log");

		$this->assertFileDoesNotExist("{$this->dir}/dnsbl.log");
	}

	public function testNameThatMerelyContainsADnsLogNameIsNotRecreated(): void
	{
		$file = "{$this->dir}/x_dnsbl.log.txt";
		file_put_contents($file, "1\n");

		pfb_clear_logfile($file);

		$this->assertFileDoesNotExist($file, 'a plain file is removed, never re-created because of its name');
	}

	public function testLinkAtADnsLogNameIsNotFollowed(): void
	{
		$unrelated = "{$this->dir}/unrelated";
		file_put_contents($unrelated, "unrelated\n");
		symlink($unrelated, "{$this->dir}/dnsbl.log");

		pfb_clear_logfile("{$this->dir}/dnsbl.log");

		$this->assertSame("unrelated\n", file_get_contents($unrelated), 'the link target must not be emptied');
	}

	public function testLinkAtAnotherLogNameLeavesTheTargetAlone(): void
	{
		$unrelated = "{$this->dir}/unrelated";
		file_put_contents($unrelated, "unrelated\n");
		symlink($unrelated, "{$this->dir}/list.orig");

		pfb_clear_logfile("{$this->dir}/list.orig");

		$this->assertSame("unrelated\n", file_get_contents($unrelated));
		$this->assertTrue(is_link("{$this->dir}/list.orig"), 'the link itself is left in place, not unlinked');
	}

	/** One log type over the test folder that allows every name and every action. */
	private function logtypes(bool $clear = TRUE): array
	{
		return ['t' => ['name' => 't', 'ext' => '*', 'logdir' => "{$this->dir}/", 'download' => TRUE, 'clear' => $clear]];
	}

	public function testClearAndDownloadActOnlyOnAnExistingRegularFile(): void
	{
		file_put_contents("{$this->dir}/list.orig", "1\n");
		file_put_contents("{$this->dir}/unrelated", "unrelated\n");
		symlink("{$this->dir}/unrelated", "{$this->dir}/linked.orig");
		symlink("{$this->dir}/gone", "{$this->dir}/dangling.orig");
		mkdir("{$this->dir}/dir.orig");
		posix_mkfifo("{$this->dir}/fifo.orig", 0600);

		foreach (['clear', 'download'] as $action) {
			$this->assertSame(PfbLogTarget::Act, pfb_log_action_target("{$this->dir}/list.orig", $this->logtypes(), $action), $action);
			foreach (['linked.orig', 'dangling.orig', 'dir.orig', 'fifo.orig'] as $name) {
				$this->assertSame(PfbLogTarget::Refuse, pfb_log_action_target("{$this->dir}/{$name}", $this->logtypes(), $action), "{$action} of {$name}");
			}
		}
		@rmdir("{$this->dir}/dir.orig");
	}

	public function testAnAbsentListedNameIsNotActedOnAndNotRefused(): void
	{
		// A second Clear, a Download after Clear, or a reload that sends the form again: the page renders.
		$this->assertSame(PfbLogTarget::Absent, pfb_log_action_target("{$this->dir}/absent.orig", $this->logtypes(), 'clear'));
		$this->assertSame(PfbLogTarget::Absent, pfb_log_action_target("{$this->dir}/absent.orig", $this->logtypes(), 'download'));
		$this->assertFileDoesNotExist("{$this->dir}/absent.orig", 'nothing is created');
	}

	public function testAnActionTheLogTypeDoesNotAllowIsRefusedEvenForAnAbsentName(): void
	{
		file_put_contents("{$this->dir}/list.orig", "1\n");
		$this->assertSame(PfbLogTarget::Refuse, pfb_log_action_target("{$this->dir}/list.orig", $this->logtypes(FALSE), 'clear'));
		$this->assertSame(PfbLogTarget::Refuse, pfb_log_action_target("{$this->dir}/absent.orig", $this->logtypes(FALSE), 'clear'));
		$this->assertSame(PfbLogTarget::Refuse, pfb_log_action_target('/etc/passwd', $this->logtypes(), 'download'));
	}

	public function testLoadReadsARegularFileAndNeverTheTargetOfALink(): void
	{
		file_put_contents("{$this->dir}/list.orig", "row one\nrow two\n");
		file_put_contents("{$this->dir}/unrelated", "unrelated\n");
		symlink("{$this->dir}/unrelated", "{$this->dir}/linked.orig");
		posix_mkfifo("{$this->dir}/fifo.orig", 0600);

		$this->assertSame('|0|File successfully loaded: Total Lines: 2|' . base64_encode("row one\nrow two\n") . '|',
			pfb_log_load_envelope("{$this->dir}/list.orig"));
		$linked = pfb_log_load_envelope("{$this->dir}/linked.orig");
		$this->assertStringStartsWith('|2|', $linked, 'a link is not read');
		$this->assertStringNotContainsString(base64_encode("unrelated\n"), $linked);
		// Non-blocking: a FIFO with no writer is refused at once instead of parking the request.
		$this->assertStringStartsWith('|2|', pfb_log_load_envelope("{$this->dir}/fifo.orig"));
		$this->assertStringStartsWith('|1|', pfb_log_load_envelope("{$this->dir}/absent.orig"));
	}

	public function testDirectoryAtTheNameIsLeftAlone(): void
	{
		mkdir("{$this->dir}/dir.orig");
		file_put_contents("{$this->dir}/dir.orig/inner", "1\n");

		pfb_clear_logfile("{$this->dir}/dir.orig");

		$this->assertFileExists("{$this->dir}/dir.orig/inner");
		@unlink("{$this->dir}/dir.orig/inner");
		@rmdir("{$this->dir}/dir.orig");
	}
}
