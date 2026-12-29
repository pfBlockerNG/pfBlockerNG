<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #5041: a hook script that already holds a NUL loads into the editor, and Save then
 * writes the script back with that byte replaced. Loading and saving must refuse the same
 * way, name the lines, and leave the file as it was.
 */
final class HookEditorNulByteTest extends TestCase
{
	private string $dir = '';

	protected function setUp(): void
	{
		require_once dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_hook_edit.inc';
		$this->dir = sys_get_temp_dir() . '/pfb_hook_nul_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
	}

	protected function tearDown(): void
	{
		foreach (glob($this->dir . '/*') ?: [] as $path) {
			@unlink($path);
		}
		@rmdir($this->dir);
	}

	private function makeHook(string $name, string $body): string
	{
		$path = $this->dir . '/' . $name;
		$this->assertNotFalse(file_put_contents($path, $body));
		$this->assertTrue(chmod($path, 0700));
		return $path;
	}

	/**
	 * Given  a hook script whose second line holds a NUL
	 * When   the editor loads that script
	 * Then   it reports the same refusal a Save would, names line 2, and does not put the body in the editor
	 */
	public function testLoadingAScriptThatHoldsANulNamesTheLineAndLeavesTheEditorEmpty(): void
	{
		$body = "#!/bin/sh\necho ok\0\nexit 0\n";
		$path = $this->makeHook('hook_pre_nul.sh', $body);

		$state = pfb_edit_hooks_request([], ['when' => 'pre', 'script' => basename($path)], $this->dir);

		$this->assertNotSame([], $state['errors'], 'loading a script that holds a NUL is refused');
		$this->assertStringContainsString('NUL', $state['errors'][0]);
		$this->assertStringContainsString('2', $state['errors'][0], 'the refusal names the line that holds the NUL');
		$this->assertSame('', $state['content'], 'the body is not placed in the editor');
		$this->assertSame('', $state['sel_script']);
		$this->assertSame($body, file_get_contents($path), 'loading does not change the file');
	}

	/**
	 * Given  a hook script with a NUL on the first line and the third
	 * When   the editor loads it
	 * Then   the refusal names both lines
	 */
	public function testLoadingNamesEveryLineThatHoldsANul(): void
	{
		$body = "echo\0\nkeep\nexit\0\n";
		$path = $this->makeHook('hook_post_lines.sh', $body);

		$state = pfb_edit_hooks_request([], ['when' => 'post', 'script' => basename($path)], $this->dir);

		$this->assertNotSame([], $state['errors']);
		$this->assertStringContainsString('1', $state['errors'][0]);
		$this->assertStringContainsString('3', $state['errors'][0]);
		$this->assertSame('', $state['content']);
		$this->assertSame($body, file_get_contents($path));
	}

	/**
	 * Given  a hook script that holds a NUL on disk, and a Save whose text has the replacement character a browser posts
	 * When   the editor saves
	 * Then   it refuses with the same message, names the line, and the file still holds the NUL
	 */
	public function testSaveRefusesWhenTheFileOnDiskHoldsANulAndDoesNotWriteTheReplacement(): void
	{
		$body = "#!/bin/sh\necho ok\0\n";
		$path = $this->makeHook('hook_pre_save.sh', $body);
		$posted = "#!/bin/sh\necho ok\u{FFFD}\n";

		$state = pfb_edit_hooks_request(
			[
				'pfb_eh_save' => '1',
				'pfb_eh_cur_when' => 'pre',
				'pfb_eh_cur_script' => basename($path),
				'pfb_eh_content' => $posted,
			],
			[],
			$this->dir
		);

		$this->assertNotSame([], $state['errors'], 'Save is refused when the file on disk holds a NUL');
		$this->assertStringContainsString('NUL', $state['errors'][0]);
		$this->assertStringContainsString('2', $state['errors'][0]);
		$this->assertSame($body, file_get_contents($path), 'Save does not replace the NUL');
		$this->assertStringNotContainsString("\u{FFFD}", (string) file_get_contents($path));
		$this->assertNull($state['redirect']);
	}

	/**
	 * Given  a clean hook script, and a Save whose text itself holds a NUL
	 * When   the editor saves
	 * Then   it refuses, names that line, and leaves the file unchanged
	 */
	public function testSaveRefusesAPostedNulAndDoesNotWriteIt(): void
	{
		$body = "#!/bin/sh\nexit 0\n";
		$path = $this->makeHook('hook_post_posted.sh', $body);

		$state = pfb_edit_hooks_request(
			[
				'pfb_eh_save' => '1',
				'pfb_eh_cur_when' => 'post',
				'pfb_eh_cur_script' => basename($path),
				'pfb_eh_content' => "#!/bin/sh\necho\0\n",
			],
			[],
			$this->dir
		);

		$this->assertNotSame([], $state['errors']);
		$this->assertStringContainsString('2', $state['errors'][0]);
		$this->assertSame($body, file_get_contents($path));
		$this->assertNull($state['redirect']);
	}

	public function testTheMessageNamesTheLinesAndCountsTheRest(): void
	{
		$this->assertStringContainsString('on line 2 --', pfb_hook_script_nul_message(pfb_hook_script_nul_lines("a\nb\0\nc")));
		$this->assertStringContainsString('on lines 1, 3 --', pfb_hook_script_nul_message(pfb_hook_script_nul_lines("a\0\r\nb\rc\0")));
		$this->assertStringContainsString('19, 20 and 2 more --', pfb_hook_script_nul_message(pfb_hook_script_nul_lines(str_repeat("\0\n", 22))));
	}
}
