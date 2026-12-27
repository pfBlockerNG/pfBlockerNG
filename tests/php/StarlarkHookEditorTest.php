<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #4365: Starlark is a hook language. A hook_<when>_*.star file is a hook the picker offers and the editor saves,
 * the Edit Hooks create flow makes Starlark hooks by default, and the editor highlights them as Python without the
 * Python lint.
 */
final class StarlarkHookEditorTest extends TestCase
{
	private string $dir = '';

	protected function setUp(): void
	{
		require_once dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_hook_edit.inc';
		$this->dir = sys_get_temp_dir() . '/pfb_star_hooks_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
	}

	protected function tearDown(): void
	{
		foreach (glob($this->dir . '/*') ?: [] as $path) {
			@unlink($path);
		}
		@rmdir($this->dir);
	}

	public function testAStarlarkHookIsOfferedAndValidForItsWhenOnly(): void
	{
		file_put_contents($this->dir . '/hook_pre_notify.star', "def hook(ctx):\n    pass\n");
		$this->assertSame(['hook_pre_notify.star' => 'hook_pre_notify.star'], pfb_hook_scripts('pre', $this->dir));
		$this->assertTrue(pfb_hook_script_valid('hook_pre_notify.star', 'pre', $this->dir));
		$this->assertFalse(pfb_hook_script_valid('hook_pre_notify.star', 'post', $this->dir));
	}

	public function testStarlarkIsTheDefaultAndFirstLanguage(): void
	{
		$this->assertSame(['star' => 'Starlark', 'sh' => 'Shell (deprecated)', 'py' => 'Python (deprecated)'], pfb_edit_hooks_languages());
		$this->assertSame('star', pfb_edit_hooks_default_state()['new_lang']);
		$this->assertSame('hook_post_notify.star', pfb_hook_editor_compose_filename('post', 'notify', 'star'));
		$this->assertSame('star', pfb_hook_editor_lang_for('hook_post_notify.star', 'sh'));
		$this->assertSame('star', pfb_hook_editor_lang_for('', 'star'));
	}

	/**
	 * Scenario: an admin creates a Starlark hook and saves it.
	 * Given the create flow's Starlark choice,
	 * When it is created, then saved with new content,
	 * Then the file holds the hook(ctx) template, then the sanitized content, and the page reloads onto it.
	 */
	public function testCreatingAndSavingAStarlarkHook(): void
	{
		$state = pfb_edit_hooks_request(
			['pfb_eh_create' => '1', 'pfb_eh_new_when' => 'post', 'pfb_eh_new_core' => 'notify', 'pfb_eh_new_lang' => 'star'],
			[],
			$this->dir
		);
		$path = $this->dir . '/hook_post_notify.star';
		$this->assertSame([], $state['errors']);
		$this->assertSame('/pfblockerng/pfblockerng_edit_hooks.php?when=post&script=hook_post_notify.star', $state['redirect']);
		$template = (string) file_get_contents($path);
		$this->assertStringContainsString('def hook(ctx):', $template);
		$this->assertStringContainsString('ctx["trigger"]', $template);
		$this->assertStringNotContainsString('#!', $template, 'a Starlark hook runs in pfb-core, never through a #! line');
		$this->assertStringNotContainsString('DEPRECATED', $template);
		$this->assertSame(0640, fileperms($path) & 0777, 'a hook may hold a token: root and Core alone read it (issue #5107)');

		$state = pfb_edit_hooks_request(
			['pfb_eh_save' => '1', 'pfb_eh_cur_when' => 'post', 'pfb_eh_cur_script' => 'hook_post_notify.star',
				'pfb_eh_content' => "def hook(ctx):\r\n    print(ctx[\"when\"])  \r\n"],
			[],
			$this->dir
		);
		$this->assertSame([], $state['errors']);
		$this->assertSame("def hook(ctx):\n    print(ctx[\"when\"])\n", file_get_contents($path));
		clearstatcache();
		$this->assertSame(0640, fileperms($path) & 0777, 'a hook may hold a token: root and Core alone read it (issue #5107)');
	}

	/**
	 * Scenario: Core's account reads a Starlark hook through the file's group (issue #5107).
	 * Given a new file of root's group,
	 * When it gets a Starlark hook's permissions, then a shell hook's,
	 * Then the first gives it to Core's group to read, and the second to its owner alone.
	 */
	public function testAStarlarkHookIsReadableByCoresGroupAlone(): void
	{
		$groups = array_values(array_diff(posix_geteuid() === 0 ? [65534] : posix_getgroups(), [posix_getegid()]));
		if ($groups === []) {
			$this->markTestSkipped('needs a second group to hand the file to');
		}
		$group = posix_getgrgid($groups[0])['name'];
		$path = "{$this->dir}/hook_pre_x.star";
		touch($path);
		$this->assertTrue(pfb_hook_editor_permit($path, 'hook_pre_x.star', $group));
		clearstatcache();
		$this->assertSame([0640, $groups[0]], [fileperms($path) & 0777, filegroup($path)]);
		$this->assertTrue(pfb_hook_editor_permit($path, 'hook_pre_x.sh', $group));
		clearstatcache();
		$this->assertSame(0700, fileperms($path) & 0777);
	}

	/**
	 * Scenario: an admin saves a hook through a symlink of the folder whose suffix is another language's (issue #5107).
	 * Given a link to a hook in the same folder,
	 * When the hook is saved under the link's name,
	 * Then the file it leads to gets the permissions of the link's language, in which the runner runs a hook of that name.
	 */
	#[\PHPUnit\Framework\Attributes\TestWith(['hook_post_link.sh', 'hook_post_real.star', 0700])]
	#[\PHPUnit\Framework\Attributes\TestWith(['hook_post_link.star', 'hook_post_real.sh', 0640])]
	public function testSavingThroughALinkGivesTheFileThePermissionsOfTheLinksLanguage(string $link, string $file, int $mode): void
	{
		file_put_contents("{$this->dir}/{$file}", "old\n");
		symlink($file, "{$this->dir}/{$link}");
		$state = pfb_edit_hooks_request(
			['pfb_eh_save' => '1', 'pfb_eh_cur_when' => 'post', 'pfb_eh_cur_script' => $link, 'pfb_eh_content' => "new\n"], [], $this->dir);
		$this->assertSame([], $state['errors']);
		clearstatcache();
		$this->assertTrue(is_link("{$this->dir}/{$link}"));
		$this->assertSame(["new\n", $mode], [file_get_contents("{$this->dir}/{$file}"), fileperms("{$this->dir}/{$file}") & 0777]);
	}

	public function testTheEditorSaysWhichAccountAStarlarkHookRunsAs(): void
	{
		$template = pfb_hook_editor_template('pre', 'star');
		$this->assertStringContainsString(PFB_CORE_USER, $template);
		$this->assertDoesNotMatchRegularExpression('/\bas\s+(# )?root\b/', $template);
		$warning = pfb_edit_hooks_warning()['message'];
		$this->assertStringContainsString('shell and Python scripts run <strong>as root</strong>', $warning);
		$this->assertStringContainsString('<code>' . PFB_CORE_USER . '</code>', $warning);
	}

	public function testTheStarlarkTemplateDocumentsTheHookContract(): void
	{
		$tpl = pfb_hook_editor_template('pre', 'star');
		foreach (['when', 'trigger', 'post_install', 'pre_uninstall', 'pkg_op', 'ip_changed', 'dnsbl_changed', 'status',
			'changed_ip_aliases', 'changed_dnsbl_groups', 'http.get(', 'http.post(', 'follow_redirects = True', 'csv.read_row(', '[] for an empty line', 'fewer', 'print('] as $name) {
			$this->assertStringContainsString($name, $tpl);
		}
	}

	public function testTheShellAndPythonTemplatesNameStarlarkAsTheReplacement(): void
	{
		foreach (['sh', 'py'] as $lang) {
			$tpl = pfb_hook_editor_template('pre', $lang);
			$this->assertStringContainsString('Starlark (.star) is the preferred hook language', $tpl, $lang);
			$this->assertStringNotContainsString('once pfBlockerNG offers it', $tpl, $lang);
		}
	}

	/** CodeMirror has no Starlark mode: a .star script is highlighted as Python, and never sent to the Python lint. */
	public function testAStarlarkHookIsHighlightedAsPythonWithoutLint(): void
	{
		$mount = pfb_hooks_editor_render(TRUE, 'star')['mount'];
		$this->assertStringContainsString('fromTextarea(pfbHookEditorEl, "py"', $mount);
		$this->assertStringNotContainsString('lintUrl', $mount);
		$this->assertStringContainsString('lintUrl', pfb_hooks_editor_render(TRUE, 'py')['mount']);
	}
}
