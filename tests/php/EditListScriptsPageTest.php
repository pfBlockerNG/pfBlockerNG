<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/** issue #4365: the Edit List Scripts page authors list scripts behind the Edit Hooks privilege gate. */
final class EditListScriptsPageTest extends TestCase
{
	private const PAGE = 'usr/local/www/pfblockerng/pfblockerng_edit_list_scripts.php';

	private string $dir = '';

	protected function setUp(): void
	{
		require_once dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_list_script_edit.inc';
		$this->dir = sys_get_temp_dir() . '/pfb_list_scripts_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir, 0755, TRUE));
		unset($GLOBALS['pfb_test_allowed_pages']);
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_allowed_pages']);
		foreach (glob($this->dir . '/{,.}*', GLOB_BRACE) ?: [] as $path) {
			if (!in_array(basename($path), ['.', '..'], TRUE)) {
				@unlink($path);
			}
		}
		array_map('unlink', glob($this->dir . '/builtin/*') ?: []);
		@rmdir($this->dir . '/builtin');
		@rmdir($this->dir);
		@unlink($this->dir . '_outside.star');
	}

	private function request(array $post, array $get = []): array
	{
		return pfb_edit_list_scripts_request($post, $get, $this->dir);
	}

	public function testADeniedRequestNeverReadsTheRequestOrTouchesAScript(): void
	{
		file_put_contents($this->dir . '/ip_pre_mine.star', "before\n");
		$probed = FALSE;
		$probe = static function () use (&$probed): array {
			$probed = TRUE;
			return ['pfb_els_save' => '1', 'pfb_els_cur_group' => 'ip_pre', 'pfb_els_cur_script' => 'ip_pre_mine.star', 'pfb_els_content' => 'after'];
		};
		$state = pfb_edit_list_scripts_controller(FALSE, $probe, $probe, $this->dir);
		$this->assertSame('/index.php', $state['redirect']);
		$this->assertFalse($probed, 'a denied request must not invoke the POST/GET callbacks');
		$this->assertSame("before\n", file_get_contents($this->dir . '/ip_pre_mine.star'));

		$GLOBALS['pfb_test_allowed_pages'] = ['diag_command.php' => FALSE];
		$this->assertFalse(pfb_list_script_delete('ip_pre_mine.star', 'ip_pre', $this->dir), 'the delete re-checks the privilege');
		$this->assertFileExists($this->dir . '/ip_pre_mine.star');
	}

	/** The page is reachable only through page-all (no pfBlockerNG privilege matches it), as Edit Hooks. */
	public function testNoPfBlockerNGPrivilegeMatchesThePage(): void
	{
		$priv = (string) file_get_contents(dirname(__DIR__, 2) . '/src/etc/inc/priv/pfblockerng.priv.inc');
		$this->assertStringContainsString('pfblockerng_edit_hooks.php', $priv, 'the privilege file names Edit Hooks as excluded');
		$this->assertStringNotContainsString('pfblockerng_edit_list_scripts', $priv);
		$page = (string) php_strip_whitespace(dirname(__DIR__, 2) . '/src/' . self::PAGE);
		$this->assertStringContainsString("pfb_edit_list_scripts_controller( isAllowedPage('diag_command.php')", $page);
	}

	public function testOnlyThePageIncludesTheFileOperations(): void
	{
		$includers = [];
		$src = dirname(__DIR__, 2) . '/src';
		foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($src, FilesystemIterator::SKIP_DOTS)) as $file) {
			if (preg_match('/\.(php|inc|xml)\z/', $file->getFilename()) === 1 && $file->getFilename() !== 'pfblockerng_list_script_edit.inc' &&
			    str_contains((string) file_get_contents($file->getPathname()), 'pfblockerng_list_script_edit.inc')) {
				$includers[] = substr($file->getPathname(), strlen($src) + 1);
			}
		}
		$this->assertSame([self::PAGE], $includers);
	}

	/**
	 * Scenario: an admin creates a Starlark IP pre-script, saves it, and deletes it.
	 * Given an empty list-script folder,
	 * When each step posts,
	 * Then the file holds the transform template, then the sanitized content, then is gone, and each step redirects.
	 */
	public function testCreateSaveAndDeleteAStarlarkScript(): void
	{
		$path = $this->dir . '/ip_pre_mine.star';
		$state = $this->request(['pfb_els_create' => '1', 'pfb_els_new_group' => 'ip_pre', 'pfb_els_new_core' => 'mine', 'pfb_els_new_lang' => 'star']);
		$this->assertSame([], $state['errors']);
		$this->assertSame('/pfblockerng/pfblockerng_edit_list_scripts.php?group=ip_pre&script=ip_pre_mine.star', $state['redirect']);
		$this->assertStringContainsString('def transform(text, family):', (string) file_get_contents($path));
		$this->assertSame(0644, fileperms($path) & 0777);
		$this->assertSame(['ip_pre_mine.star' => 'ip_pre_mine.star'], pfb_list_scripts('ip_pre', $this->dir));
		$this->assertSame([], pfb_list_scripts('ip_post', $this->dir), 'a script belongs to its own group only');

		$loaded = $this->request([], ['group' => 'ip_pre', 'script' => 'ip_pre_mine.star']);
		$this->assertSame(['ip_pre', 'ip_pre_mine.star'], [$loaded['sel_group'], $loaded['sel_script']]);
		$this->assertSame(file_get_contents($path), $loaded['content']);

		$state = $this->request(['pfb_els_save' => '1', 'pfb_els_cur_group' => 'ip_pre', 'pfb_els_cur_script' => 'ip_pre_mine.star',
			'pfb_els_content' => "def transform(text, family):  \r\n    return []\r\n"]);
		$this->assertSame([], $state['errors']);
		$this->assertSame('/pfblockerng/pfblockerng_edit_list_scripts.php?group=ip_pre&script=ip_pre_mine.star&saved=1', $state['redirect']);
		$this->assertSame("def transform(text, family):\n    return []\n", file_get_contents($path));
		$this->assertSame(0644, fileperms($path) & 0777);

		$state = $this->request(['pfb_els_delete' => '1', 'pfb_els_del_group' => 'ip_pre', 'pfb_els_del_script' => 'ip_pre_mine.star']);
		$this->assertSame('/pfblockerng/pfblockerng_edit_list_scripts.php?deleted=ip_pre_mine.star', $state['redirect']);
		$this->assertFileDoesNotExist($path);
	}

	public function testShellAndPythonScriptsAreExecutableDeprecatedTemplates(): void
	{
		foreach (['sh' => '#!/bin/sh', 'py' => '#!/path/to/python3'] as $lang => $shebang) {
			$state = $this->request(['pfb_els_create' => '1', 'pfb_els_new_group' => 'dnsbl_post', 'pfb_els_new_core' => 'x', 'pfb_els_new_lang' => $lang]);
			$this->assertSame([], $state['errors'], $lang);
			$path = "{$this->dir}/dnsbl_post_x.{$lang}";
			$lines = explode("\n", (string) file_get_contents($path));
			$this->assertSame($shebang, $lines[0], $lang);
			$this->assertStringStartsWith('# DEPRECATED: ', $lines[1], $lang);
			$this->assertSame(0755, fileperms($path) & 0777, $lang);
		}
		$this->assertSame(['star' => 'Starlark', 'sh' => 'Shell (DEPRECATED)', 'py' => 'Python (DEPRECATED)'], pfb_edit_hooks_languages());
		$this->assertSame('star', pfb_edit_list_scripts_default_state()['new_lang']);
	}

	/** The shell template keeps a feed's data rows, and succeeds on a feed that has none. */
	public function testTheShellTemplateRunsOnAFeedWithoutDataRows(): void
	{
		$script = $this->dir . '/ip_pre_x.sh';
		file_put_contents($script, pfb_list_script_template('ip_pre', 'sh'));
		foreach (["# only a comment\n\n" => '', "# head\n1.2.3.4\n\n5.6.7.0/24\n" => "1.2.3.4\n5.6.7.0/24\n"] as $feed => $want) {
			file_put_contents($this->dir . '/feed', $feed);
			exec('/bin/sh ' . escapeshellarg($script) . ' ' . escapeshellarg($this->dir . '/feed') . ' _v4', $out, $rc);
			$this->assertSame(0, $rc, $feed);
			$this->assertSame($want, file_get_contents($this->dir . '/feed'), $feed);
		}
	}

	public function testCreateRefusesABadNameAndAnExistingScript(): void
	{
		file_put_contents($this->dir . '/ip_pre_mine.star', "keep\n");
		foreach ([['ip_pre', 'mine', 'star'], ['ip_pre', '../x', 'star'], ['hook_pre', 'x', 'star'], ['ip_pre', 'x', 'php'],
			['ip_pre', "x\n", 'sh']] as [$group, $core, $lang]) {
			$state = $this->request(['pfb_els_create' => '1', 'pfb_els_new_group' => $group, 'pfb_els_new_core' => $core,
				'pfb_els_new_lang' => $lang, 'pfb_els_cur_script' => 'ip_pre_mine.star', 'pfb_els_content' => "typed\n"]);
			$this->assertNotSame([], $state['errors'], "{$group} {$core} {$lang}");
			$this->assertNull($state['redirect']);
			$this->assertSame("typed\n", $state['content'], 'a failed create keeps the editor buffer');
		}
		$this->assertSame("keep\n", file_get_contents($this->dir . '/ip_pre_mine.star'));
		$this->assertSame(['ip_pre_mine.star'], array_values(array_map('basename', glob($this->dir . '/*') ?: [])));
	}

	/** A save, load or delete names only a script of its group in the folder; a symlink leading out is no script. */
	public function testOnlyAListedScriptIsLoadedSavedOrDeleted(): void
	{
		file_put_contents($this->dir . '_outside.star', "outside\n");
		symlink($this->dir . '_outside.star', $this->dir . '/ip_pre_escape.star');
		file_put_contents($this->dir . '/ip_pre_mine.star', "mine\n");
		foreach ([['ip_pre', 'ip_pre_escape.star'], ['ip_post', 'ip_pre_mine.star'], ['ip_pre', '../ip_pre_mine.star']] as [$group, $script]) {
			$this->assertNotSame([], $this->request([], ['group' => $group, 'script' => $script])['errors'], $script);
			$state = $this->request(['pfb_els_save' => '1', 'pfb_els_cur_group' => $group, 'pfb_els_cur_script' => $script, 'pfb_els_content' => 'x']);
			$this->assertNotSame([], $state['errors'], $script);
			$this->assertFalse(pfb_list_script_delete($script, $group, $this->dir), $script);
		}
		$this->assertSame("outside\n", file_get_contents($this->dir . '_outside.star'));
		$this->assertSame("mine\n", file_get_contents($this->dir . '/ip_pre_mine.star'));
		$this->assertTrue(is_link($this->dir . '/ip_pre_escape.star'));
	}

	/** Deleting an in-folder symlink removes the link the admin named, never the script it points at. */
	public function testDeletingASymlinkKeepsItsTarget(): void
	{
		file_put_contents($this->dir . '/ip_pre_b.star', "b\n");
		symlink($this->dir . '/ip_pre_b.star', $this->dir . '/ip_pre_a.star');
		$this->assertTrue(pfb_list_script_delete('ip_pre_a.star', 'ip_pre', $this->dir));
		$this->assertFalse(is_link($this->dir . '/ip_pre_a.star'));
		$this->assertSame("b\n", file_get_contents($this->dir . '/ip_pre_b.star'));
	}

	/** A name holding a format or control character is offered by neither editor: Core's settings drop such a hook row. */
	public function testANameWithAFormatCharacterIsNoScript(): void
	{
		foreach (["hook_pre_a\u{200B}.star", 'hook_pre_ok.star', "ip_pre_a\u{200B}.star", "ip_pre_b\u{7}.sh", 'ip_pre_ok.star'] as $name) {
			file_put_contents("{$this->dir}/{$name}", "x\n");
		}
		$this->assertSame(['hook_pre_ok.star' => 'hook_pre_ok.star'], pfb_hook_scripts('pre', $this->dir));
		$this->assertSame(['ip_pre_ok.star' => 'ip_pre_ok.star'], pfb_list_scripts('ip_pre', $this->dir));
	}

	/**
	 * Scenario: the scripts pfBlockerNG ships live in list_scripts/builtin/, which a package upgrade replaces.
	 * Given a built-in ip_pre_AWS_EU.star,
	 * When the editor lists, loads, saves, deletes or creates that name,
	 * Then it never shows or touches the built-in, and refuses a new script the built-in would shadow.
	 */
	public function testTheEditorIgnoresBuiltinScriptsAndRefusesTheirNames(): void
	{
		$this->assertSame('/usr/local/pkg/pfblockerng/list_scripts', pfb_list_script_dir(), 'the editor writes the admin folder');
		$this->assertTrue(mkdir($this->dir . '/builtin'));
		file_put_contents($this->dir . '/builtin/ip_pre_AWS_EU.star', "shipped\n");

		$this->assertSame([], pfb_list_scripts('ip_pre', $this->dir));
		$this->assertNotSame([], $this->request([], ['group' => 'ip_pre', 'script' => 'ip_pre_AWS_EU.star'])['errors']);
		$this->assertNotSame([], $this->request(['pfb_els_save' => '1', 'pfb_els_cur_group' => 'ip_pre',
			'pfb_els_cur_script' => 'ip_pre_AWS_EU.star', 'pfb_els_content' => "edited\n"])['errors']);
		$this->assertFalse(pfb_list_script_delete('ip_pre_AWS_EU.star', 'ip_pre', $this->dir));

		$state = $this->request(['pfb_els_create' => '1', 'pfb_els_new_group' => 'ip_pre', 'pfb_els_new_core' => 'AWS_EU',
			'pfb_els_new_lang' => 'star']);
		$this->assertNotSame([], $state['errors']);
		$this->assertNull($state['redirect']);
		$this->assertFileDoesNotExist($this->dir . '/ip_pre_AWS_EU.star');
		$this->assertSame("shipped\n", file_get_contents($this->dir . '/builtin/ip_pre_AWS_EU.star'));

		$state = $this->request(['pfb_els_create' => '1', 'pfb_els_new_group' => 'ip_pre', 'pfb_els_new_core' => 'AWS_EU',
			'pfb_els_new_lang' => 'sh']);
		$this->assertSame([], $state['errors'], 'another name, even with the same core, is no built-in');
		$this->assertFileExists($this->dir . '/ip_pre_AWS_EU.sh');
	}

	public function testTheTabFollowsEditHooksOnTheUpdateRow(): void
	{
		$tabs = pfb_edit_hooks_tabs('lists');
		$this->assertSame(['Edit List Scripts', TRUE, '/pfblockerng/pfblockerng_edit_list_scripts.php'], $tabs[3]);
		$this->assertSame([FALSE, FALSE, FALSE, TRUE], array_map(static fn (array $tab): bool => $tab[1], $tabs));
	}
}
