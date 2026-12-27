<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #4365: the Edit List Scripts page authors list scripts behind the Edit Hooks privilege gate. Issue #4454: Core keeps the
 * scripts, so the page lists, reads, saves and deletes them through Core's API (FakeListScriptCore stands in for it).
 */
final class EditListScriptsPageTest extends TestCase
{
	private const PAGE = 'usr/local/www/pfblockerng/pfblockerng_edit_list_scripts.php';

	private string $dir = '';
	private FakeListScriptCore $core;

	protected function setUp(): void
	{
		require_once dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_list_script_edit.inc';
		require_once __DIR__ . '/FakeListScriptCore.php';
		$this->dir = sys_get_temp_dir() . '/pfb_list_scripts_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir, 0755, TRUE));
		$this->core = new FakeListScriptCore();
		unset($GLOBALS['pfb_test_allowed_pages']);
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_allowed_pages']);
		exec('rm -rf ' . escapeshellarg($this->dir));
	}

	private function request(array $post, array $get = []): array
	{
		return pfb_edit_list_scripts_request($post, $get, $this->core);
	}

	/** The scripts Core holds, name => content. */
	private function stored(): array
	{
		return array_map(static fn (array $script): string => $script[0], $this->core->scripts);
	}

	public function testADeniedRequestNeverReadsTheRequestOrAsksCore(): void
	{
		$this->core->scripts['ip_pre_mine.star'] = ["before\n", FALSE];
		$probed = FALSE;
		$probe = static function () use (&$probed): array {
			$probed = TRUE;
			return ['pfb_els_save' => '1', 'pfb_els_cur_group' => 'ip_pre', 'pfb_els_cur_script' => 'ip_pre_mine.star', 'pfb_els_content' => 'after'];
		};
		$state = pfb_edit_list_scripts_controller(FALSE, $probe, $probe, $this->core);
		$this->assertSame('/index.php', $state['redirect']);
		$this->assertFalse($probed, 'a denied request must not invoke the POST/GET callbacks');
		$this->assertSame([], $this->core->calls, 'a denied request asks Core nothing');

		$GLOBALS['pfb_test_allowed_pages'] = ['diag_command.php' => FALSE];
		$this->assertFalse(pfb_list_script_delete('ip_pre_mine.star', 'ip_pre', $this->core), 'the delete re-checks the privilege');
		$this->assertSame(['ip_pre_mine.star' => "before\n"], $this->stored());
		$this->assertNotContains('DeleteListScript', $this->core->methods());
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
	 * Given Core holds no list script,
	 * When each step posts,
	 * Then Core holds the transform template, then the sanitized content, then nothing, and each step redirects.
	 */
	public function testCreateSaveAndDeleteAStarlarkScriptThroughCore(): void
	{
		$state = $this->request(['pfb_els_create' => '1', 'pfb_els_new_group' => 'ip_pre', 'pfb_els_new_core' => 'mine', 'pfb_els_new_lang' => 'star']);
		$this->assertSame([], $state['errors']);
		$this->assertSame('/pfblockerng/pfblockerng_edit_list_scripts.php?group=ip_pre&script=ip_pre_mine.star', $state['redirect']);
		$this->assertStringContainsString('def transform(text, family):', $this->stored()['ip_pre_mine.star'] ?? '');

		$loaded = $this->request([], ['group' => 'ip_pre', 'script' => 'ip_pre_mine.star']);
		$this->assertSame(['ip_pre', 'ip_pre_mine.star'], [$loaded['sel_group'], $loaded['sel_script']]);
		$this->assertSame($this->stored()['ip_pre_mine.star'], $loaded['content']);
		$this->assertSame(['ip_pre_mine.star' => 'ip_pre_mine.star'], pfb_list_scripts('ip_pre', $loaded['scripts']));
		$this->assertSame([], pfb_list_scripts('ip_post', $loaded['scripts']), 'a script belongs to its own group only');

		$state = $this->request(['pfb_els_save' => '1', 'pfb_els_cur_group' => 'ip_pre', 'pfb_els_cur_script' => 'ip_pre_mine.star',
			'pfb_els_content' => "def transform(text, family):  \r\n    return []\r\n"]);
		$this->assertSame([], $state['errors']);
		$this->assertSame('/pfblockerng/pfblockerng_edit_list_scripts.php?group=ip_pre&script=ip_pre_mine.star&saved=1', $state['redirect']);
		$this->assertSame(['ip_pre_mine.star' => "def transform(text, family):\n    return []\n"], $this->stored());

		$state = $this->request(['pfb_els_delete' => '1', 'pfb_els_del_group' => 'ip_pre', 'pfb_els_del_script' => 'ip_pre_mine.star']);
		$this->assertSame('/pfblockerng/pfblockerng_edit_list_scripts.php?deleted=ip_pre_mine.star', $state['redirect']);
		$this->assertSame([], $this->stored());
	}

	public function testShellAndPythonScriptsAreDeprecatedTemplates(): void
	{
		foreach (['sh' => '#!/bin/sh', 'py' => '#!/path/to/python3'] as $lang => $shebang) {
			$state = $this->request(['pfb_els_create' => '1', 'pfb_els_new_group' => 'dnsbl_post', 'pfb_els_new_core' => 'x', 'pfb_els_new_lang' => $lang]);
			$this->assertSame([], $state['errors'], $lang);
			$lines = explode("\n", $this->stored()["dnsbl_post_x.{$lang}"] ?? '');
			$this->assertSame($shebang, $lines[0], $lang);
			$this->assertStringStartsWith('# DEPRECATED: ', $lines[1], $lang);
		}
		$this->assertSame(['star' => 'Starlark', 'sh' => 'Shell (deprecated)', 'py' => 'Python (deprecated)'], pfb_edit_hooks_languages());
		$this->assertSame('star', pfb_edit_list_scripts_default_state()['new_lang']);
	}

	/** The Starlark template of every kind of list script names what a script can call (#6138). */
	public function testTheStarlarkTemplateNamesTheBuiltins(): void
	{
		foreach (array_keys(pfb_list_script_groups()) as $group) {
			$template = pfb_list_script_template($group, 'star');
			foreach (['json', 'csv.read_row(', '[] for an empty line', 'fewer', 'load()'] as $name) {
				$this->assertStringContainsString($name, $template, $group);
			}
		}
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
		$this->core->scripts['ip_pre_mine.star'] = ["keep\n", FALSE];
		foreach ([['ip_pre', 'mine', 'star'], ['ip_pre', '../x', 'star'], ['hook_pre', 'x', 'star'], ['ip_pre', 'x', 'php'],
			['ip_pre', "x\n", 'sh']] as [$group, $core, $lang]) {
			$state = $this->request(['pfb_els_create' => '1', 'pfb_els_new_group' => $group, 'pfb_els_new_core' => $core,
				'pfb_els_new_lang' => $lang, 'pfb_els_cur_script' => 'ip_pre_mine.star', 'pfb_els_content' => "typed\n"]);
			$this->assertNotSame([], $state['errors'], "{$group} {$core} {$lang}");
			$this->assertNull($state['redirect']);
			$this->assertSame("typed\n", $state['content'], 'a failed create keeps the editor buffer');
		}
		$this->assertSame(['ip_pre_mine.star' => "keep\n"], $this->stored());
		$this->assertNotContains('SaveListScript', $this->core->methods());
	}

	/** A save, load or delete names only an admin script of its group that Core lists. */
	public function testOnlyAListedScriptOfTheGroupIsLoadedSavedOrDeleted(): void
	{
		$this->core->scripts['ip_pre_mine.star'] = ["mine\n", FALSE];
		foreach ([['ip_post', 'ip_pre_mine.star'], ['ip_pre', '../ip_pre_mine.star'], ['ip_pre', 'ip_pre_missing.star']] as [$group, $script]) {
			$this->assertNotSame([], $this->request([], ['group' => $group, 'script' => $script])['errors'], $script);
			$state = $this->request(['pfb_els_save' => '1', 'pfb_els_cur_group' => $group, 'pfb_els_cur_script' => $script, 'pfb_els_content' => 'x']);
			$this->assertNotSame([], $state['errors'], $script);
			$this->assertFalse(pfb_list_script_delete($script, $group, $this->core), $script);
		}
		$this->assertSame(['ip_pre_mine.star' => "mine\n"], $this->stored());
		$this->assertSame([], array_diff($this->core->methods(), ['ListListScripts']), 'nothing but listing reached Core');
	}

	/**
	 * Scenario: the scripts pfBlockerNG ships are Core's built-ins.
	 * Given Core has a built-in ip_pre_pfB_AWS_EU.star,
	 * When the editor lists, loads, saves, deletes or creates that name,
	 * Then it shows the built-in apart from the admin's scripts (issue #6132), never changes it, and refuses a new script it would shadow.
	 */
	public function testTheEditorShowsBuiltinScriptsButNeverChangesThem(): void
	{
		$this->core->scripts['ip_pre_pfB_AWS_EU.star'] = ["shipped\n", TRUE];
		$this->core->scripts['ip_pre_mine.star'] = ["mine\n", FALSE];

		$listed = $this->request([]);
		$this->assertSame(['ip_pre_mine.star' => 'ip_pre_mine.star'], pfb_list_scripts('ip_pre', $listed['scripts']));
		$this->assertSame(['ip_pre_pfB_AWS_EU.star' => 'ip_pre_pfB_AWS_EU.star'], pfb_list_scripts('ip_pre', $listed['scripts'], TRUE));
		$this->assertSame([], pfb_list_scripts('ip_post', $listed['scripts'], TRUE), 'a shipped script belongs to its own group only');
		$loaded = $this->request([], ['group' => 'ip_pre', 'script' => 'ip_pre_pfB_AWS_EU.star']);
		$this->assertSame([[], 'ip_pre', 'ip_pre_pfB_AWS_EU.star', "shipped\n"],
			[$loaded['errors'], $loaded['sel_group'], $loaded['sel_script'], $loaded['content']]);
		$this->assertNotSame([], $this->request([], ['group' => 'ip_post', 'script' => 'ip_pre_pfB_AWS_EU.star'])['errors']);
		$this->assertNotSame([], $this->request(['pfb_els_save' => '1', 'pfb_els_cur_group' => 'ip_pre',
			'pfb_els_cur_script' => 'ip_pre_pfB_AWS_EU.star', 'pfb_els_content' => "edited\n"])['errors']);
		$this->assertFalse(pfb_list_script_delete('ip_pre_pfB_AWS_EU.star', 'ip_pre', $this->core));
		$this->assertSame([], array_intersect($this->core->methods(), ['SaveListScript', 'DeleteListScript']), 'the page itself refuses, before Core');

		$state = $this->request(['pfb_els_create' => '1', 'pfb_els_new_group' => 'ip_pre', 'pfb_els_new_core' => 'pfB_AWS_EU',
			'pfb_els_new_lang' => 'star']);
		$this->assertStringContainsString('pfBlockerNG ships', implode(' ', $state['errors']));
		$this->assertNull($state['redirect']);
		$this->assertSame(['ip_pre_pfB_AWS_EU.star' => "shipped\n", 'ip_pre_mine.star' => "mine\n"], $this->stored());

		$state = $this->request(['pfb_els_create' => '1', 'pfb_els_new_group' => 'ip_pre', 'pfb_els_new_core' => 'AWS_EU',
			'pfb_els_new_lang' => 'sh']);
		$this->assertSame([], $state['errors'], 'another name, even with the same core, is no built-in');

		$state = $this->request(['pfb_els_create' => '1', 'pfb_els_new_group' => 'ip_pre', 'pfb_els_new_core' => 'pfb_mine',
			'pfb_els_new_lang' => 'star']);
		$this->assertStringContainsString('Core says invalid_argument', implode(' ', $state['errors']), 'a reserved name no built-in has: why Core refuses it');
		$this->assertArrayNotHasKey('ip_pre_pfb_mine.star', $this->stored());
		$this->assertArrayHasKey('ip_pre_AWS_EU.sh', $this->stored());
	}

	/** The page opens a shipped script to read only, also when Core stopped answering while it was open (issue #6132). */
	public function testAShippedScriptIsKnownWithoutCore(): void
	{
		foreach ([['ip_pre_pfB_AWS_EU.star', ['ip_pre_pfB_AWS_EU.star' => TRUE], TRUE], ['ip_pre_pfB_AWS_EU.star', [], TRUE],
			['ip_pre_mine.star', ['ip_pre_mine.star' => FALSE], FALSE], ['ip_pre_mine.star', [], FALSE], ['', [], FALSE],
			['ip_pre_pfb_old.sh', ['ip_pre_pfb_old.sh' => FALSE], FALSE]] as [$script, $scripts, $want]) {
			$this->assertSame($want, pfb_list_script_shipped($script, $scripts), $script . json_encode($scripts));
		}
	}

	/** WHEN Core does not answer THEN the page says so and changes nothing. */
	public function testACoreThatDoesNotAnswerIsReported(): void
	{
		$this->core->down = TRUE;
		$state = $this->request([]);
		$this->assertStringContainsString('the pfBlockerNG service did not answer', implode(' ', $state['errors']));
		$this->assertSame([], pfb_list_scripts('ip_pre', $state['scripts']));
		$state = $this->request(['pfb_els_create' => '1', 'pfb_els_new_group' => 'ip_pre', 'pfb_els_new_core' => 'mine', 'pfb_els_new_lang' => 'star']);
		$this->assertStringContainsString('the pfBlockerNG service did not answer', implode(' ', $state['errors']));
		$this->assertNull($state['redirect']);
	}

	/** A hook name holding a format or control character is offered by no editor: Core's settings drop such a hook row. */
	public function testAHookNameWithAFormatCharacterIsNoScript(): void
	{
		foreach (["hook_pre_a\u{200B}.star", 'hook_pre_ok.star'] as $name) {
			file_put_contents("{$this->dir}/{$name}", "x\n");
		}
		$this->assertSame(['hook_pre_ok.star' => 'hook_pre_ok.star'], pfb_hook_scripts('pre', $this->dir));
	}

	public function testTheTabFollowsEditHooksOnTheUpdateRow(): void
	{
		$tabs = pfb_edit_hooks_tabs('lists');
		$this->assertSame(['Edit List Scripts', TRUE, '/pfblockerng/pfblockerng_edit_list_scripts.php'], $tabs[3]);
		$this->assertSame([FALSE, FALSE, FALSE, TRUE], array_map(static fn (array $tab): bool => $tab[1], $tabs));
	}

	/**
	 * Scenario: a list script is code, so a posted script holding a NUL byte is refused, not saved with that line removed.
	 * Given Core holds the admin's ip_pre_mine.star,
	 * When a Save posts a script whose second line holds a NUL,
	 * Then the page names the line, Core is not asked to save, and the stored script is unchanged.
	 */
	public function testSaveRefusesNulContentAndLeavesTheScriptUntouched(): void
	{
		$this->core->scripts['ip_pre_mine.star'] = ["before\n", FALSE];
		$state = $this->request(['pfb_els_save' => '1', 'pfb_els_cur_group' => 'ip_pre', 'pfb_els_cur_script' => 'ip_pre_mine.star',
			'pfb_els_content' => "def transform(text, family):\n    a\0b\n    return []\n"]);
		$this->assertCount(1, $state['errors']);
		$this->assertStringContainsString('NUL byte on line 2', $state['errors'][0]);
		$this->assertNull($state['redirect']);
		$this->assertNotContains('SaveListScript', $this->core->methods(), 'a refused save asks Core nothing');
		$this->assertSame(['ip_pre_mine.star' => "before\n"], $this->stored());
		$this->assertSame("def transform(text, family):\n    return []\n", $state['content'], 'the editor buffer is the row-dropped view');
	}

	public function testSaveNamesEveryLineHoldingANul(): void
	{
		$this->core->scripts['ip_pre_mine.star'] = ["before\n", FALSE];
		$state = $this->request(['pfb_els_save' => '1', 'pfb_els_cur_group' => 'ip_pre', 'pfb_els_cur_script' => 'ip_pre_mine.star',
			'pfb_els_content' => "a\0\nok\r\nb\0\n"]);
		$this->assertStringContainsString('NUL bytes on lines 1, 3', implode("\n", $state['errors']));
		$this->assertSame(['ip_pre_mine.star' => "before\n"], $this->stored());
	}

	public function testAFailedCreateOrDeleteWithANulInTheBufferShowsTheRefusal(): void
	{
		$state = $this->request(['pfb_els_create' => '1', 'pfb_els_new_group' => 'ip_pre', 'pfb_els_new_core' => 'bad name',
			'pfb_els_new_lang' => 'star', 'pfb_els_content' => "a\0\nok\n"]);
		$this->assertStringContainsString('NUL byte on line 1', implode("\n", $state['errors']));
		$this->assertSame("ok\n", $state['content']);

		$state = $this->request(['pfb_els_delete' => '1', 'pfb_els_del_group' => 'ip_pre', 'pfb_els_del_script' => 'ip_pre_absent.star',
			'pfb_els_content' => "ok\nb\0\n"]);
		$this->assertStringContainsString('NUL byte on line 2', implode("\n", $state['errors']));
		$this->assertSame("ok\n", $state['content']);
	}
}
