<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * Issue #5490 -- a Starlark hook's credential sets in the pages: the Hooks page stores the sets a row chooses and refuses what
 * Core would not run, and Feeds > Credentials counts a set that a hook chooses as in use, as it does one that a feed names.
 *
 * The Hooks page carries top-level execution and cannot be require()d off-appliance, so its save loop, the block that
 * builds the stored rows and the one that builds a form row (issue #5665) are eval-extracted from the real source, as
 * HooksSanitizeIngestionTest does.
 */
#[CoversFunction('pfb_hook_credential_errors')]
#[CoversFunction('pfb_hook_credential_sets')]
#[CoversFunction('pfb_credential_set_uses')]
#[CoversFunction('pfb_credential_set_delete')]
final class HookCredentialSetsTest extends TestCase
{
	private const SETS = 'installedpackages/pfblockerngcredentials/config';
	private const HOOKS = 'installedpackages/pfblockerng/config/0/hooks/row';
	private const OPTIONS_WHEN = ['pre' => 'Pre', 'post' => 'Post'];

	private array $priorConfig;
	private array $priorPfb;
	private array $priorPost;
	private string $dir;

	public static function setUpBeforeClass(): void
	{
		$src = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_hooks.php');
		if (!function_exists('pfb_hook_credentials_validate_region')) {
			if (preg_match('/(\t\t\$rowhelper_exist = array\(\);\n\t\tforeach \(\$_POST as \$key => \$value\) \{\n.*?\n\t\t\})\n\n(?:\t\t\/\/[^\n]*\n)*\t\t\$hooks = array\(\);/s',
				$src, $m) !== 1) {
				throw new RuntimeException('test bootstrap: the Hooks page\'s save loop was not found');
			}
			eval('function pfb_hook_credentials_validate_region(array $options_when): array { $input_errors = array();' . $m[1]
				. ' return array("errors" => $input_errors, "rowhelper_exist" => $rowhelper_exist); }');
		}
		if (!function_exists('pfb_hook_credentials_persist_region')) {
			if (preg_match('/(\t\t\$hooks = array\(\);\n\t\tforeach \(array_keys\(\$rowhelper_exist\) as \$rowid\) \{\n.*?\n\t\t\})\n\n\t\tif \(!\$input_errors\) \{/s',
				$src, $m) !== 1) {
				throw new RuntimeException('test bootstrap: the Hooks page\'s stored rows were not found');
			}
			eval('function pfb_hook_credentials_persist_region(array $rowhelper_exist): array { $hooks = array();' . $m[1] . ' return $hooks; }');
		}
		if (!function_exists('PfbHookRowForm\\row')) {
			$region = pfb_test_page_region('src/usr/local/www/pfblockerng/pfblockerng_hooks.php', "\t\$group = new Form_Group(pfb_text('hooks.entry'", "\t\$rowcounter++;");
			// The row's form classes, in a namespace of their own: an input keeps its width, refuses one that pfSense's would, and takes every other setter.
			eval('namespace PfbHookRowForm; use PfbToggle;
				class Form_Input { public ?int $width = NULL;
					public function setWidth(int $width): static {
						if ($width < 1 || $width > 10) { throw new \Exception("Incorrect size"); }
						$this->width = $width; return $this; }
					public function __call(string $name, array $args): static { return $this; } }
				class Form_Checkbox extends Form_Input {} class Form_Select extends Form_Input {} class Form_Button extends Form_Input {}
				class Form_Group { public array $inputs = []; public function __construct(public string $title) {} public function addClass(string $class): void {}
					public function add(Form_Input $input): Form_Input { return $this->inputs[] = $input; } }
				function pfb_name_select(): Form_Select { return new Form_Select; }
				function pfb_row_delete(): Form_Button { return new Form_Button; }
				function row(bool $pfb_show_credentials): array { $r_id = $rowcounter = $numrows = 0; $row = []; $options_when = [];
					$options_script = ["pre" => [], "post" => []]; $pfb_credential_options = ["telegram" => "telegram"];' . $region
				. ' return [$group->title, array_column($group->inputs, "width")]; }');
		}
	}

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->priorPost = $_POST;
		$this->dir = sys_get_temp_dir() . '/pfb_hook_credentials_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb'] = ['log' => "{$this->dir}/p.log", 'errlog' => "{$this->dir}/e.log", 'runlog' => '',
			'pending_marker' => "{$this->dir}/pending", 'core_settings_failed' => "{$this->dir}/failed"] + $this->priorPfb;
		$GLOBALS['pfb_test_write_config_calls'] = [];
		config_set_path(self::SETS, [
			['id' => 'telegram', 'item' => [['name' => 'token', 'value' => 's3cret-token'], ['name' => 'chat', 'value' => '42']]],
			['id' => 'empty', 'item' => [['name' => 'key', 'value' => '']]],
		]);
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		$_POST = $this->priorPost;
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_write_config_result']);
		rmdir_recursive($this->dir);
	}

	/** @return array<string, array{0: string, 1: bool, 2: mixed, 3: list<string>}> script, enabled, the posted sets, the refusals */
	public static function choices(): array
	{
		return [
			'none'                           => ['hook_pre_a.star', TRUE, NULL, []],
			'a set with its values'          => ['hook_pre_a.star', TRUE, ['telegram'], []],
			'a shell hook'                   => ['hook_pre_a.sh', TRUE, ['telegram'], ['Only a Starlark (.star) hook can use credential sets.']],
			'a Python hook, disabled'        => ['hook_pre_a.py', FALSE, ['telegram'], ['Only a Starlark (.star) hook can use credential sets.']],
			'a name no set can have'         => ['hook_pre_a.star', TRUE, ['bad/id'], ['A credential set name is not valid.']],
			'not a list'                     => ['hook_pre_a.star', TRUE, 'telegram', ['A credential set name is not valid.']],
			'a set this firewall lacks'      => ['hook_pre_a.star', TRUE, ['telegram', 'absent'],
				['The credential set absent does not exist on this firewall. Add it under Feeds > Credentials, or disable this hook.']],
			'a field without a value'        => ['hook_pre_a.star', TRUE, ['empty'],
				['The credential set empty has no value for key. Fill it in under Feeds > Credentials, or disable this hook.']],
			'a disabled hook may wait for one' => ['hook_pre_a.star', FALSE, ['absent', 'empty'], []],
		];
	}

	#[DataProvider('choices')]
	public function testAHookRowsCredentialSetsAreRefusedWhereCoreWouldNotRunThem(string $script, bool $enabled, mixed $posted, array $want): void
	{
		$this->assertSame($want, pfb_hook_credential_errors($script, $enabled, $posted));
	}

	public function testTheHooksPageStoresTheChosenSetsAndRefusesThemOnAShellHook(): void
	{
		$_POST = ['hook_enabled-0' => 'on', 'hook_when-0' => 'pre', 'hook_script-0' => 'hook_pre_a.star', 'hook_credentials-0' => ['telegram', 'empty']];
		$validated = pfb_hook_credentials_validate_region(self::OPTIONS_WHEN);
		$this->assertNotContains('Invalid hook field value.', $validated['errors'], 'the chosen sets are a list, not an invalid value');
		$this->assertContains('The credential set empty has no value for key. Fill it in under Feeds > Credentials, or disable this hook.',
			$validated['errors'], 'the save loop checks the chosen sets');

		$_POST = ['hook_when-0' => 'pre', 'hook_script-0' => 'hook_pre_a.sh', 'hook_credentials-0' => ['telegram']];
		$this->assertContains('Only a Starlark (.star) hook can use credential sets.', pfb_hook_credentials_validate_region(self::OPTIONS_WHEN)['errors']);

		$_POST = ['hook_when-0' => 'pre', 'hook_script-0' => 'hook_pre_a.star', 'hook_credentials-0' => ['telegram', 'other', 'telegram'],
			'hook_when-1' => 'post', 'hook_script-1' => 'hook_post_b.star'];
		$hooks = pfb_hook_credentials_persist_region(['0' => '', '1' => '']);
		$this->assertSame('telegram,other', $hooks[0]['credential_sets'] ?? NULL, 'the chosen sets are stored once each, in order');
		$this->assertArrayNotHasKey('credential_sets', $hooks[1], 'a row without sets is stored as before');
	}

	/** Issue #5665: pfSense shares what a row's widths leave of its 10 columns among the inputs without one, and refuses a width under 1. */
	public function testAHookRowLeavesItsDeleteButtonAColumn(): void
	{
		foreach (['no credential set' => [FALSE, 6], 'credential sets' => [TRUE, 7]] as $case => [$shown, $count]) {
			[$title, $widths] = \PfbHookRowForm\row($shown);
			$this->assertSame('Hook #1', $title);
			$this->assertCount($count, $widths, $case);
			$unset = count(array_keys($widths, NULL, TRUE));
			$this->assertSame(1, $unset, "{$case}: the Delete button alone takes what is left");
			$this->assertGreaterThanOrEqual(1, 10 - array_sum($widths), $case);
		}
	}

	/** @return array<string, array{0: mixed, 1: list<string>}> what config.xml stores, the ids a row chooses */
	public static function stored(): array
	{
		return [
			'none'               => [NULL, []],
			'empty'              => ['', []],
			'two'                => ['telegram,other', ['telegram', 'other']],
			'spaces and repeats' => [' a , b,,a', ['a', 'b']],
			'a name no set has'  => ['a,bad/id', ['a']],
			'an array'           => [['a'], []],
		];
	}

	#[DataProvider('stored')]
	public function testAStoredRowsCredentialSetsReadAsTheirValidIdsOnce(mixed $stored, array $want): void
	{
		$this->assertSame($want, pfb_hook_credential_sets($stored));
	}

	public function testASetThatAHookChoosesIsInUseAndIsNotDeleted(): void
	{
		$this->assertArrayNotHasKey('telegram', pfb_credential_set_uses(), 'before-state: nothing uses telegram');
		config_set_path(self::HOOKS, [['when' => 'post', 'script' => 'hook_post_notify.star', 'description' => 'Notify', 'enabled' => 'on',
			'credential_sets' => 'telegram'], ['when' => 'pre', 'script' => 'hook_pre_b.star', 'enabled' => '', 'credential_sets' => 'telegram,empty'],
			['when' => 'pre', 'script' => 'hook_pre_c.sh', 'enabled' => 'on', 'credential_sets' => 'telegram']]); // not a Starlark hook: it gets none

		$uses = pfb_credential_set_uses();

		$this->assertSame(['Hook: Notify', 'Hook: hook_pre_b.star'], $uses['telegram'] ?? NULL);
		$this->assertSame(['Hook: hook_pre_b.star'], $uses['empty'] ?? NULL);
		$this->assertSame('The credential set telegram is in use and was not deleted: Hook: Notify, Hook: hook_pre_b.star',
			pfb_credential_set_delete('telegram'));
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'nothing was written');
	}
}

