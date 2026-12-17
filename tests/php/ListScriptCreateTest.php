<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4454: the editor's Create and the import of 4.0's scripts ask Core to make a new script, never to replace one: what Core
 * listed before (or failed to list) may be out of date when the save arrives.
 */
#[CoversFunction('pfb_edit_list_scripts_request')]
#[CoversFunction('pfb_list_scripts_import')]
final class ListScriptCreateTest extends TestCase
{
	private const EXISTS = 'A list script with that name already exists -- pick a different Name.';

	private string $dir = '';
	private FakeListScriptCore $core;

	protected function setUp(): void
	{
		require_once dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_list_script_edit.inc';
		require_once __DIR__ . '/FakeListScriptCore.php';
		$this->dir = sys_get_temp_dir() . '/pfb_list_create_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir, 0755, TRUE));
		$this->core = new FakeListScriptCore();
	}

	protected function tearDown(): void
	{
		exec('rm -rf ' . escapeshellarg($this->dir));
	}

	/**
	 * Scenario: Core fails to list, then answers the save.
	 * Given Core keeps the admin's ip_pre_mine.star, and only ListListScripts fails,
	 * When the editor creates that name,
	 * Then the script keeps its body, and the editor says that the name exists.
	 */
	public function testCreateNeverReplacesAScriptCoreFailedToList(): void
	{
		$this->core->scripts['ip_pre_mine.star'] = ["keep\n", FALSE];
		$call = fn (string $method, array $params = [], ...$rest): array => $method === 'ListListScripts'
			? ['status' => 0, 'body' => NULL, 'error' => 'timed out'] : ($this->core)($method, $params, ...$rest);
		$state = pfb_edit_list_scripts_request(['pfb_els_create' => '1', 'pfb_els_new_group' => 'ip_pre', 'pfb_els_new_core' => 'mine',
			'pfb_els_new_lang' => 'star'], [], $call);
		$this->assertSame(['ip_pre_mine.star' => ["keep\n", FALSE]], $this->core->scripts);
		$this->assertContains(self::EXISTS, $state['errors']);
		$this->assertNull($state['redirect']);
	}

	/**
	 * Scenario: the admin saves a script while the import runs.
	 * Given a 4.0 ip_pre_mine.sh, and the admin saving that name in Core after the import listed Core's scripts,
	 * When the import sends the 4.0 copy,
	 * Then Core keeps the admin's body and the 4.0 file stays; the next run removes the file and still keeps the body.
	 */
	public function testTheImportNeverReplacesAScriptSavedWhileItRuns(): void
	{
		file_put_contents("{$this->dir}/ip_pre_mine.sh", "from 4.0\n");
		$call = function (string $method, array $params = [], ...$rest): array {
			$answer = ($this->core)($method, $params, ...$rest);
			if ($method === 'ListListScripts') {
				$this->core->scripts['ip_pre_mine.sh'] = ["the admin's\n", FALSE];
			}
			return $answer;
		};
		pfb_list_scripts_import($call, NULL, [$this->dir]);
		$this->assertSame(['ip_pre_mine.sh' => ["the admin's\n", FALSE]], $this->core->scripts);
		$this->assertFileExists("{$this->dir}/ip_pre_mine.sh");

		pfb_list_scripts_import($this->core, NULL, [$this->dir]);
		$this->assertSame(['ip_pre_mine.sh' => ["the admin's\n", FALSE]], $this->core->scripts);
		$this->assertFileDoesNotExist("{$this->dir}/ip_pre_mine.sh");
	}
}
