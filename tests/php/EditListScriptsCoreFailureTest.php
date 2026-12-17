<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/** Issue #4454: when Core lists a script but cannot read it, the editor says that Core failed, not that the name is wrong. */
final class EditListScriptsCoreFailureTest extends TestCase
{
	protected function setUp(): void
	{
		require_once dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_list_script_edit.inc';
		require_once __DIR__ . '/FakeListScriptCore.php';
	}

	public function testAFailedReadNamesCore(): void
	{
		$core = new FakeListScriptCore();
		$core->scripts['ip_pre_mine.star'] = ["mine\n", FALSE];
		$call = static fn (string $method, array $params = [], ...$rest): array => $method === 'ReadListScript'
			? ['status' => 0, 'body' => NULL, 'error' => 'connect: Core restarted'] : $core($method, $params, ...$rest);
		$state = pfb_edit_list_scripts_request([], ['group' => 'ip_pre', 'script' => 'ip_pre_mine.star'], $call);
		$this->assertSame(['pfBlockerNG Core could not read the list script: connect: Core restarted'], $state['errors']);
		$this->assertSame('', $state['sel_script']);
	}
}
