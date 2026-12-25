<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5744 -- package removal takes pfB-ZTA out of pf. pfSense's own ruleset evaluates its anchor, so what stayed there would go on
 * tagging connections as denied, with nothing left to open a pinhole.
 */
#[CoversFunction('pfb_zta_teardown')]
final class ZtaTeardownTest extends TestCase
{
	private mixed $savedPfb;
	private string $pfctl = '';

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
		$this->pfctl = (string) tempnam(sys_get_temp_dir(), 'pfb zta');
		$GLOBALS['pfb']['pfctl'] = $this->pfctl;
		$GLOBALS['pfb_test_mwexec'] = [];
	}

	protected function tearDown(): void
	{
		unlink($this->pfctl);
		$GLOBALS['pfb'] = $this->savedPfb;
		unset($GLOBALS['pfb_test_mwexec']);
	}

	/** @param list<string> $anchors what pf has */
	private function remove(array $anchors): void
	{
		$list = implode('\n', array_map(fn (string $a): string => "  {$a}", $anchors));
		file_put_contents($this->pfctl, "#!/bin/sh\n[ \"\$*\" = -vsA ] && printf '{$list}\\n'\n");
		chmod($this->pfctl, 0700);
		pfb_zta_teardown();
	}

	public function testRemovalFlushesTheTaggingFirstThenEachAnchorOfTheClients(): void
	{
		$this->remove(['crowdsec', 'userrules', 'userrules/pfb_zta', 'userrules/pfb_zta/b1', 'userrules/pfb_zta/b20', 'userrules/pfb_zta_enforce', 'userrules/pfb_ztax', 'openvpn/pfb_zta']);

		$want = [];
		foreach (['userrules/pfb_zta', 'userrules/pfb_zta/b1', 'userrules/pfb_zta/b20', 'userrules/pfb_zta_enforce'] as $anchor) {
			$want[] = "'{$this->pfctl}' -q -a '{$anchor}' -F rules";
			$want[] = "'{$this->pfctl}' -q -a '{$anchor}' -F Tables";
		}
		$this->assertSame($want, $GLOBALS['pfb_test_mwexec']);
	}

	public function testRemovalLeavesPfAloneWithoutPfbZta(): void
	{
		$this->remove(['userrules', 'userrules/other']);
		$this->assertSame([], $GLOBALS['pfb_test_mwexec']);
	}

	public function testRemovalTearsItDownOnceCoreHasStopped(): void
	{
		$inc = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$hook = substr($inc, (int) strpos($inc, 'function pfblockerng_php_pre_deinstall_command('));
		$hook = substr($hook, 0, (int) strpos($hook, "\n}\n"));
		$stop = strpos($hook, "stop_service('pfb_core');");
		$call = strpos($hook, 'pfb_zta_teardown();');
		$this->assertNotFalse($stop);
		$this->assertNotFalse($call);
		$this->assertGreaterThan($stop, $call, 'a Core that runs would set it up again');
	}
}
