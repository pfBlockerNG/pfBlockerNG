<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #4451: the General tab shows Core's crash-loop safe mode, with its last exit, and resets it. The reset is a POST (csrf-magic
 * guards it), answered before any save and redirected so a reload does not post it again.
 *
 * Reachable-surface coverage: Tier A render in tests/smoke/ui/test_render_smoke.py (the page renders with no safe mode), the
 * live safe-mode box and its reset in tests/smoke/ui/test_core_safe_mode_ui.py.
 */
final class GeneralCoreSafeModeUiTest extends TestCase
{
	private static function source(): string
	{
		return (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_general.php');
	}

	public function testTheResetPostResetsSafeModeBeforeAnySaveAndRedirects(): void
	{
		$source = self::source();
		$reset = strpos($source, "if (isset(\$_POST['core_safe_mode_reset'])) {\n\tpfb_core_safe_mode_reset();\n\theader('Location: /pfblockerng/pfblockerng_general.php');\n\texit;\n}");
		$save = strpos($source, "if (isset(\$_POST['save'])) {");

		$this->assertNotFalse($reset, 'a POST of core_safe_mode_reset must reset safe mode and redirect');
		$this->assertLessThan($save, $reset, 'the reset is answered before the save handling');
	}

	public function testTheSafeModeBoxNamesTheLastExitAndCarriesTheResetButton(): void
	{
		$source = self::source();
		$read = strpos($source, '$pfb_safe_mode = pfb_core_safe_mode();');
		$box = strpos($source, "print_info_box(sprintf(gettext('The pfBlockerNG service is in safe mode since %s: it stopped unexpectedly too often and now runs for DNS only (last exit: %s). "
			. "pfB-DNS keeps filtering DNS. Updates, hooks, CrowdSec and HAProxy checks do not run until you reset safe mode.'), date('Y-m-d H:i:s', \$pfb_safe_mode['since']), "
			. "htmlspecialchars(\$pfb_safe_mode['last'])), 'danger', 'core_safe_mode_reset', gettext('Reset safe mode'), 'fa-solid fa-rotate', 'warning');");

		$this->assertNotFalse($read, 'the page must read safe mode from pfb_core_safe_mode()');
		$this->assertNotFalse($box, 'the page must show safe mode with its last exit (escaped) and a reset button');
		$this->assertLessThan($box, $read);
	}
}
