<?php

declare(strict_types=1);

require_once __DIR__ . '/PidShimHarnessTrait.php';

use PHPUnit\Framework\TestCase;

/**
 * The widget's height and failed-download count are numbers. The settings form checks them on
 * save, but the page prints whatever config.xml holds, so they are read as integers.
 */
final class WidgetSettingsOutputTest extends TestCase
{
	use PidShimHarnessTrait;

	private const ROOT = __DIR__ . '/../..';
	private const WIDGET = self::ROOT . '/src/usr/local/www/widgets/widgets/pfblockerng.widget.php';

	protected function pidShimPrefix(): string
	{
		return 'pfb_widget_settings_shim_';
	}

	/** Render the widget through php-cgi with the given widget settings in config.xml. */
	private function renderWith(array $wglobal): string
	{
		$root = var_export(self::ROOT, TRUE);
		$widget = var_export(self::WIDGET, TRUE);
		$settings = var_export($wglobal, TRUE);
		$preamble = $this->pidShimPreamble('widget include shim creation failed');
		$script = <<<PHP
<?php
\$GLOBALS['argv'] = ['widget'];
error_reporting(E_ERROR | E_PARSE);
\$_GET = [];
\$_POST = [];
\$_SERVER = [];\$widgetname = 'pfblockerng';
{$preamble}
require {$root} . '/tests/php/bootstrap.php';
\$GLOBALS['config'] = ['installedpackages' => ['pfblockerngglobal' => {$settings}]];
require {$widget};
PHP;
		$file = tempnam(sys_get_temp_dir(), 'pfb_wset_');
		$this->assertNotFalse($file);
		try {
			file_put_contents($file, $script);
			$cgi = trim((string) shell_exec('command -v php-cgi'));
			$this->assertNotSame('', $cgi, 'php-cgi is part of the test toolchain');
			$out = shell_exec(escapeshellarg($cgi) . ' -f ' . escapeshellarg($file) . ' 2>/dev/null');
		} finally {
			@unlink($file);
		}
		return (string) $out;
	}

	public function testHeightAndFailCountArePrintedAsNumbers(): void
	{
		$page = $this->renderWith(['widget-maxheight' => '7"><b id=mh>', 'widget-maxfails' => '5"><b id=mf>']);

		$this->assertStringContainsString('max-height: 7px;', $page);
		$this->assertMatchesRegularExpression('/name="pfb_maxfails" value="5"\s/', $page);
		$this->assertMatchesRegularExpression('/name="pfb_maxheight" value="7"\s/', $page);
		$this->assertStringNotContainsString('<b id=', $page, 'no markup from the settings reaches the page');
	}

	public function testStoredNumbersAreShownAsBefore(): void
	{
		$page = $this->renderWith(['widget-maxheight' => '1200', 'widget-maxfails' => '4']);

		$this->assertStringContainsString('max-height: 1200px;', $page);
		$this->assertMatchesRegularExpression('/name="pfb_maxfails" value="4"\s/', $page);
	}
}
