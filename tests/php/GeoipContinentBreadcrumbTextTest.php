<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The generated GeoIP continent page hands its continent name to pfSense's head.inc as the last
 * $pgtitle crumb, and genhtmltitle() prints crumb labels as HTML. The name comes from the MaxMind
 * Locations file (locale specific), so the crumb must carry it HTML-encoded, as the page's
 * Form_Section title already does, and show the name as written (issue #5217).
 */
final class GeoipContinentBreadcrumbTextTest extends TestCase
{
	private const NAME = 'Afrique & "Sud" <b>Nord</b>';

	private string $tmp;
	private string $output;
	private mixed $originalPfb;
	private bool $hadPfb = FALSE;

	protected function setUp(): void
	{
		$this->hadPfb = array_key_exists('pfb', $GLOBALS);
		$this->originalPfb = $GLOBALS['pfb'] ?? NULL;

		$this->tmp = sys_get_temp_dir() . '/pfb_geoip_crumb_' . getmypid() . '_' . bin2hex(random_bytes(8));
		$this->output = "{$this->tmp}/www";
		$this->assertTrue(mkdir("{$this->tmp}/cc", 0777, TRUE), "cc directory creation failed: {$this->tmp}/cc");
		$this->assertTrue(mkdir($this->output, 0777, TRUE), "www directory creation failed: {$this->output}");

		$GLOBALS['pfb']['ccdir'] = "{$this->tmp}/cc";
		$GLOBALS['pfb']['log'] = "{$this->tmp}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->tmp}/error.log";
		$GLOBALS['pfb']['extraslog'] = "{$this->tmp}/extras.log";
		$GLOBALS['pfb']['extras_update'] = FALSE;
		$GLOBALS['pfb']['complete'] = FALSE;
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->tmp);
		if ($this->hadPfb) {
			$GLOBALS['pfb'] = $this->originalPfb;
		} else {
			unset($GLOBALS['pfb']);
		}
	}

	/**
	 * Scenario:
	 *   Given  Africa's continent files name the continent with an ampersand, quotes and a tag
	 *   When   the continent pages are generated and the Africa page binds its title
	 *   Then   the page keeps the name as written for its own use (panel title, save log)
	 *   And    its last breadcrumb label is that name HTML-encoded once, so it shows as text.
	 */
	public function testTheBreadcrumbLabelIsTheContinentNameAsHtmlText(): void
	{
		foreach (['4' => '1.1.1.1', '6' => '2001:db8::1'] as $type => $address) {
			$lines = [
				"# Continent IPv{$type}: " . self::NAME,
				'# Continent en: Africa',
				'# Country: Alpha',
				'# ISO Code: AA',
				'# Total Networks: 1',
				$address,
			];
			$this->assertNotFalse(file_put_contents("{$this->tmp}/cc/Africa_v{$type}.txt", implode("\n", $lines) . "\n"));
		}

		pfblockerng_get_countries($this->output);

		$page = (string) @file_get_contents("{$this->output}/pfblockerng_Africa.php");
		$this->assertNotSame('', $page, 'the Africa page must be generated');
		[$display, $pgtitle] = $this->bindTitle($page);

		$this->assertSame(self::NAME, $display, 'the page binds the continent name as written');
		$crumb = end($pgtitle);
		$this->assertSame(
			'Afrique &amp; &quot;Sud&quot; &lt;b&gt;Nord&lt;/b&gt;',
			$crumb,
			'the last breadcrumb label must be the continent name HTML-encoded once'
		);
		$this->assertSame(self::NAME, html_entity_decode($crumb, ENT_QUOTES | ENT_HTML5), 'the label must show the name as written');
	}

	/**
	 * Runs the generated page's own $continent, $continent_display and $pgtitle statements.
	 *
	 * @return array{0: string, 1: list<string>}
	 */
	private function bindTitle(string $page): array
	{
		$code = '';
		foreach (['/^\$continent\t+= .*;/m', '/^\$continent_display\t+= .*;/m', '/^\$pgtitle = .*;/m'] as $pattern) {
			$this->assertSame(1, preg_match($pattern, $page, $match), "statement {$pattern} not found in the generated page");
			$code .= $match[0] . "\n";
		}
		$run = static function (string $code): array {
			$continent = $continent_display = $pgtitle = NULL;
			eval($code);
			return [$continent_display, $pgtitle];
		};
		return $run($code);
	}
}
