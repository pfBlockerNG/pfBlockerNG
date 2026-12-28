<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4453: the package install renders the GeoIP tabs again with this version's templates from the geo-catalog the
 * last apply mirrored into the database folder, never from the country folder Core writes. Without a mirror the first
 * apply renders them.
 */
#[CoversFunction('pfb_geoip_install_render')]
final class GeoipInstallRenderTest extends TestCase
{
	private string $tmp = '';
	private mixed $savedPfb = NULL;

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
		$this->tmp = sys_get_temp_dir() . '/pfb_geoip_install_' . bin2hex(random_bytes(6));
		foreach (['db', 'cc', 'www'] as $d) {
			$this->assertTrue(mkdir("{$this->tmp}/{$d}", 0700, TRUE));
		}
		// a country folder whose continent file names another country: a page built from it would offer OO
		file_put_contents("{$this->tmp}/cc/Africa_v4.txt", "# Generated from MaxMind Inc. on: 2026-12-09\n# Continent IPv4: Africa\n# Country: Other\n# ISO Code: OO\n# Total Networks: 1\n1.1.1.9/32\n");
		$GLOBALS['pfb'] = array_merge(is_array($this->savedPfb) ? $this->savedPfb : [], ['dbdir' => "{$this->tmp}/db", 'outpostdir' => "{$this->tmp}/db", 'ccdir' => "{$this->tmp}/cc"]);
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		exec('rm -rf ' . escapeshellarg($this->tmp));
	}

	private function mirror(): string
	{
		return "{$this->tmp}/db/" . PFB_OUTPOST_CATALOG_FILE;
	}

	public function testTheTabsAreRenderedFromTheMirroredCatalog(): void
	{
		$rows = array_map('json_encode', [
			['kind' => 'country', 'page' => 'Africa', 'family' => 4, 'position' => 1, 'iso' => 'AA', 'country' => 'Alpha', 'networks' => 2],
			['kind' => 'page', 'page' => 'Africa', 'continent' => 'Africa'],
			['kind' => 'reputation', 'position' => 1, 'iso' => 'AA', 'country' => 'Alpha', 'networks' => 2],
		]);
		sort($rows, SORT_STRING);
		file_put_contents($this->mirror(), implode("\n", $rows) . "\n");

		$this->assertTrue(pfb_geoip_install_render("{$this->tmp}/db", "{$this->tmp}/www"));

		$africa = (string) file_get_contents("{$this->tmp}/www/pfblockerng_Africa.php");
		$this->assertStringContainsString('"AA" => "Alpha AA (2)"', $africa);
		$this->assertStringNotContainsString('OO', $africa, 'the country folder was read');
		$this->assertFileExists("{$this->tmp}/www/pfblockerng_reputation.php");
	}

	public function testWithoutAMirrorNothingIsRendered(): void
	{
		$this->assertNull(pfb_geoip_install_render("{$this->tmp}/db", "{$this->tmp}/www"));
		$this->assertSame(['.', '..'], scandir("{$this->tmp}/www"), 'no page was written');
	}

	public function testAMirrorTheRendererRefusesFails(): void
	{
		file_put_contents($this->mirror(), "not a catalog\n");
		$this->assertFalse(pfb_geoip_install_render("{$this->tmp}/db", "{$this->tmp}/www"));
	}

	public function testTheInstallRendersThroughIt(): void
	{
		$install = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');
		$this->assertStringContainsString('pfb_geoip_install_render($pfb[\'outpostdir\'], $pfb[\'wwwdir\'])', $install);
		$this->assertStringNotContainsString('pfblockerng_get_countries(', $install);
	}

	/**
	 * The install renders whether or not it got the feed-pass lock. Skipped, the tabs would keep the old version's pages until
	 * the catalog changes; a render that collides with the apply's fails its rename, and the apply, its cursor not advanced,
	 * renders again at the next Update.
	 */
	public function testTheInstallRendersEvenWithoutTheFeedPassLock(): void
	{
		$install = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');
		$this->assertStringContainsString('$rendered = pfb_geoip_install_render(', $install);
	}

	/** Without a mirror the install says the GeoIP tabs wait for the next Update, rather than saying nothing. */
	public function testTheInstallSaysWhenTheTabsWaitForTheNextUpdate(): void
	{
		$install = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');
		$this->assertMatchesRegularExpression(
			'/if \(\$rendered !== NULL\) \{ .* \} else \{ update_status\("\\\\nGeoIP tabs are rebuilt by the next Update\."\);/',
			$install
		);
	}
}
