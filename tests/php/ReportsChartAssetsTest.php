<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/** The Reports charts load only libraries the package ships: pfSense 26.10 no longer carries d3 and nvd3. */
final class ReportsChartAssetsTest extends TestCase
{
	private const WWW = __DIR__ . '/../../src/usr/local/www/pfblockerng';

	public function testEveryChartLibraryThePageLoadsIsShippedWithThePackage(): void
	{
		$source = (string) file_get_contents(self::WWW . '/pfblockerng_alerts.php');
		preg_match_all('~["\']([^"\'?\s]*vendor/[^"\'?\s]+\.(?:js|css))~', $source, $matches);
		$urls = array_values(array_filter($matches[1], static fn (string $url): bool => !str_starts_with($url, '/usr/local/www/pfblockerng/')));

		$this->assertSame(
			['d3.min.js', 'd3pie.min.js', 'nv.d3.min.js', 'nv.d3.min.css'],
			array_map('basename', $urls)
		);
		foreach ($urls as $url) {
			$this->assertStringStartsWith('vendor/', $url, 'outside the package folder');
			$this->assertFileExists(self::WWW . '/' . $url);
		}
	}

	public function testTheShippedLibrariesMatchTheirManifest(): void
	{
		$dir = self::WWW . '/vendor/charts';
		$this->assertFileExists("{$dir}/MANIFEST.sha256");
		$listed = [];
		foreach (file("{$dir}/MANIFEST.sha256", FILE_IGNORE_NEW_LINES) as $line) {
			[$digest, $name] = explode('  ', $line, 2);
			$listed[] = $name;
			$this->assertSame($digest, hash_file('sha256', "{$dir}/{$name}"), $name);
		}
		$shipped = array_values(array_diff(scandir($dir), ['.', '..', 'MANIFEST.sha256']));
		sort($listed);
		sort($shipped);
		$this->assertSame($shipped, $listed);
	}
}
