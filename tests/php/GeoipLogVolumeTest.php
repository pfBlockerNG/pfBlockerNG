<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * What a rejected value costs the logs and the continent-page build.
 *
 * A value that fails validation is logged with the value; the continent page builder
 * re-checked a rejected ISO code for every network line. Both are kept small here.
 */
#[CoversFunction('pfb_filter')]
#[CoversFunction('pfblockerng_get_countries')]
final class GeoipLogVolumeTest extends TestCase
{
	private array $originalPfb = [];
	private string $dir = '';
	private string $ccdir = '';
	private string $output = '';

	protected function setUp(): void
	{
		$this->originalPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_geoip_logvolume_' . bin2hex(random_bytes(8));
		$this->ccdir = "{$this->dir}/cc";
		$this->output = "{$this->dir}/www";
		foreach ([$this->ccdir, $this->output] as $path) {
			$this->assertTrue(mkdir($path, 0755, TRUE));
		}
		$GLOBALS['pfb'] = array_merge($this->originalPfb, [
			'ccdir' => $this->ccdir,
			'ccdir_tmp' => "{$this->dir}/cc-tmp",
			'log' => "{$this->dir}/pfblockerng.log",
			'errlog' => "{$this->dir}/error.log",
			'extraslog' => "{$this->dir}/extras.log",
			'extras_update' => FALSE,
			'complete' => FALSE,
		]);
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->originalPfb;
		rmdir_recursive($this->dir);
	}

	private function errorLog(): string
	{
		return (string) @file_get_contents("{$this->dir}/error.log");
	}

	/** One empty continent file pair for every continent page, then the callers' own files over them. */
	private function writeEmptyContinents(): void
	{
		foreach (['Africa' => 'Africa', 'Antarctica' => 'Antarctica', 'Asia' => 'Asia', 'Europe' => 'Europe',
			'North America' => 'North_America', 'Oceania' => 'Oceania', 'South America' => 'South_America',
			'Proxy and Satellite' => 'Proxy_and_Satellite', 'Top Spammers' => 'Top_Spammers'] as $continent => $slug) {
			foreach (['4', '6'] as $type) {
				$name = $continent === 'Top Spammers' ? "{$slug}_v{$type}.info" : "{$slug}_v{$type}.txt";
				file_put_contents("{$this->ccdir}/{$name}", "# Continent IPv{$type}: {$continent}\n# Continent en: {$slug}\n");
			}
		}
	}

	/**
	 * Scenario: one rejected value is logged as a short prefix and its length.
	 *   When   a 4,000-byte value fails validation
	 *   Then   the error log gains a line far shorter than the value, which names its length.
	 */
	public function testARejectedValueIsLoggedAsAShortPrefixAndItsLength(): void
	{
		pfb_filter(str_repeat('!', 4000), PFB_FILTER_WORD, 'php');

		$logged = $this->errorLog();
		$this->assertStringContainsString('Failed validation', $logged);
		$this->assertLessThan(500, strlen($logged), 'the value must not be written in full');
		$this->assertStringContainsString(str_repeat('!', 256) . ' ... (4000 bytes)', $logged, 'one format: the kept bytes, " ... ", then the real size');
	}

	/**
	 * Scenario: every reject line of pfb_filter() carries the value.
	 *   When   a 4,000-byte value is rejected by the control-character check, the on/off check,
	 *          the type check or the URL scheme check
	 *   Then   each writes a line far shorter than the value, as the validation line does.
	 *
	 * @return array<string, array{mixed, int}>
	 */
	public static function rejectedValues(): array
	{
		return [
			'a control byte in a string' => ["\x01" . str_repeat('A', 4000), PFB_FILTER_WORD],
			'a tab in an ISO header' => ["X\t" . str_repeat('A', 4000), PFB_FILTER_WORD],
			'invalid UTF-8' => ["\xff" . str_repeat('A', 4000), PFB_FILTER_WORD],
			'a control byte in a list' => [["\x01" . str_repeat('A', 4000), 'text/plain'], PFB_FILTER_FILE_MIME],
			'an on/off value' => [str_repeat('x', 4000), PFB_FILTER_ON_OFF],
			'an unknown type' => [str_repeat('x', 4000), 99999],
			'a URL scheme' => ['gopher://' . str_repeat('x', 4000), PFB_FILTER_URL],
		];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('rejectedValues')]
	public function testEveryRejectLineIsShort(mixed $value, int $type): void
	{
		@pfb_filter($value, $type, 'php');

		$logged = $this->errorLog();
		$this->assertNotSame('', $logged, 'the rejection is logged');
		$this->assertLessThan(900, strlen($logged), 'the value must not be written in full');
	}

	/**
	 * Scenario: every MIME-check reject line carries the paths it was given.
	 *   When   a 4,000-byte path or MIME type is rejected by the compare check (missing file,
	 *          wrong type), the download check or the compressed-download check (missing file)
	 *   Then   each writes its own reject line, far shorter than the values.
	 *
	 * @return array<string, array{int, string, bool}>
	 */
	public static function mimeRejects(): array
	{
		return [
			'compare, missing file' => [PFB_FILTER_FILE_MIME_COMPARE, 'Invalid Mime-type (file missing)', FALSE],
			'compare, wrong type' => [PFB_FILTER_FILE_MIME_COMPARE, 'Invalid Mime-type: [', TRUE],
			'download, missing file' => [PFB_FILTER_FILE_MIME, 'Downloaded file not found', FALSE],
			'compressed download, missing file' => [PFB_FILTER_FILE_MIME_COMPRESSED, 'Downloaded file not found', FALSE],
		];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('mimeRejects')]
	public function testEveryMimeRejectLineIsShort(int $type, string $line, bool $fileExists): void
	{
		$long = str_repeat('p', 4000);
		if ($fileExists) {
			file_put_contents("{$this->dir}/plain.txt", "text\n");
			$input = ["{$this->dir}/plain.txt", "text/{$long}"];
		} elseif ($type === PFB_FILTER_FILE_MIME_COMPARE) {
			$input = ["/nonexistent/{$long}", "text/{$long}"];
		} else {
			$input = ["/nonexistent/{$long}", "/nonexistent/{$long}", 'https://example.net/list.txt'];
		}

		$this->assertFalse(pfb_filter($input, $type, 'php'));

		$logged = $this->errorLog();
		$this->assertStringContainsString($line, $logged, 'the rejection is logged');
		$this->assertLessThan(900, strlen($logged), 'the values must not be written in full');
		$this->assertStringContainsString(' ... (', $logged, 'a long value names its length, in the one format');
	}

	/**
	 * Scenario: a rejected feed URL of the longest length a shipped feed has.
	 *   Then   the line names the whole URL, so it says which feed failed.
	 */
	public function testARejectedUrlOfTheLongestShippedLengthIsLoggedWhole(): void
	{
		$url = 'gopher://example.net/' . str_repeat('p', 134 - strlen('gopher://example.net/'));
		$this->assertSame(134, strlen($url));

		@pfb_filter($url, PFB_FILTER_URL, 'php');

		$this->assertStringContainsString("Invalid URL Scheme [ {$url} ]", $this->errorLog());
	}

	/** A short rejected value is still logged whole, as before. */
	public function testAShortRejectedValueIsStillLoggedWhole(): void
	{
		pfb_filter('bad value!', PFB_FILTER_WORD, 'php');

		$this->assertStringContainsString('Failed validation [ bad value! ]', $this->errorLog());
	}

	/**
	 * Scenario: a continent file whose ISO header is rejected.
	 *   Given  a continent file with one invalid "# ISO Code:" header and 100 network lines under it
	 *   When   the continent pages are built
	 *   Then   the header is rejected once, not once per network line.
	 */
	public function testARejectedIsoHeaderIsCheckedOncePerHeader(): void
	{
		$this->writeEmptyContinents();
		file_put_contents("{$this->ccdir}/Africa_v4.txt",
			"# Continent IPv4: Africa\n# Continent en: Africa\n# Country: Bad\n# ISO Code: " . str_repeat('!', 2000)
			. "\n# Total Networks: 100\n" . implode("\n", array_map(static fn (int $i): string => "10.0.{$i}.0/24", range(1, 100))) . "\n");

		pfblockerng_get_countries($this->output);

		$this->assertSame(1, substr_count($this->errorLog(), 'Failed validation'), $this->errorLog());
	}

	/**
	 * Scenario: a Top Spammers block with many data lines.
	 *   Then   each block shows the total of its country file, however many data lines it has.
	 */
	public function testATopSpammersBlockShowsItsCountryFileTotal(): void
	{
		$this->writeEmptyContinents();
		file_put_contents("{$this->ccdir}/CN_v4.txt", implode("\n", array_map(static fn (int $i): string => "11.0.{$i}.0/24", range(1, 500))) . "\n");
		file_put_contents("{$this->ccdir}/RU_v4.txt", implode("\n", array_map(static fn (int $i): string => "12.0.{$i}.0/24", range(1, 7))) . "\n");
		file_put_contents("{$this->ccdir}/Top_Spammers_v4.info",
			"# Continent IPv4: Top Spammers\n# Continent en: Top_Spammers\n# Country: China\n# ISO Code: CN\n# Total Networks: Top20\n"
			. implode("\n", array_fill(0, 200, 'Top20')) . "\n"
			. "# Country: Russia\n# ISO Code: RU\n# Total Networks: Top20\n" . implode("\n", array_fill(0, 3, 'Top20')) . "\n");

		pfblockerng_get_countries($this->output);

		$page = (string) @file_get_contents("{$this->output}/pfblockerng_Top_Spammers.php");
		$this->assertStringContainsString('"CN" => "China CN (500)"', $page);
		$this->assertStringContainsString('"RU" => "Russia RU (7)"', $page, 'the second block is totalled too');
	}
}
