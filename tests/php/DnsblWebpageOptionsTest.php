<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The DNSBL block-page picker must offer exactly the pages the settings save
 * accepts (text/html per `file -b --mime-type`), so choosing one never aborts
 * the whole save.
 */
final class DnsblWebpageOptionsTest extends TestCase
{
	private const HTML = '<!DOCTYPE html><html><body>x</body></html>';

	private string $dir;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_webpage_opts_' . bin2hex(random_bytes(6));
		mkdir($this->dir, 0700);
		$files = [
			'ok.html' => self::HTML,
			'ok2.php' => self::HTML,
			'custom.php' => "<?php echo 'x';",
			'empty.html' => '',
			'index.php' => self::HTML,
			'my_index.php' => self::HTML,
			'dnsbl_active.php' => self::HTML,
			'notes.txt' => self::HTML,
		];
		foreach ($files as $name => $body) {
			file_put_contents("{$this->dir}/{$name}", $body);
		}
		$this->assertSame('text/html', $this->mime('ok.html'), 'fixture premise: host file(1) must call HTML text/html');
		$this->assertSame('text/x-php', $this->mime('custom.php'), 'fixture premise: host file(1) must call <?php text/x-php');
	}

	protected function tearDown(): void
	{
		foreach (glob("{$this->dir}/*") ?: [] as $path) {
			unlink($path);
		}
		rmdir($this->dir);
	}

	private function mime(string $name): string
	{
		return trim((string) shell_exec('/usr/bin/file -b --mime-type ' . escapeshellarg("{$this->dir}/{$name}")));
	}

	public function testSharedPredicateAcceptsOnlyNonEmptyHtml(): void
	{
		$this->assertTrue(pfb_dnsbl_webpage_accepts("{$this->dir}/ok.html"));
		$this->assertTrue(pfb_dnsbl_webpage_accepts("{$this->dir}/ok2.php"), 'a .php page that is HTML is accepted');
		$this->assertFalse(pfb_dnsbl_webpage_accepts("{$this->dir}/custom.php"), 'text/x-php is refused');
		$this->assertFalse(pfb_dnsbl_webpage_accepts("{$this->dir}/empty.html"), 'an empty page is refused');
		$this->assertFalse(pfb_dnsbl_webpage_accepts("{$this->dir}/missing.html"), 'a missing page is refused');
	}

	public function testOfferedIffTheSharedPredicateAccepts(): void
	{
		$offered = pfb_dnsbl_webpage_options($this->dir);
		$checked = 0;
		foreach (glob("{$this->dir}/*.{php,html}", GLOB_BRACE) ?: [] as $path) {
			$file = basename($path);
			if (strpos($file, 'index.php') !== FALSE || strpos($file, 'dnsbl_active.php') !== FALSE) {
				continue;
			}
			$checked++;
			$this->assertSame(
				pfb_dnsbl_webpage_accepts($path),
				array_key_exists($file, $offered),
				"picker and save disagree on {$file}"
			);
		}
		$this->assertSame(4, $checked, 'ok.html, ok2.php, custom.php, empty.html are the non-excluded candidates');
		$this->assertNotEmpty($offered);
	}

	/** The save stores the default page for a name its filter refuses, so the picker leaves such a page out, quietly. */
	public function testPickerOffersOnlyNamesTheSaveStores(): void
	{
		global $pfb;
		$stored = ['block-page_2.html', 'UPPER.php', '0.html'];
		$replaced = ['my.block.html', 'block page.html', ' lead.html', "tab\tname.html", 'a+b.html'];
		foreach ([...$stored, ...$replaced] as $name) {
			file_put_contents("{$this->dir}/{$name}", self::HTML);
			$this->assertTrue(pfb_dnsbl_webpage_accepts("{$this->dir}/{$name}"), 'premise: only the name can keep the page out');
		}
		$logdir = "{$this->dir}/logs";
		mkdir($logdir, 0700);
		$saved = [$pfb['log'] ?? null, $pfb['errlog'] ?? null];
		$pfb['log'] = $pfb['errlog'] = "{$logdir}/any.log";
		try {
			$offered = array_keys(pfb_dnsbl_webpage_options($this->dir));
			$logged = (string) @file_get_contents("{$logdir}/any.log");
			// What the save makes of each name (pfblockerng_dnsbl.php).
			$save = static fn(string $name): string => pfb_filter(basename(pfb_sanitize_text($name)), PFB_FILTER_WORD_DOT, 'dnsbl', 'dnsbl_default.php');
			$kept = array_values(array_filter([...$stored, ...$replaced], static fn(string $name): bool => $save($name) === $name));
		} finally {
			[$pfb['log'], $pfb['errlog']] = $saved;
			@unlink("{$logdir}/any.log");
			rmdir($logdir);
		}
		$this->assertSame($stored, $kept, 'premise: the save stores the first names and replaces the others');
		$expected = ['ok.html', 'ok2.php', ...$stored];
		sort($expected);
		sort($offered);
		$this->assertSame($expected, $offered);
		$this->assertSame('', $logged, 'the picker runs on every page render: it must not log');
	}

	public function testSavedPageAcceptanceIsTheSharedPredicate(): void
	{
		$block = $this->pageSource();
		$this->assertMatchesRegularExpression(
			'/\$dnsbl_webpage_file\s*=\s*pfb_filter\(basename.*?if \(pfb_dnsbl_webpage_accepts\("\/usr\/local\/www\/pfblockerng\/www\/\{\$dnsbl_webpage_file\}"\)\)/s',
			$block,
			'the save must judge the chosen page with the same function the picker uses'
		);
	}

	public function testPickerWritesNothingToTheLogs(): void
	{
		global $pfb;
		$logdir = sys_get_temp_dir() . '/pfb_webpage_logs_' . bin2hex(random_bytes(6));
		mkdir($logdir, 0700);
		$saved = [$pfb['log'] ?? null, $pfb['errlog'] ?? null];
		$pfb['log'] = "{$logdir}/pfblockerng.log";
		$pfb['errlog'] = "{$logdir}/error.log";
		try {
			// the fixture folder holds custom.php (text/x-php): a rejected page
			$offered = pfb_dnsbl_webpage_options($this->dir);
			$this->assertArrayNotHasKey('custom.php', $offered);
			$this->assertSame([], glob("{$logdir}/*") ?: [], 'the picker must not log');
		} finally {
			[$pfb['log'], $pfb['errlog']] = $saved;
			foreach (glob("{$logdir}/*") ?: [] as $f) {
				unlink($f);
			}
			rmdir($logdir);
		}
	}

	public function testMissingDirYieldsEmpty(): void
	{
		$this->assertSame([], pfb_dnsbl_webpage_options("{$this->dir}/nonexistent"));
	}

	public function testPageBuildsPickerFromHelper(): void
	{
		$this->assertStringContainsString('$options_dnsbl_webpage = pfb_dnsbl_webpage_options();', $this->pageSource());
	}

	public function testHelpSaysWhichPagesAreOffered(): void
	{
		$source = $this->pageSource();
		$this->assertStringContainsString('Only HTML pages are listed, as <code>file</code> reports them', $source);
		$this->assertStringContainsString('one that is not HTML, such as', $source);
		$this->assertStringContainsString('<code>&lt;?php</code>', $source);
		$this->assertStringContainsString('replaced by the default page on the next save', $source);
	}

	public function testHelpSaysWhichPageNamesAreOffered(): void
	{
		$this->assertStringContainsString(
			'A page name holds only letters, digits, <code>_</code> and <code>-</code>, and one dot, before the extension',
			$this->pageSource()
		);
	}

	private function pageSource(): string
	{
		return php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php');
	}
}
