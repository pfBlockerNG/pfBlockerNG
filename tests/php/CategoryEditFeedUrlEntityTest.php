<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

if (!class_exists('Form_Input', FALSE)) {
	/** Off-appliance stand-in for pfSense's Form_Input: it renders as Form_Element::__toString does, every attribute value through htmlspecialchars(). */
	class Form_Input
	{
		public function __construct(public string $name, public string $title, public string $type = 'text', public mixed $value = '')
		{
		}

		public function __toString(): string
		{
			return '<input name="' . htmlspecialchars($this->name) . '" id="' . htmlspecialchars($this->name) . '" type="' . htmlspecialchars($this->type)
				. '" value="' . htmlspecialchars((string) $this->value) . '"/>';
		}
	}
}

/**
 * issue #4472 -- feed URLs saved by upstream 3.1.0_14 carry repeated HTML escaping (`&amp;amp;...;`): every save of a group page then
 * ran the URL through htmlspecialchars(). The stored string went out as it was, so the feed server never saw the query it was meant
 * to get (yoyo's `mimetype=plaintext` arrived as `amp;amp;...;mimetype`). A non-ASN feed URL now comes out with its `&amp;` layers
 * decoded wherever it is read or written: in the group editor's form (load), in what its Save stores (save), and in what Core reads
 * (pfb_core_feed_url_read()). Only `&amp;` is decoded: every other entity, and an `&amp` with no `;`, is text the URL holds. An ASN
 * source is stored escaped on purpose (htmlentities() on save, html_entity_decode() on load) and keeps that round trip.
 *
 * The group editor cannot be require()d off-appliance, so its own statements are extracted from the shipped source and evaluated
 * (PageStatementLoader.php): the Source field of a row (load), the ingestion step that cleans the posted url-N/header-N columns, and
 * the rowhelper loop that stores them (save).
 *
 * Scenario L: a stored row -> the Source field of the form shows the URL a feed server must get
 * Scenario S: a posted row -> the stored URL is the URL a feed server must get
 * Scenario R: load then Save, again and again -> a clean URL, an ASN source and a header never change
 * Scenario C: Core reads a stored row -> it gets the URL a feed server must get
 */
final class CategoryEditFeedUrlEntityTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_category_edit.php';
	private const CONF = 'pfblockernglistsv4';

	/** What the reporting box held for yoyo: seven layers of escaping (as PHP reads config.xml) between hostformat and mimetype. */
	private const SEVEN_LAYERS = 'https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&amp;amp;amp;amp;amp;amp;amp;mimetype=plaintext';
	private const CLEAN = 'https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&mimetype=plaintext';

	private array $savedPost = [];
	private mixed $savedConfig;

	protected function setUp(): void
	{
		$this->savedPost = $_POST;
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		$_POST = $this->savedPost;
		if ($this->savedConfig === NULL) {
			unset($GLOBALS['config']);
		} else {
			$GLOBALS['config'] = $this->savedConfig;
		}
	}

	/** The value the page's Source field (url-0) gives the browser for a stored row: what a Save posts back. */
	private function load(array $row): string
	{
		$statement = pfb_test_page_statement(self::PAGE, '/\$group->add\(new Form_Input\(\s*\'url-\' \. \$r_id,/');
		$group = new class {
			/** @var list<object> */
			public array $added = [];

			public function add(object $element): static
			{
				$this->added[] = $element;
				return $this;
			}

			public function __call(string $name, array $arguments): static
			{
				return $this;
			}
		};
		pfb_test_page_eval($statement, ['group' => $group, 'r_id' => 0, 'row' => $row, 'numrows' => 0, 'rowcounter' => 0]);

		$this->assertCount(1, $group->added, 'the statement adds the Source field');
		$this->assertSame('url-0', $group->added[0]->name);
		return (string) $group->added[0]->value;
	}

	/** Post one row through the page's ingestion step and its rowhelper save loop; returns the row as stored. */
	private function save(string $format, string $url, string $header = 'Yoyo'): array
	{
		$ingest = pfb_test_page_region(self::PAGE,
			'// issue #1737: rowhelper header-N/url-N single-line columns sanitize at',
			'$pfb_schedule_context = get_defined_vars();');
		$persist = pfb_test_page_region(self::PAGE, '$rowhelper_exist = array();', '// Remove all undefined rowhelpers');

		$_POST = ['format-0' => $format, 'state-0' => 'Enabled', 'url-0' => $url, 'header-0' => $header];
		pfb_test_page_eval($ingest . "\n" . $persist, ['conf_type' => self::CONF, 'rowid' => 0]);

		$stored = config_get_path('installedpackages/' . self::CONF . '/config/0/row/0');
		$this->assertIsArray($stored, 'the Save stored the row');
		return $stored;
	}

	/** @return array<string, array{0: string, 1: string}> stored non-ASN url => the url a feed server must get */
	public static function nonAsnUrls(): array
	{
		return [
			'seven layers (yoyo)'                     => [self::SEVEN_LAYERS, self::CLEAN],
			'six layers (MPatrol)'                    => ['https://h.example/l?a=1&amp;amp;amp;amp;amp;amp;b=2', 'https://h.example/l?a=1&b=2'],
			'two layers (Pulsedive), two separators'  => ['https://h.example/l?a=1&amp;amp;b=2&amp;amp;c=3', 'https://h.example/l?a=1&b=2&c=3'],
			'one layer'                               => ['https://h.example/l?a=1&amp;b=2', 'https://h.example/l?a=1&b=2'],
			'a clean url'                             => [self::CLEAN, self::CLEAN],
			// only &amp; is a layer: what is left under the last one is text the URL holds
			'&lt; is text'                            => ['https://h.example/l?q=&lt;x', 'https://h.example/l?q=&lt;x'],
			'&#38; is text'                           => ['https://h.example/l?a=1&#38;b=2', 'https://h.example/l?a=1&#38;b=2'],
			'&amp with no ; is text'                  => ['https://h.example/l?a=1&ampb=2', 'https://h.example/l?a=1&ampb=2'],
			'&AMP; is text'                           => ['https://h.example/l?a=1&AMP;b=2', 'https://h.example/l?a=1&AMP;b=2'],
			'a layer over &lt; leaves &lt;'           => ['https://h.example/l?q=&amp;amp;lt;x', 'https://h.example/l?q=&lt;x'],
			'a local file'                            => ['/var/db/pfblockerng/original/a&amp;amp;b.txt', '/var/db/pfblockerng/original/a&b.txt'],
		];
	}

	#[DataProvider('nonAsnUrls')]
	public function testTheFormShowsTheUrlAFeedServerMustGet(string $stored, string $expected): void
	{
		$this->assertSame($expected, $this->load(['format' => 'auto', 'state' => 'Enabled', 'url' => $stored, 'header' => 'Yoyo']));
	}

	#[DataProvider('nonAsnUrls')]
	public function testASaveStoresTheUrlAFeedServerMustGet(string $posted, string $expected): void
	{
		$this->assertSame($expected, $this->save('auto', $posted)['url']);
	}

	#[DataProvider('nonAsnUrls')]
	public function testCoreReadsTheUrlAFeedServerMustGet(string $stored, string $expected): void
	{
		$read = pfb_core_feed_url_read($stored, 'auto');
		$this->assertSame(str_starts_with($expected, '/') ? ["file://{$expected}", ''] : [$expected, ''], $read);
	}

	public function testCoreReadsCredentialsApartFromAnEscapedUrl(): void
	{
		$this->assertSame(['https://h.example/l?a=1&b=2', 'user:pw'], pfb_core_feed_url_read('https://user:pw@h.example/l?a=1&amp;amp;b=2', 'auto'));
	}

	public function testCoreGetsTheCleanUrlOfAStoredGroupRow(): void
	{
		$feeds = pfb_core_feed_rows_native(['row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => self::SEVEN_LAYERS, 'header' => 'Yoyo']]], 'ipv4');

		$this->assertSame(self::CLEAN, $feeds[0]['url'] ?? NULL, 'Core downloads the URL a feed server must get');
	}

	public function testAnEscapedUrlIsCleanAfterOneSaveAndStaysByteStableAfterMore(): void
	{
		// Given the stored seven-layer row
		$row = ['format' => 'auto', 'state' => 'Enabled', 'url' => self::SEVEN_LAYERS, 'header' => 'Yoyo'];
		$this->assertSame(self::SEVEN_LAYERS, $row['url']);

		// When it is loaded and saved, three times
		$history = [];
		for ($i = 0; $i < 3; $i++) {
			$row = $this->save($row['format'], $this->load($row), $row['header']);
			$history[] = $row['url'];
		}

		// Then the first Save stores the clean URL and the later ones keep it, byte for byte
		$this->assertSame([self::CLEAN, self::CLEAN, self::CLEAN], $history);
	}

	/** @return array<string, array{string}> */
	public static function asnSources(): array
	{
		return [
			'a plain ASN'                => ['AS32934'],
			'an ASN with an ampersand'   => ['AS7018 AT&T'],
			'an ASN with &amp; as text'  => ['AS64500 a&amp;b'],
		];
	}

	#[DataProvider('asnSources')]
	public function testAnAsnSourceStillRoundTripsUnchanged(string $asn): void
	{
		// Given an ASN row stored the way the editor stores one (escaped)
		$stored = htmlentities($asn);
		$row = ['format' => 'asn', 'state' => 'Enabled', 'url' => $stored, 'header' => 'Asn'];

		// Then the form shows the ASN, Core reads the ASN, and load-then-Save stores the same bytes, three times over
		$this->assertSame($asn, $this->load($row));
		$this->assertSame([$asn, ''], pfb_core_feed_url_read($stored, 'asn'));
		for ($i = 0; $i < 3; $i++) {
			$row = $this->save('asn', $this->load($row), 'Asn');
			$this->assertSame($stored, $row['url'], "save {$i}");
		}
	}

	public function testAHeaderIsByteStableOverRepeatedSaves(): void
	{
		$row = ['format' => 'auto', 'state' => 'Enabled', 'url' => self::CLEAN, 'header' => 'Yoyo_Ads_1'];
		for ($i = 0; $i < 3; $i++) {
			$row = $this->save($row['format'], $this->load($row), $row['header']);
			$this->assertSame('Yoyo_Ads_1', $row['header'], "save {$i}");
		}
	}
}
