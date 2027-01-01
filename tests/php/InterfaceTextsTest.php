<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * Issue #2767 -- the texts of the interface in pkg/pfblockerng/i18n/<locale>.json: how a key becomes text, and that the files and the
 * keys the code uses fit each other.
 */
#[CoversFunction('pfb_text')]
#[CoversFunction('pfb_text_find')]
#[CoversFunction('pfb_text_html')]
final class InterfaceTextsTest extends TestCase
{
	private const SRC = __DIR__ . '/../../src';
	private const TEXTS = self::SRC . '/usr/local/pkg/pfblockerng/i18n';
	/** Issue #6691: pfblockerng.priv.inc holds these itself, and PrivilegeTextsTest compares them. */
	private const PRIVILEGES = ['privilege.pages.descr', 'privilege.pages.name', 'privilege.widget.descr', 'privilege.widget.name'];

	private mixed $priorConfig;
	private string $dir;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
		$this->dir = sys_get_temp_dir() . '/pfb_texts_' . bin2hex(random_bytes(6)) . '/i18n';
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		rmdir_recursive(dirname($this->dir));
	}

	/** The language of the UI, then its base language, then English, then none. */
	#[TestWith(['', ['One', 'Two', 'Three', NULL]])]
	#[TestWith(['pt', ['Um', 'Dois', 'Three', NULL]])]
	#[TestWith(['pt_BR', ['Uma', 'Dois', 'Three', NULL]])]
	#[TestWith(['fr', ['One', 'Two', 'Three', NULL]])]
	#[TestWith(['../outside', ['One', 'Two', 'Three', NULL]])]
	public function testATextIsFoundInTheLanguageOfTheUi(string $language, array $texts): void
	{
		file_put_contents("{$this->dir}/en.json", '{"one": "One", "two": "Two", "three": "Three"}');
		file_put_contents("{$this->dir}/pt.json", '{"one": "Um", "two": "Dois", "three": ""}');
		file_put_contents("{$this->dir}/pt_BR.json", '{"one": "Uma"}');
		file_put_contents(dirname($this->dir) . '/outside.json', '{"one": "Outside"}');
		config_set_path('system/language', $language);
		$this->assertSame($texts, array_map(fn(string $key): ?string => pfb_text_find($this->dir, $key), ['one', 'two', 'three', 'none']));
	}

	/** What a page prints after such a text follows the language of the UI again, also when $say throws. */
	public function testALogLineIsEnglishWhateverTheLanguageOfTheUi(): void
	{
		file_put_contents("{$this->dir}/en.json", '{"one": "One"}');
		file_put_contents("{$this->dir}/pt.json", '{"one": "Um"}');
		config_set_path('system/language', 'pt');
		$text = fn(): ?string => pfb_text_find($this->dir, 'one');
		$this->assertSame(['One', 'Um'], [pfb_text_english($text), $text()]);
		$this->assertSame('One', pfb_text_english(static fn(): ?string => pfb_text_english($text) === 'One' ? $text() : NULL), 'one in another');
		try {
			pfb_text_english(static fn() => throw new DomainException('no answer'));
			$this->fail('the exception is lost');
		} catch (DomainException) {
			$this->assertSame('Um', $text());
		}
	}

	/** Only a translation says so, and only while its file holds the sentence: the reader who checks a file takes it out. */
	#[TestWith(['fr_FR', 'fr'])]
	#[TestWith(['en_US', NULL])]
	#[TestWith(['xx_XX', NULL])]
	#[TestWith(['', NULL])]
	public function testTheGeneralPageSaysThatNobodyHasCheckedATranslation(string $language, ?string $file): void
	{
		config_set_path('system/language', $language);
		$region = pfb_test_page_region('src/usr/local/www/pfblockerng/pfblockerng_general.php', "\$section = new Form_Section(pfb_text('general.section.general'));", '$section->addInput(new Form_Checkbox(');
		$shown = (string) pfb_test_page_eval($region, [])['section'];
		$key = 'general.translation.help';
		$own = $file === NULL ? NULL : json_decode((string) file_get_contents(self::TEXTS . "/{$file}.json"), TRUE)[$key] ?? NULL;
		if ($own === NULL) {
			$this->assertStringNotContainsString('GitHub', $shown);
			return;
		}
		$link = '<a target="_blank" rel="noopener noreferrer" href="https://github.com/pfBlockerNG/pfBlockerNG/issues">GitHub</a>';
		$this->assertStringContainsString(str_replace('{github}', $link, htmlspecialchars($own)), $shown);
	}

	/** A text without a translation is the English one (#6689). Both read the i18n/ beside their own file, so copies of them run beside the files of this test. */
	public function testBothFunctionsFollowTheLanguageOfTheUi(): void
	{
		file_put_contents("{$this->dir}/en.json", '{"one": "**One** {value}", "two": "**Two** {value}"}');
		file_put_contents("{$this->dir}/pt.json", '{"one": "**Um** {value}"}');
		$code = "<?php\nnamespace InterfaceTextsCopy;\n";
		foreach (['pfb_text_find', 'pfb_text_fill', 'pfb_text', 'pfb_text_html'] as $name) {
			$function = new ReflectionFunction($name);
			$code .= implode('', array_slice(file($function->getFileName()), $function->getStartLine() - 1, $function->getEndLine() - $function->getStartLine() + 1));
		}
		file_put_contents(dirname($this->dir) . '/copy.inc', $code);
		require dirname($this->dir) . '/copy.inc';
		foreach (['pt_BR' => 'Um', '' => 'One'] as $language => $text) {
			config_set_path('system/language', $language);
			$this->assertSame("**{$text}** 1", \InterfaceTextsCopy\pfb_text('one', ['value' => '1']));
			$this->assertSame("<strong>{$text}</strong> 1", \InterfaceTextsCopy\pfb_text_html('one', ['value' => '1']));
			$this->assertSame('**Two** 1', \InterfaceTextsCopy\pfb_text('two', ['value' => '1']));
			$this->assertSame('<strong>Two</strong> 1', \InterfaceTextsCopy\pfb_text_html('two', ['value' => '1']));
		}
	}

	public function testAFileIsReadOnce(): void
	{
		file_put_contents("{$this->dir}/en.json", '{"one": "One"}');
		$this->assertSame('One', pfb_text_find($this->dir, 'one'));
		file_put_contents("{$this->dir}/en.json", '{"one": "Changed"}');
		$this->assertSame('One', pfb_text_find($this->dir, 'one'));
	}

	public function testAnUnreadableFileHoldsNoText(): void
	{
		file_put_contents("{$this->dir}/en.json", '{"one": ');
		$this->assertNull(pfb_text_find($this->dir, 'one'));
	}

	/** A key without a text is shown itself, so these keys are the texts. */
	public function testATextTakesItsValues(): void
	{
		$this->assertSame('ip.no_such_key', pfb_text('ip.no_such_key'));
		$this->assertSame('From <1> to {max}: {min}', pfb_text('From {min} to {max}: {other}', ['min' => '<1>', 'max' => '{max}', 'other' => '{min}']));
	}

	public function testATextIsEscapedForHtmlAndItsEmphasisIsMarkup(): void
	{
		$this->assertSame('a &lt;b&gt; &amp; &quot;c&quot;', pfb_text_html('a <b> & "c"'));
		$this->assertSame('<strong>One</strong> and <strong>two <code>&lt;x&gt;</code></strong>', pfb_text_html('**One** and **two `<x>`**'));
		$this->assertSame('<code>&lt;i&gt; &quot;`**&quot;</code>', pfb_text_html('`{value}`', ['value' => '<i> "`**"']), 'a value is escaped and is no markup');
		$this->assertSame('See <a href="/x">it</a>.', pfb_text_html('See {link}.', [], ['link' => '<a href="/x">it</a>']), 'the markup the page builds stays');
	}

	public function testEveryKeyInUseHasAnEnglishTextAndNoKeyIsUnused(): void
	{
		preg_match_all('/ data-text="([^"]+)"/', implode('', array_map('file_get_contents', (array) glob(self::SRC . '/usr/local/pkg/pfblockerng/haproxy/*.html'))), $visitor);
		$used = array_unique([...array_column(self::calls(), 'key'), ...self::PRIVILEGES, ...$visitor[1]]);
		sort($used, SORT_STRING);
		$this->assertSame($used, array_keys(self::english()));
	}

	/** pfSense's wizard.php shows the texts pfb_wizard_texts() adds to the steps of the XML file. The buttons keep pfSense's own words. */
	public function testTheStepsOfTheWizardGetTheirTexts(): void
	{
		$xml = simplexml_load_file(self::SRC . '/usr/local/www/wizards/pfblockerng_wizard.xml');
		$this->assertSame([], array_map('strval', $xml->xpath('//title | //displayname | //step//description')));
		$this->assertSame(['Skip', 'Next', 'Back', 'Finish'], array_values(array_unique(array_map('strval', $xml->xpath('//field[type="submit"]/name')))));

		$include = pfb_test_page_statement('src/usr/local/www/wizards/pfblockerng_wizard.inc', "/^\\\$pkg\\['step'\\] = /m");
		$steps = pfb_test_page_eval($include, ['pkg' => json_decode((string) json_encode($xml), TRUE)])['pkg']['step'];
		$this->assertSame(['pfBlockerNG Setup', 'Networks', 'Feeds', 'pfBlockerNG Finalize'], array_column($steps, 'title'));
		$labels = [];
		foreach ($steps as $number => $step) {
			$this->assertSame(in_array($number, [1, 3], TRUE), $step['description'] === '', 'the networks page has none, and the last page gets its text later, from the answers');
			foreach ($step['fields']['field'] as $field) {
				if ($field['type'] === 'listtopic') {
					$labels[] = $field['name'];
				} elseif ($field['type'] !== 'submit') {
					$labels[] = $field['displayname'];
					$this->assertNotSame('', $field['description']);
				}
			}
		}
		$again = 'Do Not Show This Again';
		$this->assertSame([$again, 'Your Networks', $again, 'Spamhaus DROP', 'OISD', 'AdGuard DNS Filter', 'Allow Search and Email Links (HaGeZi Referral Allowlist)', $again], $labels);
	}

	public function testACallGivesEveryValueItsTextTakes(): void
	{
		$english = self::english();
		foreach (self::calls() as $call) {
			$this->assertSame([], array_diff(self::placeholders($english[$call['key']] ?? ''), $call['strings']), $call['key']);
		}
	}

	public function testTheEnglishFileIsFlatAndSorted(): void
	{
		$english = self::english();
		$sorted = $english;
		ksort($sorted, SORT_STRING);
		$this->assertSame(array_keys($sorted), array_keys($english));
		foreach ($english as $key => $text) {
			$this->assertMatchesRegularExpression('/^[a-z][a-z0-9_]*(?:\.[A-Za-z0-9_-]+)+$/D', $key);
			$this->assertIsString($text, $key);
			$this->assertNotSame('', trim($text), $key);
		}
	}

	/** The merge by key (#6442) writes a file in this form, so a file in another one would change as a whole at its first merge. */
	public function testEveryLanguageFileIsSortedAndIndentedLikeTheEnglish(): void
	{
		foreach (glob(self::TEXTS . '/*.json') ?: [] as $file) {
			$texts = self::read($file);
			ksort($texts, SORT_STRING);
			$json = json_encode($texts, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
			$this->assertSame(str_replace("\n    ", "\n\t", $json) . "\n", (string) file_get_contents($file), basename($file));
		}
	}

	/** Issue #6467: a translator cannot see that two names mean one thing. */
	public function testARetiredNameDoesNotComeBack(): void
	{
		$retired = '/no-AAAA|No AAAA Domains|Only Selected Domain Suffixes|TLD Allow list|max\/dMax|Bypass all|\b[pd]MAX\b|DNSBL[ -]IP\b|\bDNSBLIP\b|Source Definitions|Header\/Label|Private-Address|Download Failure Threshold|Force parse|Re-Lock|Custom Sources?(?! Address)|customlist/';
		$this->assertSame([], preg_grep($retired, self::english()));
	}

	/** Issue #6719: labels, headings and columns are in title case, as far as their keys say what they are. */
	public function testAnEnglishLabelIsInTitleCase(): void
	{
		$names = 'ccblack|ccwhite|dMax|pMax|pfB|px';
		$small = 'a|an|and|as|at|by|for|from|in|of|on|or|over|per|the|to|via|with';
		$labels = array_filter(
			self::english(),
			static fn (string $key): bool => preg_match('/\.(?:label|section|(?:section|column|col)\.\w+)$/D', $key) === 1 && !str_contains($key, '.help.'),
			ARRAY_FILTER_USE_KEY
		);
		$this->assertGreaterThan(400, count($labels));
		// a remark in brackets, such as (optional), is no part of the title
		$words = preg_replace('/\{\w+\}|\([^)]*\)/', '', $labels);
		$this->assertSame([], preg_grep("/(?<![\\w'])(?!(?:{$names}|{$small})\\b)[a-z]|^(?:{$small})\\b|\\b(?:{$small}):?\\s*$/", $words));
		$this->assertSame([], preg_grep('/\s(?:' . ucwords($small, '|') . ')\s+\S/', $words), 'a small word inside a label is small');
	}

	public function testEveryLanguageFileFitsTheEnglishAndThePages(): void
	{
		$plain = array_column(array_filter(self::calls(), static fn(array $call): bool => $call['function'] === 'pfb_text'), 'key');
		array_push($plain, ...preg_grep('/^(privilege|visitor)\./', array_keys(self::english())));	// shown as they are too
		$files = glob(self::TEXTS . '/*.json') ?: [];
		$this->assertNotSame([], $files);
		foreach ($files as $file) {
			$this->assertSame([], self::faults($file, self::english(), $plain), basename($file));
		}
	}

	#[TestWith(['{"range": "Até {max}, de {min}: `<port>`"}', []])]
	#[TestWith(['{"range": "De {min} (sim, {min}) a {max}"}', []])]
	#[TestWith(['{"range": "De {min}"}', ['range: placeholders']])]
	#[TestWith(['{"label": "Nome \\"label\\": x", "label" : "Nome"}', ['label: twice']])]
	#[TestWith(['{"label": "Nome"}', ['pt-BR.json: a name that is never read'], 'pt-BR.json'])]
	#[TestWith(['{"other": "Outro"}', ['other: unknown']])]
	#[TestWith(['{"label": ["Nome"]}', ['label: no text']])]
	#[TestWith(['{"help": "Um <b>nome</b>"}', ['help: HTML']])]
	#[TestWith(['{"help": "Um nome<br />"}', ['help: HTML']])]
	#[TestWith(['{"help": "L&#039;adresse"}', ['help: HTML']])]
	#[TestWith(['{"help": "Um **nome"}', ['help: markup that does not end']])]
	#[TestWith(['{"help": "Um `nome"}', ['help: markup that does not end']])]
	#[TestWith(['{"label": "Nome | rótulo"}', ['label: a pipe']])]
	#[TestWith(['{"label": "**Nome**"}', ['label: markup in plain text']])]
	#[TestWith(['{"label": "`Nome`"}', ['label: markup in plain text']])]
	public function testABadLanguageFileIsRefused(string $json, array $faults, string $name = 'pt.json'): void
	{
		file_put_contents("{$this->dir}/{$name}", $json);
		$english = ['range' => 'From {min} to {max}: `<port>`', 'help' => 'A **name**', 'label' => 'Name'];
		$this->assertSame($faults, self::faults("{$this->dir}/{$name}", $english, ['label']));
	}

	/**
	 * What is wrong with the language file $file.
	 *
	 * @param list<string> $plain the keys that pfb_text() reads, which shows markup as it is
	 * @return list<string>
	 */
	private static function faults(string $file, array $english, array $plain): array
	{
		$faults = [];
		if (preg_match('/^[A-Za-z_]+\.json$/D', basename($file)) !== 1) {
			$faults[] = basename($file) . ': a name that is never read';
		}
		// json_decode() keeps only the last of two equal keys
		preg_match_all('/"((?:[^"\\\\]|\\\\.)*+)"(\s*:)?/', (string) file_get_contents($file), $strings, PREG_SET_ORDER);
		$keys = array_column(array_filter($strings, static fn(array $string): bool => isset($string[2])), 1);
		foreach (array_unique(array_diff_key($keys, array_unique($keys))) as $key) {
			$faults[] = "{$key}: twice";
		}
		foreach (self::read($file) as $key => $text) {
			if (!isset($english[$key])) {
				$faults[] = "{$key}: unknown";
				continue;
			}
			if (!is_string($text)) {
				$faults[] = "{$key}: no text";
				continue;
			}
			if (self::placeholders($text) !== self::placeholders($english[$key])) {
				$faults[] = "{$key}: placeholders";
			}
			// `<port>` and the like are text, which the code escapes
			if (preg_match('~</|/>|<(?:a|b|br|code|div|em|i|li|ol|p|small|span|strong|ul)\b|&(?:#\d+|[a-z]+);|[\r\n\t]~i', $text) === 1) {
				$faults[] = "{$key}: HTML";
			}
			// answers to a page's script separate their fields with it
			if (str_contains($text, '|') && !str_contains($english[$key], '|')) {
				$faults[] = "{$key}: a pipe";
			}
			if (preg_match('/\*\*|`/', (string) preg_replace(['/`[^`]+`/', '/\*\*.+?\*\*/'], '', $text)) === 1) {
				$faults[] = "{$key}: markup that does not end";
			} elseif (in_array($key, $plain, TRUE) && preg_match('/\*\*|`/', $text) === 1) {
				$faults[] = "{$key}: markup in plain text";
			}
		}
		return $faults;
	}

	/** @return list<string> the names, each once */
	private static function placeholders(string $text): array
	{
		preg_match_all('/\{(\w+)\}/', $text, $found);
		$names = array_unique($found[1]);
		sort($names);
		return $names;
	}

	/** @return array<string, string> */
	private static function read(string $file): array
	{
		return json_decode((string) file_get_contents($file), TRUE, 512, JSON_THROW_ON_ERROR);
	}

	/** @return array<string, string> */
	private static function english(): array
	{
		return self::read(self::TEXTS . '/en.json');
	}

	/** @return list<array{function: string, key: string, strings: list<string>}> every call in src, with the string literals it holds */
	private static function calls(): array
	{
		$calls = [];
		foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator(self::SRC, FilesystemIterator::SKIP_DOTS)) as $file) {
			if (!in_array($file->getExtension(), ['php', 'inc'], TRUE) || !str_contains($code = (string) file_get_contents($file->getPathname()), 'pfb_text')) {
				continue;
			}
			$tokens = array_values(array_filter(PhpToken::tokenize($code), static fn(PhpToken $token): bool => !$token->isIgnorable()));
			foreach ($tokens as $i => $token) {
				if (!$token->is(['pfb_text', 'pfb_text_html']) || $tokens[$i - 1]->is(T_FUNCTION)) {
					continue;
				}
				self::assertTrue($tokens[$i + 2]->is(T_CONSTANT_ENCAPSED_STRING) && $tokens[$i + 3]->is([',', ')']),
					"{$file->getFilename()}:{$token->line}: the key must be a string literal, so that this test sees it");
				$strings = [];
				for ($depth = 0, $j = $i + 1; $depth > 0 || $j === $i + 1; $j++) {
					$depth += $tokens[$j]->is('(') ? 1 : ($tokens[$j]->is(')') ? -1 : 0);
					if ($tokens[$j]->is(T_CONSTANT_ENCAPSED_STRING)) {
						$strings[] = substr($tokens[$j]->text, 1, -1);
					}
				}
				$calls[] = ['function' => $token->text, 'key' => $strings[0], 'strings' => $strings];
			}
		}
		return $calls;
	}
}
