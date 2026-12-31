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
	private const FRONT_END = __DIR__ . '/../../webui/src';
	private const TEXTS = self::SRC . '/usr/local/pkg/pfblockerng/i18n';
	/** The pages whose texts are all in en.json (#2767). */
	private const CONVERTED = ['alerts', 'blacklist', 'category', 'category_edit', 'credentials', 'crowdsec', 'crowdsec_status', 'diagnostics', 'dns_general', 'dns_status', 'dnsbl', 'edit_hooks', 'edit_list_scripts', 'feed_edit', 'feeds', 'general', 'geoip', 'group_policies', 'hooks', 'ip', 'log', 'reputation', 'safesearch', 'software', 'sync', 'threats', 'update', 'user_groups', 'widget', 'wizard'];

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

	/** Both read the i18n/ beside their own file, so copies of them run beside the files of this test. */
	public function testBothFunctionsFollowTheLanguageOfTheUi(): void
	{
		file_put_contents("{$this->dir}/en.json", '{"one": "**One** {value}"}');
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
		$this->assertSame('<code>**/a</code> or <code>**/b</code>', pfb_text_html('`**/a` or `**/b`'), 'code is no markup');
		$this->assertSame('<strong>a <code>b** c</code> d</strong>', pfb_text_html('**a `b** c` d**'));
		$this->assertSame('See <a href="/x">it</a>.', pfb_text_html('See {link}.', [], ['link' => '<a href="/x">it</a>']), 'the markup the page builds stays');
	}

	public function testEveryKeyInUseHasAnEnglishTextAndNoKeyIsUnused(): void
	{
		$used = array_unique(array_column([...self::calls(), ...self::frontEndCalls()], 'key'));
		sort($used, SORT_STRING);
		$this->assertSame($used, array_keys(self::english()));
	}

	/** No gettext() but that of the menu Firewall, no literal title of a form or section, no word with a capital after a tag except names in links, and no literal, of PHP or a script, of two words of which the first has a capital. */
	public function testAConvertedPageHasNoLiteralTexts(): void
	{
		$found = [];
		foreach (self::CONVERTED as $page) {
			$files = match ($page) {
				'alerts' => ['pfblockerng/pfblockerng_alerts.php', '../pkg/pfblockerng/pfblockerng_stats.inc', 'pfblockerng/pfblockerng_stats.js'],
				'widget' => ['widgets/widgets/pfblockerng.widget.php', 'widgets/include/widget-pfblockerng.inc', 'widgets/javascript/pfblockerng.js'],
				'wizard' => ['wizards/pfblockerng_wizard.inc'],
				'geoip', 'reputation' => ["../pkg/pfblockerng/pfblockerng_{$page}_page.inc"],
				default => ["pfblockerng/pfblockerng_{$page}.php"],
			};
			$source = implode("\n?>", array_map(static fn(string $file): string => (string) file_get_contents(self::SRC . "/usr/local/www/{$file}"), $files));
			$source = implode('', array_map(static fn(PhpToken $token): string => $token->is([T_COMMENT, T_DOC_COMMENT]) ? '' : $token->text, PhpToken::tokenize($source)));
			$source = (string) preg_replace("/[!=]==? '[^']*'|(?:pfb_logger|write_config)\(.*/", '', $source);	// a page does not show what it compares with, logs or stores
			if ($page === 'alerts') {
				$source = (string) preg_replace("/'message' => '[^']*'|\\\$(?:history\[\]|why|type)\s*=(?![=>]).*|# CNAME for/", '', $source);	// parts of its log lines, stored lines and JSON errors
			}
			if ($page === 'dnsbl') {
				$source = (string) preg_replace('/^\$(?:tld_list\[\'\w+\'\]|options_safesearch_doh_list)\s*= (?:array\(|\[)$.*?^\s*[)\]];$/ms', '', $source);	// the names of TLDs and DNS servers
			}
			preg_match_all('/gettext\((?!\'Firewall\'\)).*|new Form(?:_Section)?\(\'.*|(?<![=?-])>\s*(?!(?:André Brait|Cloudflare|GitHub|Majestic|Mastodon|Proofpoint IQRisk|Reddit)<)[A-Z][a-z]+.*/', $source, $matches);
			$script = implode('', array_column(array_filter(token_get_all($source), static fn(array|string $token): bool => is_array($token) && $token[0] === T_INLINE_HTML), 1));
			preg_match_all('/(?<!Error\()([\'"`])[A-Z][A-Za-z0-9]* [a-z]{2,}.*?\1/', $script, $quoted);
			array_push($matches[0], ...$quoted[0]);
			foreach (token_get_all($source) as $token) {
				if (is_array($token) && in_array($token[0], [T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE], TRUE)
				    && preg_match('/^.?(?:\[ ?pfBlockerNG ?\] |pfBlockerNG: (?:Saved|Removed empty|Default Wizard) )/', $token[1]) !== 1 && preg_match('/[A-Z][A-Za-z0-9]* [a-z]{2,}/', strip_tags($token[1])) === 1) {
					$matches[0][] = $token[1];
				}
			}
			$found = [...$found, ...array_map(static fn(string $text): string => "{$page}: {$text}", $matches[0])];
		}
		$this->assertSame([], $found);
	}

	/** pfSense's wizard.php shows the texts pfb_wizard_texts() adds to the steps of the XML file. The buttons keep pfSense's own words. */
	public function testTheStepsOfTheWizardGetTheirTexts(): void
	{
		$xml = simplexml_load_file(self::SRC . '/usr/local/www/wizards/pfblockerng_wizard.xml');
		$this->assertSame([], array_map('strval', $xml->xpath('//title | //displayname | //step//description')));
		$this->assertSame(['Skip', 'Next', 'Back', 'Finish'], array_values(array_unique(array_map('strval', $xml->xpath('//field[type="submit"]/name')))));

		$include = pfb_test_page_statement('src/usr/local/www/wizards/pfblockerng_wizard.inc', "/^\\\$pkg\\['step'\\] = /m");
		$steps = pfb_test_page_eval($include, ['pkg' => json_decode((string) json_encode($xml), TRUE)])['pkg']['step'];
		$this->assertSame(['pfBlockerNG Setup', 'pfBlockerNG Components', 'IP settings', 'DNSBL settings', 'pfBlockerNG Finalize'], array_column($steps, 'title'));
		$labels = [];
		foreach ($steps as $step) {
			$this->assertNotSame('', $step['description']);
			foreach ($step['fields']['field'] as $field) {
				if ($field['type'] === 'listtopic') {
					$labels[] = $field['name'];
				} elseif ($field['type'] !== 'submit') {
					$labels[] = $field['displayname'];
					$this->assertNotSame('', $field['description']);
				}
			}
		}
		$again = 'Do not show this again';
		$this->assertSame([$again, $again, 'Select Inbound Firewall Interface', 'Select Outbound Firewall Interface', $again, 'DNSBL Configuration', 'DNSBL Whitelist', $again, $again], $labels);
	}

	/** The new front end uses the same files. webui/test/texts.test.ts refuses a call this test would not see. */
	public function testAKeyOfTheFrontEndIsInUse(): void
	{
		$code = "pfbText('a.one')\n<p>{pfbTextNodes(\n\t\"a.two\", { link })}</p> other('a.three')";
		$this->assertSame([['function' => 'pfb_text', 'key' => 'a.one'], ['function' => 'pfb_text_html', 'key' => 'a.two']], self::keysOfTypeScript($code));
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
		$retired = '/no-AAAA|No AAAA Domains|Only Selected Domain Suffixes|TLD Allow list|max\/dMax|Bypass all|\b[pd]MAX\b|DNSBL[ -]IP\b|\bDNSBLIP\b|Source Definitions|Header\/Label/';
		$this->assertSame([], preg_grep($retired, self::english()));
	}

	public function testEveryLanguageFileFitsTheEnglishAndThePages(): void
	{
		$plain = array_column(array_filter([...self::calls(), ...self::frontEndCalls()], static fn(array $call): bool => $call['function'] === 'pfb_text'), 'key');
		$files = glob(self::TEXTS . '/*.json') ?: [];
		$this->assertNotSame([], $files);
		foreach ($files as $file) {
			$this->assertSame([], self::faults($file, self::english(), $plain), basename($file));
		}
	}

	#[TestWith(['{"range": "Até {max}, de {min}: `<port>`"}', []])]
	#[TestWith(['{"range": "De {min} (sim, {min}) a {max}"}', []])]
	#[TestWith(['{"help": "Um **`nome`**"}', []])]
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
			if (preg_match('/\*\*|`/', (string) preg_replace(['/`[^`]+`/', '/\*\*.+?\*\*/'], 'x', $text)) === 1) {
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

	/** @return list<array{function: string, key: string}> every call in the TypeScript of webui/src */
	private static function frontEndCalls(): array
	{
		$calls = [];
		foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator(self::FRONT_END, FilesystemIterator::SKIP_DOTS)) as $file) {
			array_push($calls, ...self::keysOfTypeScript((string) file_get_contents($file->getPathname())));
		}
		return $calls;
	}

	/** @return list<array{function: string, key: string}> the calls in $code, each with the PHP function that has the same rules */
	private static function keysOfTypeScript(string $code): array
	{
		preg_match_all('/\bpfbText(Nodes)?\(\s*([\'"])([^\'"]+)\2/', $code, $found, PREG_SET_ORDER);
		return array_map(static fn(array $call): array => ['function' => $call[1] === '' ? 'pfb_text' : 'pfb_text_html', 'key' => $call[3]], $found);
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
