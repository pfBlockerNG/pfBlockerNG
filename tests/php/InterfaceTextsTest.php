<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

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
		$used = array_unique(array_column(self::calls(), 'key'));
		sort($used, SORT_STRING);
		$this->assertSame($used, array_keys(self::english()));
	}

	public function testACallGivesEveryValueItsTextTakes(): void
	{
		$english = self::english();
		foreach (self::calls() as $call) {
			$this->assertSame([], array_diff(self::placeholders($english[$call['key']] ?? ''), $call['strings']), $call['key']);
			if ($call['function'] === 'pfb_text') {
				$this->assertDoesNotMatchRegularExpression('/\*\*|`/', $english[$call['key']] ?? '', "{$call['key']}: pfb_text() shows markup as it is");
			}
		}
	}

	public function testTheEnglishFileIsFlatSortedAndHoldsNoHtml(): void
	{
		$english = self::english();
		$sorted = $english;
		ksort($sorted, SORT_STRING);
		$this->assertSame(array_keys($sorted), array_keys($english));
		foreach ($english as $key => $text) {
			$this->assertMatchesRegularExpression('/^[a-z][a-z0-9_]*(?:\.[A-Za-z0-9_-]+)+$/D', $key);
			$this->assertIsString($text, $key);
			$this->assertNotSame('', trim($text), $key);
			// `<port>` and the like are text, which the code escapes
			$this->assertDoesNotMatchRegularExpression('~</|/>|<(?:a|b|br|code|div|em|i|li|ol|p|small|span|strong|ul)\b|&(?:#\d+|[a-z]+);|[\r\n\t]~i', $text, $key);
			$this->assertDoesNotMatchRegularExpression('/\*\*|`/', (string) preg_replace(['/`[^`]+`/', '/\*\*.+?\*\*/'], '', $text), "{$key}: emphasis that does not end");
		}
	}

	public function testATranslationHoldsTheKeysAndThePlaceholdersOfTheEnglish(): void
	{
		foreach (glob(self::TEXTS . '/*.json') ?: [] as $file) {
			$this->assertSame([], self::faults(self::read($file), self::english()), basename($file));
		}
		$english = ['a' => 'From {min} to {max}', 'b' => 'B'];
		$this->assertSame([], self::faults(['a' => 'Ate {max}, de {min}'], $english), 'another order, and a text not yet translated');
		$this->assertSame(['a: placeholders', 'c: unknown'], self::faults(['a' => 'De {min}', 'c' => 'C'], $english));
	}

	/** @return list<string> */
	private static function faults(array $texts, array $english): array
	{
		$faults = [];
		foreach ($texts as $key => $text) {
			if (!isset($english[$key])) {
				$faults[] = "{$key}: unknown";
			} elseif (self::placeholders($text) !== self::placeholders($english[$key])) {
				$faults[] = "{$key}: placeholders";
			}
		}
		return $faults;
	}

	/** @return list<string> */
	private static function placeholders(string $text): array
	{
		preg_match_all('/\{(\w+)\}/', $text, $found);
		sort($found[1]);
		return $found[1];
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
