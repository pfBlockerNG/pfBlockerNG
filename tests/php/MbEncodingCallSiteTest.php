<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Source-level guard for the mbstring call sites. Strict detection and the
 * fixed allow-list change nothing observable (ISO-8859-1 accepts every byte
 * string), so the only regression a behavioural test could see is none: the
 * rule is pinned structurally, with the tokenizer (a comment may name the
 * function, so grep would false-positive).
 */
final class MbEncodingCallSiteTest extends TestCase
{
	/**
	 * @return list<array{file: string, line: int, args: list<string>}>
	 */
	private static function calls(string $fn): array
	{
		$root = dirname(__DIR__, 2) . '/src';
		$out = [];
		$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS));
		foreach ($it as $f) {
			if (!in_array($f->getExtension(), ['php', 'inc'], TRUE)) {
				continue;
			}
			$tokens = token_get_all((string) file_get_contents($f->getPathname()));
			$n = count($tokens);
			for ($i = 0; $i < $n; $i++) {
				if (!is_array($tokens[$i]) || $tokens[$i][0] !== T_STRING || $tokens[$i][1] !== $fn) {
					continue;
				}
				$j = $i + 1;
				while ($j < $n && is_array($tokens[$j]) && $tokens[$j][0] === T_WHITESPACE) {
					$j++;
				}
				if ($j >= $n || $tokens[$j] !== '(') {
					continue;
				}
				$depth = 0;
				$args = [''];
				for (; $j < $n; $j++) {
					$t = $tokens[$j];
					$s = is_array($t) ? $t[1] : $t;
					if ($s === '(' || $s === '[') {
						$depth++;
						if ($depth === 1) {
							continue;
						}
					} elseif ($s === ')' || $s === ']') {
						$depth--;
						if ($depth === 0) {
							break;
						}
					} elseif ($s === ',' && $depth === 1) {
						$args[] = '';
						continue;
					}
					if (!is_array($t) || $t[0] !== T_WHITESPACE) {
						$args[count($args) - 1] .= $s;
					}
				}
				$out[] = [
					'file' => substr($f->getPathname(), strlen($root) + 1),
					'line' => $tokens[$i][2],
					'args' => $args,
				];
			}
		}
		return $out;
	}

	public function testCallFinderFindsTheKnownCalls(): void
	{
		// Control: a call finder that silently finds nothing would pass the rest.
		$files = array_column(self::calls('mb_detect_encoding'), 'file');
		$this->assertContains('usr/local/www/pfblockerng/pfblockerng_dnsbl.php', $files);
	}

	public function testEveryMbDetectEncodingCallIsStrict(): void
	{
		$bad = [];
		foreach (self::calls('mb_detect_encoding') as $c) {
			if (strtoupper($c['args'][2] ?? '') !== 'TRUE') {
				$bad[] = "{$c['file']}:{$c['line']}";
			}
		}
		$this->assertSame([], $bad, 'mb_detect_encoding() without strict=TRUE');
	}

	public function testNoInlineDetectThenConvert(): void
	{
		$bad = [];
		foreach (self::calls('mb_convert_encoding') as $c) {
			if (str_contains(implode(',', $c['args']), 'mb_detect_encoding(')) {
				$bad[] = "{$c['file']}:{$c['line']}";
			}
		}
		$this->assertSame([], $bad, 'inline detect-then-convert; use pfb_to_utf8()');
	}

	public function testEncodingAllowListIsFixed(): void
	{
		$bad = [];
		foreach (self::calls('mb_detect_encoding') as $c) {
			if (!preg_match('/^([\'"])[A-Za-z0-9, -]+\1$/', $c['args'][1] ?? '')) {
				$bad[] = "{$c['file']}:{$c['line']}";
			}
		}
		$this->assertSame([], $bad, 'encoding list must be a string literal');
	}
}
