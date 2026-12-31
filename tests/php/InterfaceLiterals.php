<?php

declare(strict_types=1);

/**
 * Issue #6689 -- finds the texts a person can see that a file has in it instead of in the language files. What it does not see is in
 * docs/misc/interface-texts.md.
 */
final class InterfaceLiterals
{
	/** Names, which no language translates. */
	private const NAMES = '/\b(?:André Brait|BBcan177|Cisco Umbrella|Cloudflare(?: Radar)?|CrowdSec|DDR|DNS Watch|DNSBL|Do[HQT]|GeoIP|GitHub|https?|MaxMind Inc|Majestic(?: Million)?|Mastodon|OpenPageRank|pfB-DNS|pfBlockerNG|Proofpoint IQRisk|Reddit|Tranco)\b/u';
	private const ATTRIBUTE = '(?:title|placeholder|aria-label|label)';
	/** The variables whose texts a page shows, and those whose lists are names. */
	private const VISIBLE = ['$pgtitle', '$savemsg', '$input_errors'];
	private const LISTS = ['$tld_list', '$options_safesearch_doh_list', '$options_et_categories'];
	/** Which arguments of a function or of a form class a person reads; of the other form classes it is the second one. */
	private const SHOWN = ['Form' => [0], 'Form_Section' => [0], 'Form_Group' => [0], 'Form_StaticText' => [0, 1], 'Form_Checkbox' => [1, 2], 'Form_Select' => [1, 3],
		'print_info_box' => [0], 'print_callout' => [0, 2], 'setHelp' => [0], 'sethelp' => [0], 'gettext' => [0]];
	/** What a log, a notice, the configuration history or an exception says stays in English; the others take no text. */
	private const HIDDEN = '/^(?:pfb_logger|localize_text|write_config|log_error|logger|syslog|file_notice|pfb_dns_proxy_notify|header|preg_\w+|pfb_filter|\w*(?:Exception|Error))$/D';

	/** @param bool $page the file is a page: every sentence in it counts, also one that no known function shows
	 *  @return list<array{int, string}> the line and the text of each */
	public static function inPhp(string $source, bool $page): array
	{
		$html = '';
		$found = $calls = [];	// $calls: the function or class of each open bracket, the argument it is at, and those a person reads
		$assigned = '';
		$tokens = [];
		foreach (PhpToken::tokenize($source) as $token) {
			$html .= $token->is(T_INLINE_HTML) ? $token->text : ' ' . self::blank($token->text);
			if (!$token->isIgnorable() && !$token->is(T_INLINE_HTML)) {
				$tokens[] = $token;
			}
		}
		for ($i = count($tokens) - 1; $i > 1; $i--) {	// 'a' . 'b' is one text
			if ($tokens[$i]->is(T_CONSTANT_ENCAPSED_STRING) && $tokens[$i - 1]->is('.') && $tokens[$i - 2]->is(T_CONSTANT_ENCAPSED_STRING)
				&& $tokens[$i]->text[0] === $tokens[$i - 2]->text[0]) {
				$tokens[$i - 2]->text = substr($tokens[$i - 2]->text, 0, -1) . substr($tokens[$i]->text, 1);
				array_splice($tokens, $i - 1, 2);
			}
		}
		$until = 0;	// the end of the last function that uses the language files
		foreach ($tokens as $i => $token) {
			$before = $tokens[$i - 1] ?? $token;
			if ($i >= $until && $token->is(T_FUNCTION)) {
				$until = self::endOfConverted($tokens, $i);
			}
			$sign = self::sign($token);
			if (in_array($sign, ['(', '[', '{', 'value'], TRUE)) {
				$of = match (TRUE) {
					$sign === '(' && $before->is([T_STRING, T_NAME_FULLY_QUALIFIED, T_VARIABLE]) && !$before->is(['sprintf', 'trim']) => ltrim($before->text, '\\'),
					$sign === '[' && $before->is([T_VARIABLE, T_STRING, ']', ')', '}']) => 'subscript',
					$sign === '(' || $sign === '[' => '',	// a group or a list says what the call around it says
					default => $sign,
				};
				$calls[] = ['of' => $of, 'at' => 0, 'shown' => self::SHOWN[$of] ?? (str_starts_with($of, 'Form_') ? [1] : [])];
			} elseif (in_array($sign, [')', ']', '}'], TRUE)) {
				$closed = array_pop($calls)['of'];
			} elseif ($sign === ',' && $calls !== []) {
				$calls[array_key_last($calls)]['at']++;
			} elseif (in_array($sign, ['=', '.=', '+='], TRUE)) {
				for ($at = $i - 1, $open = 0; $at > 0 && ($open > 0 || $tokens[$at]->is(']')); $at--) {	// over the [...] of a list
					$open += match (self::sign($tokens[$at])) { ']' => 1, '[' => -1, default => 0 };
				}
				$assigned = $tokens[$at]->text;
			}
			if ($sign === ';' || $sign === '{' || $sign === '}' && $closed === '{') {
				$assigned = '';
			}
			$after = $tokens[$i + 1] ?? $token;
			$compared = [T_IS_EQUAL, T_IS_IDENTICAL, T_IS_NOT_EQUAL, T_IS_NOT_IDENTICAL];
			if (!$token->is([T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE]) || $after->is([T_DOUBLE_ARROW, ...$compared]) || $before->is([T_CASE, ...$compared])) {
				continue;
			}
			$around = array_values(array_filter($calls, static fn(array $call): bool => $call['of'] !== ''));
			$name = $before->is(',') && strtolower($token->text) === $token->text && ($tokens[$i - 2] ?? $token)->text === $token->text;	// a hidden field has its name for a label
			$key = $before->is('(') && ($tokens[$i - 2] ?? $token)->is(['pfb_text', 'pfb_text_html']);
			if ($key || $name || in_array($assigned, self::LISTS, TRUE) || preg_grep(self::HIDDEN, array_column($around, 'of')) !== []) {
				continue;
			}
			$text = $token->text[0] === "'" && $token->is(T_CONSTANT_ENCAPSED_STRING) ? stripslashes(substr($token->text, 1, -1))
				: stripcslashes($token->is(T_CONSTANT_ENCAPSED_STRING) ? substr($token->text, 1, -1) : $token->text);
			if (preg_match('~</?(?:a|b|button|code|dd|div|dt|em|h\d|i|img|input|label|legend|li|ol|optgroup|option|p|script|select|small|span|strong|style|t[dhr]|table|textarea|ul)[\s>]|<br|\b' . self::ATTRIBUTE . '=["\']~', $text) === 1) {
				array_push($found, ...self::inHtml($text, $token->line));
			}
			$plain = trim(html_entity_decode(strip_tags(self::withoutCode($text))));
			$call = end($around) ?: ['of' => '{', 'at' => 0, 'shown' => []];
			if ($call['of'] === 'setAttribute' && $call['at'] === 0 && preg_match('/^' . self::ATTRIBUTE . '$/D', $text) === 1) {
				$calls[array_key_last($calls)]['shown'] = [1];
			}
			$shown = $call['of'] === '{' && in_array($assigned, self::VISIBLE, TRUE) || in_array($call['at'], $call['shown'], TRUE)
				|| $before->is(T_DOUBLE_ARROW) && preg_match('/^[\'"]' . self::ATTRIBUTE . '[\'"]$/D', $tokens[$i - 2]->text) === 1;
			if (($shown && self::word($plain) || ($page || $i < $until) && self::sentence($plain)) && !($call['of'] === 'gettext' && $plain === 'Firewall')) {
				$found[] = [$token->line, $plain];
			}
		}
		return [...self::inHtml($html, 1), ...array_values(array_unique($found, SORT_REGULAR))];
	}

	/** @return list<array{int, string}> the sentences in strings, of which `...` can have several lines */
	public static function inScript(string $source, int $line = 1): array
	{
		$found = [];
		$pattern = '~/\*.*?\*/|(?<![\\\\:])//[^\n]*|(new Error\()?(?:([\'"])((?:(?!\2)[^\\\\\n]|\\\\.)*)\2|`((?:[^\\\\`]|\\\\.)*)`)~s';
		preg_match_all($pattern, $source, $strings, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
		foreach ($strings as $string) {
			$plain = trim((string) preg_replace('/\s+/', ' ', strip_tags(end($string)[0])));
			if (isset($string[1]) && $string[1][0] === '' && preg_match('/^[#.]/', $plain) !== 1 && self::sentence($plain)) {	// the last one: no selector
				$found[] = [$line + substr_count(substr($source, 0, $string[0][1]), "\n"), $plain];
			}
		}
		return $found;
	}

	/** The brackets and signs of the code; a part of a text can be one of them too. */
	private static function sign(PhpToken $token): string
	{
		return match (TRUE) {
			$token->is([T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES, T_ATTRIBUTE]) => 'value',
			$token->id < 256 || $token->is([T_CONCAT_EQUAL, T_PLUS_EQUAL]) => $token->text,
			default => '',
		};
	}

	/** @param list<PhpToken> $tokens
	 *  @return int the end of the function at $i, 0 when it does not use the language files */
	private static function endOfConverted(array $tokens, int $i): int
	{
		$uses = FALSE;
		for ($open = 0; isset($tokens[++$i]); ) {
			$uses = $uses || $tokens[$i]->is(['pfb_text', 'pfb_text_html']);
			$sign = self::sign($tokens[$i]);
			$open += match ($sign) { '{', 'value' => $tokens[$i]->is(T_ATTRIBUTE) ? 0 : 1, '}' => -1, default => 0 };	// an attribute ends with ], not with }
			if ($open === 0 && ($sign === '}' || $sign === ';')) {
				break;
			}
		}
		return $uses ? $i : 0;
	}

	/** @return list<array{int, string}> the texts between tags and in the attributes that a person reads */
	private static function inHtml(string $html, int $line): array
	{
		$found = [];
		$html = (string) preg_replace_callback('~<script\b[^>]*>(.*?)(?:</script>|$)~s', static function (array $script) use (&$found, $line, $html): string {
			array_push($found, ...self::inScript($script[1][0], $line + substr_count(substr($html, 0, $script[1][1]), "\n")));
			return self::blank($script[0][0]);
		}, $html, -1, $count, PREG_OFFSET_CAPTURE);
		$html = self::withoutCode($html);
		preg_match_all('~\b' . self::ATTRIBUTE . '=(?|"([^"<>]*)|\'([^\'<>]*))|(?|>([^<>]+)|^([^<>]+)(?=</))~', $html, $texts, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
		foreach ($texts as $text) {
			[$plain, $offset] = end($text);
			$plain = trim((string) preg_replace('/\s+/', ' ', html_entity_decode($plain)));
			if (self::word($plain)) {
				$found[] = [$line + substr_count(substr($html, 0, $offset + strspn($html, " \t\r\n", $offset)), "\n"), $plain];
			}
		}
		return $found;
	}

	private static function withoutCode(string $html): string
	{
		return (string) preg_replace_callback('~<!--.*?-->|<(style|code|pre)\b.*?(?:</\1>|$)|[.#][\w .#-]+\{[^{}]*;\s*\}~s', static fn(array $code): string => self::blank($code[0]), $html);
	}

	/** Only the line breaks, so that what follows keeps its line. */
	private static function blank(string $text): string
	{
		return str_repeat("\n", substr_count($text, "\n"));
	}

	/** A word that is no name, path or identifier. */
	private static function word(string $text): bool
	{
		return preg_match('/\p{L}{3}/u', (string) preg_replace([self::NAMES, '~\S*[/_@#$\\\\]\S*~'], '', $text)) === 1;
	}

	/** Two words of which the first has a capital, or three words. */
	private static function sentence(string $text): bool
	{
		return self::word($text) && preg_match('/[A-Z][A-Za-z0-9]* [a-z]+|[A-Z][A-Za-z0-9]* [A-Z][a-z]{2,}|(?:^|[^\w.-])[a-z]{2,} [a-z]{2,} [a-z]{2,}(?:$|[^\w-])/', $text) === 1;
	}
}
