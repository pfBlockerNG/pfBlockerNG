<?php

declare(strict_types=1);

/**
 * Issue #6689 -- finds the texts a person can see that a file has in it instead of in the language files. What it does not see is in
 * docs/misc/interface-texts.md.
 */
final class InterfaceLiterals
{
	/** Names, which no language translates. */
	private const NAMES = '/\b(?:André Brait|BBcan177|Cloudflare|CrowdSec|DDR|DNS Watch|DNSBL|Do[HQT]|GeoIP|GitHub|MaxMind Inc|Majestic|Mastodon|pfB-DNS|pfBlockerNG|Proofpoint IQRisk|Reddit)\b/u';
	/** The variables whose texts a page shows, and those whose lists are names. */
	private const VISIBLE = ['$pgtitle', '$savemsg', '$input_errors'];
	private const LISTS = ['$tld_list', '$options_safesearch_doh_list', '$options_et_categories'];
	/** Which arguments of a function or of a form class a person reads; of the other form classes it is the second one. */
	private const SHOWN = ['Form_Section' => [0], 'Form_Group' => [0], 'Form_StaticText' => [0, 1], 'Form_IpAddress' => [1], 'print_info_box' => [0], 'print_callout' => [0, 2],
		'setHelp' => [0], 'setAttribute' => [1], 'gettext' => [0]];
	/** What a log, a notice, the configuration history or an exception says stays in English; the others take no text. */
	private const HIDDEN = '/^(?:pfb_logger|localize_text|write_config|log_error|error_log|logger|syslog|file_notice|pfb_dns_proxy_notify|header|preg_\w+|pfb_filter|m?wexec|exec|\w*(?:Exception|Error))$/D';

	/** @param bool $page the file is a page: every sentence in it counts, also one that no known function shows
	 *  @return list<array{int, string}> the line and the text of each */
	public static function inPhp(string $source, bool $page): array
	{
		$html = '';
		$found = $calls = [];	// $calls: the function or class of each open bracket, and the argument it is at
		$assigned = '';
		$tokens = array_values(array_filter(PhpToken::tokenize($source), static function (PhpToken $token) use (&$html): bool {
			$html .= $token->is(T_INLINE_HTML) ? $token->text : ' ' . str_repeat("\n", substr_count($token->text, "\n"));	// keeps the lines
			return !$token->isIgnorable() && !$token->is(T_INLINE_HTML);
		}));
		for ($i = count($tokens) - 1; $i > 1; $i--) {	// 'a' . 'b' is one text
			if ($tokens[$i]->is(T_CONSTANT_ENCAPSED_STRING) && $tokens[$i - 1]->is('.') && $tokens[$i - 2]->is(T_CONSTANT_ENCAPSED_STRING)) {
				$tokens[$i - 2]->text = substr($tokens[$i - 2]->text, 0, -1) . substr($tokens[$i]->text, 1);
				array_splice($tokens, $i - 1, 2);
			}
		}
		$until = 0;	// the end of the last function that uses the language files
		foreach ($tokens as $i => $token) {
			$before = $tokens[$i - 1] ?? $token;
			if ($i >= $until && $token->is(T_FUNCTION)) {
				for ($end = $i, $open = 0, $uses = FALSE; isset($tokens[++$end]) && !($open === 0 && $tokens[$end]->is(';'));) {
					$uses = $uses || $tokens[$end]->is(['pfb_text', 'pfb_text_html']);
					$open += match ($tokens[$end]->is([T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE]) ? '' : $tokens[$end]->text) { '{', '${' => 1, '}' => -1, default => 0 };
					if ($open === 0 && $tokens[$end]->is('}')) {
						break;
					}
				}
				$until = $uses ? $end : $until;
			}
			$sign = $token->is([T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES, T_ATTRIBUTE]) ? 'value' : ($token->id < 256 ? $token->text : '');	// a part of a text can be a bracket too
			if (in_array($sign, ['(', '[', '{', 'value'], TRUE)) {
				$calls[] = ['of' => match (TRUE) {
					$sign === '(' && $before->is([T_STRING, T_NAME_FULLY_QUALIFIED, T_VARIABLE]) => ltrim($before->text, '\\'),
					$sign === '[' && $before->is([T_VARIABLE, T_STRING, ']', ')', '}']) => 'subscript',
					$sign === '(' || $sign === '[' => '',	// a group or a list says what the call around it says
					default => $sign === '{' ? 'block' : $sign,
				}, 'at' => 0];
			} elseif (in_array($sign, [')', ']', '}'], TRUE)) {
				$closed = array_pop($calls)['of'];
			} elseif ($sign === ',' && $calls !== []) {
				$calls[array_key_last($calls)]['at']++;
			} elseif ($sign === '=') {
				for ($at = $i - 1; $at > 0 && $tokens[$at]->is([']', '[', T_CONSTANT_ENCAPSED_STRING]); $at--);
				$assigned = $tokens[$at]->text;
			}
			if ($sign === ';' || $sign === '{' || $sign === '}' && $closed === 'block') {
				$assigned = '';
			}
			$after = $tokens[$i + 1] ?? $token;
			$compared = [T_IS_EQUAL, T_IS_IDENTICAL, T_IS_NOT_EQUAL, T_IS_NOT_IDENTICAL];
			if (!$token->is([T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE]) || $after->is([T_DOUBLE_ARROW, ...$compared]) || $before->is([T_CASE, ...$compared])) {
				continue;
			}
			$around = array_values(array_filter($calls, static fn(array $call): bool => $call['of'] !== ''));
			$name = $before->is(',') && ($tokens[$i - 2] ?? $token)->text === $token->text;	// a hidden field has its name for a label
			$key = $before->is('(') && ($tokens[$i - 2] ?? $token)->is(['pfb_text', 'pfb_text_html']);
			if ($key || $name || in_array($assigned, self::LISTS, TRUE) || preg_grep(self::HIDDEN, array_column($around, 'of')) !== []) {
				continue;
			}
			$text = $token->is(T_CONSTANT_ENCAPSED_STRING) ? stripslashes(substr($token->text, 1, -1)) : $token->text;
			if (preg_match('~</?(?:a|b|button|code|div|em|h\d|i|label|legend|li|ol|option|p|script|select|small|span|strong|style|t[dhr]|table|ul)[\s>]|<br~', $text) === 1) {
				array_push($found, ...self::inHtml($text, $token->line));
			}
			$plain = trim(html_entity_decode(strip_tags(self::withoutCode($text))));
			$call = end($around) ?: ['of' => 'block', 'at' => 0];
			if ($call['of'] === 'setAttribute' && $call['at'] === 0) {
				$calls[array_key_last($calls)]['at'] = preg_match('/^(?:title|placeholder|aria-label)$/D', $text) === 1 ? 0 : 9;	// 1 is then the text a person reads
				continue;
			}
			$shown = $call['of'] === 'block' && in_array($assigned, self::VISIBLE, TRUE)
				|| in_array($call['at'], self::SHOWN[$call['of']] ?? (str_starts_with($call['of'], 'Form_') ? [1] : []), TRUE);
			if (($shown && self::word($plain) || ($page || $i < $until) && self::sentence($plain)) && !($call['of'] === 'gettext' && $plain === 'Firewall')) {
				$found[] = [$token->line, $plain];
			}
		}
		return [...self::inHtml($html, 1), ...array_values(array_unique($found, SORT_REGULAR))];
	}

	/** @return list<array{int, string}> */
	public static function inScript(string $source, int $line = 1): array
	{
		$found = [];
		$source = (string) preg_replace_callback('~/\*.*?\*/|(?<=\s|^)//[^\n]*~s', static fn(array $comment): string => str_repeat("\n", substr_count($comment[0], "\n")), $source);
		foreach (explode("\n", $source) as $at => $text) {
			preg_match_all('/(?<!Error\()([\'"`])((?:(?!\1)[^\\\\]|\\\\.)*)\1/', $text, $strings);
			foreach ($strings[2] as $string) {
				$plain = trim(strip_tags($string));
				if (preg_match('/^[#.]/', $string) !== 1 && self::sentence($plain)) {	// a selector
					$found[] = [$line + $at, $plain];
				}
			}
		}
		return $found;
	}

	/** @return list<array{int, string}> the texts between tags and in the attributes that a person reads */
	private static function inHtml(string $html, int $line): array
	{
		$found = [];
		$lines = static fn(string $text): string => str_repeat("\n", substr_count($text, "\n"));
		$html = (string) preg_replace_callback('~<script\b[^>]*>(.*?)(?:</script>|$)~s', static function (array $script) use (&$found, $line, $html, $lines): string {
			array_push($found, ...self::inScript($script[1][0], $line + substr_count(substr($html, 0, $script[1][1]), "\n")));
			return $lines($script[0][0]);
		}, $html, -1, $count, PREG_OFFSET_CAPTURE);
		$html = self::withoutCode($html);
		preg_match_all('/\b(?:title|placeholder|aria-label|label)="([^"<>]*)|>([^<>]+)/', $html, $texts, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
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
		return (string) preg_replace_callback('~<!--.*?-->|<(style|code|pre)\b.*?(?:</\1>|$)|[.#][\w .#-]+\{[^{}]*;\s*\}~s', static fn(array $code): string => str_repeat("\n", substr_count($code[0], "\n")), $html);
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
