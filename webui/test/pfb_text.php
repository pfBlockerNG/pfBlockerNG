<?php
/*
 * What pfb_text() and pfb_text_html() of pfblockerng_extra.inc return, for parity.test.ts.
 *
 * Usage: php pfb_text.php < {"files": {locale: {key: text}}, "calls": [{"language": "pt_BR", "key": "a.b", "values": {name: value}}]}
 * Prints a JSON list with [text, HTML] for each call.
 */
$repo = dirname(__DIR__, 2);
require "{$repo}/tests/php/pfsense_doubles.php";

$input = json_decode((string) stream_get_contents(STDIN), TRUE, 512, JSON_THROW_ON_ERROR);
$dir = sys_get_temp_dir() . '/pfb_text_' . bin2hex(random_bytes(6));
mkdir("{$dir}/i18n", 0700, TRUE);
register_shutdown_function(static fn() => rmdir_recursive($dir));
foreach ($input['files'] as $locale => $texts) {
	file_put_contents("{$dir}/i18n/{$locale}.json", json_encode($texts, JSON_THROW_ON_ERROR));
}
// The functions read the i18n/ beside their own file.
copy("{$repo}/src/usr/local/pkg/pfblockerng/pfblockerng_extra.inc", "{$dir}/pfblockerng_extra.inc");
$GLOBALS['config'] = [];
require "{$dir}/pfblockerng_extra.inc";

echo json_encode(array_map(static function (array $call): array {
	config_set_path('system/language', $call['language']);
	return [pfb_text($call['key'], $call['values']), pfb_text_html($call['key'], $call['values'])];
}, $input['calls']), JSON_THROW_ON_ERROR);
