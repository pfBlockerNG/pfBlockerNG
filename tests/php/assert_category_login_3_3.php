<?php

declare(strict_types=1);

/*
 * DNSBL Category page, a provider with a login (#6302): an ordinary save keeps the stored password, a login is stored as it was
 * typed, one that cannot be stored is an input error, and a refused save shows what was typed.
 *
 * Everything between the page's read of its section and its first output runs here as it is shipped, with one provider, "login",
 * and doubles for the pfSense functions.
 */

const DMYPWD = '********';	// guiconfig.inc's
const MISMATCH = '[ Login ] The password does not match the confirm password!';
const AGAIN = 'A password change is not kept on this page: enter it again before you save.';

$root = dirname(__DIR__, 2);
$inc = (string) file_get_contents("{$root}/src/usr/local/pkg/pfblockerng/pfblockerng.inc");
$page = (string) file_get_contents("{$root}/src/usr/local/www/pfblockerng/pfblockerng_blacklist.php");

$failures = 0;
function same(mixed $want, mixed $got, string $label): void
{
	global $failures;
	$ok = $want === $got;
	echo ($ok ? 'PASS' : 'FAIL') . " {$label}" . ($ok ? '' : ': want ' . json_encode($want, JSON_INVALID_UTF8_SUBSTITUTE) . ', got ' . json_encode($got, JSON_INVALID_UTF8_SUBSTITUTE)) . "\n";
	$failures += $ok ? 0 : 1;
}

$config = [];
$writes = 0;
$logged = '';
function config_get_path(string $path, mixed $default = NULL): mixed
{
	global $config;
	return $config ?: $default;
}
function config_set_path(string $path, mixed $value): void
{
	global $config;
	$config[basename($path)] = $value;
}
function write_config(string $why): void
{
	global $writes;
	$writes++;
}
if (!function_exists('gettext')) {
	function gettext(string $text): string
	{
		return $text;
	}
}
function pfb_logger(string $log, int $type): void
{
	global $logged;
	$logged .= $log;
}

preg_match_all("/^define\('PFB_FILTER_.*$/m", $inc, $defines);
$code = implode("\n", $defines[0]);
foreach (['pfb_redact_url_path', 'pfb_redact_url', 'pfb_filter'] as $name) {
	$code .= "\n" . (preg_match('/^function ' . $name . '\(.*?^}/ms', $inc, $m) === 1 ? $m[0] : '');
}
eval($code);
$from = (int) strpos($page, "\$pfb['bconfig']\t= ");
$region = substr($page, $from, (int) strpos($page, '$pgtitle = array(') - $from);
$region = (string) preg_replace('/\bheader\((.*)\);$/m', '$sent[] = $1;', $region);

/* Stores a login and opens the page with the POST that a browser sends, with $changes made to it; NULL leaves a field out. */
function save(array $login, array $changes): array
{
	global $config, $writes, $logged, $region;
	$config = ['blacklist_enable' => 'Enable', 'blacklist_lang' => 'EN', 'blacklist_selected' => 'login', 'blacklist_freq' => 'Never', 'blacklist_logging' => 'enabled',
		'item' => [['title' => 'Login', 'xml' => 'login', 'feed' => 'https://192.0.2.1/', 'size' => '1', 'selected' => 'cars', 'username' => $login[0] ?? '', 'password' => $login[1] ?? '']]];
	if ($login === []) {	// the provider has no row yet
		$config = [];
	}
	$writes = 0;
	$logged = '';
	$_POST = array_filter($changes + ['enableall' => '', 'disableall' => '', 'save' => 'Save', 'blacklist_enable' => 'Enable', 'blacklist_lang' => 'EN', 'blacklist_selected' => ['login'],
		'blacklist_freq' => 'Never', 'blacklist_logging' => 'enabled', 'blacklist_login' => ['cars'], 'blacklist_login_username' => 'user',
		'blacklist_login_password' => DMYPWD, 'blacklist_login_password_confirm' => DMYPWD], static fn(mixed $value): bool => $value !== NULL);
	$run = static function () use ($region): array {
		$pfb = [];
		$sent = [];
		$blacklist_options = ['login' => 'Login'];
		$blacklist_types = ['login' => ['TITLE' => 'Login', 'XML' => 'login', 'FEED' => 'https://192.0.2.1/', 'SIZE' => '1', 'REG' => 'r', 'CATEGORIES' => ['cars', 'games']]];
		@eval($region);	// the page reads some variables that a page without errors never sets
		return ['errors' => $input_errors ?? [], 'shown' => $pconfig, 'sent' => $sent];
	};
	$result = $run();
	$row = $config['item'][0];
	return $result + ['writes' => $writes, 'login' => [$row['username'] ?? NULL, $row['password'] ?? NULL], 'logged' => $logged];
}
function both(string $password): array
{
	return ['blacklist_login_password' => $password, 'blacklist_login_password_confirm' => $password];
}

/* 1. The form posts a placeholder for a password that was not touched, and an empty field when none is stored. */
foreach (['old', 'a&b<c"\'', '0', ''] as $stored) {
	$got = save(['user', $stored], ['blacklist_freq' => 'Weekly'] + both($stored === '' ? '' : DMYPWD));
	same([[], 1, 'Weekly', ['user', $stored]], [$got['errors'], $got['writes'], $config['blacklist_freq'], $got['login']], "another setting is saved and the password '{$stored}' is kept");
}
$got = save(['0', '0'], ['save' => NULL, 'blacklist_enable' => NULL, 'blacklist_lang' => NULL]);
same(['0', '0'], [$got['shown']['blacklist_login_username'], $got['shown']['blacklist_login_password']], 'a stored 0 is shown');

/* 2. A login is stored as it was typed, without what surrounds it. */
foreach (['a&b<c>"\'' => 'a&b<c>"\'', 'a&amp;b' => 'a&amp;b', "stra\u{DF}e\u{20AC}" => "stra\u{DF}e\u{20AC}", "x y\t" => 'x y', "\u{A0} x \r\n" => 'x', "\0x\x7F\u{200B}" => 'x', ' 0 ' => '0', '' => ''] as $typed => $stored) {
	foreach ([$typed, $stored] as $confirm) {
		$got = save(['user', 'old'], ['blacklist_login_username' => $typed, 'blacklist_login_password' => $typed, 'blacklist_login_password_confirm' => $confirm]);
		same([[], 1, [$stored, $stored]], [$got['errors'], $got['writes'], $got['login']], 'typed ' . json_encode($typed) . ', confirmed ' . json_encode($confirm) . ', is stored as ' . json_encode($stored));
	}
}

/* 3. A login that cannot be stored is an input error, and is not logged. */
$characters = 'contains a control character, such as a tab, or another character that cannot be shown.';
foreach (['a tab' => "SEC\tRET", 'an invisible character' => "SEC\u{200B}RET", 'a byte that is not UTF-8' => "SEC\xffRET"] as $what => $typed) {
	$got = save(['user', 'old'], both($typed));
	same([["[ Login ] The password {$characters}", AGAIN], 0, [], ''], [$got['errors'], $got['writes'], $got['sent'], $got['logged']], "a password with {$what} inside is refused");
	$got = save(['user', 'old'], ['blacklist_login_username' => $typed]);
	same([["[ Login ] The user name {$characters}"], 0, [], ''], [$got['errors'], $got['writes'], $got['sent'], $got['logged']], "a user name with {$what} inside is refused");
}
foreach (['another password' => ['x', 'y'], 'equal as numbers only' => ['1e3', '1000']] as $what => [$password, $confirm]) {
	$got = save(['user', 'old'], ['blacklist_login_password' => $password, 'blacklist_login_password_confirm' => $confirm]);
	same([[MISMATCH, AGAIN], 0], [$got['errors'], $got['writes']], "the confirmation is refused: {$what}");
}

/* 4. A refused save shows what was typed, and the stored password. */
$got = save(['user', 'old'], ['blacklist_freq' => 'Weekly', 'blacklist_login' => ['cars', 'games'], 'blacklist_login_username' => 'new', 'blacklist_login_password' => 'x']);
same(['Weekly', ['cars', 'games'], 'new', 'old'], array_map(static fn(string $field): mixed => $got['shown'][$field], ['blacklist_freq', 'blacklist_login', 'blacklist_login_username', 'blacklist_login_password']),
	'a refused save shows what was typed');
$got = save([], ['blacklist_login_username' => 'new', 'blacklist_login_password' => 'x', 'blacklist_login_password_confirm' => 'y']);
same([[MISMATCH, AGAIN], 'new', ''], [$got['errors'], $got['shown']['blacklist_login_username'] ?? NULL, $got['shown']['blacklist_login_password'] ?? NULL], 'a refused first login shows the typed user name');
$got = save(['user', 'old'], ['blacklist_login' => NULL, 'blacklist_login_username' => "SEC\tRET"]);
same([], $got['shown']['blacklist_login'], 'a refused save shows that every category was cleared');
$got = save(['user', ''], ['blacklist_login_username' => "SEC\tRET"] + both(''));
same(1, count($got['errors']), 'an empty password that stays empty needs no reminder');
// Otherwise a refused save would tell anyone who can open the page whether a guess is right.
foreach (['old', 'other'] as $typed) {
	$got = save(['user', 'old'], ['blacklist_login_username' => "SEC\tRET"] + both($typed));
	same(AGAIN, $got['errors'][1] ?? NULL, "the reminder does not tell whether '{$typed}' is the stored password");
}

if ($failures > 0) {
	echo "{$failures} FAILURE(S)\n";
	exit(1);
}

echo "ALL PASS\n";
