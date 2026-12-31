<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/InterfaceLiterals.php';

/** Issue #6689 -- every text a person can see is in the language files, in every file that pfBlockerNG ships. */
#[CoversNothing]
final class InterfaceLiteralsTest extends TestCase
{
	private const SRC = __DIR__ . '/../../src/';
	/** Texts that are not converted yet, each with the issue that says so. Convert a text instead of adding it here. */
	private const NOT_CONVERTED = [
		'etc/inc/priv/pfblockerng.priv.inc' => [
			'WebCfg - Firewall: pfBlockerNG' => '#6691',
			'Allow access to pfBlockerNG package gui' => '#6691',
			'WebCfg - Dashboard Widget (pfBlockerNG)' => '#6691',
			'Allow access to dashboard (pfBlockerNG)' => '#6691',
		],
		'usr/local/pkg/pfblockerng/haproxy/ban.html' => [
			'Access denied' => '#6692',
			'This site\'s firewall has blocked this request.' => '#6692',
			'If you think this is a mistake, contact the site\'s administrator.' => '#6692',
		],
		'usr/local/pkg/pfblockerng/haproxy/captcha.html' => [
			'Checking your browser' => '#6692',
			'One more step' => '#6692',
			'Enable JavaScript to solve the challenge.' => '#6692',
			'This site\'s firewall asks you to prove you are not a robot before it lets requests from your network address through.' => '#6692',
		],
	];
	/** What looks like a text of a page and is none, with the reason. */
	private const NOT_SHOWN = [
		'usr/local/pkg/pfblockerng/pfblockerng.inc' => ['pfBlockerNG GeoIP aliases' => 'name of a group', 'DNS General' => 'internal name of a page', 'pfb_sync_policy_merge: invalid incoming value at *' => 'log'],
		'usr/local/pkg/pfblockerng/pfblockerng_credentials.inc' => [
			'moved feed keys to credential sets' => 'configuration history',
			'saved credential set' => 'configuration history',
			'deleted credential set' => 'configuration history',
		],
		'usr/local/pkg/pfblockerng/pfblockerng_extra.inc' => [
			'import sys' => 'program',
		],
		'usr/local/pkg/pfblockerng/pfblockerng_feed_pages.inc' => [
			'Saved the feed [' => 'configuration history',
			'Deleted the feed [' => 'configuration history',
			'Saved the group [' => 'configuration history',
			'# CNAME for (' => 'stored in the list',
		],
		'usr/local/pkg/pfblockerng/pfblockerng_policies.inc' => [
			'saved User Group' => 'configuration history',
			'saved Group Policy' => 'configuration history',
			'saved the DNSBL groups of Baseline' => 'configuration history',
		],
		'usr/local/www/pfblockerng/pfblockerng.php' => ['DNSBL control command [' => 'output of a command'],
		'usr/local/www/pfblockerng/pfblockerng_alerts.php' => [
			'Statistics require a GET request.' => 'only a mistake in a client causes it',
			'Unsupported statistics view.' => 'only a mistake in a client causes it',
			'] to the Custom Source [' => 'configuration history',
			'] from the Custom Sources that allow it' => 'configuration history',
			'] from Custom Source [' => 'configuration history',
			'] to DNSBL TLD Exclusion customlist.' => 'configuration history',
			'Exempt groups' => 'configuration history',
			'DNSBL Whitelist' => 'configuration history',
			'TLD Exclusion' => 'configuration history',
			'the Public Suffix List cannot be read' => 'log',
			'it is a whole public suffix' => 'log',
			'# CNAME for (' => 'stored in the list',
		],
		'usr/local/www/pfblockerng/pfblockerng_category.php' => ['DNSBL Groups' => 'configuration history'],
		'usr/local/www/pfblockerng/pfblockerng_dns_general.php' => ['fw.example.lan' => 'example of a value'],
		'usr/local/www/pfblockerng/pfblockerng_stats.js' => ['xMidYMid meet' => 'value of an attribute'],
	];

	public function testEveryTextAPersonSeesIsInTheLanguageFiles(): void
	{
		$found = $read = [];
		$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(self::SRC, FilesystemIterator::SKIP_DOTS));
		foreach ($files as $path => $file) {
			$name = substr((string) $path, strlen(self::SRC));
			if (!in_array($file->getExtension(), ['php', 'inc', 'js', 'html'], TRUE) || str_contains($name, '/vendor/')) {
				continue;
			}
			$read[] = $name;
			$source = (string) file_get_contents($path);
			$page = str_starts_with($name, 'usr/local/www/') || str_ends_with($name, '_page.inc') || str_ends_with($name, '/pfblockerng_stats.inc');
			$known = (self::NOT_CONVERTED[$name] ?? []) + (self::NOT_SHOWN[$name] ?? []);
			$texts = $file->getExtension() === 'js' ? InterfaceLiterals::inScript($source) : InterfaceLiterals::inPhp($source, $page);
			$texts = array_map(static fn(array $text): array => [$text[0], strtok($text[1], "\n")], $texts);
			foreach ($texts as [$line, $text]) {
				if (!isset($known[$text])) {
					$found[] = "{$name}:{$line}: {$text}";
				}
			}
			foreach (array_diff(array_keys($known), array_column($texts, 1)) as $text) {
				$found[] = "{$name}: no longer needs its exception: {$text}";
			}
		}
		sort($found);
		$this->assertSame([], $found, 'Give each text a key in i18n/en.json and use pfb_text() or pfb_text_html(): docs/misc/interface-texts.md');
		$this->assertSame([], array_diff([...array_keys(self::NOT_CONVERTED), ...array_keys(self::NOT_SHOWN)], $read), 'an exception for a file that is gone');
		foreach (['usr/local/www/pfblockerng/pfblockerng_ip.php', 'usr/local/pkg/pfblockerng/pfblockerng_feed_pages.inc', 'usr/local/www/pfblockerng/pfBlockerNG.js'] as $name) {
			$this->assertContains($name, $read);
		}
	}

	/** @return array<string, array{string, list<string>}> a shared file, and the texts to find */
	public static function shared(): array
	{
		return [
			'an input error' => ['$input_errors[] = "The port {$port} is taken.";', ['The port', 'is taken.']],
			'an input error after a bracket in a text' => ['$x = "[{$y}]"; if ($x) { $input_errors[] = "[{$port}] taken"; }', ['] taken']],
			'an input error with a value' => ['$input_errors[] = sprintf(\'The port %s is taken.\', $port);', ['The port %s is taken.']],
			'an input error for a field' => ['$input_errors[$names[0]] = \'Taken\'; $input_errors += [\'Missing\'];', ['Taken', 'Missing']],
			'an error of one word' => ['$input_errors[] = "Taken";', ['Taken']],
			'more of a saved message' => ['$savemsg .= \'saved\';', ['saved']],
			'a saved message' => ['$savemsg = "saved";', ['saved']],
			'a page title' => ['$pgtitle = [gettext(\'Firewall\'), \'pfBlockerNG\', \'Reports\'];', ['Reports']],
			'a message box' => ['print_info_box(\'saved\', \'success\');', ['saved']],
			'a title of a section' => ['$section = new Form_Section(\'Lists\', \'lists\', COLLAPSIBLE);', ['Lists']],
			'a label' => ['$form->add(new Form_Checkbox(\'enable\', \'Enable\', $help, $on, \'on\'));', ['Enable']],
			'a label with a condition' => ['$form->add(new Form_Input("x", $new ? "Name" : pfb_text("x.name"), "text"));', ['Name']],
			'an attribute' => ['$button->setAttribute(\'title\', \'Add a target\')->setAttribute(\'autocomplete\', \'new password\');', ['Add a target']],
			'choices' => ['$form->add(new Form_Select(\'x\', pfb_text(\'x.y\'), $value, [\'on\' => \'Enabled\']));', ['Enabled']],
			'a text beside a checkbox' => ['$form->add(new Form_Checkbox(\'x\', pfb_text(\'x.y\'), \'Confirm\', $on, \'on\'));', ['Confirm']],
			'a button of a form' => ['$form = new Form(\'Save\');', ['Save']],
			'a group' => ['$group = new Form_Group(\'Ports\');', ['Ports']],
			'a placeholder in a list' => ['$form->add(new Form_Input(\'x\', pfb_text(\'x.y\'), \'text\', \'\', [\'placeholder\' => \'port\']));', ['port']],
			'help' => ['$input->setHelp(\'default: 5\');', ['default: 5']],
			'help in lower-case code' => ['$input->sethelp(\'seconds\');', ['seconds']],
			'a button named like its text' => ['$form->add(new Form_Button(\'Apply\', \'Apply\'));', ['Apply']],
			'a line break in other quotes' => ['return \'<td></td>\' . "\\n\\t";', []],
			'help in two parts' => ['$input->setHelp(\'in\' . \' seconds\');', ['in seconds']],
			'gettext' => ['return gettext("up to date");', ['up to date']],
			'text after a tag' => ['return "<td>{$n}</td><td>lists</td>";', ['lists']],
			'a title of an icon' => ['return \'<i class="fa fa-lock" title="locked"></i>\';', ['locked']],
			'an attribute in single quotes' => ['return "<i class=\'fa\' title=\'locked\'></i>";', ['locked']],
			'an attribute beside a value' => ['return "<td {$x} title=\\"locked\\">{$y}</td>";', ['locked']],
			'an attribute of a field' => ['return \'<input type="text" aria-label="search">\';', ['search']],
			'text before a closing tag' => ['return \'<p>\' . $n . \' lists</p>\';', ['lists']],
			'text with line breaks' => ['return "<p>\\n\\n\\n</p>";', []],
			'markup outside of PHP' => ["function show() { ?>\n<p>two <?=\$n?> words</p>\n<?php }", ['two words']],
			'a script' => ["?>\n<script>\nconst answer = '';\nalert('No answer from the server');\n</script>\n<?php", ['No answer from the server']],
			'a script in a string' => ['print "<script>alert(\'could not be saved\');</script>";', ['could not be saved']],
			'a value of a text' => ['$form->addGlobal(); return pfb_text(\'x.y\', [\'name\' => \'Feed name\', \'link\' => \'<a href="/x">more</a>\']);', ['more']],
			'texts of the language files' => ['$input_errors[] = pfb_text("x.error", ["name" => "all names"]); print "<b>" . pfb_text_html(\'x.y\') . \'</b>\';', []],
			'a log line' => ['pfb_logger("The list is empty.", 1); $error = "The list is empty."; log_error("<b>Empty</b> list");', []],
			'an exception' => ['throw new \RuntimeException("The list is empty.");', []],
			'an identifier or a name' => ['$form->add(new Form_Input(\'act\', \'act\', \'hidden\', \'save\')); print \'<a title="GitHub" href="/x">GitHub</a> <code>pass list</code>\';', []],
			'a comparison' => ['if ($input_errors === ["No list"] || "No list" == $x) { print_info_box($x); }', []],
			'a comment' => ["// The list is empty.\n/* <b>Empty</b> */\nreturn 1;", []],
		];
	}

	#[DataProvider('shared')]
	public function testATextIsFoundWhereAPersonSeesIt(string $source, array $texts): void
	{
		$this->assertSame($texts, array_column(InterfaceLiterals::inPhp("<?php\n{$source}", FALSE), 1));
	}

	/** On a page a sentence counts wherever it stands: a page has functions of its own that show it. */
	public function testASentenceOnAPageIsFoundWhereverItStands(): void
	{
		$source = "<?php\n\$note = 'The list is empty.';\nshow(\"<p>x</p>\", 'press save to keep it');\n\$mode = 'deny both';\nreturn pfb_text('x.y', ['name' => 'DoH Interface(s)', 'server' => 'MaxMind Inc.']);\n";
		$this->assertSame([[2, 'The list is empty.'], [3, 'press save to keep it'], [5, 'DoH Interface(s)']], InterfaceLiterals::inPhp($source, TRUE));
		$this->assertSame([], InterfaceLiterals::inPhp($source, FALSE));
	}

	/** What a log or an exception says, and what the code compares with, is no text of the page. */
	#[TestWith(['pfb_logger("The list is empty.", 1);'])]
	#[TestWith(['throw new \RuntimeException("The list is empty.");'])]
	#[TestWith(['if ($x === "The list is empty." || "The list is empty." == $x) { exit; }'])]
	public function testASentenceOnAPageThatNoPersonReadsIsLeftOut(string $source): void
	{
		$this->assertSame([], InterfaceLiterals::inPhp("<?php\n{$source}", TRUE));
	}

	/** A shared file also has functions for the log, so there a sentence counts in the functions that use the language files. */
	public function testASentenceInAFunctionThatUsesTheLanguageFilesIsFound(): void
	{
		$shared = "<?php\nfunction a(\$x) { if (\$x) { return 'Not Found'; } return pfb_text('x.y'); }\nfunction b() { \$x = \"{\$y}\"; return 'The list is empty.'; }\n";
		$this->assertSame([[2, 'Not Found']], InterfaceLiterals::inPhp($shared, FALSE));
	}

	/** Issue #6665: an attribute of a parameter does not make the function reach into the next one that uses the language files. */
	public function testAFunctionWithAnAttributeOfAParameterEndsAtItsOwnEnd(): void
	{
		$shared = "<?php\nfunction a(#[\\SensitiveParameter] \$x) { return 'The list is empty.'; }\nfunction b() { return pfb_text('x.y'); }\n"
			. "function c(#[\\SensitiveParameter] \$x) { \$y = pfb_text('x.y'); return 'Not Found'; }\n";
		$this->assertSame([[4, 'Not Found']], InterfaceLiterals::inPhp($shared, FALSE), 'and it does not end before its own end');
	}

	public function testASentenceInAScriptIsFound(): void
	{
		$source = "// The list is empty.\nconst rows = document.querySelectorAll('#rows tr td');\nstatus.textContent = 'Please wait';\n/* it is\n * empty */\nshow(`the \${name} was not saved`);\nbox.innerHTML = `\n\t<p>The list is empty.</p>\n`;\nfetch(url, {headers: {Accept: '*/*'}}).catch(() => showError('No answer came')); /* The end */\nthrow new Error('The list is empty.');\n";
		$this->assertSame([[3, 'Please wait'], [6, 'the ${name} was not saved'], [7, 'The list is empty.'], [10, 'No answer came']], InterfaceLiterals::inScript($source));
	}

	/** The line is that of the text, so that the message of a failed run leads to it. */
	public function testTheLineOfATextInMarkupIsItsOwn(): void
	{
		$source = "<?php\n\$x = 1;\n?>\n<p>\n<?=\$x?></p>\n<p title=\"first\">\nsecond</p>\n<script>\n\nalert('This is the third');\n</script>\n";
		$this->assertEqualsCanonicalizing([[6, 'first'], [7, 'second'], [10, 'This is the third']], InterfaceLiterals::inPhp($source, TRUE));
	}
}
