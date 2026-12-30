<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5258: a Sync target's password is the login of another firewall. The Sync page never sends one to the browser, stored or
 * typed. A password left blank keeps the one stored for the same protocol, host, port and user name, wherever that target is in the
 * list, and any other target with a blank password gets none. A refused save shows the rest of the form as it was posted, and says
 * which target needs its password typed again.
 * Also here: an added target is stored enabled when its box was ticked (#6344), and the page saves without a target
 * unless the mode is manual (#6345).
 *
 * The page is run whole for what it prints. A save that is accepted ends in exit, so its handler is run alone (PageStatementLoader.php).
 * The live legs are tests/smoke/ui/test_sync_stored_password.py, test_browser_sync_rows.py and test_sync.py.
 */
#[CoversFunction('pfb_sync_kept_password')]
final class SyncPageTargetPasswordTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_sync.php';
	private const SECTION = 'installedpackages/pfblockerngsync/config/0';
	private const A = ['varsyncprotocol' => 'https', 'varsyncipaddress' => 'peer-a.example', 'varsyncport' => '443', 'varsyncusername' => 'syncer',
		'varsyncpassword' => 'secret-a', 'varsyncdestinenable' => 'on'];
	private const B = ['varsyncprotocol' => 'http', 'varsyncipaddress' => 'peer-b.example', 'varsyncport' => '8080', 'varsyncusername' => 'other',
		'varsyncpassword' => 'secret-b', 'varsyncdestinenable' => 'on'];
	private const BLANK_A = ['varsyncpassword' => ''] + self::A;
	private const BLANK_B = ['varsyncpassword' => ''] + self::B;

	private mixed $savedConfig;
	/** @var array<string, mixed> */
	private array $savedPfb;
	private string $dir = '';

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/PageStatementLoader.php';
	}

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$this->savedPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_sync_password_' . bin2hex(random_bytes(4));
		mkdir($this->dir);
		$GLOBALS['pfb'] = ['outpostdir' => $this->dir, 'pending_marker' => "{$this->dir}/pending", 'errlog' => "{$this->dir}/error.log", 'log' => "{$this->dir}/pfblockerng.log"] + $GLOBALS['pfb'];
		$GLOBALS['config'] = [];
		$this->store([self::A, self::B]);
		$GLOBALS['pfb_test_allowed_pages'] = ['system_hasync.php' => TRUE];
		unset($GLOBALS['pfb_test_write_config_calls']);
	}

	protected function tearDown(): void
	{
		$_POST = [];
		unset($GLOBALS['pfb_test_allowed_pages'], $GLOBALS['pfb_test_write_config_calls']);
		$GLOBALS['config'] = $this->savedConfig;
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	/** @param list<array<string, string>> $rows */
	private function store(array $rows): void
	{
		config_set_path(self::SECTION, ['varsynconchanges' => 'manual', 'varsynctimeout' => '150', 'syncscope' => PFB_SYNC_POLICY, 'row' => $rows]);
	}

	/**
	 * @param list<array<string, string>> $rows
	 * @return array<string, string> what the browser posts for these rows
	 */
	private static function form(array $rows): array
	{
		$post = ['save' => 'Save', 'varsynconchanges' => 'manual', 'varsynctimeout' => '150', 'syncscope' => PFB_SYNC_POLICY];
		foreach ($rows as $index => $row) {
			foreach ($row as $field => $value) {
				$post["{$field}-{$index}"] = $value;
			}
		}
		return $post;
	}

	/**
	 * The page's save handler alone, with the redirect of an accepted save in place of its exit.
	 *
	 * @param array<string, string> $post
	 * @return array{list<string>, bool} the input errors, and whether the save was accepted
	 */
	private function handle(array $post): array
	{
		$_POST = $post;
		$region = pfb_test_page_region(self::PAGE, '$pconfig = array();', '$pgtitle = array(');
		$region = preg_replace("~header\\('Location: [^']+'\\);\\s*exit;~", '$redirected = TRUE;', $region, -1, $count);
		$this->assertSame(1, $count, 'an accepted save ends with one redirect and exit');
		$scope = pfb_test_page_eval($region, ['pfb' => ['sconfig' => PfbConfig::readSection(self::SECTION)] + $GLOBALS['pfb'], 'redirected' => FALSE]);
		return [$scope['input_errors'], $scope['redirected']];
	}

	/**
	 * A save that must be accepted.
	 *
	 * @param array<string, string> $post
	 * @return list<array<string, string>> the stored rows
	 */
	private function save(array $post): array
	{
		$this->assertSame([[], TRUE], $this->handle($post));
		return config_get_path(self::SECTION . '/row', []);
	}

	/**
	 * The page as the browser gets it: for a view, or for a save that must be refused.
	 *
	 * @param array<string, string> $post
	 */
	private function page(array $post = []): string
	{
		$before = $GLOBALS['config'];
		if ($post !== []) {
			$this->assertFalse($this->handle($post)[1], 'the save is refused');	// an accepted one would end the test run in the page's exit
		}
		$_POST = $post;
		$html = pfb_test_page_render(self::PAGE);
		$this->assertSame($before, $GLOBALS['config'], 'nothing is stored');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? [], 'config.xml is not written');
		return $html;
	}

	/** @return array<string, string> what the browser posts for this page: the value of each input, but of a checkbox only when ticked, and of the chosen option of each select */
	private static function fields(string $html): array
	{
		$dom = new DOMDocument();
		@$dom->loadHTML('<?xml encoding="UTF-8">' . $html);
		$fields = [];
		foreach ($dom->getElementsByTagName('input') as $input) {
			if ($input->getAttribute('type') !== 'checkbox' || $input->hasAttribute('checked')) {
				$fields[$input->getAttribute('name')] = $input->getAttribute('value');
			}
		}
		foreach ($dom->getElementsByTagName('option') as $option) {
			if ($option->hasAttribute('selected')) {
				$fields[$option->parentNode->getAttribute('name')] = $option->getAttribute('value');
			}
		}
		return $fields;
	}

	/** @return list<string> */
	private static function errors(string $html): array
	{
		return preg_match('~<div class="input-errors"><ul><li>(.*?)</li></ul></div>~s', $html, $match) === 1 ? explode('</li><li>', $match[1]) : [];
	}

	/** @return array<string, array{bool}> */
	public static function viewers(): array
	{
		return ['a user who may save the page' => [TRUE], 'a user who may only open it' => [FALSE]];
	}

	#[DataProvider('viewers')]
	public function testThePageNeverHoldsAStoredPassword(bool $may_save): void
	{
		$GLOBALS['pfb_test_allowed_pages'] = ['system_hasync.php' => $may_save];

		$html = $this->page();

		$fields = self::fields($html);
		$this->assertSame(['peer-a.example', 'peer-b.example'], [$fields['varsyncipaddress-0'], $fields['varsyncipaddress-1']], 'both targets are shown');
		$this->assertStringNotContainsString('secret-', $html);
		$this->assertSame(['', ''], [$fields['varsyncpassword-0'], $fields['varsyncpassword-1']]);
		$this->assertSame(['0', '1'], [$fields['varsyncstoredrow-0'], $fields['varsyncstoredrow-1']], 'each row says which stored row it shows');
	}

	/** @return array<string, array{0: list<array<string, string>>, 1: list<string>, 2?: list<array<string, string>>}> the rows of the form, the passwords stored for them, the rows stored before */
	public static function savedForms(): array
	{
		$again = ['varsyncpassword' => 'secret-new'] + self::A;
		return [
			'nothing changed'                  => [[self::BLANK_A, self::BLANK_B], ['secret-a', 'secret-b']],
			'the targets in the other order'   => [[self::BLANK_B, self::BLANK_A], ['secret-b', 'secret-a']],
			'the first target deleted'         => [[['varsyncstoredrow' => '1'] + self::BLANK_B], ['secret-b']],
			'a new password for one target'    => [[['varsyncpassword' => 'n3w&"\'<p>'] + self::A, self::BLANK_B], ['n3w&"\'<p>', 'secret-b']],
			'a new password outside ASCII'     => [[['varsyncpassword' => "\u{43F}\u{430}\u{440}-\u{5BC6}-\u{1F511}"] + self::A], ["\u{43F}\u{430}\u{440}-\u{5BC6}-\u{1F511}"]],
			'a new password with a space or a letter that HTML has a name for' => [[['varsyncpassword' => "t\u{A0}y\u{2003}p\u{E9}d\u{20AC}"] + self::A], ["t\u{A0}y\u{2003}p\u{E9}d\u{20AC}"]],
			'nothing but spaces typed'         => [[['varsyncpassword' => " \u{A0}\t"] + self::A], ['secret-a']],
			'another protocol'                 => [[['varsyncprotocol' => 'http'] + self::BLANK_A], ['']],
			'another host'                     => [[['varsyncipaddress' => 'elsewhere.example'] + self::BLANK_A], ['']],
			'another port'                     => [[['varsyncport' => '8443'] + self::BLANK_A], ['']],
			'another user name'                => [[['varsyncusername' => 'admin'] + self::BLANK_A], ['']],
			'another host, and no password field' => [[array_diff_key(['varsyncipaddress' => 'elsewhere.example'] + self::A, ['varsyncpassword' => ''])], ['']],
			'a new target'                     => [[self::BLANK_A, self::BLANK_B, ['varsyncipaddress' => 'peer-c.example', 'varsyncstoredrow' => ''] + self::BLANK_A], ['secret-a', 'secret-b', '']],
			// Two rows may name one target. Each keeps its own password, also when the first one is deleted and pfSense renumbers the second.
			'a target listed twice'            => [[self::BLANK_A, self::BLANK_A], ['secret-a', 'secret-new'], [self::A, $again]],
			'the first of the two deleted'     => [[['varsyncstoredrow' => '1'] + self::BLANK_A], ['secret-new'], [self::A, $again]],
			'the second of the two deleted, the first has no password' => [[['varsyncstoredrow' => '0'] + self::BLANK_A], [''], [self::BLANK_A, $again]],
			// What an older version stored is kept, without the spaces and invisible characters around it: only a password typed now is refused.
			'an old password with a character inside that is refused now' => [[self::BLANK_A], ["se\u{200B}cr\u{E9}t"], [['varsyncpassword' => "se\u{200B}cr\u{E9}t"] + self::A]],
			'an old password with spaces and an invisible character around it' => [[self::BLANK_A], ['secret-a'], [['varsyncpassword' => " secret-a\u{200B}\u{A0}"] + self::A]],
		];
	}

	/**
	 * @param list<array<string, string>> $form
	 * @param list<string> $passwords
	 * @param list<array<string, string>> $stored
	 */
	#[DataProvider('savedForms')]
	public function testABlankPasswordKeepsOnlyTheOneOfTheSameTarget(array $form, array $passwords, array $stored = [self::A, self::B]): void
	{
		$this->store($stored);

		$rows = $this->save(['varsynctimeout' => '300'] + self::form($form));

		$this->assertSame($passwords, array_column($rows, 'varsyncpassword'));
		$this->assertSame(array_column($form, 'varsyncipaddress'), array_column($rows, 'varsyncipaddress'));
		$this->assertArrayNotHasKey('varsyncstoredrow', $rows[0], 'the field is not a setting of the target');
		$this->assertSame('300', config_get_path(self::SECTION . '/varsynctimeout'), 'the rest of the form is stored');
	}

	public function testAFieldNameThatIsNotOfATargetIsIgnored(): void
	{
		$rows = $this->save(self::form([self::BLANK_A, self::BLANK_B]) + [
			'varsyncusername-0-x' => 'intruder',
			'varsyncusername-01' => 'intruder',
			'varsyncport-2/varsyncpassword' => '1',
			"varsyncpassword-0\n" => 'intruder',
			'unknown-7' => 'x',
		]);

		$this->assertSame([self::A, self::B], $rows);
	}

	/** "Sync to configured system backup server" needs no host here, so a blank one is accepted. After Delete, the row number is another target's. */
	public function testABlankHostDoesNotTakeTheOneStoredAtItsRowNumber(): void
	{
		$rows = $this->save(['varsynconchanges' => 'auto'] + self::form([['varsyncstoredrow' => '1', 'varsyncipaddress' => '', 'varsyncpassword' => 'typed-b'] + self::B]));

		$this->assertSame([['varsyncipaddress' => '', 'varsyncpassword' => 'typed-b']], array_map(static fn(array $row): array => array_intersect_key($row, ['varsyncipaddress' => '', 'varsyncpassword' => '']), $rows));
	}

	/** Issue #6344: pfSense's Add button blanks the value of every input it copies, so the ticked box of an added target is posted empty. An unticked box is not posted. */
	public function testAnAddedTargetIsStoredEnabledWhenItsBoxWasTicked(): void
	{
		$added = ['varsyncstoredrow' => '', 'varsyncipaddress' => 'peer-c.example', 'varsyncpassword' => 'typed-c'] + self::A;

		$rows = $this->save(self::form([self::BLANK_A, ['varsyncdestinenable' => ''] + $added, array_diff_key($added, ['varsyncdestinenable' => ''])]));

		$this->assertSame(['on', 'on', ''], array_column($rows, 'varsyncdestinenable'));
	}

	/** @return array<string, array{string}> */
	public static function modesWithoutTargets(): array
	{
		return ['sync off' => ['disabled'], 'the system backup server' => ['auto']];
	}

	/** Issue #6345: without a target, the page shows one empty row and the browser posts it. Only the manual mode uses the rows. */
	#[DataProvider('modesWithoutTargets')]
	public function testTheOtherSettingsAreSavedWithoutATarget(string $mode): void
	{
		$this->store([]);
		$fields = self::fields($this->page());
		$this->assertSame('', $fields['varsyncipaddress-0'], 'the page shows an empty target');

		$this->save(['save' => 'Save', 'varsynconchanges' => $mode, 'varsynctimeout' => '300', 'syncscope' => 'all'] + $fields);

		$this->assertSame([$mode, '300', 'all'], [config_get_path(self::SECTION . '/varsynconchanges'), config_get_path(self::SECTION . '/varsynctimeout'), config_get_path(self::SECTION . '/syncscope')]);
	}

	public function testTheManualModeNeedsAHostForItsTarget(): void
	{
		$this->store([]);

		$html = $this->page(['save' => 'Save', 'varsynconchanges' => 'manual'] + self::fields($this->page()));

		$this->assertSame(['The Target IP Address is invalid.'], self::errors($html));
	}

	/** @return array<string, array{string}> */
	public static function refusedPasswords(): array
	{
		return [
			'a tab'                  => ["typed\tword"],
			'a control character'    => ["typed\x01word"],
			'an invisible character' => ["typed\u{200D}word"],
			'not UTF-8'              => ["typed\xffword"],
		];
	}

	#[DataProvider('refusedPasswords')]
	public function testAPasswordThatConfigXmlCannotHoldIsRefusedForItsTarget(string $typed): void
	{
		$html = $this->page(self::form([self::BLANK_A, ['varsyncpassword' => $typed] + self::B]));

		$this->assertSame(['Target #2: the password contains a character that cannot be stored, such as a tab.'], self::errors($html));
		$this->assertStringNotContainsString('typed', $html, 'the page does not hold the refused password');
		$this->assertStringNotContainsString('secret-', $html);
	}

	/** Issue #6385: pfSense escapes each attribute of a field itself, so a refused user name comes back as it was typed. */
	public function testARefusedUserNameComesBackAsItWasTyped(): void
	{
		$html = $this->page(['varsynconchanges' => 'auto', 'varsynctimeout' => '300', 'syncscope' => 'all']
			+ self::form([['varsyncusername' => 'a&b'] + array_diff_key(self::BLANK_A, ['varsyncdestinenable' => '']), self::B]));

		$this->assertContains('The username contains invalid characters.', self::errors($html));
		$this->assertSame('a&b', self::fields($html)['varsyncusername-0']);
	}

	/**
	 * Given  two stored targets
	 * When   a save changes the mode, the timeout, the scope and a password, and the other target is unticked and has an invalid user name
	 * Then   the form comes back as it was posted, without a password, and says for which target to type one again; with that done, all of it is stored
	 */
	public function testARefusedSaveShowsWhatWasPostedAndAsksForTheTypedPasswordAgain(): void
	{
		$post = ['varsynconchanges' => 'auto', 'varsynctimeout' => '300', 'syncscope' => 'all']
			+ self::form([['varsyncusername' => 'sync er'] + array_diff_key(self::BLANK_A, ['varsyncdestinenable' => '']), ['varsyncpassword' => 'typed-b', 'varsyncport' => '8081'] + self::B]);

		$html = $this->page($post);

		$this->assertSame(['The username contains invalid characters.', 'Type the password again for Target #2. This page never shows a password.'], self::errors($html));
		$this->assertStringNotContainsString('typed-b', $html);
		$this->assertStringNotContainsString('secret-', $html);
		$fields = self::fields($html);
		$this->assertSame(['auto', '300', 'all', 'sync er', '8081'],
			[$fields['varsynconchanges'], $fields['varsynctimeout'], $fields['syncscope'], $fields['varsyncusername-0'], $fields['varsyncport-1']]);

		$rows = $this->save(['save' => 'Save', 'varsyncusername-0' => 'syncer', 'varsyncpassword-1' => 'typed-b'] + $fields);

		$this->assertSame(['secret-a', 'typed-b'], array_column($rows, 'varsyncpassword'));
		$this->assertSame(['', 'on'], array_column($rows, 'varsyncdestinenable'));
		$this->assertSame(['auto', '300', 'all'], [config_get_path(self::SECTION . '/varsynconchanges'), config_get_path(self::SECTION . '/varsynctimeout'), config_get_path(self::SECTION . '/syncscope')]);
	}

	/** @return array<string, array{string, string}> */
	public static function refusedHosts(): array
	{
		return [
			'sync off'                                 => ['disabled', 'peer a"&<b>'],
			'the system backup server'                 => ['auto', 'peer a"&<b>'],
			'only an invisible character, sync off'    => ['disabled', "\u{200B}"],
		];
	}

	/**
	 * Given  a stored target
	 * When   a save in a mode where a blank host is accepted has an invalid host for it, and the page that comes back is saved as it is
	 * Then   both saves are refused, the host is shown as it was typed, and the stored host and password stay
	 */
	#[DataProvider('refusedHosts')]
	public function testARefusedHostIsShownAsTypedAndNeverStoredAsBlank(string $mode, string $typed): void
	{
		$html = $this->page(['varsynconchanges' => $mode] + self::form([['varsyncipaddress' => $typed] + self::BLANK_A]));

		$this->assertSame(['The Target IP Address is invalid.'], self::errors($html));
		$this->assertSame($typed, self::fields($html)['varsyncipaddress-0']);
		$this->assertStringNotContainsString('<b>', $html, 'the host is escaped');

		$again = $this->page(['save' => 'Save'] + self::fields($html));

		$this->assertSame(['The Target IP Address is invalid.'], self::errors($again));
		$this->assertSame($typed, self::fields($again)['varsyncipaddress-0']);
	}

	/** After Delete the rows of the form have other numbers than the stored ones, and a refused save must not forget which row was which. */
	public function testARefusedSaveKeepsWhichStoredRowEachRowShows(): void
	{
		$fields = self::fields($this->page(self::form([['varsyncstoredrow' => '1', 'varsyncport' => 'x'] + self::BLANK_B, ['varsyncstoredrow' => ''] + self::BLANK_A])));

		$this->assertSame(['1', ''], [$fields['varsyncstoredrow-0'], $fields['varsyncstoredrow-1']]);
	}

	/** There is no option to show for an invalid scope: the stored one stays chosen. */
	public function testARefusedScopeLeavesTheStoredOneChosen(): void
	{
		$fields = self::fields($this->page(['syncscope' => 'bogus', 'varsynctimeout' => '300'] + self::form([self::BLANK_A])));

		$this->assertSame([PFB_SYNC_POLICY, '300'], [$fields['syncscope'], $fields['varsynctimeout']]);
	}

	/** The refused timeout is logged; no password is, neither a typed one nor a refused one. */
	public function testNoPasswordIsLogged(): void
	{
		$this->page(['varsynctimeout' => "15\x010"] + self::form([['varsyncpassword' => 'typed-a'] + self::A, ['varsyncpassword' => "typed\tb"] + self::B]));

		$logs = implode('', array_map(file_get_contents(...), array_filter(glob("{$this->dir}/*") ?: [], is_file(...))));
		$this->assertStringContainsString('Sync', $logs, 'the save did log');
		$this->assertStringNotContainsString('typed', $logs);
		$this->assertStringNotContainsString('secret-', $logs);
	}

	/** Issue #6556: the time limit is in seconds, and the page takes at most ten minutes. */
	public function testTheTimeLimitIsAtMostSixHundredSeconds(): void
	{
		$this->save(['varsynctimeout' => '99999'] + self::form([self::A, self::B]));

		$this->assertSame('600', config_get_path(self::SECTION . '/varsynctimeout'));
	}

	/** A value stored before issue #6556 can be above the field's maximum, and a browser refuses to submit such a field. */
	public function testAStoredTimeLimitAboveTheMaximumIsShownAsTheMaximum(): void
	{
		config_set_path(self::SECTION . '/varsynctimeout', '5000');

		$this->assertSame('600', self::fields($this->page())['varsynctimeout']);
		$this->assertSame('5000', config_get_path(self::SECTION . '/varsynctimeout'), 'a view stores nothing');
	}

	/** Zero-padded zero is zero: the default, stored as nothing. */
	public function testAPostedZeroInAnyFormIsStoredAsNothing(): void
	{
		$this->save(['varsynctimeout' => '00'] + self::form([self::A, self::B]));

		$this->assertSame('', config_get_path(self::SECTION . '/varsynctimeout'));
	}

	/** What is no number is stored as the default. */
	public function testAPostedBlankOrTextIsStoredAsTheDefault(): void
	{
		foreach (['', 'abc'] as $posted) {
			$this->save(['varsynctimeout' => $posted] + self::form([self::A, self::B]));

			$this->assertSame('150', config_get_path(self::SECTION . '/varsynctimeout'), $posted);
		}
	}
}
