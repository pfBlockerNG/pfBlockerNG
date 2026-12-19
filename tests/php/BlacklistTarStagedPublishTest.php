<?php

declare(strict_types=1);

require_once __DIR__ . '/StagedDirFixtureTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * A Blacklist category archive is extracted into a staging directory and swapped into
 * the category folder only when the staged tree holds category files. The staged tree
 * is what the download put there, so the publication step must hold it to the same
 * rule as the GeoIP share: plain files only. A link member named like a category file
 * would otherwise be published under the category name, and every later read of that
 * name follows it.
 */
#[CoversFunction('pfb_blacklist_tar_finalize_staged')]
#[CoversFunction('pfb_staged_tree_refused_member')]
#[CoversFunction('pfb_stage_publish_dir')]
final class BlacklistTarStagedPublishTest extends TestCase
{
	use StagedDirFixtureTrait;

	private const INC = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng.inc';

	private array $originalPfb = [];
	private string $dir = '';
	private string $dbdir = '';
	private string $build = '';
	private int $tarExit = -1;

	protected function setUp(): void
	{
		$this->originalPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_blacklist_stage_' . getmypid() . '_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0755, TRUE));
		$dir = $this->dir;
		$ownerPid = getmypid();
		register_shutdown_function(static function () use ($dir, $ownerPid): void {
			if (getmypid() === $ownerPid) {
				rmdir_recursive($dir);
			}
		});
		$this->dbdir = "{$this->dir}/db";
		$this->build = "{$this->dir}/build";
		$this->assertTrue(mkdir($this->dbdir, 0755, TRUE));
		$this->assertTrue(mkdir($this->build, 0755, TRUE));
		$GLOBALS['pfb']['dbdir'] = $this->dbdir;
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->originalPfb;
		$this->removeTree($this->dir);
	}

	/**
	 * Every entry under $path as relative path => content hash (links by target,
	 * directories by their own key, so a leftover stage or an added link shows up).
	 */
	private function layout(string $path, string $prefix = ''): array
	{
		$seen = array();
		foreach ($this->entries($path) as $name) {
			$child = "{$path}/{$name}";
			if (is_link($child)) {
				$seen["{$prefix}{$name}"] = 'symlink:' . (string) readlink($child);
			} elseif (is_dir($child)) {
				$seen["{$prefix}{$name}/"] = 'dir';
				$seen += $this->layout($child, "{$prefix}{$name}/");
			} elseif (is_file($child)) {
				$seen["{$prefix}{$name}"] = (string) md5_file($child);
			} else {
				$seen["{$prefix}{$name}"] = 'special';
			}
		}
		return $seen;
	}

	/** The category folder as the appliance serves it before an update. */
	private function seedLiveCategory(): void
	{
		$live = "{$this->dbdir}/ut1";
		$this->assertTrue(mkdir($live, 0755));
		$this->assertNotFalse(file_put_contents("{$live}/ut1_adult", "last-good.example\n"));
		$this->assertNotFalse(file_put_contents("{$live}/ut1.update", ''));
	}

	/**
	 * A tar shaped like UT1's: blacklists/<category>/domains, built from $members
	 * (relative path => file contents, or a ['link' => target] / ['dir' => TRUE] / ['fifo' => TRUE] entry).
	 */
	private function buildArchive(array $members): string
	{
		$root = "{$this->build}/src";
		foreach ($members as $relative => $member) {
			$path = "{$root}/{$relative}";
			if (is_array($member) && isset($member['link'])) {
				$this->assertTrue(is_dir(dirname($path)) || mkdir(dirname($path), 0755, TRUE));
				$this->assertTrue(symlink($member['link'], $path));
			} elseif (is_array($member) && isset($member['fifo'])) {
				$this->assertTrue(is_dir(dirname($path)) || mkdir(dirname($path), 0755, TRUE));
				$this->assertTrue(posix_mkfifo($path, 0644));
			} elseif (is_array($member)) {
				$this->assertTrue(mkdir($path, 0755, TRUE));
			} else {
				$this->assertTrue(is_dir(dirname($path)) || mkdir(dirname($path), 0755, TRUE));
				$this->assertNotFalse(file_put_contents($path, $member));
			}
		}
		$archive = "{$this->dir}/ut1.tar.gz";
		$output = array();
		$retval = 1;
		exec('cd ' . escapeshellarg($root) . ' && ' . escapeshellarg(pfb_test_tar()) . ' -czf ' . escapeshellarg($archive)
			. ' blacklists', $output, $retval);
		$this->assertSame(0, $retval, 'the fixture archive must be built');
		return $archive;
	}

	/**
	 * The include and rename arguments both Blacklist arms of the download pass to tar, read
	 * from the source so a test cannot drift from what ships.
	 */
	private function shippedExtractionArgs(): string
	{
		$source = (string) file_get_contents(self::INC);
		$this->assertSame(2, preg_match_all('/\$cmd = "(--include=[^"]*)";/', $source, $arms),
			'both Blacklist arms must build their tar arguments the same way');
		$this->assertSame($arms[1][0], $arms[1][1], 'both Blacklist arms must pass the same arguments');
		return str_replace('\\\\', '\\', str_replace('{$filename}', 'ut1', $arms[1][0]));
	}

	/**
	 * The shipped Blacklist extraction: the same tar argv and member renames as the
	 * download's Blacklist arms, finished by the shared finalize step, published through
	 * the shared directory swap.
	 */
	private function publish(string $archive): bool
	{
		$tar = escapeshellarg(pfb_test_tar());
		$cmd = $this->shippedExtractionArgs();
		return pfb_stage_publish_dir("{$this->dbdir}/ut1",
			function (string $staged) use ($tar, $archive, $cmd): int {
				$retval = 1;
				$output = array();
				exec(pfb_extract_cmd("{$tar} -xf " . escapeshellarg($archive) . ' ' . PFB_TAR_EXTRACT_FLAGS
					. " {$cmd} -C " . escapeshellarg("{$staged}/") . ' >/dev/null 2>&1'), $output, $retval);
				$this->tarExit = $retval;
				return pfb_blacklist_tar_finalize_staged($staged, 'ut1', $retval);
			});
	}

	/** @return array<string,array{0:array}> */
	public static function nonPlainMembers(): array
	{
		return array(
			'a link to a file' => array(array(
				'blacklists/adult/domains' => "adult.example\n",
				'blacklists/bad/domains' => array('link' => '/etc/hostname'),
			)),
			'a dangling link' => array(array(
				'blacklists/adult/domains' => "adult.example\n",
				'blacklists/bad/domains' => array('link' => '/nonexistent/pfb-target'),
			)),
			'a link to a directory' => array(array(
				'blacklists/adult/domains' => "adult.example\n",
				'blacklists/bad/domains' => array('link' => '/etc'),
			)),
			'a directory named like a category file' => array(array(
				'blacklists/adult/domains' => "adult.example\n",
				'blacklists/bad/domains' => array('dir' => TRUE),
			)),
			'a named pipe named like a category file' => array(array(
				'blacklists/adult/domains' => "adult.example\n",
				'blacklists/bad/domains' => array('fifo' => TRUE),
			)),
		);
	}

	/**
	 * Scenario: an archive carries a non-plain member named like a category file.
	 *   Given  a category folder already in service
	 *   And    an archive holding a real category file plus a link or directory member
	 *   When   the Blacklist extraction publishes it
	 *   Then   the update fails and the live category is byte-identical, with no stage
	 *          left behind and no new update marker.
	 *
	 * @param array<string,mixed> $members
	 */
	#[\PHPUnit\Framework\Attributes\DataProvider('nonPlainMembers')]
	public function testANonPlainMemberRefusesTheWholePublication(array $members): void
	{
		$this->seedLiveCategory();
		$before = $this->layout($this->dbdir);
		$archive = $this->buildArchive($members);

		$published = $this->publish($archive);

		$this->assertSame(0, $this->tarExit, 'the fixture archive must extract cleanly, so the refusal is the publication step\'s');
		$this->assertFalse($published, 'an archive holding a link, pipe or directory member must not publish');
		$this->assertSame($before, $this->layout($this->dbdir),
			'the live category must hold exactly what it held, and no stage may remain');
	}

	/**
	 * Scenario: a plain archive still publishes.
	 *   Given  a category folder already in service
	 *   And    an archive holding only plain category files, one nested a level deeper
	 *   When   the Blacklist extraction publishes it
	 *   Then   the category folder holds exactly those files, renamed flat.
	 */
	public function testAPlainArchiveStillPublishesEveryCategoryFile(): void
	{
		$this->seedLiveCategory();
		$archive = $this->buildArchive(array(
			'blacklists/adult/domains' => "adult.example\n",
			'blacklists/shopping/domains' => "shop.example\n",
			'blacklists/shopping/clothes/domains' => "clothes.example\n",
		));

		$published = $this->publish($archive);

		$this->assertTrue($published, 'a plain archive must publish');
		$this->assertSame(
			array('ut1_adult', 'ut1_shopping', 'ut1_shopping_clothes'),
			array_values(array_diff($this->entries("{$this->dbdir}/ut1"), array('ut1.update'))),
			'the category folder must hold exactly the extracted category files'
		);
		$this->assertSame("clothes.example\n", file_get_contents("{$this->dbdir}/ut1/ut1_shopping_clothes"));
		$this->assertFalse(is_link("{$this->dbdir}/ut1/ut1_adult"));
	}

	/**
	 * Scenario: the refusal is reported.
	 *   Given  an archive holding a link member named like a category file
	 *   When   the Blacklist extraction publishes it
	 *   Then   the log names the refused member, so an operator can see why the update stopped.
	 */
	public function testARefusedMemberIsNamedInTheLog(): void
	{
		$this->seedLiveCategory();
		$archive = $this->buildArchive(array(
			'blacklists/adult/domains' => "adult.example\n",
			'blacklists/bad/domains' => array('link' => '/etc/hostname'),
		));

		$this->assertFalse($this->publish($archive));

		$this->assertStringContainsString("refused member 'ut1_bad'", (string) @file_get_contents($GLOBALS['pfb']['log']));
	}

	/**
	 * Scenario: finalize is handed a staged tree with a non-plain entry after a clean tar.
	 *   Given  a staged tree with a plain category file next to a link
	 *   And    tar reported success
	 *   Then   finalize reports failure.
	 */
	public function testFinalizeRefusesAStagedLinkAfterACleanExtraction(): void
	{
		$staged = "{$this->dir}/staged";
		$this->assertTrue(mkdir($staged, 0755));
		$this->assertNotFalse(file_put_contents("{$staged}/ut1_adult", "adult.example\n"));
		$this->assertTrue(symlink('ut1_adult', "{$staged}/ut1_alias"));

		$this->assertNotSame(0, pfb_blacklist_tar_finalize_staged($staged, 'ut1', 0),
			'a staged link must fail the publication even when tar exited 0');
	}

	/**
	 * Scenario: an operator reads why the update stopped.
	 *   Given  the Blacklist arms report a refused publication
	 *   Then   they name it as a publication failure, never as "tar exit 0": a clean
	 *          extractor is the opposite of what happened.
	 */
	public function testBothBlacklistArmsReportAPublicationRefusalAsOne(): void
	{
		$source = (string) file_get_contents(self::INC);
		$this->assertSame(2, substr_count($source,
			'pfb_logger("\n[pfb_download] blacklist " . pfb_stage_publish_failure_note($retval), 2);'),
			'both Blacklist arms must word the failure by what failed');
		$this->assertStringNotContainsString('blacklist extraction failed (tar exit {$retval})', $source);
	}

	/**
	 * Scenario: the refusal log masks control bytes of a member name.
	 *   Given  a staged tree holding a link whose name carries a control byte
	 *   When   finalize refuses it
	 *   Then   the log names the member with the byte shown as "?".
	 */
	public function testARefusedMemberNameHasItsControlBytesMasked(): void
	{
		$staged = "{$this->dir}/staged";
		$this->assertTrue(mkdir($staged, 0755));
		$this->assertNotFalse(file_put_contents("{$staged}/ut1_adult", "adult.example\n"));
		$this->assertTrue(symlink('ut1_adult', "{$staged}/ut1_a\x01b"));

		$this->assertNotSame(0, pfb_blacklist_tar_finalize_staged($staged, 'ut1', 0));

		$logged = (string) @file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringContainsString("refused member 'ut1_a?b'", $logged);
		$this->assertStringNotContainsString("\x01", $logged);
	}

	/**
	 * Scenario: the walk is handed a folder path with a trailing slash.
	 *   Then  the refused member is still named whole.
	 */
	public function testTheRefusedMemberIsNamedWholeWhateverTheFolderSpelling(): void
	{
		$staged = "{$this->dir}/staged";
		$this->assertTrue(mkdir($staged, 0755));
		$this->assertTrue(symlink('/etc/hostname', "{$staged}/ut1_bad"));

		$this->assertSame('ut1_bad', pfb_staged_tree_refused_member($staged, TRUE));
		$this->assertSame('ut1_bad', pfb_staged_tree_refused_member("{$staged}/", TRUE));
	}

	/**
	 * Scenario: a plain file whose name merely ends in "domains".
	 *   Given  a category folder already in service
	 *   And    an archive of plain files holding a category's domains file and a sibling
	 *          named "subdomains"
	 *   When   the Blacklist extraction publishes it
	 *   Then   the publication succeeds and the folder holds the category file only.
	 */
	public function testAPlainFileEndingInDomainsDoesNotRefuseTheArchive(): void
	{
		$this->seedLiveCategory();
		$archive = $this->buildArchive(array(
			'blacklists/adult/domains' => "adult.example\n",
			'blacklists/adult/subdomains' => "sub.adult.example\n",
			'blacklists/shopping/domains' => "shop.example\n",
		));

		$published = $this->publish($archive);

		$this->assertTrue($published, 'a plain file that is not named "domains" must not refuse the archive');
		$this->assertSame(
			array('ut1_adult', 'ut1_shopping'),
			array_values(array_diff($this->entries("{$this->dbdir}/ut1"), array('ut1.update')))
		);
	}

	/**
	 * Scenario: the staged folder cannot be read.
	 *   Given  a path that does not exist
	 *   Then   the walk reports it as refused instead of passing it.
	 */
	public function testAStageThatCannotBeWalkedIsRefused(): void
	{
		$this->assertSame('<unreadable>', pfb_staged_tree_refused_member("{$this->dir}/no-such-stage"));
		$this->assertSame('<unreadable>', pfb_staged_tree_refused_member("{$this->dir}/no-such-stage", TRUE));
	}

	/**
	 * Scenario: a refused member name carries a C1 control character (U+0085, UTF-8 C2 85).
	 *   Then  the log shows it as "?" like the other control bytes.
	 */
	public function testARefusedMemberNameHasItsC1ControlCharactersMasked(): void
	{
		$staged = "{$this->dir}/staged";
		$this->assertTrue(mkdir($staged, 0755));
		$this->assertNotFalse(file_put_contents("{$staged}/ut1_adult", "adult.example\n"));
		$this->assertTrue(symlink('ut1_adult', "{$staged}/ut1_a\xC2\x85b"));

		$this->assertNotSame(0, pfb_blacklist_tar_finalize_staged($staged, 'ut1', 0));

		$logged = (string) @file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringContainsString("refused member 'ut1_a?b'", $logged);
		$this->assertStringNotContainsString("\xC2\x85", $logged);
	}
}
