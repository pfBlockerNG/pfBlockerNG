<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #4453: no PHP or sh code opens a file in Core's log, GeoIP or ASN folders; it asks Core's API. Every place the
 * package names one of those paths is listed below with why it may: it opens nothing, it asks Core, or the issue that
 * removes it. A new place, a listed one that no longer names the path, or a listed one that names it on more or fewer
 * lines than listed (LINES; one unless it says otherwise) fails. #4450 extends this to writes: no line that names one of Core's
 * folders by its full path writes there (WRITE), but the places MAY_WRITE lists.
 *
 * A place is a file, the function the name appears in ("(top level)" outside any function; "(shell)" in a sh script)
 * and the path named: a `$pfb` key of one of those paths, the GeoIP share, the ASN table, or a log Core writes.
 *
 * issue #4450: Core's database folder ($pfb['dbdir'], /var/db/pfblockerng/core) is in the inventory too; the folder above it,
 * $pfb['pkgdbdir'], is root's (the settings snapshots the released packages restore). The driver's own files
 * live in $pfb['outpostdir'], so a place that names Core's database folder either reads it or hands it to Core.
 */
final class CoreFolderReadsTest extends TestCase
{
	private const NAMES = '/(?:\$pfb|\$GLOBALS\s*\[\s*[\'"]pfb[\'"]\s*\])\s*\[\s*[\'"](?:ccdir|geoipshare|corelogdir|dnslog|dnsreplylog|pyerrlog|dnsbl_parse_err|ip_parse_err|ip_blocklog|ip_permitlog|ip_matchlog|unilog|dbdir|core_state|coreshare)[\'"]\s*\]'
		. '|pfblockerng_asn\.txt|usr\/local\/share\/(?:GeoIP|pfb_core)|\.geoip_isos\b|\b(?:dnsbl|dns_reply|py_error|dnsbl_parsed_error|ip_parsed_error|ip_block|ip_permit|ip_match|unified)\.log\b'
		. '|\bmaxmind_ver\b|\/var\/db\/pfblockerng\/core\b'
		// issue #4450: Core's folders spelled under root's, or at the top where 4.0 kept them
		. '|pkgdbdir[\'"]\s*\]\s*(?:\}|\.\s*[\'"])?\/(?:core|deny|permit|match|native|original|dnsbl|dnsblorig|ET|ut1|shallalist)\b'
		. '|\/var\/db\/pfblockerng\/(?:deny|permit|match|native|original|dnsbl|dnsblorig|ET|ut1|shallalist)\b/';

	private const PKG = 'src/usr/local/pkg/pfblockerng/';
	private const WWW = 'src/usr/local/www/pfblockerng/';

	/** Opens nothing: it names the folders, passes them on, or asks Core. */
	private const NAMED = [
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'ccdir\']' => 'defines the folders',
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'geoipshare\']' => 'defines the folders',
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'coreshare\']' => 'defines the folders',
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'core_state\']' => 'defines the folders',
		self::PKG . 'pfblockerng.inc :: pfb_core_service :: $pfb[\'core_state\']' => "passes Core its state folder",
		self::PKG . 'pfblockerng.inc :: pfb_core_run_hooks :: $pfb[\'core_state\']' => "passes the hooks' one-shot Core's state folder (issue #5692)",
		self::PKG . 'pfblockerng.inc :: pfb_core_prepare_dnsbl_upgrade :: $pfb[\'core_state\']' => "checks state ownership and passes the folder to the DNSBL preparation command",
		self::PKG . 'pfblockerng.inc :: pfb_core_prepare_dnsbl_upgrade :: $pfb[\'dbdir\']' => "passes Core's local list and resource folders to the DNSBL preparation command",
		self::PKG . 'pfblockerng.inc :: pfb_core_install_remove :: $pfb[\'dbdir\']' => "the removal of Core's install, once Core has stopped",
		self::PKG . 'pfblockerng.inc :: pfb_core_install_remove :: $pfb[\'corelogdir\']' => "the removal of Core's install, once Core has stopped",
		self::PKG . 'pfblockerng.inc :: pfb_core_install_remove :: $pfb[\'core_state\']' => "the removal of Core's install, once Core has stopped",
		self::PKG . 'pfblockerng.inc :: pfb_core_install_remove :: $pfb[\'coreshare\']' => "the removal of Core's install, once Core has stopped",
		self::PKG . 'pfblockerng.inc :: pfblockerng_php_pre_deinstall_command :: $pfb[\'dbdir\']' => "the removal names Core's subfolder to leave it while Core runs",
		self::PKG . 'pfblockerng.inc :: pfblockerng_php_pre_deinstall_command :: $pfb[\'corelogdir\']' => "the removal names Core's subfolder to leave it while Core runs",
		// the retired python module's mount hook, shipped while a box's unbound.conf still names the module (pfblockerng.sh
		// dnsbl_cache_keeps()): its own logs in root's /var/log/pfblockerng, not Core's core/, and the old shared GeoIP folder
		self::PKG . 'pfb_unbound_include.inc :: (top level) :: dnsbl.log' => "the retired python module's log in root's log folder",
		self::PKG . 'pfb_unbound_include.inc :: (top level) :: dns_reply.log' => "the retired python module's log in root's log folder",
		self::PKG . 'pfb_unbound_include.inc :: (top level) :: usr/local/share/GeoIP' => "the retired python module's read-only mount of the old shared folder",
		self::PKG . 'pfblockerng.inc :: (top level) :: usr/local/share/pfb_core' => "defines the folders, the local feed folders and the DNS proxy's MaxMind database",
		self::PKG . 'pfblockerng.inc :: pfblockerng_php_pre_deinstall_command :: usr/local/share/GeoIP' => "removes the Unbound chroot's mount point",
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'dnslog\']' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'dnsreplylog\']' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'pyerrlog\']' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'corelogdir\']' => 'defines the logs, and the folder the Outpost makes for Core (issue #4229)',
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'dnsbl_parse_err\']' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'ip_parse_err\']' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: dnsbl.log' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'ip_blocklog\']' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'ip_permitlog\']' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'ip_matchlog\']' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'unilog\']' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: ip_block.log' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: ip_permit.log' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: ip_match.log' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: unified.log' => 'defines the logs',
		self::WWW . 'pfblockerng_alerts.php :: (top level) :: $pfb[\'dnslog\']' => 'read through Core (pfb_core_log())',
		self::WWW . 'pfblockerng_alerts.php :: (top level) :: $pfb[\'dnsreplylog\']' => 'read through Core (pfb_core_log())',
		self::WWW . 'pfblockerng_alerts.php :: (top level) :: $pfb[\'ip_blocklog\']' => 'read through Core (pfb_core_log())',
		self::WWW . 'pfblockerng_alerts.php :: (top level) :: $pfb[\'ip_permitlog\']' => 'read through Core (pfb_core_log())',
		self::WWW . 'pfblockerng_alerts.php :: (top level) :: $pfb[\'ip_matchlog\']' => 'read through Core (pfb_core_log())',
		self::WWW . 'pfblockerng_alerts.php :: (top level) :: $pfb[\'unilog\']' => 'read through Core (pfb_core_log())',
		self::WWW . 'pfblockerng_log.php :: (top level) :: ip_block.log' => "the Logs page's Core logs, read through Core",
		self::WWW . 'pfblockerng_log.php :: (top level) :: ip_permit.log' => "the Logs page's Core logs, read through Core",
		self::WWW . 'pfblockerng_log.php :: (top level) :: ip_match.log' => "the Logs page's Core logs, read through Core",
		self::WWW . 'pfblockerng_log.php :: (top level) :: unified.log' => "the Logs page's Core logs, read through Core",
		self::PKG . 'pfblockerng.inc :: (top level) :: dns_reply.log' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: py_error.log' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: dnsbl_parsed_error.log' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: ip_parsed_error.log' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: pfb_core_service :: $pfb[\'geoipshare\']' => "passes the folder on Core's command line",
		self::PKG . 'pfblockerng.inc :: pfb_core_service :: $pfb[\'ccdir\']' => "passes the folder on Core's command line",
		self::PKG . 'pfblockerng.inc :: pfb_core_service :: pfblockerng_asn.txt' => "passes the table, and the package's copy Core starts it from, on Core's command line",
		self::PKG . 'pfblockerng.inc :: pfb_core_service :: $pfb[\'coreshare\']' => "passes the Outpost the folder to make and hand to Core's account (issue #4229)",
		self::PKG . 'pfblockerng.inc :: pfb_core_service :: usr/local/share/pfb_core' => "passes the table on Core's command line (issue #4450)",
		self::PKG . 'pfblockerng.inc :: pfb_core_service :: usr/local/share/GeoIP' => "passes the old share Core moves its GeoIP from (issue #4450)",
		self::PKG . 'pfblockerng_extra.inc :: pfb_geoip_share_feed_migrate :: usr/local/share/GeoIP' => "rewrites a stored local feed path that names Core's old GeoIP (issue #4450)",
		self::PKG . 'pfblockerng_extra.inc :: pfb_geoip_share_feed_migrate :: usr/local/share/pfb_core' => "rewrites a stored local feed path to Core's new GeoIP (issue #4450)",
		self::PKG . 'pfblockerng.inc :: pfb_maxmind_version :: maxmind_ver' => 'asks Core (ReadLog)',
		self::WWW . 'pfblockerng_log.php :: (top level) :: $pfb[\'ccdir\']' => "the Logs page's GeoIP type, read through Core (ListLogs, ReadLog)",
		self::WWW . 'pfblockerng_log.php :: (top level) :: dnsbl.log' => "the Logs page's Core logs, read through Core",
		self::WWW . 'pfblockerng_log.php :: (top level) :: dns_reply.log' => "the Logs page's Core logs, read through Core",
		self::WWW . 'pfblockerng_log.php :: (top level) :: py_error.log' => "the Logs page's Core logs, read through Core",
		self::WWW . 'pfblockerng_log.php :: (top level) :: $pfb[\'corelogdir\']' => "the Logs page's Core logs, read through Core",
		self::PKG . 'pfblockerng.inc :: pfb_core_service :: $pfb[\'corelogdir\']' => "passes Core its log folder and main log (issue #4450), and the Outpost the folder to make and hand to Core's account (issue #4229)",
		self::WWW . 'pfblockerng_log.php :: (top level) :: dnsbl_parsed_error.log' => "the Logs page's Core logs, read through Core",
		self::WWW . 'pfblockerng_log.php :: (top level) :: ip_parsed_error.log' => "the Logs page's Core logs, read through Core",
		self::WWW . 'pfblockerng_log.php :: (top level) :: maxmind_ver' => "the Logs page's Core logs, read through Core",
		self::PKG . 'pfblockerng.sh :: (shell) :: usr/local/share/GeoIP' => "unmounts the Unbound chroot's mounts of it",
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'dbdir\']' => "defines Core's database folder and its lists",
		self::PKG . 'pfblockerng.inc :: (top level) :: /var/db/pfblockerng/core' => "the folders a file:// feed may sit in, which the Outpost's localfeed job holds (issue #4454)",
		self::PKG . 'pfblockerng.inc :: (top level) :: pkgdbdir\']}/core' => "Core's database folder, defined under root's",
		self::PKG . 'pfblockerng_extra.inc :: pfb_core_db_feed_migrate :: /var/db/pfblockerng/core' => "rewrites a stored local feed path to Core's subfolder (issue #4450)",
		self::PKG . 'pfblockerng.inc :: pfb_feed_local_dirs :: $pfb[\'dbdir\']' => "the folders a file:// feed may sit in, which the Outpost's localfeed job holds (issue #4454)",
		self::PKG . 'pfblockerng.inc :: pfb_core_service :: $pfb[\'dbdir\']' => "passes the folder on Core's command line, and the Outpost the folder to make and hand to Core's account (issue #4229)",
		self::PKG . 'pfblockerng_reputation_page.inc :: (top level) :: /var/db/pfblockerng/core' => 'help text',
		self::WWW . 'pfblockerng_log.php :: (top level) :: $pfb[\'dbdir\']' => "the Logs page's Core types, read through Core (ListLogs, ReadLog)",
	];

	/**
	 * A full path in one of Core's folders (issue #4450): a `$pfb` key of one of them or of a folder or file in them, or a literal
	 * path in one, also spelled under root's folders or at the top where 4.0 kept Core's data. The write check reads every line
	 * for these, not only the places NAMES lists: root reads Core's lists in many more places than it names Core's logs.
	 */
	private const CORE_PATH = '/(?:\$pfb|\$GLOBALS\s*\[\s*[\'"]pfb[\'"]\s*\])\s*\[\s*[\'"](?:ccdir|geoipshare|corelogdir|dnslog|dnsreplylog|pyerrlog'
		. '|dnsbl_parse_err|ip_parse_err|ip_blocklog|ip_permitlog|ip_matchlog|unilog|dbdir|core_state|coreshare|dnsbl_snapshot|etdir|nativedir|denydir|matchdir|matchgendir|permitdir|origdir'
		. '|snapdir|dnsdir|dnsorigdir|master)[\'"]\s*\]'
		. '|\/var\/(?:db|log)\/pfblockerng\/core(?![\w.])|\/usr\/local\/(?:etc|share)\/pfb_core\b'
		. '|(?:pkgdbdir|logdir)[\'"]\s*\]\s*(?:\}|\.\s*[\'"])?\/core(?![\w.])'
		. '|pkgdbdir[\'"]\s*\]\s*(?:\}|\.\s*[\'"])?\/(?:deny|permit|match|native|original|dnsbl|dnsblorig|ET|ut1|shallalist)\b'
		. '|\/var\/db\/pfblockerng\/(?:deny|permit|match|native|original|dnsbl|dnsblorig|ET|ut1|shallalist)\b/';

	/**
	 * A write: a PHP call that writes or removes, or a sh command or redirection that does, also inside a string handed to exec()
	 * (a read through a command is none). fopen() counts whatever its mode: #4453 has root open none of Core's files.
	 */
	private const WRITE = '/\b(?:file_put_contents|fopen|fwrite|touch|mkdir|safe_mkdir|rename|unlink|unlink_if_exists|rmdir|rmdir_recursive'
		. '|pfb_remove_nofollow|pfb_remove_all_but|chmod|chown|chgrp|copy|tempnam|symlink|link)\s*\(|\bnew\s+(?:SQLite3|PDO)\b'
		. '|(?:^\s*|[;&|("\'`]\s*|\/s?bin\/)(?:rm|mkdir|mv|cp|tee|touch|chown|chmod|ln|install|truncate)\s'
		. '|\bfind\b.*\s-delete\b|(?:\bsed|\[\'sed\'\]\})\s+-i\b|\btar\b.*\s-C\s|(?:^|\s|\d)>>?\s*(?!&|\/dev\/null)["\'$\/{]/';

	/**
	 * The lines that write and name one of Core's folders, each allowed by its exact code in its file and function: the removal
	 * names Core's subfolders to leave them while Core runs. One write goes through a variable the check cannot see: the removal's
	 * step after Core stops (pfb_core_install_remove()). The Outpost, not rc start, makes the folders Core starts in (issue #4229).
	 */
	private const MAY_WRITE = [
		self::PKG . 'pfblockerng.inc :: pfblockerng_php_pre_deinstall_command' => ["pfb_remove_all_but(\$pfb['pkgdbdir'], \$pfb['dbdir']);",
			"pfb_remove_all_but(\$pfb['logdir'], \$pfb['corelogdir']);"],
	];

	/** The listed places that name the path on more than one line, and on how many. */
	private const LINES = [
		self::PKG . 'pfblockerng.inc :: (top level) :: usr/local/share/pfb_core' => 4,
		self::PKG . 'pfblockerng.inc :: pfb_core_service :: pfblockerng_asn.txt' => 2,
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'corelogdir\']' => 10,
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'coreshare\']' => 2,
		self::PKG . 'pfblockerng.inc :: pfb_core_service :: $pfb[\'corelogdir\']' => 3,
		self::PKG . 'pfblockerng.sh :: (shell) :: usr/local/share/GeoIP' => 2,
		self::PKG . 'pfb_unbound_include.inc :: (top level) :: dnsbl.log' => 2,
		self::PKG . 'pfb_unbound_include.inc :: (top level) :: dns_reply.log' => 2,
		self::WWW . 'pfblockerng_alerts.php :: (top level) :: $pfb[\'dnslog\']' => 3,
		self::WWW . 'pfblockerng_alerts.php :: (top level) :: $pfb[\'ip_blocklog\']' => 2,
		self::WWW . 'pfblockerng_alerts.php :: (top level) :: $pfb[\'ip_permitlog\']' => 2,
		self::WWW . 'pfblockerng_alerts.php :: (top level) :: $pfb[\'ip_matchlog\']' => 2,
		self::WWW . 'pfblockerng_alerts.php :: (top level) :: $pfb[\'unilog\']' => 2,
		self::WWW . 'pfblockerng_alerts.php :: (top level) :: $pfb[\'dnsreplylog\']' => 3,
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'dbdir\']' => 11,
		self::PKG . 'pfblockerng.inc :: (top level) :: /var/db/pfblockerng/core' => 3,
		self::PKG . 'pfblockerng.inc :: pfb_core_service :: $pfb[\'dbdir\']' => 3,
		self::PKG . 'pfblockerng_reputation_page.inc :: (top level) :: /var/db/pfblockerng/core' => 4,
		self::WWW . 'pfblockerng_log.php :: (top level) :: $pfb[\'dbdir\']' => 3,
	];

	public function testOnlyTheListedPlacesNameCoresFolders(): void
	{
		$listed = [];
		foreach (array_keys(self::NAMED) as $place) {
			$listed[$place] = self::LINES[$place] ?? 1;
		}
		$found = array_map('count', self::places(self::NAMES));

		$this->assertSame([], array_keys(array_diff_key($found, $listed)),
			"these places name a file in Core's log, GeoIP or ASN folders: ask Core's API instead");
		$this->assertSame([], array_keys(array_diff_key($listed, $found)),
			'these listed places no longer name the path: remove them from the list');
		$this->assertSame([], array_diff_assoc(array_intersect_key($found, $listed), $listed),
			'these places name the path on another number of lines than listed (LINES): a new line asks Core instead');
		$this->assertSame([], array_diff_key(self::LINES, $listed), 'LINES names a place that is not listed');
	}

	/** Core's folders spelled under root's, or at the top where 4.0 kept them, name Core's data too (issue #4450). */
	public function testCoresFoldersSpelledUnderRootsAreFound(): void
	{
		foreach (["\"{\$pfb['pkgdbdir']}/core\"", "\$pfb['pkgdbdir'] . '/deny'", "'/var/db/pfblockerng/permit/x.txt'"] as $code) {
			$this->assertSame(1, preg_match(self::NAMES, $code), "{$code} is not found");
		}
		$this->assertSame(0, preg_match(self::NAMES, "\"{\$pfb['pkgdbdir']}/settings-4.1.xml\""), "root's own file is root's");
	}

	/** No line that names one of Core's folders by its full path writes there, but the places MAY_WRITE lists (issue #4450). */
	public function testNothingWritesInCoresFoldersButTheListedPlaces(): void
	{
		$writes = [];
		$allowed = [];
		foreach (self::places(self::CORE_PATH) as $place => $codes) {
			$where = substr($place, 0, strrpos($place, ' :: '));
			foreach ($codes as $n => $code) {
				if (preg_match(self::WRITE, $code) !== 1) {
					continue;
				}
				if (in_array(trim($code), self::MAY_WRITE[$where] ?? [], TRUE)) {
					$allowed[$where][trim($code)] = TRUE;
				} else {
					$writes["{$place} (line {$n})"] = trim($code);
				}
			}
		}
		$this->assertSame([], $writes, "these lines write in Core's folders: Core writes there, or asks the driver's removal step");
		foreach (self::MAY_WRITE as $where => $codes) {
			$this->assertSame($codes, array_keys($allowed[$where] ?? []), "MAY_WRITE lists a line {$where} no longer has");
		}
	}

	/** The write check finds the writes it is for. */
	public function testAWriteIsFound(): void
	{
		foreach (['rmdir_recursive("{$pfb[\'dbdir\']}");', "file_put_contents(\$pfb['corelogdir'] . '/x', 'y');",
			'/bin/mkdir -p {$dbdir}', "rm -rf /var/db/pfblockerng/core/deny", "echo x > /usr/local/share/pfb_core/x",
			'exec("rm -rf {$pfb[\'dbdir\']}/x");', 'mwexec("/usr/bin/find {$pfb[\'dbdir\']} -delete");', 'exec("/usr/bin/tar -xf a -C {$d}");',
			'exec("/usr/bin/install -m 0644 a {$d}/x");', 'exec("{$pfb[\'sed\']} -i \'\' -e d {$d}/x");', 'exec("/usr/bin/truncate -s 0 {$d}");',
			'$db = new SQLite3("{$d}/x.sqlite");', 'safe_mkdir($d);', "\tmkdir -p \"\$d\""] as $code) {
			$this->assertSame(1, preg_match(self::WRITE, $code), "{$code} is not found");
		}
		foreach (["'db-dir' => \$pfb['dbdir'],", '$x->dbdir', 'tail -F {$pfb[\'dnslog\']} >/dev/null 2>&1', '<code>/var/db/pfblockerng/core</code>'] as $code) {
			$this->assertSame(0, preg_match(self::WRITE, $code), "{$code} is found");
		}
	}

	/** Every spelling of Core's folders and files is one the write check sees (issue #4450). */
	public function testEveryCorePathIsFound(): void
	{
		foreach (["\$pfb['denydir']", "\$pfb['matchgendir']", "\$pfb['origdir']", "\$pfb['master']", "\$pfb['dnsbl_snapshot']",
			"'/usr/local/etc/pfb_core/settings.json'", "'/var/log/pfblockerng/core/dnsbl.log'", "\"{\$pfb['logdir']}/core\"",
			"\$pfb['logdir'] . '/core'", "'/var/db/pfblockerng/core'", "'/usr/local/share/pfb_core'"] as $code) {
			$this->assertSame(1, preg_match(self::CORE_PATH, $code), "{$code} is not found");
		}
		foreach (["'/var/log/pfblockerng/core.log'", "\$pfb['logdir'] . '/pfblockerng.log'", "\"{\$pfb['pkgdbdir']}/settings-4.1.xml\""] as $code) {
			$this->assertSame(0, preg_match(self::CORE_PATH, $code), "{$code} is root's");
		}
	}

	/** A `$pfb` key spelled with double quotes or spaces names the same folder. */
	public function testAKeySpelledAnotherWayIsStillFound(): void
	{
		foreach (['$pfb["ccdir"]', "\$pfb[ 'ccdir' ]", '$pfb[ "geoipshare" ]', '$pfb ["ccdir"]'] as $code) {
			$this->assertSame(1, preg_match(self::NAMES, $code), "{$code} is not found");
		}
	}

	/** @return array<string, array<int, string>> each place whose lines match $pattern, with those lines' code by line number */
	private static function places(string $pattern): array
	{
		$root = dirname(__DIR__, 2);
		$places = [];
		$files = explode("\0", trim((string) shell_exec('git -C ' . escapeshellarg($root) . " ls-files -z -- 'src/*.php' 'src/*.inc' 'src/*.sh'"), "\0"));
		foreach ($files as $file) {
			$source = (string) file_get_contents("{$root}/{$file}");
			$lines = str_ends_with($file, '.sh') ? self::shellLines($source) : self::phpLines($source);
			foreach ($lines as $n => [$where, $code]) {
				if (preg_match_all($pattern, $code, $m) > 0) {
					// one spelling per key, whatever its quotes and spaces
					$names = preg_replace('/^(?:\$pfb|\$GLOBALS\s*\[\s*[\'"]pfb[\'"]\s*\])\s*\[\s*[\'"](\w+)[\'"]\s*\]$/', '$pfb[\'$1\']', $m[0]);
					foreach (array_unique($names) as $name) {
						$places["{$file} :: {$where} :: {$name}"][$n] = $code;
					}
				}
			}
		}
		return $places;
	}

	/** @return array<int, array{string, string}> each line of a sh script outside its comments */
	private static function shellLines(string $source): array
	{
		$lines = [];
		foreach (explode("\n", $source) as $i => $line) {
			if (!str_starts_with(ltrim($line), '#')) {
				$lines[$i + 1] = ['(shell)', $line];
			}
		}
		return $lines;
	}

	/** @return array<int, array{string, string}> each line of PHP code with comments blanked, and the function it is in */
	private static function phpLines(string $source): array
	{
		$code = '';
		$in = [];	// line => function
		$fn = NULL;
		$fnDepth = NULL;
		$depth = 0;
		$pending = $expect = FALSE;
		$name = NULL;
		$line = 1;
		foreach (token_get_all($source) as $t) {
			$id = is_array($t) ? $t[0] : NULL;
			$text = is_array($t) ? $t[1] : $t;
			if ($id === T_COMMENT || $id === T_DOC_COMMENT) {
				$text = str_repeat("\n", substr_count($text, "\n"));
			}
			if ($id === T_FUNCTION) {
				$pending = $expect = TRUE;
				$name = NULL;
			} elseif ($expect && $id === T_STRING) {
				$name = $text;
				$expect = FALSE;
			} elseif ($expect && $id !== T_WHITESPACE && $text !== '&') {
				$expect = FALSE;
			}
			if ($t === '{' || $id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) {
				$depth++;
				if ($pending && $t === '{') {
					$pending = FALSE;
					if ($fn === NULL) {
						$fn = $name ?? '(closure)';
						$fnDepth = $depth;
					}
				}
			} elseif ($t === '}') {
				if ($depth === $fnDepth) {
					$fn = $fnDepth = NULL;
				}
				$depth--;
			} elseif ($t === ';' && $pending) {
				$pending = FALSE;	// an abstract or interface method
			}
			$first = $line;
			$code .= $text;
			$line += substr_count($text, "\n");
			for ($l = $first, $last = $line; $l <= $last; $l++) {
				$in[$l] ??= $fn ?? '(top level)';
			}
		}
		$lines = [];
		foreach (explode("\n", $code) as $i => $line) {
			$lines[$i + 1] = [$in[$i + 1], $line];
		}
		return $lines;
	}
}
