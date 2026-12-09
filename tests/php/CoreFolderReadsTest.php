<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #4453: no PHP or sh code opens a file in Core's log, GeoIP or ASN folders; it asks Core's API. Every place the
 * package names one of those paths is listed below with why it may: it opens nothing, it asks Core, or the issue that
 * removes it. A new place, or a listed one that no longer names the path, fails. #4450 extends this to writes.
 *
 * A place is a file, the function the name appears in ("(top level)" outside any function; "(shell)" in a sh script)
 * and the path named: a `$pfb` key of one of those paths, the GeoIP share, the ASN table, or a log Core writes.
 */
final class CoreFolderReadsTest extends TestCase
{
	private const NAMES = '/\$pfb\[\'(?:ccdir|geoipshare|dnslog|dnsreplylog|pyerrlog|extraslog|dnsbl_parse_err|ip_parse_err)\'\]'
		. '|pfblockerng_asn\.txt|usr\/local\/share\/GeoIP|\.geoip_isos\b|\b(?:dnsbl|dns_reply|py_error|extras|dnsbl_parsed_error|ip_parsed_error)\.log\b'
		. '|\bmaxmind_ver\b/';

	private const PKG = 'src/usr/local/pkg/pfblockerng/';
	private const WWW = 'src/usr/local/www/pfblockerng/';

	/** Opens nothing: it names the folders, passes them on, or asks Core. */
	private const NAMED = [
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'ccdir\']' => 'defines the folders',
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'geoipshare\']' => 'defines the folders',
		self::PKG . 'pfblockerng.inc :: (top level) :: usr/local/share/GeoIP' => "defines the folders, the local feed folders and the DNS proxy's MaxMind database",
		self::PKG . 'pfblockerng.inc :: pfblockerng_php_pre_deinstall_command :: usr/local/share/GeoIP' => "removes the Unbound chroot's mount point",
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'dnslog\']' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'dnsreplylog\']' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'pyerrlog\']' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'extraslog\']' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'dnsbl_parse_err\']' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: $pfb[\'ip_parse_err\']' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: dnsbl.log' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: dns_reply.log' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: py_error.log' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: extras.log' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: dnsbl_parsed_error.log' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: (top level) :: ip_parsed_error.log' => 'defines the logs',
		self::PKG . 'pfblockerng.inc :: pfb_core_service :: $pfb[\'geoipshare\']' => "passes the folder on Core's command line",
		self::PKG . 'pfblockerng.inc :: pfb_core_service :: $pfb[\'ccdir\']' => "passes the folder on Core's command line",
		self::PKG . 'pfblockerng.inc :: pfb_core_service :: pfblockerng_asn.txt' => "passes the table on Core's command line",
		self::PKG . 'pfblockerng.inc :: pfb_maxmind_version :: maxmind_ver' => 'asks Core (ReadLog)',
		self::WWW . 'pfblockerng_log.php :: (top level) :: $pfb[\'ccdir\']' => "the Logs page's GeoIP type, read through Core (ListLogs, ReadLog)",
		self::WWW . 'pfblockerng_log.php :: (top level) :: dnsbl.log' => "the Logs page's Core logs, read through Core",
		self::WWW . 'pfblockerng_log.php :: (top level) :: dns_reply.log' => "the Logs page's Core logs, read through Core",
		self::WWW . 'pfblockerng_log.php :: (top level) :: py_error.log' => "the Logs page's Core logs, read through Core",
		self::WWW . 'pfblockerng_log.php :: (top level) :: extras.log' => "the Logs page's Core logs, read through Core",
		self::WWW . 'pfblockerng_log.php :: (top level) :: dnsbl_parsed_error.log' => "the Logs page's Core logs, read through Core",
		self::WWW . 'pfblockerng_log.php :: (top level) :: ip_parsed_error.log' => "the Logs page's Core logs, read through Core",
		self::WWW . 'pfblockerng_log.php :: (top level) :: maxmind_ver' => "the Logs page's Core logs, read through Core",
		self::WWW . 'pfblockerng_category_edit.php :: (top level) :: usr/local/share/GeoIP' => 'help text: a local feed path, which Core reads',
		self::PKG . 'pfblockerng.sh :: (shell) :: usr/local/share/GeoIP' => "unmounts the Unbound chroot's mounts of it",
	];

	/** Reads that #4337 (firewall events and Reports through Core) removes with the code they sit in. */
	private const REPORTS = [
		self::PKG . 'pfblockerng.inc :: pfb_asn_lookup :: $pfb[\'geoipshare\']',
		self::PKG . 'pfblockerng.inc :: pfb_daemon_filterlog :: $pfb[\'geoipshare\']',
		self::PKG . 'pfblockerng.inc :: pfb_filter_service :: dnsbl.log',
		self::PKG . 'pfblockerng.inc :: pfb_filter_service :: dns_reply.log',
		self::PKG . 'pfblockerng.inc :: pfb_geoip_generation_read_lock :: $pfb[\'ccdir\']',
		self::PKG . 'pfblockerng.inc :: find_reported_header :: $pfb[\'ccdir\']',
		self::PKG . 'pfblockerng.inc :: pfb_find_reported_headers :: $pfb[\'ccdir\']',
		self::PKG . 'pfblockerng.inc :: pfb_ip_render_query :: $pfb[\'ccdir\']',
		self::WWW . 'pfblockerng_alerts.php :: (top level) :: $pfb[\'dnslog\']',
		self::WWW . 'pfblockerng_alerts.php :: (top level) :: $pfb[\'dnsreplylog\']',
	];

	/** Writes, and the Unbound Python module's log setup, that #4450 (the write check) moves. */
	private const WRITES = [
		self::PKG . 'pfblockerng.inc :: pfb_logger :: $pfb[\'extraslog\']',
		self::PKG . 'pfblockerng.inc :: pfb_unbound_python :: dnsbl.log',
		self::PKG . 'pfblockerng.inc :: pfb_unbound_python :: dns_reply.log',
		self::PKG . 'pfblockerng.inc :: pfb_unbound_python :: py_error.log',
		self::PKG . 'pfb_unbound_include.inc :: (top level) :: dnsbl.log',
		self::PKG . 'pfb_unbound_include.inc :: (top level) :: dns_reply.log',
		self::PKG . 'pfb_unbound_include.inc :: (top level) :: usr/local/share/GeoIP',
	];

	public function testOnlyTheListedPlacesNameCoresFolders(): void
	{
		$listed = [...array_keys(self::NAMED), ...self::REPORTS, ...self::WRITES];
		$found = array_keys(self::places());
		sort($listed);

		$this->assertSame([], array_values(array_diff($found, $listed)),
			"these places name a file in Core's log, GeoIP or ASN folders: ask Core's API instead");
		$this->assertSame([], array_values(array_diff($listed, $found)),
			'these listed places no longer name the path: remove them from the list');
	}

	/** @return array<string, list<int>> each place, with the lines that name the path */
	private static function places(): array
	{
		$root = dirname(__DIR__, 2);
		$places = [];
		$files = explode("\0", trim((string) shell_exec('git -C ' . escapeshellarg($root) . " ls-files -z -- 'src/*.php' 'src/*.inc' 'src/*.sh'"), "\0"));
		foreach ($files as $file) {
			$source = (string) file_get_contents("{$root}/{$file}");
			$lines = str_ends_with($file, '.sh') ? self::shellLines($source) : self::phpLines($source);
			foreach ($lines as $n => [$where, $code]) {
				if (preg_match_all(self::NAMES, $code, $m) > 0) {
					foreach (array_unique($m[0]) as $name) {
						$places["{$file} :: {$where} :: {$name}"][] = $n;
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
			$first = substr_count($code, "\n") + 1;
			$code .= $text;
			for ($l = $first, $last = substr_count($code, "\n") + 1; $l <= $last; $l++) {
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
