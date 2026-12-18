<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A feed whose download fails keeps its last good list at any failure count, within and past the
 * Download Failure Threshold and at a threshold of 0: the saved download ('.orig') is reprocessed,
 * else the staged list is kept as published (DNSBL: only a list staged for the current generation).
 * With neither (a first-ever failure) nothing is published, and no feed is removed: an IP feed's
 * recompute snapshot stays and no recompute is requested. A kept DNSBL list is published like a
 * reused one (its configured manifest row, group list, verbatim entry count added to the running
 * count) and the row goes no further, as on every path that does not reprocess the download. Each
 * path says in the log which list it keeps.
 *
 * The failure branches of the DNSBL and IP loops live inside sync_package_pfblockerng() and are
 * eval-extracted verbatim from the real source (house precedent: DnsblFeedLineRoutingTest), from
 * the failure-ledger call to the success branch that clears the retry marker.
 */
final class FeedFailureKeepLastGoodTest extends TestCase
{
	/** @var array<string, string> loop => region */
	private static array $regions = [];

	private string $dir = '';
	private array $savedPfb = [];

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		if ($src === FALSE) {
			throw new RuntimeException('test bootstrap: failed to read pfblockerng_apply.inc');
		}
		$n = preg_match_all(
			"/pfb_download_ledger_failure\\('(?:dnsbl|ip)', \\\$alias, \\\$header, \\\$pfb\\['dbdir'\\]\\);\\n((?:(?!pfb_download_ledger_failure).)*?)"
			. "\\n\\t+else \\{\\n(?:\\t+\\/\\/[^\\n]*\\n)*\\t+unlink_if_exists\\(\"\\{\\\$pfbfolder\\}\\/\\{\\\$header\\}\\.fail\"\\);/s",
			$src,
			$m
		);
		if ($n !== 2) {
			throw new RuntimeException("test bootstrap: expected the DNSBL and IP failure branches, found {$n}");
		}
		// Each region closes the download-failure block it starts inside: open it again.
		foreach (['dnsbl' => $m[1][0], 'ip' => $m[1][1]] as $loop => $region) {
			self::$regions[$loop] = "foreach ([0] as \$pfb_test_iter) {\nif (TRUE) {\n{$region}\n\$reached = TRUE;\n}\n";
		}
	}

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_keep_last_good_' . getmypid() . '_' . uniqid();
		foreach (['folder', 'orig', 'snap'] as $sub) {
			mkdir("{$this->dir}/{$sub}", 0755, TRUE);
		}
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['snapdir'] = "{$this->dir}/snap";
		$GLOBALS['pfb']['origdir'] = "{$this->dir}/orig";
		// The package script, reduced to a recorder of its arguments.
		$GLOBALS['pfb']['script'] = "{$this->dir}/pfblockerng.sh";
		file_put_contents($GLOBALS['pfb']['script'], "#!/bin/sh\necho \"\$@\" >> {$this->dir}/script.calls\n");
		chmod($GLOBALS['pfb']['script'], 0755);
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	/**
	 * Runs one failure branch for the feed "feed" after its download failed.
	 *
	 * @param array{logging?: string, mode?: string, top1m?: string|null, count?: int} $settings the DNSBL row's settings and the running entry count
	 * @return array<string, mixed> what the branch published, removed and logged
	 */
	private function failDownload(string $loop, bool $withinThreshold, bool $orig, bool $staged, bool $currentGeneration, array $settings = []): array
	{
		global $pfb;
		$header = 'feed';
		$pfbfolder = "{$this->dir}/folder";
		$file_dwn = "{$this->dir}/orig/{$header}";
		if ($withinThreshold) {
			touch("{$pfbfolder}/{$header}.fail");
		}
		if ($orig) {
			file_put_contents("{$file_dwn}.orig", "198.51.100.1\n");
		}
		if ($staged) {
			file_put_contents("{$pfbfolder}/{$header}.txt", "198.51.100.1\n198.51.100.2\n");
		}
		$txt_exists = $staged;
		$staging_current_generation = $currentGeneration;
		$header_esc = escapeshellarg($header);
		$elog = '';
		$pfbadv = TRUE;
		$alias = $loop === 'dnsbl' ? 'DNSBL_Test' : 'pfB_Test_v4';
		$row = ['header' => $header, 'state' => 'Enabled'];
		$logging_type = $settings['logging'] ?? '1';
		$custom = FALSE;
		$mode = $settings['mode'] ?? 'deny';
		$filter_top1m = $settings['top1m'] ?? NULL;
		$logtab = '';
		$lists_dnsbl_all = [];
		$pfb_py_feeds = [];
		$alias_cnt = $settings['count'] ?? 0;
		// An IP feed's recompute snapshot from its last good list; nothing has asked for a recompute yet.
		$snapshot = pfb_ip_recompute_snapshot_path($pfb['snapdir'], $header);
		file_put_contents($snapshot, "198.51.100.1\n");
		$pfb['repcheck'] = FALSE;
		$orig_content_stale = FALSE;
		$reached = FALSE;
		eval(self::$regions[$loop]);
		return [
			'restored'  => $orig_content_stale,
			'manifest'  => $pfb_py_feeds === [] ? FALSE : $pfb_py_feeds,
			'lists'     => $lists_dnsbl_all,
			'count'     => $alias_cnt,
			'removed'   => str_contains((string) @file_get_contents("{$this->dir}/script.calls"), 'remove'),
			'staged'    => file_exists("{$pfbfolder}/{$header}.txt"),
			'processed' => $reached,
			'snapshot'  => file_exists($snapshot) && $pfb['repcheck'] === FALSE,
			'logged'    => trim(preg_replace('/^\S+ \S+ /m', '', (string) @file_get_contents($pfb['log']))),
		];
	}

	/** @return array<string, array{string, bool, bool, bool, bool, array<string, mixed>}> */
	public static function failureProvider(): array
	{
		$none = ['restored' => FALSE, 'manifest' => FALSE, 'lists' => [], 'count' => 0, 'removed' => FALSE];
		// Reprocessed from the previous download: the row goes on to parse it.
		$restored = array_replace($none, ['restored' => TRUE, 'staged' => TRUE, 'processed' => TRUE, 'snapshot' => TRUE]);
		$dnsblRestored = $restored + ['logged' => 'Restoring previously downloaded file'];
		$ipRestored = $restored + ['logged' => 'Restoring previously downloaded file contents...'];
		// Left as staged, published by nothing further in this pass (the IP alias build reads the staged list).
		$kept = $none + ['staged' => TRUE, 'processed' => FALSE, 'snapshot' => TRUE, 'logged' => ''];
		// DNSBL keeps the row published exactly as a reused list: manifest row, group list, entry count.
		$published = array_replace($kept, [
			'manifest' => [['header' => 'feed', 'group' => 'DNSBL_Test', 'log' => '1', 'provenance' => 'feed']],
			'lists'    => ['feed.txt'],
			'count'    => 2,
			'logged'   => 'Keeping the published list',
		]);
		// IP keeps the staged list in its alias and says so, as DNSBL does.
		$ipKept = array_replace($kept, ['logged' => 'Keeping the published list']);
		$nothing = $none + ['staged' => FALSE, 'processed' => FALSE, 'snapshot' => TRUE, 'logged' => ''];
		return [
			// loop, within threshold (always at threshold 0), .orig, staged .txt, staged for the current generation => outcome
			'DNSBL past threshold keeps its download'          => ['dnsbl', FALSE, TRUE, TRUE, TRUE, $dnsblRestored],
			'DNSBL past threshold keeps its staged list'       => ['dnsbl', FALSE, FALSE, TRUE, TRUE, $published],
			'DNSBL within threshold keeps its download'        => ['dnsbl', TRUE, TRUE, TRUE, TRUE, $dnsblRestored],
			'DNSBL within threshold keeps its staged list'     => ['dnsbl', TRUE, FALSE, TRUE, TRUE, $published],
			'DNSBL stale staged list publishes nothing'        => ['dnsbl', FALSE, FALSE, TRUE, FALSE, $kept],
			'DNSBL first-ever failure publishes nothing'       => ['dnsbl', TRUE, FALSE, FALSE, TRUE, $nothing],
			'IP past threshold keeps its download'             => ['ip', FALSE, TRUE, TRUE, TRUE, $ipRestored],
			'IP past threshold keeps its staged list'          => ['ip', FALSE, FALSE, TRUE, TRUE, $ipKept],
			'IP within threshold keeps its download'           => ['ip', TRUE, TRUE, TRUE, TRUE, $ipRestored],
			'IP within threshold keeps its staged list'        => ['ip', TRUE, FALSE, TRUE, TRUE, $ipKept],
			'IP first-ever failure publishes nothing'          => ['ip', TRUE, FALSE, FALSE, TRUE, $nothing],
		];
	}

	#[DataProvider('failureProvider')]
	public function testAFailedDownloadKeepsTheLastGoodList(string $loop, bool $withinThreshold, bool $orig, bool $staged, bool $currentGeneration, array $expected): void
	{
		$this->assertSame($expected, $this->failDownload($loop, $withinThreshold, $orig, $staged, $currentGeneration));
	}

	/** A kept DNSBL list keeps its row's settings in the manifest and adds to the entries counted so far. */
	public function testAKeptDnsblListPublishesItsConfiguredRow(): void
	{
		$result = $this->failDownload('dnsbl', FALSE, FALSE, TRUE, TRUE, ['logging' => '2', 'mode' => 'permit', 'top1m' => 'on', 'count' => 7]);
		$this->assertSame(
			[['header' => 'feed', 'group' => 'DNSBL_Test', 'log' => '2', 'provenance' => 'feed', 'mode' => 'permit', 'top1m' => TRUE]],
			$result['manifest']
		);
		$this->assertSame(9, $result['count'], 'the kept list adds its 2 entries to the 7 counted before it');
	}
}
