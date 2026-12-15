<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #4450: root writes nothing under Core's folders. These writers and cleanups are gone, because nothing reads what
 * they write, Core already does the same to its own files, or they only served an upgrade from 3.x (4.0 is the only
 * upgrade source, owner decision 2026-12-07). Each pattern must name nothing in the shipped PHP or sh code.
 */
final class CoreFolderDeadWritersTest extends TestCase
{
	/** @return array<string, array{0: string}> a retired writer or cleanup, as the code would name it */
	public static function retired(): array
	{
		return [
			// Core rebuilds every custom list from the settings projection on each Update; no flag is read.
			'the custom-list rebuild flags'            => ['/_custom[^"\'\s]*\.update/'],
			'the custom-list flag writer'              => ['/\bpfb_core_custom_list_flag\b/'],
			// Core rebuilds the TOP1M whitelist before each DNSBL build; no flag is read.
			'the TOP1M rebuild flag'                   => ['/top-1m\.update|\bpfb_top1m_settings_reprocess\b/'],
			// Core takes the suppression lists from the settings projection; nothing reads the files.
			'the suppression files'                    => ['/pfbsuppression|pfbdnsblsuppression|\bsupptxt\b|\bdnsbl_supptxt\b/'],
			'the suppression file writer'              => ['/\bpfb_create_suppression_file\b/'],
			// Core drops its TOP1M validators itself when the provider changes, and owns its staging files.
			'the TOP1M validator invalidation'         => ['/\bpfb_top1m_invalidate_baseline\b/'],
			'the TOP1M validators in Core\'s folder'   => ['/\$pfb\[\'dbdir\'\]\}\/(?:top-1m\.csv\.zip|\.pfbtop1m_)/'],
			// Core drops a stale probe body itself.
			'the probe-body purge'                     => ['/\bpfb_(?:purge_probe_bodies|install_probe_cleanup)\b/'],
			// Core writes DNSBLIP's lists and removes them while DNSBLIP is off.
			'the removal of DNSBLIP\'s lists'          => ['/unlink_if_exists\(\s*"\{\$pfb\[\'\w+\'\]\}\/DNSBLIP/'],
			// 3.x upgrade cleanups; 4.0 boxes already have the layout, and nothing reads what 4.0 left.
			'the match-folder migration'               => ['/\bpfb_matchdir_\w+\s*\(/'],
			'the ISO list 4.0 kept in Core\'s folder'  => ['/geoip\.txt/'],
			'the DNSBL alias folder'                   => ['/dnsblalias/'],
			'the aggregate aliases\' list consumers'   => ['/\{\$aliasname\}\.lst/'],
		];
	}

	#[DataProvider('retired')]
	public function testTheRetiredWriterIsGone(string $pattern): void
	{
		$root = dirname(__DIR__, 2);
		$found = [];
		$files = explode("\0", trim((string) shell_exec('git -C ' . escapeshellarg($root) . " ls-files -z -- 'src/*.php' 'src/*.inc' 'src/*.sh'"), "\0"));
		$this->assertNotSame([''], $files, 'the shipped files were listed');
		foreach ($files as $file) {
			// issue #4619: the upgrade's lists of what it removes from the top of root's folder name those files and write
			// nothing; they are blanked, line count kept, so a writer anywhere else is still found
			$text = (string) preg_replace_callback("/PFB_PKGDB_(?:RETIRED|CORE_FILES)='[^']*'/",
			    static fn (array $m): string => (string) preg_replace('/[^\n]/', ' ', $m[0]), (string) file_get_contents("{$root}/{$file}"));
			foreach (explode("\n", $text) as $i => $line) {
				if (preg_match($pattern, $line) === 1) {
					$found[] = "{$file}:" . ($i + 1);
				}
			}
		}

		$this->assertSame([], $found);
	}
}
