<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * A ZIP whose entries overlap is refused at the structural probe.
 *
 * An overlapping ZIP points several central-directory entries into ONE compressed body:
 * each entry's data quotes the next entry's local header in a stored block and then
 * runs on into the same shared kernel. Probed 2026-12-10 against libarchive 3.7.4, the
 * family the appliance ships: `unzip -t` (bsdunzip) reports "No errors detected", and
 * bsdtar extracts every entry -- a 12 KB download wrote 210 MB in 20 members. Info-ZIP
 * refuses the same file ("overlapped components"), so the probe gave
 * a different answer on the appliance than on a Debian host.
 *
 * The archive budget already bounds what such a file can write, since every entry
 * declares its full size. The probe now refuses the layout itself, the way Info-ZIP
 * does: a feed is never published from a file no ZIP writer produces. An honest ZIP
 * still passes, including one with a ZIP64 central directory and one behind leading
 * bytes, which libarchive reads by correcting the offsets.
 */
#[CoversFunction('pfb_validate_archive')]
final class ZipOverlapRefusalTest extends TestCase
{
	private array $originalPfb = [];
	private string $dir = '';
	private string $bsdunzip = '';

	protected function setUp(): void
	{
		$this->bsdunzip = $this->findBsdunzip();
		if ($this->bsdunzip === '') {
			$this->markTestSkipped('no bsdunzip on this host: the appliance probe cannot be reproduced');
		}
		$this->originalPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_zip_overlap_' . getmypid() . '_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0755, TRUE));
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
	}

	protected function tearDown(): void
	{
		if ($this->originalPfb !== []) {
			$GLOBALS['pfb'] = $this->originalPfb;
		}
		if ($this->dir !== '' && is_dir($this->dir)) {
			rmdir_recursive($this->dir);
		}
	}

	/** The libarchive unzip: /usr/bin/unzip on the appliance and in CI, bsdunzip on a Debian host. */
	private function findBsdunzip(): string
	{
		foreach (array('/usr/bin/unzip', '/usr/bin/bsdunzip') as $candidate) {
			if (!is_executable($candidate)) {
				continue;
			}
			$out = array();
			exec(escapeshellarg($candidate) . ' -v 2>&1', $out);
			if (stripos(implode("\n", $out), 'Info-ZIP') === FALSE) {
				return $candidate;
			}
		}
		return '';
	}

	/** The appliance's probe, run as pfb_validate_archive()'s runner seam. */
	private function applianceProbe(): callable
	{
		$bin = $this->bsdunzip;
		return static function (array $argv) use ($bin): int {
			$argv[0] = $bin;
			$out = array();
			$status = 1;
			exec(implode(' ', array_map('escapeshellarg', $argv)) . ' >/dev/null 2>&1', $out, $status);
			return $status;
		};
	}

	private function localHeader(string $name, int $crc, int $csize, int $usize): string
	{
		return pack('VvvvvvVVVvv', 0x04034b50, 20, 0, 8, 0, 0, $crc, $csize, $usize, strlen($name), 0) . $name;
	}

	/**
	 * A central-directory record. With $zip64, the sizes and offset move to a ZIP64
	 * extra field, as a writer does for a large archive.
	 */
	private function centralRecord(string $name, int $crc, int $csize, int $usize, int $offset, bool $zip64): string
	{
		$extra = $zip64 ? pack('vvPPP', 0x0001, 24, $usize, $csize, $offset) : '';
		$max = 0xFFFFFFFF;
		return pack('VvvvvvvVVVvvvvvVV', 0x02014b50, $zip64 ? 45 : 20, $zip64 ? 45 : 20, 0, 8, 0, 0, $crc,
			$zip64 ? $max : $csize, $zip64 ? $max : $usize, strlen($name), strlen($extra), 0, 0, 0,
			0100644 << 16, $zip64 ? $max : $offset) . $name . $extra;
	}

	private function trailer(int $count, int $cdOffset, string $cd, bool $zip64): string
	{
		if (!$zip64) {
			return $cd . pack('VvvvvVVv', 0x06054b50, 0, 0, $count, $count, strlen($cd), $cdOffset, 0);
		}
		$record = pack('VPvvVVPPPP', 0x06064b50, 44, 45, 45, 0, 0, $count, $count, strlen($cd), $cdOffset);
		$locator = pack('VVPV', 0x07064b50, 0, $cdOffset + strlen($cd), 1);
		return $cd . $record . $locator . pack('VvvvvVVv', 0x06054b50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0);
	}

	/**
	 * An honest ZIP of deflated members, optionally with a ZIP64 central directory, and
	 * optionally behind leading bytes that its offsets do not count.
	 *
	 * @param array<string,string> $members
	 */
	private function honestZip(array $members, bool $zip64 = FALSE, string $lead = ''): string
	{
		$body = '';
		$cd = '';
		foreach ($members as $name => $content) {
			$data = (string) gzdeflate($content, 9);
			$crc = crc32($content);
			$offset = strlen($body);
			$body .= $this->localHeader($name, $crc, strlen($data), strlen($content)) . $data;
			$cd .= $this->centralRecord($name, $crc, strlen($data), strlen($content), $offset, $zip64);
		}
		return $this->write('honest.zip', $lead . $body . $this->trailer(count($members), strlen($body), $cd, $zip64));
	}

	/**
	 * The overlapping layout: entry i's data is a stored block quoting entry i+1's local
	 * header, followed by entry i+1's data; the last entry's data is one deflated kernel.
	 */
	private function overlappingZip(int $members, int $kernelBytes, bool $zip64 = FALSE): string
	{
		$kernel = (string) gzdeflate(str_repeat("\0", $kernelBytes), 9);
		$names = array();
		for ($i = 0; $i < $members; $i++) {
			$names[] = sprintf('f%03d', $i);
		}
		$headers = array_fill(0, $members, '');
		$crc = array_fill(0, $members, 0);
		$csize = array_fill(0, $members, 0);
		$usize = array_fill(0, $members, 0);
		$last = $members - 1;
		$csize[$last] = strlen($kernel);
		$usize[$last] = $kernelBytes;
		$crc[$last] = crc32(str_repeat("\0", $kernelBytes));
		$headers[$last] = $this->localHeader($names[$last], $crc[$last], $csize[$last], $usize[$last]);
		for ($i = $last - 1; $i >= 0; $i--) {
			$quoted = '';
			for ($j = $i + 1; $j <= $last; $j++) {
				$quoted .= $headers[$j];
			}
			$csize[$i] = 5 + strlen($headers[$i + 1]) + $csize[$i + 1];
			$usize[$i] = strlen($headers[$i + 1]) + $usize[$i + 1];
			$crc[$i] = crc32($quoted . str_repeat("\0", $kernelBytes));
			$headers[$i] = $this->localHeader($names[$i], $crc[$i], $csize[$i], $usize[$i]);
		}
		$body = '';
		$cd = '';
		for ($i = 0; $i <= $last; $i++) {
			$cd .= $this->centralRecord($names[$i], $crc[$i], $csize[$i], $usize[$i], strlen($body), $zip64);
			$body .= $headers[$i];
			if ($i < $last) {
				$next = strlen($headers[$i + 1]);
				$body .= pack('Cvv', 0, $next, 0xFFFF ^ $next);
			}
		}
		$body .= $kernel;
		return $this->write('overlap.zip', $body . $this->trailer($members, strlen($body), $cd, $zip64));
	}

	private function write(string $name, string $bytes): string
	{
		$path = "{$this->dir}/{$name}";
		$this->assertNotFalse(file_put_contents($path, $bytes));
		return $path;
	}

	private function logs(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']) . (string) @file_get_contents($GLOBALS['pfb']['errlog']);
	}

	/**
	 * Scenario: the probe refuses an overlapping ZIP the appliance's unzip accepts
	 *
	 * Given  a ZIP of 20 entries sharing one compressed body, which the appliance's
	 *        `unzip -t` passes
	 * When   pfb_validate_archive() probes it as application/zip
	 * Then   the probe fails it, and the log names the overlap.
	 */
	public function test_an_overlapping_zip_fails_the_structural_probe(): void
	{
		$zip = $this->overlappingZip(20, 1048576);
		$runner = $this->applianceProbe();
		$this->assertSame(0, $runner(array('/usr/bin/unzip', '-t', $zip)),
			"premise: the appliance's unzip passes the overlapping ZIP");

		$this->assertFalse(pfb_validate_archive($zip, 'application/zip', $runner),
			'an overlapping ZIP must fail the structural probe');
		$this->assertStringContainsString('zip entries overlap', $this->logs());
	}

	/**
	 * Scenario: the refusal reads a ZIP64 central directory too
	 *
	 * Given  the same overlapping layout, with its sizes and offsets in ZIP64 extra
	 *        fields
	 * When   it is probed
	 * Then   it is refused the same way.
	 */
	public function test_an_overlapping_zip64_zip_fails_the_structural_probe(): void
	{
		$zip = $this->overlappingZip(20, 1048576, TRUE);
		$runner = $this->applianceProbe();
		$this->assertSame(0, $runner(array('/usr/bin/unzip', '-t', $zip)),
			"premise: the appliance's unzip passes the overlapping ZIP64 ZIP");

		$this->assertFalse(pfb_validate_archive($zip, 'application/zip', $runner));
		$this->assertStringContainsString('zip entries overlap', $this->logs());
	}

	/**
	 * Scenario: honest ZIPs still pass
	 *
	 * Given  an honest ZIP of several members, the same members with a ZIP64 central
	 *        directory, and the same members behind leading bytes the offsets do not count
	 * When   each is probed
	 * Then   each passes, and nothing is logged as an overlap.
	 */
	public function test_honest_zips_pass_the_structural_probe(): void
	{
		$members = array(
			'GeoLite2-Country-Blocks-IPv4.csv' => str_repeat("192.0.2.0/24,1,1,,0,0\n", 4000),
			'GeoLite2-Country-Locations-en.csv' => "geoname_id,locale_code\n1,en\n",
			'empty.txt' => '',
		);
		$runner = $this->applianceProbe();
		foreach (array('plain' => array(FALSE, ''), 'zip64' => array(TRUE, ''), 'lead' => array(FALSE, "MZ\0\0junk")) as $shape => [$zip64, $lead]) {
			$zip = $this->honestZip($members, $zip64, $lead);
			$this->assertSame(0, $runner(array('/usr/bin/unzip', '-t', $zip)), "premise: the {$shape} ZIP is valid");
			$this->assertTrue(pfb_validate_archive($zip, 'application/zip', $runner), "the {$shape} ZIP must pass");
		}
		$this->assertStringNotContainsString('overlap', $this->logs());
	}
}
