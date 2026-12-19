<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The ZIP layout check passes every shape libarchive writes.
 *
 * pfb_validate_archive() refuses a ZIP whose entries overlap, and a ZIP whose layout it
 * cannot read. That second refusal must never catch an honest archive, so each layout a
 * real writer produces is checked here, built by the suite's own libarchive tar: entries
 * stored and deflated, entries followed by data descriptors (a streamed write), and the
 * ZIP64 end records libarchive adds on request while it keeps the classic end record's
 * values exact.
 */
#[CoversFunction('pfb_zip_layout_refusal')]
final class ZipLayoutWriterMatrixTest extends TestCase
{
	private string $dir = '';

	protected function setUp(): void
	{
		$version = array();
		exec(escapeshellarg(pfb_test_tar()) . ' --version 2>&1', $version);
		if (stripos(implode("\n", $version), 'libarchive') === FALSE) {
			$this->markTestSkipped('the suite tar is not libarchive: it cannot write ZIP');
		}
		$this->dir = sys_get_temp_dir() . '/pfb_zip_matrix_' . getmypid() . '_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir("{$this->dir}/src/dir/sub", 0755, TRUE));
		$rows = '';
		for ($i = 0; $i < 20000; $i++) {
			$rows .= "{$i},192.0.2." . ($i % 256) . "/32\n";
		}
		$this->assertNotFalse(file_put_contents("{$this->dir}/src/feed.csv", $rows));
		$this->assertNotFalse(file_put_contents("{$this->dir}/src/dir/sub/note.txt", "note\n"));
		$this->assertNotFalse(file_put_contents("{$this->dir}/src/empty", ''));
	}

	protected function tearDown(): void
	{
		if ($this->dir !== '' && is_dir($this->dir)) {
			rmdir_recursive($this->dir);
		}
	}

	/** @return array<string, array{string, string}> */
	public static function writerShapes(): array
	{
		return array(
			'deflated'                  => array('', '.'),
			'stored'                    => array('--options zip:compression=store', '.'),
			'zip64 end records'         => array('--options zip:zip64', '.'),
			'streamed with descriptors' => array('', '|'),
		);
	}

	/**
	 * Scenario: an honest ZIP of each writer shape is not refused on its layout
	 *
	 * Given  a ZIP the suite's libarchive tar writes in one of its shapes
	 * When   its layout is checked
	 * Then   nothing is refused.
	 */
	#[DataProvider('writerShapes')]
	public function test_an_honest_zip_of_each_writer_shape_passes(string $options, string $source): void
	{
		$zip = "{$this->dir}/feed.zip";
		$tar = escapeshellarg(pfb_test_tar());
		// Written to a pipe, libarchive cannot seek back to a local header, so it follows
		// each entry's data with a data descriptor instead.
		$cmd = $source === '|'
			? "{$tar} --format zip {$options} -cf - -C " . escapeshellarg("{$this->dir}/src") . ' . | cat > ' . escapeshellarg($zip)
			: "{$tar} --format zip {$options} -cf " . escapeshellarg($zip) . ' -C ' . escapeshellarg("{$this->dir}/src") . ' .';
		$out = array();
		$status = 1;
		exec($cmd . ' 2>&1', $out, $status);
		$this->assertSame(0, $status, 'the fixture ZIP must build: ' . implode("\n", $out));

		$this->assertNull(pfb_zip_layout_refusal($zip));
	}

	/**
	 * Scenario: an archive comment holding the end-record signature is read as a comment
	 *
	 * An archive comment may hold any bytes, including "PK\x05\x06". The end record is
	 * the one whose comment runs exactly to the end of the file, as Info-ZIP and
	 * libarchive find it, not the last occurrence of its signature.
	 *
	 * Given  an honest ZIP whose archive comment contains the end-record signature,
	 *        which libarchive lists cleanly
	 * When   its layout is checked
	 * Then   nothing is refused.
	 */
	public function test_an_archive_comment_holding_the_end_record_signature_passes(): void
	{
		$zip = "{$this->dir}/feed.zip";
		$out = array();
		$status = 1;
		exec(escapeshellarg(pfb_test_tar()) . ' --format zip -cf ' . escapeshellarg($zip) . ' -C '
			. escapeshellarg("{$this->dir}/src") . ' . 2>&1', $out, $status);
		$this->assertSame(0, $status, 'the fixture ZIP must build: ' . implode("\n", $out));
		$bytes = (string) file_get_contents($zip);
		$this->assertSame("PK\x05\x06", substr($bytes, -22, 4), 'premise: the writer leaves no comment');
		$comment = "x PK\x05\x06 y";
		$this->assertNotFalse(file_put_contents($zip, substr($bytes, 0, -2) . pack('v', strlen($comment)) . $comment));
		$listed = array();
		exec(escapeshellarg(pfb_test_tar()) . ' -tf ' . escapeshellarg($zip) . ' 2>&1', $listed, $status);
		$this->assertSame(0, $status, 'premise: libarchive reads the commented ZIP: ' . implode("\n", $listed));

		$this->assertNull(pfb_zip_layout_refusal($zip));
	}
}
