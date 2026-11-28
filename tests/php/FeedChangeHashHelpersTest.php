<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * ADR-42 Phase 1 — hash helpers.
 *
 * Tests cover:
 *   pfb_content_hash()      — xxh128 of a file or a string; known-answer vector.
 *   pfb_hash_read()         — tagged sidecar read: .xxhash128 (new), .md5 (legacy),
 *                             no sidecar → "changed" sentinel.
 *
 * Every test carries a failable assertion.
 */
#[CoversFunction('pfb_content_hash')]
#[CoversFunction('pfb_hash_read')]
final class FeedChangeHashHelpersTest extends TestCase
{
	/** @var string Writable temp directory for this test class. */
	private string $dir;

	protected function setUp(): void
	{
		$base = sys_get_temp_dir() . '/pfb_hash_test_' . getmypid() . '_' . mt_rand(0, 0xffff);
		if (!mkdir($base, 0777, TRUE)) {
			$this->fail("Could not create temp dir: {$base}");
		}
		$this->dir = $base;
	}

	protected function tearDown(): void
	{
		// Recursively remove the temp dir.
		$it = new RecursiveIteratorIterator(
			new RecursiveDirectoryIterator($this->dir, FilesystemIterator::SKIP_DOTS),
			RecursiveIteratorIterator::CHILD_FIRST
		);
		foreach ($it as $f) {
			$f->isDir() ? rmdir($f->getPathname()) : unlink($f->getPathname());
		}
		rmdir($this->dir);
	}

	/** Write the .xxhash128 sidecar an ingest records for $orig (the removed pfb_hash_write's bytes). */
	private function seedSidecar(string $orig): void
	{
		$digest = pfb_content_hash($orig, TRUE);
		$this->assertIsString($digest);
		$this->assertNotFalse(file_put_contents("{$orig}.xxhash128", $digest));
	}

	// -------------------------------------------------------------------------
	// pfb_content_hash() — xxh128, known-answer, file and string modes
	// -------------------------------------------------------------------------

	/**
	 * Known-answer vector: PHP hash('xxh128', 'pfBlockerNG') must equal the value
	 * produced by the `xxh128sum` CLI for the same bytes. Both were confirmed at
	 * ADR-42 authoring time. If this test ever fails, the algorithm or its PHP binding
	 * has changed — the entire hash convention breaks.
	 *
	 *   echo -n 'pfBlockerNG' | xxh128sum  →  4a2690170244f2e853151c59fbcb2105
	 *   php -r 'echo hash("xxh128", "pfBlockerNG");'  →  4a2690170244f2e853151c59fbcb2105
	 *
	 * Pinned as a literal constant so any drift is caught immediately.
	 */
	public function test_content_hash_string_known_answer_vector(): void
	{
		// The pinned value is the ground truth — a future algorithm change MUST fail
		// this test rather than silently produce a different digest.
		$expected = '4a2690170244f2e853151c59fbcb2105';

		$result = pfb_content_hash('pfBlockerNG', FALSE);

		$this->assertSame(
			$expected,
			$result,
			sprintf(
				'pfb_content_hash("pfBlockerNG", FALSE) expected %s, got %s — '
				. 'the xxh128 known-answer vector has drifted; check the PHP xxh128 binding.',
				$expected,
				var_export($result, TRUE)
			)
		);
	}

	/**
	 * File-mode: hashing a file produces the same digest as hashing its contents
	 * directly (file mode equals string mode for the same bytes).
	 *
	 *  GIVEN a file whose contents are a known byte string;
	 *   WHEN pfb_content_hash($file, TRUE) and pfb_content_hash($string, FALSE) are called;
	 *   THEN both return the same non-empty hex digest.
	 */
	public function test_content_hash_file_matches_string_mode(): void
	{
		$content = 'hello pfBlockerNG';
		$path    = $this->dir . '/test.txt';
		file_put_contents($path, $content);

		$from_file   = pfb_content_hash($path, TRUE);
		$from_string = pfb_content_hash($content, FALSE);

		$this->assertNotEmpty(
			$from_file,
			'pfb_content_hash(file) must return a non-empty digest'
		);
		$this->assertSame(
			$from_file,
			$from_string,
			sprintf(
				'File-mode and string-mode must produce identical digests for the same bytes '
				. '(file=%s, string=%s)',
				var_export($from_file, TRUE),
				var_export($from_string, TRUE)
			)
		);
	}

	/**
	 * File-mode: missing file returns FALSE (not an empty string or 0).
	 *
	 *  GIVEN a path that does not exist;
	 *   WHEN pfb_content_hash($path, TRUE) is called;
	 *   THEN it returns FALSE.
	 */
	public function test_content_hash_missing_file_returns_false(): void
	{
		$missing = $this->dir . '/nonexistent.txt';
		$result  = pfb_content_hash($missing, TRUE);

		$this->assertFalse(
			$result,
			sprintf('Expected FALSE for missing file, got %s', var_export($result, TRUE))
		);
	}

	/**
	 * Idempotence: hashing the same content twice yields the same digest.
	 * Pinned contract from ADR-42 §2 ("Determinism / idempotence").
	 *
	 *  GIVEN a file with fixed content;
	 *   WHEN pfb_content_hash() is called twice on it;
	 *   THEN both calls return the same digest.
	 */
	public function test_content_hash_is_deterministic(): void
	{
		$path = $this->dir . '/deterministic.txt';
		file_put_contents($path, 'same bytes every time');

		$first  = pfb_content_hash($path, TRUE);
		$second = pfb_content_hash($path, TRUE);

		$this->assertSame(
			$first,
			$second,
			sprintf(
				'pfb_content_hash() must be deterministic (first=%s, second=%s)',
				var_export($first, TRUE),
				var_export($second, TRUE)
			)
		);
	}

	// -------------------------------------------------------------------------
	// pfb_hash_read() — tagged sidecar read
	// -------------------------------------------------------------------------

	/**
	 * Legacy .md5 sidecar reads with algo=md5.
	 * ADR-42 §2 contract: "an install carrying a legacy .md5/untagged digest compares
	 * correctly with md5 on the first post-upgrade pass."
	 *
	 *  GIVEN a .md5 sidecar (no .xxhash128) exists;
	 *   WHEN pfb_hash_read($base) is called;
	 *   THEN it returns ['algo' => 'md5', 'digest' => <32 hex chars>].
	 */
	public function test_hash_read_legacy_md5_sidecar(): void
	{
		$base   = $this->dir . '/legacy.orig';
		$digest = md5('legacy content');
		file_put_contents($base . '.md5', $digest);

		// No .xxhash128 present — must fall back to .md5.
		$this->assertFileDoesNotExist($base . '.xxhash128', 'Precondition: no .xxhash128 sidecar');

		$result = pfb_hash_read($base);

		$this->assertSame(
			'md5',
			$result['algo'],
			sprintf('Expected algo=md5 for legacy sidecar, got %s', var_export($result['algo'], TRUE))
		);
		$this->assertSame(
			$digest,
			$result['digest'],
			sprintf('Expected digest %s, got %s', $digest, $result['digest'])
		);
	}

	/**
	 * No sidecar found → "changed" sentinel (fail-safe).
	 * ADR-42 §2: unknown or absent hash state must be treated as changed and re-ingested.
	 *
	 *  GIVEN neither .xxhash128 nor .md5 exists for the base;
	 *   WHEN pfb_hash_read($base) is called;
	 *   THEN it returns ['algo' => 'changed', 'digest' => ''].
	 */
	public function test_hash_read_no_sidecar_returns_changed_sentinel(): void
	{
		$base = $this->dir . '/nosidecar.orig';
		// No sidecar files created.
		$this->assertFileDoesNotExist($base . '.xxhash128', 'Precondition: no .xxhash128');
		$this->assertFileDoesNotExist($base . '.md5', 'Precondition: no .md5');

		$result = pfb_hash_read($base);

		$this->assertSame(
			'changed',
			$result['algo'],
			sprintf(
				'Expected algo=changed sentinel for missing sidecar, got %s',
				var_export($result['algo'], TRUE)
			)
		);
		$this->assertSame(
			'',
			$result['digest'],
			sprintf('Expected empty digest for changed sentinel, got %s', var_export($result['digest'], TRUE))
		);
	}

	/**
	 * .xxhash128 sidecar with invalid/truncated content → "changed" sentinel.
	 * Fail-safe rule: an unreadable or malformed sidecar must trigger re-ingest,
	 * never a false "unchanged" skip.
	 *
	 *  GIVEN a .xxhash128 sidecar containing non-hex garbage;
	 *   WHEN pfb_hash_read($base) is called;
	 *   THEN it returns the "changed" sentinel.
	 */
	public function test_hash_read_corrupt_xxhash128_returns_changed_sentinel(): void
	{
		$base = $this->dir . '/corrupt.orig';
		// Write a sidecar with invalid (non-hex) content.
		file_put_contents($base . '.xxhash128', 'NOT-A-VALID-HEX-DIGEST-GARBAGE');

		$result = pfb_hash_read($base);

		$this->assertSame(
			'changed',
			$result['algo'],
			sprintf(
				'Expected changed sentinel for corrupt .xxhash128, got %s',
				var_export($result['algo'], TRUE)
			)
		);
	}

	/**
	 * .xxhash128 preferred over .md5 when both sidecars exist.
	 * The new extension takes priority on every read so a partial migration (both
	 * files present) always uses xxh128, never falls back to the stale md5.
	 *
	 *  GIVEN both .xxhash128 and .md5 sidecars exist;
	 *   WHEN pfb_hash_read($base) is called;
	 *   THEN it returns algo=xxh128 (the new sidecar wins).
	 */
	public function test_hash_read_xxhash128_preferred_over_md5(): void
	{
		$base    = $this->dir . '/both.orig';
		$content = 'content for priority test';
		$path    = $base;
		file_put_contents($path, $content);
		$xxh = pfb_content_hash($content, FALSE);
		$md5 = md5($content);

		file_put_contents($base . '.xxhash128', $xxh);
		file_put_contents($base . '.md5', $md5);

		$result = pfb_hash_read($base);

		$this->assertSame(
			'xxh128',
			$result['algo'],
			sprintf(
				'Expected .xxhash128 to be preferred over .md5 when both present, got algo=%s',
				var_export($result['algo'], TRUE)
			)
		);
		$this->assertSame(
			$xxh,
			$result['digest'],
			sprintf('Expected xxh128 digest %s, got %s', $xxh, $result['digest'])
		);
	}
}
