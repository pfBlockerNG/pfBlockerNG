<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * PfbConfig::writeSection() refuses a new non-null, non-scalar value for a registered field without an adapter, and no caller
 * catches that refusal: a page that reached it would fail with pfSense's error page (nothing is written). Every caller therefore
 * either writes a section with no such field, or builds single values for those fields before the save. This test lists every
 * PfbConfig::writeSection( call in src/, so a new caller fails until it is classified here. The 'no plain field' and 'strings only'
 * classes are checked below; 'page validates' is a classification only and does not read the page.
 */
#[CoversNothing]
final class SectionWriteCallersTest extends TestCase
{
	private const WWW = 'src/usr/local/www/pfblockerng/';
	private const PKG = 'src/usr/local/pkg/pfblockerng/';

	/**
	 * caller => file, section alias, why a posted list cannot reach the refusal
	 *   'no plain field' : the section has no registered field without an adapter (checked below against the registry)
	 *   'strings only'   : the values come from a validator that returns a string for every field (checked below)
	 *   'page validates' : the page resets, casts or rejects a posted list before its section save
	 *
	 * @return array<string, array{string, string, string}>
	 */
	public static function callers(): array
	{
		return [
			'alerts'      => [self::WWW . 'pfblockerng_alerts.php', 'global', 'no plain field'],
			'reputation'  => [self::PKG . 'pfblockerng_reputation_page.inc', 'rep', 'no plain field'],
			'credentials' => [self::PKG . 'pfblockerng_credentials.inc', 'credentials', 'no plain field'],
			'crowdsec'    => [self::PKG . 'pfblockerng_crowdsec.inc', 'crowdsec', 'strings only'],
			'safesearch'  => [self::WWW . 'pfblockerng_safesearch.php', 'ss', 'page validates'],
			'sync'        => [self::WWW . 'pfblockerng_sync.php', 'sync', 'page validates'],
			'ip'          => [self::WWW . 'pfblockerng_ip.php', 'ip', 'page validates'],
			'dnsbl'       => [self::WWW . 'pfblockerng_dnsbl.php', 'dnsbl', 'page validates'],
			'general'     => [self::WWW . 'pfblockerng_general.php', 'gen', 'page validates'],
		];
	}

	/** Every PfbConfig::writeSection( call in src/ (code tokens and heredoc page templates, not comments), counted per file. */
	public function testEveryWriteSectionCallerIsClassified(): void
	{
		$root = dirname(__DIR__, 2);
		$found = [];
		$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator("{$root}/src", FilesystemIterator::SKIP_DOTS));
		foreach ($files as $file) {
			if (!preg_match('/\.(php|inc)$/', $file->getFilename())) {
				continue;
			}
			$code = array_values(array_filter(token_get_all((string) file_get_contents($file->getPathname())),
				static fn (mixed $t): bool => !is_array($t) || !in_array($t[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], TRUE)));
			$rel = substr($file->getPathname(), strlen($root) + 1);
			foreach ($code as $i => $t) {
				if (is_array($t) && $t[1] === 'PfbConfig' && is_array($code[$i + 1] ?? NULL) && $code[$i + 1][0] === T_DOUBLE_COLON
				    && is_array($code[$i + 2] ?? NULL) && $code[$i + 2][1] === 'writeSection' && ($code[$i + 3] ?? NULL) === '(') {
					$found[$rel] = ($found[$rel] ?? 0) + 1;
				} elseif (is_array($t) && $t[0] === T_ENCAPSED_AND_WHITESPACE
				    && ($n = substr_count($t[1], 'PfbConfig::writeSection(')) > 0) {
					$found[$rel] = ($found[$rel] ?? 0) + $n;	// a page generated from a heredoc (the Reputation page)
				}
			}
		}
		ksort($found);
		$expected = array_fill_keys(array_column(self::callers(), 0), 1);
		ksort($expected);
		$this->assertSame($expected, $found, 'a new PfbConfig::writeSection() caller must be classified in callers()');
	}

	/** @return array<string, array{string}> */
	public static function noPlainFieldSections(): array
	{
		$rows = [];
		foreach (self::callers() as $name => [, $alias, $class]) {
			if ($class === 'no plain field') {
				$rows[$name] = [$alias];
			}
		}
		return $rows;
	}

	#[DataProvider('noPlainFieldSections')]
	public function testNoPlainFieldSectionHasARegisteredFieldWithoutAnAdapter(string $alias): void
	{
		$this->assertArrayHasKey($alias, PFB_SECTIONS);
		$plain = [];
		foreach (pfb_cfg_registry() as $key => $entry) {
			if (str_starts_with($key, "{$alias}/") && ($entry['read_adapter'] === NULL || $entry['write_adapter'] === NULL)) {
				$plain[] = $key;
			}
		}
		$this->assertSame([], $plain, "section {$alias} gained a field the refusal covers: reclassify its caller");
	}

	public function testCrowdsecValidateReturnsAStringForEveryFieldWhateverIsPosted(): void
	{
		$fields = [];
		foreach (array_keys(pfb_cfg_registry()) as $key) {
			if (str_starts_with($key, 'crowdsec/')) {
				$fields[] = substr($key, strlen('crowdsec/'));
			}
		}
		$this->assertNotEmpty($fields);

		$out = pfb_crowdsec_validate(array_fill_keys($fields, ['x', ['y']]), 'stored-KEY-1', ['wan']);

		$this->assertNotEmpty($out['values']);
		foreach ($out['values'] as $field => $value) {
			$this->assertIsString($value, "crowdsec/{$field}");
		}
	}
}
