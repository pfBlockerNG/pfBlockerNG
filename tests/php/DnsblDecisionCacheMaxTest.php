<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4607: the DNSBL decision-cache maximum has no "unlimited". The page accepts 1000 to 5000000
 * (blank keeps the 10000 default), and an upgrade turns a saved 0 or any other out-of-range value into
 * that default.
 *
 * The page has top-level execution and cannot be require()d off-appliance, so its validation block and
 * its prefill of the field are extracted from the real source and evaluated.
 */
#[CoversFunction('pfb_run_migrations')]
final class DnsblDecisionCacheMaxTest extends TestCase
{
	private const DNSBL = 'installedpackages/pfblockerngdnsblsettings/config/0';

	private static string $validation;
	private static string $prefill;
	private array $savedGlobals = [];

	public static function setUpBeforeClass(): void
	{
		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php');
		if (!preg_match('/(if \(isset\(\$_POST\[\'pfb_py_cache_max\'\]\).*?\n\t\t\}\n)/s', $source, $m)) {
			throw new RuntimeException('test bootstrap: the decision-cache validation block was not found');
		}
		self::$validation = $m[1];
		if (!preg_match('/^\$pconfig\[\'pfb_py_cache_max\'\].*;$/m', $source, $m)) {
			throw new RuntimeException('test bootstrap: the decision-cache prefill was not found');
		}
		self::$prefill = $m[0];
	}

	protected function setUp(): void
	{
		foreach (['_POST', 'config', 'pfb_test_write_config_calls', 'pfb_test_file_notices'] as $key) {
			if (array_key_exists($key, $GLOBALS)) {
				$this->savedGlobals[$key] = $GLOBALS[$key];
			}
		}
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
	}

	protected function tearDown(): void
	{
		foreach (['_POST', 'config', 'pfb_test_write_config_calls', 'pfb_test_file_notices'] as $key) {
			if (array_key_exists($key, $this->savedGlobals)) {
				$GLOBALS[$key] = $this->savedGlobals[$key];
			} else {
				unset($GLOBALS[$key]);
			}
		}
	}

	/** @return list<string> the page's input errors for one posted value */
	private function errorsFor(string $value): array
	{
		$_POST = ['pfb_py_cache_max' => $value];
		$input_errors = [];
		eval(self::$validation);
		return $input_errors;
	}

	/** @return array<string, array{string}> */
	public static function refusedPosts(): array
	{
		return [
			'0, formerly unlimited' => ['0'],
			'just below the minimum' => ['999'],
			'just above the maximum' => ['5000001'],
			'negative' => ['-5'],
			'text' => ['abc'],
			'decimal' => ['1.5'],
		];
	}

	#[DataProvider('refusedPosts')]
	public function testPageRefusesAMaximumOutside1000To5000000(string $value): void
	{
		$errors = $this->errorsFor($value);
		$this->assertCount(1, $errors, "posting {$value} must raise one input error, got: " . var_export($errors, TRUE));
		$this->assertStringContainsString('between 1000 and 5000000', $errors[0]);
	}

	/** @return array<string, array{string}> */
	public static function acceptedPosts(): array
	{
		return [
			'blank keeps the default' => [''],
			'the minimum' => ['1000'],
			'the default' => ['10000'],
			'the maximum' => ['5000000'],
		];
	}

	#[DataProvider('acceptedPosts')]
	public function testPageAcceptsBlankOrAMaximumFrom1000To5000000(string $value): void
	{
		$this->assertSame([], $this->errorsFor($value), "posting '{$value}' must be accepted");
	}

	/** @return array<string, array{?string, ?string}> saved value => value after the upgrade (NULL: absent) */
	public static function savedMaxima(): array
	{
		return [
			'0, formerly unlimited, becomes the default' => ['0', '10000'],
			'00 becomes the default' => ['00', '10000'],
			'1, from the old form, becomes the default' => ['1', '10000'],
			'999 becomes the default' => ['999', '10000'],
			'above the maximum becomes the default' => ['5000001', '10000'],
			'a huge digit string becomes the default' => ['99999999999999999999', '10000'],
			'negative becomes the default' => ['-5', '10000'],
			'text becomes the default' => ['abc', '10000'],
			'decimal becomes the default' => ['1.5', '10000'],
			'the minimum is kept' => ['1000', '1000'],
			'an in-range value is kept' => ['250000', '250000'],
			'the maximum is kept' => ['5000000', '5000000'],
			'blank (the default) is kept' => ['', ''],
			'absent stays absent' => [NULL, NULL],
		];
	}

	#[DataProvider('savedMaxima')]
	public function testUpgradeTurnsAnOutOfRangeSavedMaximumIntoTheDefault(?string $saved, ?string $expected): void
	{
		$section = ['pfb_dnsbl' => 'on', 'unrelated' => 'preserve-me'];
		if ($saved !== NULL) {
			$section['pfb_py_cache_max'] = $saved;
		}
		config_set_path(self::DNSBL, $section);

		pfb_run_migrations();
		$first = config_get_path(self::DNSBL);
		$this->assertSame($expected, $first['pfb_py_cache_max'] ?? NULL, 'saved ' . var_export($saved, TRUE) . ' after the upgrade');
		$this->assertSame('preserve-me', $first['unrelated'], 'the upgrade must leave other DNSBL settings alone');

		pfb_run_migrations();
		$this->assertSame($first, config_get_path(self::DNSBL), 'a repeated upgrade must change nothing more');
	}

	/** @return array<string, array{?string, string}> stored value (NULL: absent) => value the page shows */
	public static function shownMaxima(): array
	{
		return [
			'0, from a restored backup, shows the default' => ['0', '10000'],
			'999 shows the default' => ['999', '10000'],
			'above the maximum shows the default' => ['5000001', '10000'],
			'text shows the default' => ['abc', '10000'],
			'blank shows the default' => ['', '10000'],
			'absent shows the default' => [NULL, '10000'],
			'the minimum shows as stored' => ['1000', '1000'],
			'an in-range value shows as stored' => ['2000', '2000'],
			'the maximum shows as stored' => ['5000000', '5000000'],
		];
	}

	/**
	 * A restored pre-fix backup skips the upgrade; the page must not offer its out-of-range value, which it
	 * would then refuse on every save.
	 */
	#[DataProvider('shownMaxima')]
	public function testPageShowsAStoredMaximumOutside1000To5000000AsTheDefault(?string $stored, string $shown): void
	{
		$pfb = ['dconfig' => $stored === NULL ? [] : ['pfb_py_cache_max' => $stored]];
		$pconfig = [];
		eval(self::$prefill);
		$this->assertSame($shown, $pconfig['pfb_py_cache_max'], 'stored ' . var_export($stored, TRUE));
	}
}
