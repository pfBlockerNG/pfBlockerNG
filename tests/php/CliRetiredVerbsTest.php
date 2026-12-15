<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * #3977: the Extra and GeoIP verbs of pfblockerng.php are removed with their PHP implementation; Core runs the Extras and the
 * GeoIP conversion as stage 5 of the Update that needs them. A crontab or script that still calls one must hear it: the verb
 * says so on stderr and exits non-zero, instead of falling through the dispatch and exiting 0 with nothing done.
 */
#[CoversFunction('pfb_cli_retired_verb')]
final class CliRetiredVerbsTest extends TestCase
{
	/** @return array<string, array{string}> */
	public static function retiredVerbs(): array
	{
		$rows = [];
		foreach (['dc', 'dcc', 'bu', 'uc', 'gc', 'ugc', 'al', 'asn', 'asn_shell', 'bl', 'bls'] as $verb) {
			$rows[$verb] = [$verb];
		}
		return $rows;
	}

	#[DataProvider('retiredVerbs')]
	public function testARetiredVerbSaysWhyOnStderr(string $verb): void
	{
		$this->assertSame("pfblockerng.php {$verb}: retired: Core runs Extras and GeoIP conversion\n", pfb_cli_retired_verb($verb));
	}

	/** Issue #4599: Core schedules every Update and runs the quarter-hour maintenance; the tick's verbs and the SafeSearch refresh are gone. */
	public function testTheTickVerbsAreRetired(): void
	{
		foreach (['tick', 'cron-tick', 'ss_refresh'] as $verb) {
			$this->assertSame("pfblockerng.php {$verb}: retired: Core schedules every Update and runs the quarter-hour maintenance\n",
				pfb_cli_retired_verb($verb), $verb);
		}
	}

	public function testAVerbThatIsServedIsNotRetired(): void
	{
		foreach (['update', 'cron', 'runhooks', 'metrics', ''] as $verb) {
			$this->assertSame('', pfb_cli_retired_verb($verb), $verb);
		}
	}

	/** The page's dispatch writes the message to stderr and exits 1 for a retired verb, before any other verb is tried. */
	public function testThePageExitsNonZeroForARetiredVerb(): void
	{
		$page = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng.php');
		$this->assertMatchesRegularExpression(
			'~if \(isset\(\$argv\[1\]\)\) \{ if \(\(\$pfb_retired = pfb_cli_retired_verb\(\$argv\[1\]\)\) !== \'\'\) \{ fwrite\(STDERR, \$pfb_retired\); exit\(1\); \}~',
			$page
		);
	}
}
