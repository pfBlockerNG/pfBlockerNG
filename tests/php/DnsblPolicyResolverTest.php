<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The global policy: Default or Override, and what it says of a blocked name (issues #3288, #6583). DnsblBlockSettingsTest has the groups.
 */
#[CoversFunction('pfb_dnsbl_policy_config')]
final class DnsblPolicyResolverTest extends TestCase
{
	/** The values of the one setting that #6583 split: an old value => the answer, and whether the block is logged. */
	private const FORMER = [
		'disabled_log' => ['null', TRUE], 'disabled' => ['null', FALSE], 'nxdomain_log' => ['nxdomain', TRUE],
		'nxdomain' => ['nxdomain', FALSE], 'nodata_log' => ['nodata', TRUE], 'nodata' => ['nodata', FALSE],
	];

	protected function setUp(): void
	{
		$GLOBALS['config'] = [];
	}

	// -----------------------------------------------------------------------
	// A — PfbDnsblGlobalMode enum (ADR-28 PfbStoredEnum contract)
	// -----------------------------------------------------------------------

	public function testGlobalModeStoresLiteralDefaultAndOverrideTokens(): void
	{
		// Given the two canonical stored tokens.
		// When read through the enum.
		// Then each round-trips to its own case, byte-identical on write.
		$this->assertSame('default', PfbDnsblGlobalMode::Default->toStored());
		$this->assertSame('override', PfbDnsblGlobalMode::Override->toStored());
	}

	public function testGlobalModeFromStoredRecognisesBothTokens(): void
	{
		$this->assertSame(PfbDnsblGlobalMode::Default, PfbDnsblGlobalMode::fromStored('default'));
		$this->assertSame(PfbDnsblGlobalMode::Override, PfbDnsblGlobalMode::fromStored('override'));
	}

	/**
	 * Absent (NULL from a genuinely missing key, mirroring PfbConfig::read()'s NULL
	 * substitution point), '', and any unrecognised junk all fall back to Default --
	 * the fail-safe fallback is the LESS forceful policy (a junk mode must never
	 * accidentally force every group onto the global mechanism).
	 */
	#[DataProvider('junkModeTokenProvider')]
	public function testGlobalModeJunkAndAbsentFallBackToDefault(?string $stored): void
	{
		$this->assertSame(PfbDnsblGlobalMode::Default, PfbDnsblGlobalMode::fromStored($stored));
	}

	/** @return array<string,array{0:string|null}> baseline-safe: plain strings/NULL only. */
	public static function junkModeTokenProvider(): array
	{
		return [
			'null (genuinely absent)' => [null],
			'empty string'            => [''],
			'legacy junk'             => ['enabled'],
			'case variant'            => ['Override'],
			'whitespace'              => [' override'],
		];
	}

	/**
	 * The shared PfbStoredEnumAdapter trait's idempotency guard (ADR-28): an enum fed
	 * back through fromStored() must return itself, not collapse to the default --
	 * this is the exact double-apply footgun CfgAdaptersTest::
	 * testToggleReadIsIdempotentForEnumInput pins for PfbToggle.
	 */
	public function testGlobalModeFromStoredIsIdempotentForEnumInput(): void
	{
		$this->assertSame(PfbDnsblGlobalMode::Override, PfbDnsblGlobalMode::fromStored(PfbDnsblGlobalMode::Override));
		$this->assertSame(PfbDnsblGlobalMode::Default, PfbDnsblGlobalMode::fromStored(PfbDnsblGlobalMode::Default));
	}

	/** A non-scalar stored value (crafted POST array, corrupt config) never reaches tryFrom(). */
	public function testGlobalModeNonScalarFallsBackToDefault(): void
	{
		$this->assertSame(PfbDnsblGlobalMode::Default, PfbDnsblGlobalMode::fromStored(['not', 'a', 'string']));
	}

	// Decode the mode, the answer, the logging and the legacy state as one coherent policy.
	public function testConfigFreshDomainIsDefaultNullAddressLoggedNonLegacy(): void
	{
		$config = pfb_dnsbl_policy_config([], []);

		$this->assertSame(PfbDnsblGlobalMode::Default, $config['mode']);
		$this->assertSame(['null', TRUE], [$config['response'], $config['log']]);
		$this->assertFalse($config['legacy']);
	}

	/** Row: "Old no-global-override => Default policy + enabled shared mechanism". */
	#[DataProvider('legacyNoOverrideProvider')]
	public function testConfigLegacyNoOverrideIsDefaultNullBlockingLegacy(array $dconfig, array $groups): void
	{
		$config = pfb_dnsbl_policy_config($dconfig, $groups);

		$this->assertSame(PfbDnsblGlobalMode::Default, $config['mode']);
		$this->assertSame(['null', TRUE], [$config['response'], $config['log']]);
		$this->assertTrue($config['legacy']);
	}

	/** @return array<string,array{0:array,1:array}> baseline-safe: plain arrays only. */
	public static function legacyNoOverrideProvider(): array
	{
		return [
			'absent global_log, settings has other data' => [['pfb_dnsbl' => 'on'], []],
			'explicit empty global_log'                  => [['pfb_dnsbl' => 'on', 'global_log' => ''], []],
			'settings empty, groups present' => [[], [0 => ['aliasname' => 'X', 'logging' => 'enabled']]],
		];
	}

	/** Row: "Old active global override => Override with same enforced mechanism", verbatim for all 7 tokens. */
	#[DataProvider('concreteMechanismProvider')]
	public function testConfigLegacyActiveOverrideIsOverridePreservedMechanismLegacy(string $token): void
	{
		$config = pfb_dnsbl_policy_config(['pfb_dnsbl' => 'on', 'global_log' => $token], []);

		$this->assertSame(PfbDnsblGlobalMode::Override, $config['mode']);
		$this->assertSame(self::FORMER[$token], [$config['response'], $config['log']]);
		$this->assertTrue($config['legacy']);
	}

	/** @return array<string,array{0:string}> */
	public static function concreteMechanismProvider(): array
	{
		return array_map(static fn(string $token): array => [$token], array_combine(array_keys(self::FORMER), array_keys(self::FORMER)));
	}

	/**
	 * Once global_log_mode is present -- migrated, or an operator's later explicit
	 * choice -- it is trusted verbatim and legacy is FALSE, regardless of what the
	 * raw mechanism looks like.
	 */
	#[DataProvider('resolvedModeProvider')]
	public function testConfigResolvedSectionTrustsStoredModeAndMechanismNonLegacy(string $stored_mode): void
	{
		$config = pfb_dnsbl_policy_config(['global_log_mode' => $stored_mode, 'global_log' => 'nxdomain'], []);

		$this->assertSame(
			$stored_mode === 'override' ? PfbDnsblGlobalMode::Override : PfbDnsblGlobalMode::Default,
			$config['mode']
		);
		$this->assertSame(['nxdomain', FALSE], [$config['response'], $config['log']]);
		$this->assertFalse($config['legacy']);
	}

	/** @return array<string,array{0:string}> */
	public static function resolvedModeProvider(): array
	{
		return [
			'default'  => ['default'],
			'override' => ['override'],
		];
	}

	/** Malformed/non-scalar global_log on a legacy (not fresh, mode absent) section fails safe -- Default/'disabled_log' (issue #4053), never a TypeError. */
	#[DataProvider('nonScalarMalformedProvider')]
	public function testConfigLegacyNonScalarMalformedMechanismFailsSafe($malformed): void
	{
		$config = pfb_dnsbl_policy_config(['pfb_dnsbl' => 'on', 'global_log' => $malformed], []);

		$this->assertSame(PfbDnsblGlobalMode::Default, $config['mode']);
		$this->assertSame(['null', TRUE], [$config['response'], $config['log']]);
		$this->assertTrue($config['legacy']);
	}

	/** @return array<string,array{0:mixed}> only the non-scalar malformed rows. */
	public static function nonScalarMalformedProvider(): array
	{
		return [
			'array' => [['enabled']],
			'int'   => [0],
			'bool'  => [FALSE],
		];
	}

	/** A junk but genuinely non-empty STRING was override evidence under the retired scheme's !empty() precedence -- mirrors pfb_dnsbl_policy_migrate() exactly. */
	public function testConfigLegacyJunkNonEmptyStringMechanismDerivesOverride(): void
	{
		$config = pfb_dnsbl_policy_config(['pfb_dnsbl' => 'on', 'global_log' => 'sinkhole'], []);

		$this->assertSame(PfbDnsblGlobalMode::Override, $config['mode']);
		// 'sinkhole' is not one of the 7 concrete tokens, so mechanism itself fails
		// safe to 'disabled_log' -- it is the MODE derivation, not the mechanism
		// value, that reuses the retired scheme's !empty() truthiness.
		$this->assertSame(['null', TRUE], [$config['response'], $config['log']]);
	}

	public function testConfigCurrentPolicyWithoutMechanismUsesTheFreshDefault(): void
	{
		$config = pfb_dnsbl_policy_config(['global_log_mode' => 'default'], []);

		$this->assertSame(PfbDnsblGlobalMode::Default, $config['mode']);
		$this->assertSame(['null', TRUE], [$config['response'], $config['log']]);
		$this->assertFalse($config['legacy']);
	}

	/** issue #3539: a current policy with a junk stored mechanism fails safe to Null Blocking, never VIP. */
	public function testConfigCurrentJunkMechanismFailsSafeToNullBlocking(): void
	{
		$config = pfb_dnsbl_policy_config(['global_log_mode' => 'override', 'global_log' => 'sinkhole'], []);

		$this->assertSame(PfbDnsblGlobalMode::Override, $config['mode']);
		$this->assertSame(['null', TRUE], [$config['response'], $config['log']]);
		$this->assertFalse($config['legacy']);
	}
}
