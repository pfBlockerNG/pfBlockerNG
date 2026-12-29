<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

final class DnsblRegexHighlightWiringTest extends TestCase
{
	public function testDisabledEditorEmitsNoAssetOrInitialization(): void
	{
		$rendered = pfb_dnsbl_editor_render(FALSE);
		$this->assertSame('', $rendered['asset']);
		$this->assertSame('', pfb_editor_mount_regex(FALSE, FALSE));
		$this->assertSame('', $rendered['lists']);
	}

	public function testEnabledEditorRendersAssetAndRegexInitialization(): void
	{
		$asset = pfb_dnsbl_editor_render(TRUE)['asset'];
		$init  = pfb_editor_mount_regex(TRUE, FALSE);

		$this->assertStringContainsString('cm-regex.min.js?v=', $asset);
		$this->assertStringContainsString("getElementById('text')", $init);
		$this->assertStringContainsString('window.pfbCM', $init);
		$this->assertStringContainsString('pfbCM.fromTextarea(', $init);
		$this->assertStringContainsString("lintUrl: '/pfblockerng/pfblockerng_lint.php'", $init);
	}

	public function testTheCheckKnowsTheStoredLengthLimit(): void
	{
		$init = pfb_editor_mount_regex(TRUE, TRUE);

		$this->assertSame(1, substr_count($init, 'pfbCM.fromTextarea('));
		$this->assertSame(1, substr_count($init, "lintUrl: '/pfblockerng/pfblockerng_lint.php'"));
		$this->assertStringContainsString("return { cap: '1' };", $init);
		$this->assertStringContainsString("return { cap: '0' };", pfb_editor_mount_regex(TRUE, FALSE));
	}
}
