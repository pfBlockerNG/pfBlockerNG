<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

final class DnsOwnedAccountingTest extends TestCase
{
	public function testRenderCoalescesOwnersWithoutLosingLegacyOrUntypedCounts(): void
	{
		$out = pfb_metrics_render(['version'=>'x','ip_tables'=>NULL,'ip_rule_packets'=>NULL,'dnsbl_groups'=>[['group'=>'DNSBL_Regex','entries'=>2,'counter'=>15]], 'dnsbl_totals'=>[['owner'=>'DNSBL_A','origin'=>'custom','group'=>'DNSBL_Regex','count'=>3],['owner'=>'DNSBL_B','origin'=>'custom','group'=>'DNSBL_Regex','count'=>3],['owner'=>'DNSBL_Regex','origin'=>'builtin','group'=>'DNSBL_Regex','count'=>4]], 'dnsbl_detail'=>[['owner'=>'DNSBL_A','origin'=>'custom','group'=>'DNSBL_Regex','qtype'=>'A','transport'=>'UDP','count'=>2],['owner'=>'DNSBL_B','origin'=>'custom','group'=>'DNSBL_Regex','qtype'=>'A','transport'=>'UDP','count'=>3],['owner'=>'DNSBL_Regex','origin'=>'builtin','group'=>'DNSBL_Regex','qtype'=>'AAAA','transport'=>'','count'=>4]], 'resolver_queries'=>NULL,'feed_success'=>NULL,'feed_failing'=>[],'pass'=>NULL,'source_up'=>[]]);
		$prefix = 'pfblockerng_dnsbl_blocked_queries_total';
		$this->assertStringContainsString($prefix . '{group="DNSBL_Regex"} 5', $out);
		$this->assertStringContainsString($prefix . '{group="DNSBL_Regex",origin="custom"} 1', $out);
		$this->assertStringContainsString($prefix . '{group="DNSBL_Regex",origin="custom",qtype="A",transport="UDP"} 5', $out);
		$this->assertStringContainsString($prefix . '{group="DNSBL_Regex",origin="builtin",qtype="AAAA"} 4', $out);
		preg_match_all('/^' . $prefix . '(\{[^\n]+\}) (\d+)$/m', $out, $rows);
		$this->assertSame(15, array_sum(array_map('intval', $rows[2])));
		$this->assertCount(count(array_unique($rows[1])), $rows[1]);
		$this->assertStringNotContainsString('owner=', $out);
	}
}
