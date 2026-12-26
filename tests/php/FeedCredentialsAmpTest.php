<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #4472, review round 2 -- Core's settings API and a literal `&amp;` in a feed's credentials:
 *
 * Scenario N6: a non-ASN feed is sent with credentials holding `&amp;` -> the stored source is read back with that `&amp;`
 *              decoded to `&`, so it would never read back as written. It is refused on the credentials field, with a reason
 *              that names the entity and how to write it instead, not on the url with the unrelated read-back message.
 *              When the url holds one as well, each field is named.
 */
final class FeedCredentialsAmpTest extends TestCase
{
	private const MESSAGE = 'holds the HTML entity &amp;, which is read back as &: write & (or %26amp; if the server needs that text)';

	public function testCoreRefusesALiteralAmpEntityInCredentialsNamingIt(): void
	{
		$feed = ['header' => 'Cred', 'kind' => 'feed', 'code' => '', 'state' => 'enabled', 'format' => 'auto', 'url' => 'https://h.example/l', 'credentials' => 'u:p&amp;w', 'credential' => '', 'basicUser' => '', 'basicPassword' => '', 'headers' => [], 'preScript' => '', 'postScript' => '', 'catalogFeed' => '', 'catalogSource' => FALSE, 'catalogScript' => FALSE];

		$faults = pfb_core_feed_faults($feed, 'ipv4', 'feeds[0]');

		$this->assertSame([['field' => 'feeds[0].credentials', 'message' => self::MESSAGE]], $faults);
	}

	public function testCoreNamesBothFieldsWhenUrlAndCredentialsHoldALiteralAmpEntity(): void
	{
		$feed = ['header' => 'Both', 'kind' => 'feed', 'code' => '', 'state' => 'enabled', 'format' => 'auto', 'url' => 'https://h.example/l?a=1&amp;b=2', 'credentials' => 'u:p&amp;w', 'credential' => '', 'basicUser' => '', 'basicPassword' => '', 'headers' => [], 'preScript' => '', 'postScript' => '', 'catalogFeed' => '', 'catalogSource' => FALSE, 'catalogScript' => FALSE];

		$faults = pfb_core_feed_faults($feed, 'ipv4', 'f');

		$this->assertSame([['field' => 'f.url', 'message' => self::MESSAGE], ['field' => 'f.credentials', 'message' => self::MESSAGE]], $faults);
	}
}
