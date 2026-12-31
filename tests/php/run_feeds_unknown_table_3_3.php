<?php

declare(strict_types=1);

/*
 * issue #6770 harness: runs the PRODUCTION "Unknown user defined Feeds" table of pfblockerng_feeds.php.
 * release/3.3 ships no PHPUnit and no UI tier, so the table is cut out of the page and evaluated.
 *
 * stdin: JSON {<ipv4|ipv6|dnsbl>: [{aliasname, action, state, url, header, rowid}...]}    stdout: the HTML
 */

$page = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_feeds.php');
$start = strpos($page, '<!-- Print table of Unknown User defined Feeds -->');
$end = strpos($page, "<?php include('foot.inc');?>");
if ($start === false || $end === false) {
	fwrite(STDERR, "missing the table of unknown feeds\n");
	exit(1);
}
if (!function_exists('gettext')) {
	function gettext(string $text): string
	{
		return $text;
	}
}

$ex_feeds = json_decode((string) stream_get_contents(STDIN), true, 512, JSON_THROW_ON_ERROR);
$p_type = '';	// The table of known feeds above leaves this behind.
eval('?>' . substr($page, $start, $end - $start));
