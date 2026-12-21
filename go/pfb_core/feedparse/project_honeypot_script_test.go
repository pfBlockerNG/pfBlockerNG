package feedparse

import (
	"strings"
	"testing"
)

const projectHoneyPotScript = "ip_pre_pfB_ProjectHoneyPot.star"

// honeyPotFeed is a feed as list_of_ips.php?rss=1 writes it, with these items; every value is made up.
func honeyPotFeed(items string) string {
	return `<rss version="2.0">
  <channel>
    <title>Example IPs | By 192.0.2.200 | Project Honey Pot</title>
    <link><![CDATA[http://www.projecthoneypot.org/list_of_ips.php?t=h]]></link>
    <description>192.0.2.201</description>
    <image>
      <link>http://www.projecthoneypot.org/ip_192.0.2.202</link>
    </image>
` + items + `  </channel>
</rss>
`
}

func honeyPotItem(title, link string) string {
	return "    <item>\n      <title>" + title + " | S</title>\n      <link>" + link + "</link>\n" +
		"      <description>Event: Example | From: 192.0.2.203 | Total: 1,234</description>\n      <pubDate>January 1 2026 01:02:03 PM</pubDate>\n    </item>\n"
}

// GIVEN a Project Honey Pot feed with addresses in its head, titles and descriptions too
// THEN the script returns the valid addresses of the items' links alone, each once and of the list's family.
func TestProjectHoneyPotScriptTakesTheItemsLinks(t *testing.T) {
	t.Parallel()
	const ip = "http://www.projecthoneypot.org/ip_"
	feed := honeyPotFeed(honeyPotItem("192.0.2.204", ip+"198.51.100.7") + honeyPotItem("2001:db8::9", ip+"2001:db8::7") +
		honeyPotItem("198.51.100.7", ip+"198.51.100.7") + honeyPotItem("a", ip+"198.51.100.300") + honeyPotItem("b", ip+"198.51.100.0/24") +
		honeyPotItem("c", "http://example.org/ip_192.0.2.205") + honeyPotItem("d", ip+"203.0.113.9") +
		honeyPotItem("e", "http://example.org/?u=http://www.projecthoneypot.org/ip_203.0.113.2") +
		"<item>\n<link>" + ip + "203.0.113.4\n</item>\n")
	for family, want := range map[string]string{"_v4": "198.51.100.7\n203.0.113.9\n", "_v6": "2001:db8::7\n"} {
		r, rows, log := runShippedStar(t, projectHoneyPotScript, feed, family)
		if !r.OK || rows != want || !strings.Contains(log, "dropped 5 ") {
			t.Errorf("%s = %+v rows %q (log %q), want %q and 5 items dropped", family, r, rows, log, want)
		}
	}
}

// GIVEN an answer of the site that holds no list
// THEN the script fails, so that the feed keeps its last list.
func TestProjectHoneyPotScriptFailsWithoutAnItem(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ text, says string }{
		"a feed without an item":           {honeyPotFeed(""), "no address"},
		"a feed without a valid address":   {honeyPotFeed(honeyPotItem("192.0.2.1", "http://www.projecthoneypot.org/ip_")), "no address"},
		"a feed behind an XML declaration": {"<?xml version=\"1.0\"?>\n" + honeyPotFeed(""), "no address"},
		"a web page":                       {"\n<!DOCTYPE html>\n<html>\n<body>\n192.0.2.1\n</body>\n</html>\n", "a web page"},
		"a web page without its doctype":   {"<HTML>\n192.0.2.1\n</HTML>\n", "a web page"},
		"a web page without its html tag":  {"<h4>Sorry</h4>\n192.0.2.1\n", "a web page"},
		"a page behind a byte-order mark":  {"\xef\xbb\xbf \n<div>\n192.0.2.1\n</div>\n", "a web page"},
		"another XML document":             {"<?xml version=\"1.0\"?>\n<list>\n198.51.100.7\n</list>\n", "a web page"},
		"a feed cut short": {strings.TrimSuffix(honeyPotFeed(honeyPotItem("a", "http://www.projecthoneypot.org/ip_198.51.100.7")), "</rss>\n"),
			"cut short"},
		"a feed whose last item is cut short": {honeyPotFeed(honeyPotItem("a", "http://www.projecthoneypot.org/ip_198.51.100.7") +
			"    <item>\n<link>http://www.projecthoneypot.org/ip_198.51.100.8</link>\n"), "cut short"},
		"a page behind many blank lines": {strings.Repeat("\n", 1024) + "<html>\n192.0.2.1\n</html>\n", "a web page"},
	} {
		if r, rows, log := runShippedStar(t, projectHoneyPotScript, tc.text, "_v4"); r.OK || r.Reason != PreScriptExit || !strings.Contains(log, tc.says) {
			t.Errorf("%s = %+v rows %q (log %q), want the script failed, saying %q", name, r, rows, log, tc.says)
		}
	}
}

// GIVEN the text of another feed of the group
// THEN it goes through byte for byte.
func TestProjectHoneyPotScriptLeavesOtherFeedsAlone(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"a list":                          "# see https://www.projecthoneypot.org/ip_192.0.2.1\n\n198.51.100.7\n 198.51.100.7 # <item>\n2001:db8::/32\n\n",
		"a list behind a byte-order mark": "\xef\xbb\xbf198.51.100.7\n",
		"lines of JSON":                   "{\"cidr\":\"198.51.100.0/24\"}\n{\"cidr\":\"203.0.113.0/24\"}\n",
		"a list in another letter":        "\xff 198.51.100.7\n",
	} {
		if r, rows, log := runShippedStar(t, projectHoneyPotScript, text, "_v4"); !r.OK || rows != text {
			t.Errorf("%s = %+v rows %q (log %q), want it unchanged", name, r, rows, log)
		}
	}
}
