package feedparse

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// GIVEN a download of every shape a provider answers with
// THEN only a web page, and JSON or XML that no parser reads, is named; a list is text whatever it mentions.
func TestNotPlainText(t *testing.T) {
	t.Parallel()
	const page, xml, jsonDoc = "html", "xml", "json"
	long := strings.Repeat("198.51.100.7\n", markupHead/8)
	for _, tc := range []struct{ name, text, want string }{
		{"a page", "<html>\n<body>198.51.100.7</body>\n</html>\n", page},
		{"a page in capitals with its document type", "\n <!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01//EN\">\n<HTML>\n", page},
		{"a document type alone", "<!doctype html>\n198.51.100.7\n", page},
		{"a page behind a byte-order mark", "\xef\xbb\xbf<html lang=\"en\">", page},
		{"a page behind a comment", "<!-- saved from\n198.51.100.7 -->\n<html>\n", page},
		{"a page behind a long comment", "<!-- " + strings.Repeat("licence\n", 512) + "-->\n<html>\n", page},
		{"a page behind an XML declaration", "<?xml version=\"1.0\"?>\n<!-- a --><!-- b -->\n<html xmlns=\"http://www.w3.org/1999/xhtml\">\n", page},
		{"a page without its html tag", "<head><title>Moved</title></head>\n198.51.100.7\n", page},
		{"a page that opens with its title", "<title>Sign in</title>\n", page},
		{"a page that opens with a script", "<script src=\"/a.js\"></script>\n", page},
		{"a page that opens with a heading", "<h1>Forbidden</h1>\n", page},
		{"a page that opens with a small heading", "<h4>Forbidden</h4>\n", page},
		{"a page that opens with a link", "<a href=\"/login\">Sign in</a>\n", page},
		{"a page that opens with a span", "<span class=\"e\">Forbidden</span>\n", page},
		{"a page that opens with a list", "<ul>\n<li>198.51.100.7</li>\n", page},
		{"a page longer than what is read of it", "<html>\n" + long, page},
		{"a feed of news", "<?xml version=\"1.0\"?>\n<rss version=\"2.0\"><channel>198.51.100.7</channel></rss>\n", xml},
		{"XML with a style sheet", "<?xml version=\"1.0\"?><?xml-stylesheet href=\"a.xsl\"?><list/>\n", xml},
		{"XML with a document type", "<!DOCTYPE blocklist SYSTEM \"a.dtd\">\n<blocklist>\n", xml},
		{"XML without a declaration", "<Error><Code>AccessDenied</Code></Error>\n \n", xml},
		{"long XML without a declaration", "<list>\n" + long + "</list>\n", xml},
		{"XML above many blank lines", "<list>\n<ip>198.51.100.7</ip>\n</list>\n" + strings.Repeat("\n", 4096), xml},
		{"XML above a comment", "<list>\n<ip>198.51.100.7</ip>\n</list>\n<!-- made\nin 2 ms -->\n<?end?>\n", xml},
		{"JSON over lines", "{\n  \"prefixes\": [\n    {\"ip_prefix\": \"198.51.100.0/24\"}\n  ]\n}\n", jsonDoc},
		{"JSON in one line", "{\"prefixes\": [{\"ip_prefix\": \"198.51.100.0/24\"}]}\n", jsonDoc},
		{"JSON in one long line", "{\"prefixes\": [\"" + strings.Repeat("198.51.100.7\",\"", 1<<17) + "\"]}", jsonDoc},
		{"JSON behind a byte-order mark", "\xef\xbb\xbf{\n\"prefixes\": [\n\"198.51.100.7\"\n]}\n", jsonDoc},
		{"flat JSON over lines", "{\n\"ads.example\": 1,\n\"bad.example\": 2\n}\n", jsonDoc},
		{"an array over lines", "[\n\"198.51.100.7\",\n\"198.51.100.8\"\n]\n", jsonDoc},
		{"a table in one line", "[[\"198.51.100.7\"],[\"198.51.100.8\"]]", jsonDoc},

		{"nothing", "", ""},
		{"the ISC API's text", "Array\n(\n    [0] => Array\n        (\n            [ipv4] => 93.184.218.1\n            [date] => 2022-02-21\n            [lastseen] => 2026-12-20\n        )\n\n)\n", ""},
		{"the ISC API's text without a row", "Array\n(\n)\n", ""},
		{"blanks", " \n\n", ""},
		{"addresses", "198.51.100.7\n", ""},
		{"a hosts file", "# <html> is no tag here\n127.0.0.1 localhost\n0.0.0.0 ads.example\n", ""},
		{"an Adblock list that hides elements", "[Adblock Plus 2.0]\n! Title: <html>\n##div[class=\"ad\"]\nads.example##^script\n||ads.example^\n", ""},
		{"Adblock rules only", "##<div>\n||ads.example^\n", ""},
		{"a CSV", "\"first_seen\",\"page\"\n\"2026-01-01\",\"<html>\"\n198.51.100.7,<a href=x>\n", ""},
		{"a CSV whose header stands in brackets", "<ip>,<port>\n198.51.100.7,80\n", ""},
		{"an RPZ zone", "$TTL 60\n@ SOA localhost. root.localhost. 1 2 3 4 5\nads.example CNAME . ; <html>\n", ""},
		{"a page in the middle of a list", "198.51.100.7\n<html>\n<body>\n", ""},
		{"a list below a comment of a page", "<!-- list -->\n198.51.100.7\n", ""},
		{"a list below a comment without an end", "<!-- list\n198.51.100.7\n", ""},
		{"a list below an XML declaration", "<?xml version=\"1.0\"?>\n198.51.100.7\n", ""},
		{"a list in a pre tag", "<pre>\n198.51.100.7\n</pre>\n", ""},
		{"a list below a warning", "<br />\n<b>Warning</b>: date() in a.php<br />\n198.51.100.7\n", ""},
		{"an IPv6 address in brackets", "[2001:db8::1]\n", ""},
		{"a regular expression", "[a-z]{3}\\.example\n", ""},
		{"lines of JSON", "{\"cidr\":\"198.51.100.0/24\",\"sblid\":\"SBL1\"}\n{\"type\":\"metadata\",\"records\":1}\n", ""},
		{"lines of JSON that hold more", "{\"ip\":\"198.51.100.7\",\"tags\":[\"a\"]}\n{\"ip\":\"198.51.100.8\",\"tags\":[]}\n", ""},
		{"one line of JSON", "{\"cidr\":\"198.51.100.0/24\",\"sblid\":\"SBL1\"}\n", ""},
		{"an empty array", "[\n]\n", ""},
		{"JSON cut short", "{\n\"prefixes\": [\n\"198.51.100.0/24\",\n", ""},
		{"what opens like JSON", "{\n198.51.100.7\n}\n", ""},
		{"JSON above a list", "{\"a\":[1]}\n198.51.100.7\n", ""},
		{"JSON over lines above a list", "{\n\"updated\": \"2026-01-01\"\n}\n198.51.100.7\n", ""},
		{"a list between a tag and a comment", "<list>\n</list>\n<!-- a -->\n198.51.100.7\n<!-- b -->\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "feed")
			if err := os.WriteFile(path, []byte(tc.text), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := NotPlainText(path); got != tc.want {
				t.Errorf("NotPlainText(%.80q) = %q, want %q", tc.text, got, tc.want)
			}
		})
	}
	if got := NotPlainText(filepath.Join(t.TempDir(), "gone")); got != "" {
		t.Errorf("NotPlainText of no file = %q, want nothing", got)
	}
}
