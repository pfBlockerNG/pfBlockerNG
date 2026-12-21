package feedparse

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"regexp"
	"strings"
)

// markupHead is how much of a feed NotPlainText reads to see how it opens, and as much again to see how it ends.
//
// shortcut: a page behind more than this of blanks and comments is taken for a list; raise it when a provider serves one.
const markupHead = 64 << 10

// skippedMarkup is what may stand before a document's first tag and after its last: blanks, the XML declaration and other
// instructions, and comments.
var skippedMarkup = regexp.MustCompile(`(?s)\A(?:\s+|<\?.*?\?>|<!--.*?-->)`)

var (
	doctypeRE    = regexp.MustCompile(`(?i)\A<!doctype\s+([a-z][\w:.-]*)`)
	openingTagRE = regexp.MustCompile(`\A<([A-Za-z][\w:.-]*)[\s/>]`)
)

// htmlOpenings are the tags that open a web page written without <html>. <pre>, <br> and tags like <b> are not among them: a list
// may stand below one.
var htmlOpenings = map[string]bool{
	"html": true, "head": true, "title": true, "meta": true, "link": true, "base": true, "style": true, "script": true,
	"noscript": true, "body": true, "header": true, "nav": true, "main": true, "section": true, "article": true, "div": true,
	"table": true, "form": true, "center": true, "iframe": true, "h1": true, "h2": true, "h3": true, "h4": true, "h5": true,
	"h6": true, "p": true, "ul": true, "a": true, "span": true,
}

// NotPlainText names what the feed at path is when Core has no reader for it: "html" for a web page, "xml" or "json"
// (issue #5136). It is "" for text in lines, and for anything in doubt: a wrong name would cost a good list its updates.
func NotPlainText(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	head, err := io.ReadAll(io.LimitReader(f, markupHead))
	if err != nil {
		return ""
	}
	text := bytes.TrimLeft(bytes.TrimPrefix(head, []byte("\xef\xbb\xbf")), " \t\r\n\v\f")
	if len(text) == 0 {
		return ""
	}
	switch text[0] {
	case '<':
		return markup(text, f)
	case '{', '[':
		if _, err := f.Seek(int64(len(head)-len(text)), io.SeekStart); err == nil && jsonDocument(f) {
			return "json"
		}
	}
	return ""
}

// markup names the document that text, the head of f, opens.
func markup(text []byte, f *os.File) string {
	declared := false
	for skipped := skippedMarkup.Find(text); skipped != nil; skipped = skippedMarkup.Find(text) {
		declared = declared || bytes.HasPrefix(skipped, []byte("<?xml"))
		text = text[len(skipped):]
	}
	if m := doctypeRE.FindSubmatch(text); m != nil {
		if strings.EqualFold(string(m[1]), "html") {
			return "html"
		}
		return "xml"
	}
	m := openingTagRE.FindSubmatch(text)
	if m == nil {
		return ""
	}
	tag := string(m[1])
	switch name := strings.ToLower(tag); {
	case htmlOpenings[name]:
		return "html"
	case declared || name != "pre" && endsWith(f, "</"+tag+">"):
		return "xml"
	}
	return ""
}

// endsWith reports whether nothing but blanks, comments and instructions follows the last end in f.
func endsWith(f *os.File, end string) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	from := max(0, info.Size()-markupHead)
	tail, err := io.ReadAll(io.NewSectionReader(f, from, info.Size()-from))
	at := bytes.LastIndex(tail, []byte(end))
	if err != nil || at < 0 {
		return false
	}
	tail = tail[at+len(end):]
	for skipped := skippedMarkup.Find(tail); skipped != nil; skipped = skippedMarkup.Find(tail) {
		tail = tail[len(skipped):]
	}
	return len(tail) == 0
}

// jsonDocument reports whether r is one whole JSON object or array that is no line of a list: it spans lines or holds another. A value on each line is text in lines, as Spamhaus serves it, and so is a lone flat one; an empty one
// has nothing to convert.
func jsonDocument(r io.Reader) bool {
	seen := &firstLine{r: r, end: -1}
	dec := json.NewDecoder(seen)
	depth, nested, tokens := 0, false, 0
	for {
		token, err := dec.Token()
		if err != nil {
			return false
		}
		tokens++
		switch token {
		case json.Delim('{'), json.Delim('['):
			depth++
			nested = nested || depth > 1
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			break
		}
	}
	if tokens == 2 {
		return false
	}
	lines := seen.end >= 0 && seen.end < dec.InputOffset()
	_, err := dec.Token()
	return (lines || nested) && err == io.EOF
}

// firstLine passes r on and keeps the offset of its first line feed, -1 before one.
type firstLine struct {
	r       io.Reader
	at, end int64
}

func (l *firstLine) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	if i := bytes.IndexByte(p[:n], '\n'); i >= 0 && l.end < 0 {
		l.end = l.at + int64(i)
	}
	l.at += int64(n)
	return n, err
}
