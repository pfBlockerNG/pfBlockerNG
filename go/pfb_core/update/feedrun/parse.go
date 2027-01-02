package feedrun

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/customsource"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/digest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/output"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// parse makes the lists from the content in the run folder, unless those there are are made from the same.
func (r *run) parse() Result {
	l := r.list
	norm := feedparse.NormalizeFile(r.files.Dir, r.files.Name)
	if r.ctx.Err() != nil {
		return failed("normalize", "cancelled")
	}
	// A list whose every line but blank ones holds a NUL is text the normalizer does not decode, such as UTF-16 without a byte-order mark.
	if norm.DroppedNUL > 0 && norm.Kept == 0 {
		r.say(l, true, "refused: every one of its %d lines holds a NUL (for example UTF-16 without a byte-order mark); the last list stays", norm.DroppedNUL)
		return failed("normalize", "nul_in_every_line")
	}
	if norm.DroppedNUL > 0 {
		r.say(l, true, "dropped %d of %d lines holding a NUL", norm.DroppedNUL, norm.Lines)
	}
	pre, post := r.listScript(l.PreScript, l.Kind, "pre"), r.listScript(l.PostScript, l.Kind, "post")
	if pre == "" && l.PreScript != "" {
		// The raw download would list what the script leaves out, such as every AWS region (issues #4381, #5692).
		r.say(l, true, "pre-script '%s' is not a list script of this group type and slot, or its file no longer exists; the last list stays", l.PreScript)
		return failed("script", "script_failed")
	}
	if pre == "" && l.Origin != feedset.Typed { // before the reuse, so that the setting takes effect on a saved copy too
		if l.Kind == "dnsbl" { // whatever the setting is: Core reads no columns, and knows the script that does
			if script := feedparse.CSVScript(norm.Path); script != "" {
				return r.needsConverter("csv", script)
			}
		}
		if r.ConverterScripts {
			if kind := feedparse.NotPlainText(norm.Path); kind != "" {
				return r.needsConverter(kind, "")
			}
		}
	}
	// A list script that was selected, removed or edited takes effect once the source is asked, or the list is parsed again by request: until
	// then a script or none makes no difference (issue #6095). Then a list with a script is always parsed again (issue #1960).
	scripts := pre != "" || post != ""
	input := ""
	if norm.Normalized {
		input = r.input(norm.Path, l, scripts)
	}
	asked := r.job.Ask != Saved
	if !r.job.Parse && input != "" && r.Published(l) && !(asked && scripts) {
		recorded, _ := r.recorded(l)
		if recorded == input || !asked && !r.sourceChanged && (recorded == r.input(norm.Path, l, !scripts) || !r.readable(l)) {
			return Result{Outcome: Unchanged}
		}
	}
	path := norm.Path
	if pre != "" {
		family, staged := cmp.Or(familySuffix(l.Kind), "dnsbl"), feedPath(r.files, ".pre")
		var ran feedparse.PreScriptResult
		if strings.HasSuffix(pre, ".star") {
			ran = feedparse.RunStarPreScript(r.ctx, pre, r.ScriptDirs, norm.Path, staged, output.Program(r.Log), family)
		} else {
			ran = feedparse.RunPreScript(r.ctx, pre, norm.Path, staged, output.Program(r.Log), family)
		}
		if ran.Reason == feedparse.PreScriptCancelled || r.ctx.Err() != nil {
			return failed("script", "cancelled")
		}
		if !ran.OK {
			return failed("script", "script_failed")
		}
		defer ran.Cleanup()
		path = ran.Path
	}
	content, err := os.Open(path)
	if err != nil {
		return failed("parse", "normalized_feed_unavailable")
	}
	defer content.Close()
	script := feedparse.PostScript{Name: l.PostScript, Dirs: r.ScriptDirs, Header: l.LogName(), Log: r.Log, Errors: r.Errors, Transcript: r.Transcript}
	if post == "" { // it logs that it is skipped, and runs nothing
		script.Dirs = nil
	}
	var result Result
	if l.Kind == "dnsbl" {
		result = r.parseDNSBL(content, script)
	} else {
		result = r.parseIP(content, path, norm.DroppedNUL > 0, script)
	}
	if result.Outcome == Failed {
		return result
	}
	// What the lists stand for, published with them in one commit: no list stands beside another copy.
	if newFile(feedPath(r.files, madeFrom), func(w io.Writer) error {
		_, err := io.WriteString(w, input+"\n"+reader(l)+"\n")
		return err
	}) != nil {
		return failed("publish", "parsed_publish_failed")
	}
	return result
}

// needsConverter refuses a download of that kind; script is the shipped pre-script that reads it, if there is one.
func (r *run) needsConverter(kind, script string) Result {
	refused := failed("parse", "converter_script_needed")
	refused.NotPlainText, refused.NeedsScript = kind, script
	if script != "" {
		refused.Detail = "the download is a CSV list, which only a script can read: select " + script + " as the feed's Pre-Process Script. " + lastListStays
	} else {
		what := map[string]string{"html": "a web page", "xml": "an XML document", "json": "a JSON document"}[kind]
		refused.Detail = "the download is " + what + ", not a list in plain text: it needs a script that takes the list out of it, selected as the " +
			"feed's Pre-Process Script, or an address where the provider has the list in plain text; the Feeds page has the current " +
			"addresses of the feeds pfBlockerNG offers. " + lastListStays
	}
	r.refusing(func() { r.say(r.list, true, "%s", refused.Detail) })
	return refused
}

// made is the outcome of a parse that made lists.
func (r *run) made() string {
	if r.sourceChanged {
		return Changed
	}
	return Reparsed
}

// sink takes what the parser says of the list: its notices, and a record of each line that it could not parse.
func (r *run) sink() feedparse.Sink {
	return feedparse.Sink{
		Message: func(message string) {
			if r.Log != nil {
				fmt.Fprintf(r.Log, "feed %s: %s\n", r.list.LogName(), message)
			}
		},
		Fail: func(record feedparse.FailRecord) {
			if w := r.ParseErrors[r.list.Kind]; w != nil {
				// The parser's form of a line may hold a secret in no form that Redact knows.
				if r.Redact != nil && r.Redact(record.Raw) != record.Raw {
					record.Line = "[redacted]"
				}
				fmt.Fprintf(w, "%s,%s,%s,%s,%d\n", time.Now().Format(time.DateTime), r.list.LogName(), record.Line, record.Raw, record.LineNo)
			}
		},
	}
}

// ipConfig is how the parser reads l. The CIDR limit is a step of each group after it. A typed list keeps what the user typed, also the
// private and reserved addresses that the filter takes from any other.
func (s *Stage) ipConfig(l *feedset.List) feedparse.IPConfig {
	read := feedparse.IPParseType(l.Format, l.Source)
	if l.Origin != feedset.Download {
		read = "auto"
	}
	return feedparse.IPConfig{VType: familySuffix(l.Kind), PFType: read, Custom: l.Origin == feedset.Typed, FloorV4: "Disabled", FloorV6: "Disabled",
		ReservedFilter: s.ReservedFilter}
}

func (s *Stage) dnsblConfig(l *feedset.List) feedparse.DNSBLConfig {
	cfg := feedparse.DNSBLConfig{DNSBLIP: s.DNSBLIP, ParseMode: s.ParseMode, Custom: l.Origin == feedset.Typed, ReservedFilter: s.ReservedFilter, ICANN: s.ICANN}
	if cfg.Custom { // as its save reads it: customsource.Read
		cfg.ICANN = feedparse.AnyTLD
	}
	return cfg
}

func (r *run) parseIP(content io.Reader, path string, droppedNUL bool, post feedparse.PostScript) Result {
	l, cfg := r.list, r.ipConfig(r.list)
	out := &lazyFile{path: feedPath(r.files, ".parsed.ip")}
	var parsed feedparse.IPFeed
	var err error
	if l.Names && cfg.ReservedFilter {
		parsed, err = r.parseNames(content, cfg, out)
	} else {
		// The empty check reads the file after the post-script, so the parse counts no content here.
		parsed, err = feedparse.ParseIPFeed(content, cfg, "", feedparse.NoProbe, out, r.sink())
	}
	if errors.Join(err, out.Close()) != nil {
		return failed("parse", "ip_parse_failed")
	}
	if parsed.ParseFail > 0 { // one line per list: the records went to ParseErrors
		r.sinks().Line(true, "\n[!] Parse Errors [ %s ]: %d\n", l.LogName(), parsed.ParseFail)
	}

	// The post-script runs on a copy of the content, which the run folder then drops: the script's output never becomes the content. The
	// empty check reads what it left, unless a pre-script ran.
	ran, copied := feedparse.PostScriptResult{Skipped: true}, ""
	if l.PostScript != "" {
		if copied, err = r.postCopy(); err != nil {
			r.say(l, true, "post-script '%s' could not stage its input; skipping", l.PostScript)
			ran.Reason, copied = feedparse.PreScriptStage, ""
		} else {
			ran = post.RunIP(r.ctx, copied, copied+".post", cfg.VType)
		}
	}
	step("post-script")
	if ran.Reason == feedparse.PreScriptCancelled || r.ctx.Err() != nil {
		return failed("post-script", "cancelled")
	}
	probe := path
	if l.PreScript == "" {
		probe = cmp.Or(copied, feedPath(r.files, ".orig"))
	}
	if parsed.Entries == 0 && parsed.Placeholder == "" && !droppedNUL {
		// A list that lost lines holding a NUL and has no entry left keeps its last list. The placeholder rule is ParseIPFeed's: asked again
		// with the content of what the scripts left.
		again, _ := feedparse.ParseIPFeed(strings.NewReader(""), cfg, "", feedparse.CountContent(probe), io.Discard, feedparse.Sink{})
		parsed.Placeholder = again.Placeholder
	}
	// A post-script that left no content in its copy returned nothing on purpose.
	if parsed.NoUsableEntry() && (ran.Skipped || ran.Reason != "" || feedparse.CountContent(copied) > 0) {
		return r.noUsableEntry(parsed.Reading, 0, ran.Reason != "")
	}
	result := Result{Outcome: r.made(), PostScriptFailed: ran.Reason != ""}
	switch {
	case parsed.Entries > 0:
	case parsed.Placeholder != "" || r.exact: // published empty
		if removeIfExists(out.path) != nil || newFile(out.path, writeLines(nil)) != nil {
			return failed("parse", "ip_parse_failed")
		}
	default:
		result.Outcome = Empty // the parse wrote no list: the last one stays, and stands for this input
	}
	return result
}

// parseNames parses a typed list that has domain names while the filter for private and reserved addresses is on: it takes the private and reserved addresses that a name
// resolved to, and keeps those that the user typed.
func (r *run) parseNames(content io.Reader, cfg feedparse.IPConfig, out io.Writer) (feedparse.IPFeed, error) {
	text, err := io.ReadAll(content)
	if err != nil {
		return feedparse.IPFeed{}, err
	}
	var typed strings.Builder
	for _, line := range customsource.Read(r.list.Text, r.list.Kind) {
		if line.Kind != customsource.Name {
			typed.WriteString(line.Value + "\n")
		}
	}
	entries := func(text string, cfg feedparse.IPConfig, sink feedparse.Sink) ([]string, feedparse.IPFeed, error) {
		var b strings.Builder
		feed, err := feedparse.ParseIPFeed(strings.NewReader(text), cfg, "", feedparse.NoProbe, &b, sink)
		return strings.SplitAfter(b.String(), "\n"), feed, err
	}
	all, parsed, err := entries(string(text), cfg, r.sink())
	if err != nil {
		return parsed, err
	}
	keep := map[string]bool{}
	own, _, err := entries(typed.String(), cfg, feedparse.Sink{})
	cfg.Resolved = true
	public, _, perr := entries(string(text), cfg, feedparse.Sink{})
	for _, entry := range slices.Concat(own, public) {
		keep[entry] = true
	}
	w := bufio.NewWriter(out)
	parsed.Entries = 0
	for _, entry := range all {
		if entry != "" && keep[entry] {
			w.WriteString(entry)
			parsed.Entries++
		}
	}
	return parsed, errors.Join(err, perr, w.Flush())
}

// noUsableEntry refuses a list with content of which the parser could read none, such as a web page in place of the list (issue #5126). As
// for any failed parse nothing of the run is published, the validators of the download included, so the next check asks for the list again.
// strict is how many lines strict parsing skipped, whose own log line this run never reaches.
func (r *run) noUsableEntry(read feedparse.Reading, strict int, postFailed bool) Result {
	skipped := ""
	if strict > 0 {
		skipped = fmt.Sprintf(" (the Feed Line Parsing setting skipped %d of them)", strict)
	}
	result := failed("parse", "no_usable_entry")
	result.Detail = fmt.Sprintf("the list has no entry Core can use, and lines it cannot read: %d%s. %s", read.Unread, skipped, lastListStays)
	result.UnreadLines, result.SchemeSkipped, result.PostScriptFailed = read.Unread, strict, postFailed
	r.say(r.list, true, "%s", result.Detail)
	return result
}

func (r *run) parseDNSBL(content io.ReadSeeker, post feedparse.PostScript) Result {
	l, cfg := r.list, r.dnsblConfig(r.list)
	if l.Content != "" {
		return r.parseContent(content, post)
	}
	if !cfg.Custom {
		cfg.ValidateConditional = func(row string) bool { return decider.ValidConditionalFeedRule(row, r.RegexCap && l.ServesRegex()) }
	}
	// An Adblock list is parsed as Adblock (issue #4272): its kind is read from the whole list first.
	var err error
	if cfg.ABPFeed, err = feedparse.DNSBLFeedIsABP(content, cfg); err == nil {
		_, err = content.Seek(0, io.SeekStart)
	}
	if err != nil {
		return failed("parse", "dnsbl_parse_failed")
	}
	// The rows are written only when the parse yields one: rows the run does not publish are never in its folder.
	rows := &lazyFile{path: feedPath(r.files, ".parsed.ndjson")}
	regex := &regexRowCount{w: rows, measure: l.ServesRegex(), capped: r.RegexCap}
	parsed, err := feedparse.ParseDNSBLFeed(content, cfg, regex, r.sink())
	if errors.Join(err, rows.Close()) != nil {
		return failed("parse", "dnsbl_parse_failed")
	}
	// Every query walks every regex rule served, and runs the instructions of those it reaches: a list over a cap of either is refused whole,
	// never cut to its first rules. Of a download that every group permits with, no regex rule is served.
	over := ""
	switch {
	case !l.ServesRegex():
	case regex.n > regexrules.REGEX_FEED_MAX_RULES:
		over = fmt.Sprintf("%d regex rules, over the cap of %d per feed", regex.n, regexrules.REGEX_FEED_MAX_RULES)
	case regex.insts > regexrules.REGEX_FEED_MAX_INSTS:
		over = fmt.Sprintf("regex rules of %d instructions in all, over the ceiling of %d per feed", regex.insts, regexrules.REGEX_FEED_MAX_INSTS)
	}
	if over != "" {
		refused, list := failed("parse", "regex_cap_exceeded"), "the download"
		if l.Origin == feedset.Typed {
			list = "the Custom List"
		}
		refused.Detail = list + " holds " + over + ": it is refused, and the feed's last version stays"
		r.say(l, true, "%s", refused.Detail)
		return refused
	}
	for suffix, lines := range map[string][]string{".parsed.v4.ip": parsed.IP4, ".parsed.v6.ip": parsed.IP6} {
		if newFile(feedPath(r.files, suffix), writeLines(lines)) != nil {
			return failed("parse", "dnsbl_parse_failed")
		}
	}

	// The post-script runs on a copy of the content that is thrown away; nothing reads what it leaves.
	ran := post.RunDNSBL(r.ctx, feedPath(r.files, ".orig"), feedPath(r.files, ".post"))
	if ran.Reason == feedparse.PreScriptCancelled || r.ctx.Err() != nil {
		return failed("post-script", "cancelled")
	}
	if parsed.NoUsableEntry() {
		return r.noUsableEntry(parsed.Reading, parsed.SchemeSkipped, ran.Reason != "")
	}
	// ADR-22: one summary per list, to the main log only; the lines are the parse-error log's
	if parsed.SchemeSkipped > 0 {
		r.sinks().Line(false, "\n[ DNSBL ] %s: %d line(s) skipped - strict parsing kept no domain from them (see DNSBL parse-error log)\n",
			l.LogName(), parsed.SchemeSkipped)
	}
	result := Result{Outcome: r.made(), PostScriptFailed: ran.Reason != ""}
	if parsed.Rows == 0 {
		// No domain: the last rows stay, or an empty list stands for one that never had any; the addresses are replaced.
		if !r.exact {
			result.Outcome = Empty
		}
		if (r.exact || !regularExists(feedPath(r.live, ".parsed.ndjson"))) && newFile(rows.path, writeLines(nil)) != nil {
			return failed("parse", "dnsbl_parse_failed")
		}
	}
	return result
}

// parseContent makes the rows of a Custom Source of regular expressions or TLDs (issue #6162). The body that a feed is published as is sorted: each
// line of a regular expression is led by its number, so that they are matched in their order, and those without a description are named by it. The tag
// of a row is the content: the rows that stay when a later parse fails are read as what they are.
func (r *run) parseContent(content io.Reader, post feedparse.PostScript) Result {
	l := r.list
	text, err := io.ReadAll(content)
	if err != nil {
		return failed("parse", "dnsbl_parse_failed")
	}
	var rows []string
	unread := 0
	for _, line := range customsource.Read(string(text), l.Content) {
		if line.Kind != customsource.Rule {
			unread++
			continue
		}
		if l.Content == "regex" {
			line.Value = fmt.Sprintf("%06d %s", len(rows)+1, line.Value)
		}
		row, _ := json.Marshal([2]string{l.Content, line.Value}) // of strings: it cannot fail
		rows = append(rows, string(row))
	}
	ran := post.RunDNSBL(r.ctx, feedPath(r.files, ".orig"), feedPath(r.files, ".post"))
	if ran.Reason == feedparse.PreScriptCancelled || r.ctx.Err() != nil {
		return failed("post-script", "cancelled")
	}
	if len(rows) == 0 && unread > 0 {
		return r.noUsableEntry(feedparse.Reading{Unread: unread}, 0, ran.Reason != "")
	}
	for suffix, lines := range map[string][]string{".parsed.ndjson": rows, ".parsed.v4.ip": nil, ".parsed.v6.ip": nil} {
		if newFile(feedPath(r.files, suffix), writeLines(lines)) != nil {
			return failed("parse", "dnsbl_parse_failed")
		}
	}
	return Result{Outcome: r.made(), PostScriptFailed: ran.Reason != ""}
}

// input is the record of what a parse of l makes its lists of: the normalized content at path, the settings that the parse reads and whether
// a list script ran, but not which (issue #6095); "" when the content cannot be read.
func (s *Stage) input(path string, l *feedset.List, script bool) string {
	content, err := digest.File(path)
	if err != nil {
		return ""
	}
	settings := fmt.Sprintf("%+v", s.ipConfig(l))
	if l.Kind == "dnsbl" {
		// Whether the decider compiles its regex rules, and the length cap, decide which regex rules count toward the caps.
		settings = fmt.Sprintf("%+v %t %t", s.dnsblConfig(l), l.ServesRegex(), l.ServesRegex() && s.RegexCap)
	}
	if l.Content != "" { // no other list is parsed again by an upgrade
		settings = l.Content
	}
	return digest.Bytes([]byte(fmt.Sprintf("%s\n%s\n%t %t", content, settings, l.Names, script)))
}

// reader names what reads a download of l apart from the settings: the IP parser that its format and its address choose, and the split of an
// ET IQRisk file.
func reader(l *feedset.List) string {
	read := l.Kind
	if l.Kind != "dnsbl" && l.Origin == feedset.Download {
		read = feedparse.IPParseType(l.Format, l.Source)
	}
	if iqrisk(l) {
		read += " iqrisk"
	}
	return read
}

// recorded is what the lists of l were made from, "" for what is not known, and what read it.
func (s *Stage) recorded(l *feedset.List) (input, reader string) {
	record, _ := os.ReadFile(filepath.Join(s.Dirs[l.Kind], l.Stem+madeFrom))
	input, reader, _ = strings.Cut(string(record), "\n")
	return input, strings.TrimSpace(reader)
}

// readOtherwise reports whether the saved copy of l came from another source, and something else than now read it: every changed setting then
// waits until the new source is asked (issue #6095).
func (s *Stage) readOtherwise(l *feedset.List) bool {
	if l.Origin != feedset.Download || !s.OfAnotherSource(l) {
		return false
	}
	_, read := s.recorded(l)
	return read != reader(l)
}

// readable reports whether a parse of the saved copy of l would make its lists as they should be. For a DNSBL list it would not while no ICANN
// TLDs are loaded: it would leave the Adblock hostnames out.
func (s *Stage) readable(l *feedset.List) bool {
	return !s.readOtherwise(l) && (l.Kind != "dnsbl" || s.ICANN.Len() > 0)
}

// SettingsChanged reports whether the lists of l were made of its saved copy with other settings than the parse reads now (issue #5909); the
// caller made sure that both are there. A list script is none of them: it waits for the list's own time (issue #6095). Lists without a record
// are left alone: nothing says what they were made with.
func (s *Stage) SettingsChanged(l *feedset.List) bool {
	made, _ := s.recorded(l)
	if made == "" || !s.readable(l) {
		return false
	}
	norm := filepath.Join(s.Dirs[l.Kind], l.Stem+".norm")
	return made != s.input(norm, l, false) && made != s.input(norm, l, true)
}

// postCopy copies the content of the run folder to "<run>/.post/<stem>.orig", the file the IP post-script runs on: in a folder of its own, so
// that no file the script leaves beside it has a published name.
func (r *run) postCopy() (string, error) {
	folder := filepath.Join(r.files.Dir, ".post")
	if err := mkdir(folder); err != nil {
		return "", err
	}
	staged, err := stageOutput(folder, func(w io.Writer) error {
		in, err := os.Open(feedPath(r.files, ".orig"))
		if err != nil {
			return err
		}
		defer in.Close()
		_, err = io.Copy(w, in)
		return err
	})
	if err != nil {
		return "", err
	}
	copied := filepath.Join(folder, r.files.Name+".orig")
	return copied, rename(staged, copied)
}

// writeLines is the writer of values, one per line.
func writeLines(values []string) func(io.Writer) error {
	return func(w io.Writer) error {
		for _, value := range values {
			if _, err := io.WriteString(w, value+"\n"); err != nil {
				return err
			}
		}
		return nil
	}
}

// regexRowCount passes a DNSBL parse's staged rows on to w and counts those that are regex rules the decider compiles, and the instructions
// of those it serves (a rule over a cap of its own is dropped, and counts none).
type regexRowCount struct {
	w        io.Writer
	partial  []byte // the start of a row a later write ends
	n, insts int
	// measure is off for a download that is only permitted with, whose rules the decider never compiles. Past REGEX_FEED_MAX_RULES no rule is
	// measured either: the count refuses the list, and measuring costs a parse.
	measure bool
	capped  bool // the opt-in length cap: a rule over it is not served, so it adds no instructions
}

// measureRegex is regexrules.Measure; a test counts its calls.
var measureRegex = regexrules.Measure

func (c *regexRowCount) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	for rest := p[:n]; len(rest) > 0; {
		end := bytes.IndexByte(rest, '\n')
		if end < 0 {
			c.partial = append(c.partial, rest...)
			break
		}
		line := rest[:end]
		if len(c.partial) > 0 {
			line = append(c.partial, line...)
		}
		c.count(line)
		c.partial, rest = c.partial[:0], rest[end+1:]
	}
	return n, err
}

// count counts one staged row: only an Adblock row, ["a",rule], can be a regex rule.
func (c *regexRowCount) count(line []byte) {
	var row [2]string
	if !bytes.HasPrefix(line, []byte(`["a",`)) || json.Unmarshal(line, &row) != nil {
		return
	}
	if pattern, ok := decider.RegexRulePattern(row[1]); ok {
		c.n++
		if !c.measure || c.n > regexrules.REGEX_FEED_MAX_RULES {
			return
		}
		if p, err := measureRegex(pattern, c.capped); err == nil {
			c.insts += p.Insts
		}
	}
}
