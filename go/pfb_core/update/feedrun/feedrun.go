// Package feedrun gets and parses one list of an Update (issue #6119): a feed that is downloaded or typed, a country, an AS number or a
// category (feedset.List). What a group makes of a list, such as its CIDR limit, is the caller's.
//
// A list's files are in the folder of its type under its stem (feedset.List.Stem). The next stages read its parsed lists: "<stem>.parsed.ip"
// for an IP list; the rows "<stem>.parsed.ndjson" and the addresses "<stem>.parsed.v4.ip" and "<stem>.parsed.v6.ip" for a DNSBL list.
package feedrun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/output"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// Stage runs lists one at a time: a list has one run folder, and the scripts assume no other run in the same folder.
type Stage struct {
	Dirs       map[string]string // the folder of each type, ipv4, ipv6 and dnsbl: absolute, a real directory (a symbolic link is refused)
	ScriptDirs []string          // the list-script folders, in search order
	CountryDir string            // the country lists; it and the folders of the category providers are in Fetcher.Policy.LocalDirs
	Fetcher    *feedfetch.Fetcher

	ReservedFilter bool // the filter for private and reserved addresses
	DNSBLIP        bool
	ParseMode      feedparse.ParseMode  // the Feed Line Parsing mode (issue #4272)
	ICANN          *feedparse.ICANNTLDs // the TLDs an Adblock feed's hostnames need; nil keeps none
	RegexCap       bool                 // dns.regexCap: the decider serves no regex rule over 200 characters
	// ConverterScripts: a download that is no plain text fails before its parse unless a pre-script runs (issue #5136).
	ConverterScripts bool

	answers map[string]map[string]feedfetch.NameAnswer // of LookUp, by type and name

	// Log takes the parser's notices and the scripts' runner lines; a post-script's output also goes to Errors and Transcript, as
	// feedparse.PostScript writes it. A nil writer discards.
	Log, Errors, Transcript io.Writer
	// ParseErrors takes, by type, one record per line that could not be parsed; the caller owns the file and its cap.
	ParseErrors map[string]io.Writer
	// Redact is what ParseErrors shows of a text (#5010); nil: all of it.
	Redact func(text string) string
}

// Ask is what a run asks the source of a list. The text of a typed one is taken from the settings whatever it is, and a name of it that has
// no saved answer is looked up.
type Ask int

const (
	Saved Ask = iota // nothing: the saved copy is parsed if it has to be
	Check            // whether it changed since the saved copy
	Anew             // for its content, whatever Core has
)

// Job is what an Update wants of a list.
type Job struct {
	Ask     Ask
	Parse   bool // parse again though nothing changed
	NoRetry bool // a failed download is not tried again at the next quarter hour
}

// What a run did (Result.Outcome).
const (
	Changed   = "changed"   // the source changed, and was parsed
	Reparsed  = "reparsed"  // the saved copy was parsed again
	Unchanged = "unchanged" // the lists stand
	Empty     = "empty"     // parsed to nothing: the last lists stay
	Held      = "held"      // there is no saved copy, and the source was not to be asked
	Failed    = "failed"    // at Stage for Reason: the last lists stay
)

// Result is what a run did, and what to say about it.
type Result struct {
	Outcome       string
	Stage, Reason string
	Detail        string // what a failure says, when its reason has more to tell than the stage it failed at
	SourceChanged bool
	Answered      bool // the source was asked and answered in full, with a new file or that nothing changed
	// SameCopy: the script or the parse failed on the bytes of the copy Core has, or found no entry in them, though the source was asked.
	SameCopy bool
	// Followed: the run made no new list, and the saved copy was parsed instead, as a setting that its parse reads changed (issue #6095).
	Followed                   bool
	PostScriptFailed           bool // after a post-script that failed the list is still published
	UnreadLines, SchemeSkipped int  // of a list refused as no_usable_entry: the lines Core could not read, and those strict parsing skipped
	// NotPlainText and NeedsScript: of a download refused as converter_script_needed, what it is, and for "csv" the shipped pre-script that reads it.
	NotPlainText, NeedsScript string
	FailedNames               []string // the names of a typed list without an answer, whose last addresses stay
}

func failed(stage, reason string) Result {
	return Result{Outcome: Failed, Stage: stage, Reason: reason}
}

// lastListStays ends the Detail of a failed run.
const lastListStays = "The feed's last list, if any, stays"

// step is a test seam: called at the named boundaries of a run. Production never sets it.
var step = func(name string) {}

// Run gets l as job wants it and parses it if that is needed. The run works in a run folder of its own and reaches the list's folder only
// through its commit; a failed run leaves the folder as it was, but for a failed download, which drops the validators (but see runMirrors)
// and leaves its mark (#2820). The caller runs Recover on the folder before it reads a list's files. When the run makes no new list and a setting that the list
// was made with changed, the saved copy is parsed with it (issue #6095); the result stays that of the run, unless only that parse failed.
func (s *Stage) Run(ctx context.Context, l *feedset.List, job Job) Result {
	result := s.run(ctx, l, job)
	early := slices.Contains([]string{"settings", "probe", "fetch", "data"}, result.Stage) // it failed before its script and its parse
	if (result.Outcome == Failed && early || newCopyFailed(result)) && ctx.Err() == nil && s.follows(l) {
		saved := s.run(ctx, l, Job{Parse: true})
		if saved.Outcome == Failed && result.Outcome == Empty {
			// The one failure is that of the copy that Core has: the source was asked, and gave no list to blame.
			saved.SourceChanged, saved.Answered, saved.SameCopy = true, result.Answered, true
			return saved
		}
		if result.Followed = saved.Outcome == Reparsed; result.Followed {
			result.Detail = strings.Replace(result.Detail, lastListStays, "The saved download was processed again with the changed settings", 1)
		}
	}
	return result
}

// newCopyFailed reports whether a new copy, of other bytes than the one that Core has, made no list.
func newCopyFailed(r Result) bool {
	return (r.Outcome == Failed || r.Outcome == Empty) && r.SourceChanged && !r.SameCopy
}

// follows reports whether l has its lists and its saved copy, and a changed setting makes other lists of that.
func (s *Stage) follows(l *feedset.List) bool {
	return l.Origin != feedset.Typed && s.Complete(l) && s.SettingsChanged(l)
}

func (s *Stage) run(ctx context.Context, l *feedset.List, job Job) (result Result) {
	if reason := s.refuse(l); reason != "" {
		return failed("settings", reason)
	}
	if ctx.Err() != nil {
		return failed("fetch", "cancelled")
	}
	dir := s.Dirs[l.Kind]
	// A run folder an earlier run of the list left is finished or deleted before this run reads the list's files.
	if recoverFeed(dir, l.Stem) != nil {
		return failed("publish", "run_folder_unrecoverable")
	}
	orig, err := regularFile(filepath.Join(dir, l.Stem+".orig"))
	if err != nil {
		return failed("fetch", "baseline_unavailable")
	}
	if orig == nil && job.Ask == Saved && l.Origin != feedset.Typed {
		return Result{Outcome: Held}
	}
	if addrs := mirrorsOf(l); addrs != nil && job.Ask != Saved {
		return s.runMirrors(ctx, l, job, addrs)
	}
	return s.inFolder(ctx, l, job, func(r *run) (Result, bool) { return r.make(), true })
}

// inFolder calls work with a run of l that has a run folder of its own, and publishes the result if work says so.
func (s *Stage) inFolder(ctx context.Context, l *feedset.List, job Job, work func(*run) (result Result, publish bool)) Result {
	dir := s.Dirs[l.Kind]
	runDir, err := openRun(dir, l.Stem)
	if err != nil {
		return failed("fetch", "run_folder_failed")
	}
	returned := false
	defer func() { // a panic publishes nothing: what stays is Recover's
		if !returned {
			_ = discard(runDir)
		}
	}()
	r := &run{Stage: s, ctx: ctx, list: l, asked: l, job: job, live: feedfetch.Feed{Dir: dir, Name: l.Stem}, files: feedfetch.Feed{Dir: runDir, Name: l.Stem}}
	result, publish := work(r)
	if publish {
		result = r.publish(result)
		returned = true
	}
	return result
}

// runMirrors runs l with each address of addrs in turn, until one gives a list that Core can use (issue #6713). When all fail, the feed is as
// if it had the first alone, but keeps the validators of its copy. Why an address was refused shows only then, and for the first.
func (s *Stage) runMirrors(ctx context.Context, l *feedset.List, job Job, addrs []string) Result {
	var failures []string
	var first Result
	var refusals []func()        // what the first address has to say
	var touchesMark, marked bool // what the first address does to the mark of a failed download
	for i, addr := range addrs {
		next := false
		result := s.inFolder(ctx, l, job, func(r *run) (Result, bool) {
			asked := *l
			asked.Source, asked.Mirrors = addr, nil
			r.asked, r.mirror = &asked, i > 0
			var held []func()
			r.refusals = &held
			result := r.make()
			if next = ctx.Err() == nil && addressFailed(result); next && i == 0 {
				refusals = held
				touchesMark, marked = slices.Contains(r.keep, failMark), regularExists(feedPath(r.files, failMark))
			}
			return result, !next
		})
		if !next {
			if i > 0 && ctx.Err() == nil {
				s.say(l, false, "using mirror %s (%s)", addr, strings.Join(failures, "; "))
			}
			return result
		}
		failures = append(failures, addr+": "+result.Reason)
		if i == 0 {
			first = result
		}
	}
	for _, say := range refusals {
		say()
	}
	s.say(l, true, "all addresses failed (%s)", strings.Join(failures, "; "))
	return s.inFolder(ctx, l, job, func(r *run) (Result, bool) {
		if marked {
			r.mark()
		} else if touchesMark {
			r.keep = []string{failMark} // and without the file, a mark of before goes
		}
		return first, true
	})
}

// addressFailed reports whether a mirror is to be asked: the address gave nothing, or no list.
func addressFailed(r Result) bool {
	return r.Outcome == Failed && (r.Stage == "probe" || r.Stage == "fetch" || r.Reason == "converter_script_needed")
}

// run is one run of a list.
type run struct {
	*Stage
	ctx         context.Context
	list        *feedset.List
	asked       *feedset.List // list, or with mirrors list as it is with the one address that this run asks
	job         Job
	mirror      bool           // that address is a mirror
	refusals    *[]func()      // where the lines wait that say why the address was refused, nil to write them at once
	live, files feedfetch.Feed // the published files, and those of the run folder

	sourceChanged, answered bool
	exact                   bool     // the content is all there is: parsed to nothing, the lists are published empty
	failedNames             []string // Result.FailedNames
	keep                    []string // the suffixes that a failed run publishes too
}

// refusing calls say, which writes why the content of the address was refused, once that is to show.
func (r *run) refusing(say func()) {
	if r.refusals == nil {
		say()
		return
	}
	*r.refusals = append(*r.refusals, say)
}

// make gets the content and parses it, all in the run folder.
func (r *run) make() Result {
	refused := r.obtain()
	if refused == nil && r.ctx.Err() != nil {
		refused = refuse("fetch", "cancelled")
	}
	if refused == nil {
		parsed := r.parse()
		refused = &parsed
	}
	result := *refused
	result.SourceChanged, result.Answered, result.FailedNames = r.sourceChanged, r.answered, r.failedNames
	if (result.Outcome == Failed || result.Outcome == Empty) && r.sourceChanged {
		if info, _ := regularFile(feedPath(r.files, ".orig")); info != nil {
			result.SameCopy, _ = sameCopy(feedPath(r.live, ".orig"), feedPath(r.files, ".orig"), info) // unreadable: as a new copy
		}
	}
	return result
}

// publish commits what the run made: all of it, or for a failed run what it keeps.
func (r *run) publish(result Result) Result {
	suffixes := r.keep
	// A new copy that leaves the last list does not replace the one that a changed setting makes the list of (Run): the next check asks for
	// it again.
	if all := result.Outcome != Failed && !(result.Outcome == Empty && newCopyFailed(result) && r.follows(r.list)); all {
		suffixes = published
		if !r.answered { // the mark of a failed download stays
			suffixes = slices.DeleteFunc(slices.Clone(published), func(suffix string) bool { return suffix == failMark })
		}
	}
	committed, err := false, error(nil)
	if slices.Contains(suffixes, ".orig") {
		err = stampCopy(r.live.Dir, r.files.Dir, r.list.Stem, time.Now())
	}
	if err == nil {
		committed, err = commit(r.live.Dir, r.files.Dir, r.list.Stem, suffixes)
	}
	if !committed {
		_ = discard(r.files.Dir) // what stays is Recover's
		step("discarded")
	}
	reason := ""
	switch {
	case err == nil:
		return result
	case result.Outcome == Failed: // it keeps the reason of a later stage
		if result.Stage == "fetch" {
			result.Reason = "validators_retire_failed"
		}
		return result
	case committed:
		reason = "baseline_commit_failed" // Recover finishes it: the files may have changed
	default:
		reason = "parsed_publish_failed"
	}
	unpublished := failed("publish", reason)
	unpublished.SourceChanged, unpublished.Answered, unpublished.FailedNames = result.SourceChanged, result.Answered, result.FailedNames
	return unpublished
}

// refuse is the reason why nothing is run for l: a folder or a stem that could reach outside what the caller named, or none, "" for none.
func (s *Stage) refuse(l *feedset.List) string {
	dir, known := s.Dirs[l.Kind]
	switch {
	case !slices.Contains([]string{"ipv4", "ipv6", "dnsbl"}, l.Kind):
		return "feed_kind_invalid"
	case s.Fetcher == nil:
		return "fetcher_missing"
	case !known || dir == "":
		return "feed_directory_missing"
	case !cleanPath(dir):
		return "feed_directory_invalid"
	case !feedset.ValidStem(l.Stem):
		return "feed_name_invalid"
	case slices.ContainsFunc(s.ScriptDirs, func(p string) bool { return p != "" && !cleanPath(p) }): // "" is unset, skipped
		return "script_directory_invalid"
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return "feed_directory_unavailable"
	}
	return ""
}

// Published reports whether the folder of l holds every list of it, each a regular file.
func (s *Stage) Published(l *feedset.List) bool {
	return !slices.ContainsFunc(ListFiles(l), func(name string) bool { return !regularExists(filepath.Join(s.Dirs[l.Kind], name)) })
}

// Complete reports whether l has its lists and the saved copy that they came from: lists put back after a reboot have none (#5002).
func (s *Stage) Complete(l *feedset.List) bool { return s.Published(l) && s.HasCopy(l) }

// HasCopy reports whether l has a saved copy.
func (s *Stage) HasCopy(l *feedset.List) bool {
	return regularExists(filepath.Join(s.Dirs[l.Kind], l.Stem+".orig"))
}

// ToRetry reports whether the last download of l failed and is to be tried again at the next quarter hour.
func (s *Stage) ToRetry(l *feedset.List) bool {
	_, err := os.Lstat(filepath.Join(s.Dirs[l.Kind], l.Stem+failMark))
	return err == nil
}

// ListFiles are the names, in the folder of its type, of the lists that a run of l publishes.
func ListFiles(l *feedset.List) []string {
	if l.Kind == "dnsbl" {
		return []string{l.Stem + ".parsed.ndjson", l.Stem + ".parsed.v4.ip", l.Stem + ".parsed.v6.ip"}
	}
	return []string{l.Stem + ".parsed.ip"}
}

// RefusedListScripts is the slots ("pre", "post") of l whose script no list-script folder has as one of its type and slot: the run fails l
// for a pre-script, and skips a post-script.
func (s *Stage) RefusedListScripts(l *feedset.List) []string {
	var refused []string
	for _, slot := range []struct{ name, script string }{{"pre", l.PreScript}, {"post", l.PostScript}} {
		if slot.script != "" && s.listScript(slot.script, l.Kind, slot.name) == "" {
			refused = append(refused, slot.name)
		}
	}
	return refused
}

// listScript is the path of the list script name of a type and slot, "" for none: a bare file name <ip|dnsbl>_<pre|post>_*.{sh,py,star} in
// one of the list-script folders, as the feed editor offers them.
func (s *Stage) listScript(name, kind, slot string) string {
	if !ListScriptName(name, kind, slot) {
		return ""
	}
	path, _ := feedparse.ResolveListScript(name, s.ScriptDirs)
	return path
}

// ListScriptName is whether name is the bare file name of a list script for a group of kind (ipv4, ipv6 or dnsbl) in slot (pre or post).
func ListScriptName(name, kind, slot string) bool {
	prefix := "ip_" + slot + "_"
	if kind == "dnsbl" {
		prefix = "dnsbl_" + slot + "_"
	}
	return name == filepath.Base(name) && strings.HasPrefix(name, prefix) && slices.Contains([]string{".sh", ".py", ".star"}, filepath.Ext(name))
}

func (s *Stage) sinks() output.Sinks {
	return output.Sinks{Log: s.Log, Transcript: s.Transcript, Errors: s.Errors}
}

// say writes a line about l to the update log, and with failure to the error log too.
func (s *Stage) say(l *feedset.List, failure bool, format string, args ...any) {
	s.sinks().Line(failure, "\n[ %s ] %s\n", l.LogName(), fmt.Sprintf(format, args...))
}

func familySuffix(kind string) string {
	return map[string]string{"ipv4": "_v4", "ipv6": "_v6"}[kind]
}

func feedPath(feed feedfetch.Feed, suffix string) string {
	return filepath.Join(feed.Dir, feed.Name+suffix)
}

// cleanPath is the rule the loop applies to its paths (update.CheckPath): absolute and clean, valid UTF-8 without a control character.
func cleanPath(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && utf8.ValidString(p) && strings.IndexFunc(p, unicode.IsControl) < 0
}

// replaceFile puts text at path in the run folder run by a rename: what is there may be a link of a published file.
func replaceFile(run, path, text string) error {
	staged, err := stageOutput(run, func(w io.Writer) error { _, err := io.WriteString(w, text); return err })
	if err != nil {
		return err
	}
	return rename(staged, path)
}

func cancelled(ctx context.Context) bool { return errors.Is(ctx.Err(), context.Canceled) }
