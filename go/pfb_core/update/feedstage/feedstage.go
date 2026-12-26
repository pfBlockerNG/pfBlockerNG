// Package feedstage runs one feed through the Core Updater's DNSBL and IP stages (spec §3, stages 8 and 12). The
// group-level work (DNSBLIP, the sets, publication to the resource store) is the caller's.
//
// A feed's files live in Paths.FeedDir under Feed.Name. The next stages read its parsed lists: "<name>.parsed.ip" for an IP
// feed; the rows "<name>.parsed.ndjson" and the side lists "<name>.parsed.v4.ip" and "<name>.parsed.v6.ip" for a DNSBL
// feed. A parsed list holds real entries only: the placeholder outcome is reported, never written.
package feedstage

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedcred"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/digest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/output"
)

// Paths are the folders a run touches, each given by the caller; an unset one is an error, never a default.
type Paths struct {
	FeedDir    string   // the feed folder: absolute, a real directory (a symbolic link is refused)
	ScriptDirs []string // the list-script folders, in search order
	GeoIPDir   string   // the country lists a geoip-format feed reads; the caller lists it in Fetcher.Policy.LocalDirs
}

// Config is what the parse reads of the settings besides the feed.
type Config struct {
	Suppression      bool
	FloorV4, FloorV6 int // the Suppression CIDR Limit per family; 0 is Disabled
	DNSBLIP          bool
	ParseMode        feedparse.ParseMode  // the Feed Line Parsing mode (issue #4272)
	ICANN            *feedparse.ICANNTLDs // the TLDs an Adblock feed's hostnames need; nil keeps none
	RegexCap         bool                 // dns.regexCap: the decider serves no regex rule over 200 characters
	// ConverterScripts: a download that is no plain text fails before its parse unless a pre-script runs (issue #5136).
	ConverterScripts bool
}

// Feed is one feed as the caller resolved it from the settings.
type Feed struct {
	ID     string // the outcome id
	Kind   string // ipv4, ipv6 or dnsbl
	Name   string // the file stem in the feed folder: [A-Za-z0-9_]+
	Group  string // the group's name, as the Groups editor shows it
	State  string // enabled, disabled, hold or flex
	Format string // auto, regex, geoip, whois, asn or rsync; any other value is auto, as today
	// Source is the URL; a geoip feed's country code; a whois feed's list. An asn feed's is its AS number, "AS<digits>":
	// anything after the first space (the description the Groups editor keeps, "AS64500 Example") is cut off, as today.
	Source string

	Username, Password string // the source's own credentials
	// Credential is the credential set the feed names, "" for none. With one, Template is how it sends the set's values, Source
	// the template's URL, and Request what the transfer sends (never logged or written). A Missing that is not nil names the
	// fields that have no value, none when the set does not exist: such a feed has no request.
	Credential string
	Template   feedcred.Template
	Request    *feedcred.Request
	Missing    []string

	BindAddress, BindAddressV6 netip.Addr // the source addresses of the transfer (the settings' fields of these names); the zero value is none
	PreScript, PostScript      string     // file names, looked up in Paths.ScriptDirs

	Custom          bool
	CustomText      string // the custom list, decoded
	Permit          bool   // a DNSBL feed of the permit action: its rows are allows, and the decider compiles no regex rule of it
	WhoisConvert    bool   // a custom list of domains and AS numbers to resolve
	Resolved        bool   // a WhoisConvert list of a Deny list class: Suppression leaves out the private and reserved addresses it resolves
	SuppressionCIDR int    // the group's IPv4 Suppression CIDR Limit, over Config.FloorV4 when set; no limit cuts a geoip feed
	// SkipFeedPassed: the feed's failures today are past the skipfeed threshold, so a failed transfer removes the fail marker
	// instead of creating it (pfb_download_failure()). The caller computes it from today's failure count: the skipfeed
	// setting against $pfb['failed'][$header], as pfb_download_failure() does (worklist.Build).
	SkipFeedPassed bool
	// Never: a feed of a group updated Never but for a geoip feed, which asks no source. As one on Hold, it is
	// downloaded or resolved again only with Change.AllFeeds once it has what KeepsList asks for (issue #5857).
	Never bool
}

// Result is what a run did. Disposition is changed (the source changed and the feed was parsed), reparsed (parsed again from
// the baseline), unchanged, empty (parsed to nothing: the last list stays), held, or failed with a Stage and a Reason.
type Result struct {
	ID                string `json:"id"`
	Disposition       string `json:"disposition"`
	Stage             string `json:"stage"`
	Reason            string `json:"reason"`
	SourceChanged     bool   `json:"sourceChanged"`
	NormalizedChanged bool   `json:"normalizedChanged"`
	PreScriptFailed   bool   `json:"preScriptFailed"`
	PostScriptFailed  bool   `json:"postScriptFailed"` // the feed is still published, as today ("side effects incomplete")
	Entries           int    `json:"entries"`
	ParseFailures     int    `json:"parseFailures"`
	Suppressed        bool   `json:"suppressed"`
	Placeholder       string `json:"placeholder"` // feedparse.PlaceholderEmpty or PlaceholderSuppressed: the list is empty
	DNSBLRows         int    `json:"dnsblRows"`
	IPv4Count         int    `json:"ipv4Count"`
	IPv6Count         int    `json:"ipv6Count"`
	UpdateIP          bool   `json:"updateIP"`
	SchemeSkipped     int    `json:"schemeSkipped"`
	HPHostsStop       bool   `json:"hpHostsStop"`
	// Detail is what a failed run's issue says, when its reason has more to tell than the stage it failed at.
	Detail string `json:"detail,omitempty"`
	// UnreadLines are the lines that Core could not read of a list refused as no_usable_entry; SchemeSkipped says how many strict parsing skipped.
	UnreadLines int `json:"unreadLines,omitempty"`
	// NotPlainText is what feedparse.NotPlainText names a download refused as converter_script_needed.
	NotPlainText string `json:"notPlainText,omitempty"`
	// SameCopy is whether the script or the parse failed on the bytes of the copy Core has, or found no entry in them, though the source was asked.
	SameCopy bool `json:"sameCopy,omitempty"`
	// Kept: a feed of a group updated Never kept what it has (KeepsList): its source was not asked. Held, it was not parsed either.
	Kept bool `json:"kept,omitempty"`
	// Answered: this run asked the feed's source, which answered in full, with a new file or that nothing changed. A download that an
	// earlier change probe kept asks nothing.
	Answered bool `json:"answered,omitempty"`
	// Followed: the run made no new list, and the saved download was parsed instead, as a setting that its parse reads changed (issue #6095).
	Followed bool `json:"followed,omitempty"`
}

// Stage runs feeds one at a time: a feed has one run folder, and the scripts assume no concurrent run on the same feed
// folder.
type Stage struct {
	Paths   Paths
	Fetcher *feedfetch.Fetcher
	Config  Config
	// Log takes the parser's notices and the scripts' runner lines; the post-script's output also goes to Errors and
	// Transcript as feedparse.PostScript writes it. A nil writer discards.
	Log, Errors, Transcript io.Writer
	// ParseErrors takes one record per parse failure, as pfb_parse_fail_log() writes them; the caller owns the file and its
	// cap. A nil writer discards.
	ParseErrors io.Writer
	// Redact is what ParseErrors shows of a text (#5010); nil: all of it. The parser's form of a line may hold a secret in no form
	// Redact knows, so it is left out of the record of a line that holds one.
	Redact func(text string) string
}

// Verdict is stage 6's change detection answer for a transferred feed (sub-slice 9d produces it): Run never probes.
type Verdict string

const (
	VerdictChanged   Verdict = "changed"   // Run ingests, which consumes the probe body stage 6 kept
	VerdictUnchanged Verdict = "unchanged" // Run keeps the download and follows the reuse rule
	VerdictFailed    Verdict = "failed"    // Run fails the feed at the probe with Change.Reason
)

// Change is Run's input from stage 6 and the request. The verdict is required when Force is none and read only then, for a
// transferred feed: a custom list compares its own text and a whois feed is resolved again every run.
type Change struct {
	Verdict Verdict
	Reason  string // a failed verdict's reason, feedfetch's; reported only when it names no path or credential
	Force   string // none, parse (from the baseline), download, or both (download and drop the digests too)
	// AllFeeds: a forced download also of a feed on Hold or of a group updated Never that keeps its list (KeepsList, issue #5857).
	AllFeeds bool
	// Checked: the feed's time has come, and its check decided the verdict: its list scripts run, also on an unchanged download (issue #6095).
	Checked bool
}

// step is a test seam: called at the named boundaries of a run. Production never sets it.
var step = func(name string) {}

const httpStatusNotModified = 304

// controlToSpace is text with each control byte a space, as pfb_validate_log_line() keeps a received detail on one line.
func controlToSpace(text string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, text)
}

func failedFeed(id, stage, reason string) Result {
	return Result{ID: id, Disposition: "failed", Stage: stage, Reason: reason}
}

// Run runs one feed with stage 6's verdict and the Update's force. The run works in a run folder of its own and reaches the
// feed folder only through its commit; a failed run leaves the feed folder as it was, but for a failed transfer, which
// still retires the validators and consumes the probe body (#2820). Stage 6's change probe reads the feed's files, the
// validators among them: the caller runs Recover on the feed folder before stage 6 probes a feed in it, and stops the feed
// when Recover fails, so that no probe reads the feed while a committed run is unfinished. When the run makes no new list and a setting that
// the list was made with changed, the saved download is parsed with it (issue #6095), unless the run did just that; the
// result stays that of the run, unless only that parse failed.
func (s *Stage) Run(ctx context.Context, f Feed, change Change) Result {
	result := s.run(ctx, f, change)
	early := slices.Contains([]string{"settings", "probe", "fetch", "whois"}, result.Stage) // it failed before its script and its parse
	if (result.Disposition == "failed" && early || newCopyFailed(result)) && ctx.Err() == nil && s.follows(f) {
		saved := s.run(ctx, f, Change{Force: "parse"})
		if saved.Disposition == "failed" && result.Disposition == "empty" {
			// The one failure is that of the copy that Core has: the source was asked, and gave no list to blame.
			saved.SourceChanged, saved.Answered, saved.SameCopy = true, result.Answered, true
			return saved
		}
		if result.Followed = saved.Disposition == "reparsed"; result.Followed {
			result.Detail = strings.Replace(result.Detail, lastListStays, "The saved download was processed again with the changed settings", 1)
		}
	}
	return result
}

// lastListStays ends the Detail of a failed run.
const lastListStays = "The feed's last list, if any, stays"

// newCopyFailed reports whether a new download, of other bytes than the copy that Core has, made no list.
func newCopyFailed(r Result) bool {
	return (r.Disposition == "failed" || r.Disposition == "empty") && r.SourceChanged && !r.SameCopy
}

// follows reports whether f has its list and its saved download, and a changed setting makes another list of that.
func (s *Stage) follows(f Feed) bool {
	return !f.Custom && ListsPublished(s.Paths.FeedDir, f) && regularExists(filepath.Join(s.Paths.FeedDir, f.Name+".orig")) && s.SettingsChanged(f)
}

func (s *Stage) run(ctx context.Context, f Feed, change Change) (result Result) {
	result = Result{ID: f.ID}
	if !slices.Contains(formats, f.Format) {
		if s.Log != nil && f.Format != "" && f.Format != "Auto" {
			fmt.Fprintf(s.Log, "feed %s: format %q is no known format name; running it as auto\n", f.ID, f.Format)
		}
		f.Format = "auto"
	}
	if reason := s.validate(f, change); reason != "" {
		return failedFeed(f.ID, "settings", reason)
	}
	if f.State == "disabled" {
		result.Disposition, result.Reason = "held", "disabled"
		return result
	}
	if ctx.Err() != nil {
		return failedFeed(f.ID, "probe", "cancelled")
	}
	dir := s.Paths.FeedDir
	// A run folder an earlier run of the feed left is finished or deleted before this run reads the feed's files.
	if recoverFeed(dir, f.Name) != nil {
		return failedFeed(f.ID, "publish", "run_folder_unrecoverable")
	}
	live := feedfetch.Feed{Dir: dir, Name: f.Name}
	baseline, err := regularFile(feedPath(live, ".orig"))
	if err != nil {
		return failedFeed(f.ID, "fetch", "baseline_unavailable")
	}
	hasOrig := baseline != nil
	// Only AllFeeds fetches a kept feed again (KeepsList, issues #5857 and #6055): forced both, it is parsed alone. The lists may
	// be back after a reboot only since the work list was decided (issue #5002), so the stage decides this again.
	keeps := KeepsList(dir, f)
	kept := !change.AllFeeds && keeps
	defer func() { result.Kept = kept && f.Never && f.State != "hold" }()
	if kept && change.Force == "both" {
		change.Force = "parse"
	}
	// A list script that was selected, removed or edited waits for the feed's own time, a new download or a force (issue #6095), and with the
	// URL when nothing but a Reload may have the saved download read otherwise than before.
	unasked := kept && change.Force != "parse" || change.Force == "none" && change.Verdict == VerdictUnchanged
	scripts := (change.Force != "none" || !kept && (change.Checked || change.Verdict != VerdictUnchanged)) && !(unasked && s.readOtherwise(f))
	force := change.Force
	if force == "parse" && !hasOrig {
		force = "download"
	}
	// A script that does not resolve is no script for Hold (apply.inc:2641), nor, for a post-script, for reuse (apply.inc:4071).
	pre, _ := s.listScript(f.PreScript, f.Kind, "pre")
	post, _ := s.listScript(f.PostScript, f.Kind, "post")
	resolves := f.Custom || f.Format == "whois" || f.Format == "asn"
	// An unchanged feed without its saved download is one whose download the retry cap stopped: there is nothing to parse (issue #6055).
	stopped := !resolves && force == "none" && change.Verdict == VerdictUnchanged
	if !hasOrig && (kept || stopped) {
		result.Disposition = "held"
		return result
	}
	// A Reload (force parse) parses the saved download, as today's Reload skips the Hold fast path (apply.inc:4116-4140, :2786-2800).
	if f.State == "hold" && change.Force != "parse" && !change.AllFeeds {
		// Hold is download once: held while its list and its saved download stand (KeepsList), unless a forced download runs its list scripts
		// or a setting its list was made with changed (issue #5909); a list that is gone is parsed again from the download, and a
		// feed never downloaded downloads once.
		noPre := pre == "" && f.PreScript != "" && f.PreScript != "0" // a parse without its pre-script would fail
		switch {
		case kept && (!scripts || pre == "" && post == "") && (noPre || !s.settingsChanged(f, scripts)):
			result.Disposition, result.Reason = "held", "hold"
			return result
		case hasOrig:
			force = "parse"
		}
	}

	reuse := f.Never && kept && change.Force != "parse"
	if reuse {
		force, change.Verdict = "none", VerdictUnchanged
	}

	runDir, err := openRun(dir, f.Name)
	if err != nil {
		return failedFeed(f.ID, "fetch", "run_folder_failed")
	}
	feed := feedfetch.Feed{Dir: runDir, Name: f.Name}
	// What the run publishes when it fails: nothing, but for a failed transfer (retired) and a failed whois (its marker).
	var retire []string
	retireReason, retireStage := "", ""
	clearFail := false // the run's download succeeded, which removes the fail marker as today (apply.inc:2859, :4276)
	returned := false  // Run is returning normally; a panic unwinding leaves it false
	// issue #4473: a custom whois list that resolved only ASes with no prefix of the family removes its marker only with the
	// list that outcome publishes.
	clearFailOnPublish := false
	// issue #4473: the no_prefixes line of a whois that resolved, written once Run returns. Registered before the commit,
	// so it runs after it and states what the publish made of the list.
	noPrefixLine := ""
	sourceChanged, answered := false, false
	// Registered before the commit too: a failure of the parse or the publish also says that the source answered.
	defer func() { result.SourceChanged, result.Answered = sourceChanged, answered }()
	listOutcome := "" // the parse's disposition, before a partial whois makes the run whois_partial
	defer func() {
		if noPrefixLine != "" {
			fmt.Fprintf(s.Log, "%s%s\n", noPrefixLine, noPrefixOutcome(listOutcome, result))
		}
	}()
	defer func() {
		if !returned {
			_ = discard(runDir) // an abnormal unwind publishes nothing: what stays is Recover's
			return
		}
		partialWhois := result.Disposition == "failed" && result.Stage == "whois" && result.SourceChanged
		suffixes, removable := retire, seeded
		// A new download that leaves the last list does not replace the copy that a changed setting makes the list of (Run): the next check
		// asks for it again.
		if emptied := result.Disposition == "empty" && newCopyFailed(result) && s.follows(f); !emptied && result.Disposition != "failed" || partialWhois {
			suffixes = published
		}
		if clearFail || clearFailOnPublish && (result.Disposition == "changed" || result.Disposition == "unchanged") {
			// A successful download removes the marker whatever a later step does; the removal is published with the rest.
			removable = clearable
			if !slices.Contains(suffixes, ".fail") {
				suffixes = append(slices.Clone(suffixes), ".fail")
			}
		}
		done, markerOnly, err := false, false, error(nil)
		if slices.Contains(suffixes, ".orig") {
			err = stampCopy(dir, runDir, f.Name, time.Now())
		}
		if suffixes != nil && err == nil {
			done, markerOnly, err = commit(dir, runDir, f.Name, suffixes, removable)
		}
		if !done {
			_ = discard(runDir) // what stays is Recover's
			step("discarded")
		}
		switch {
		case err == nil:
		case result.Disposition == "failed" && !partialWhois:
			// Only the failure the branch itself returned takes its reason; a later stage keeps its own.
			if retireReason != "" && result.Stage == retireStage {
				if markerOnly {
					retireReason = "fail_marker_publish_failed"
				}
				result = failedFeed(f.ID, result.Stage, retireReason)
			}
		case done:
			// COMMIT stands and Recover finishes it: the caller must treat this reason as "may have changed".
			result = failedFeed(f.ID, "publish", "baseline_commit_failed")
		default:
			result = failedFeed(f.ID, "publish", "parsed_publish_failed")
		}
	}()
	// Registered last, so it runs first: it sees a panic, which it passes on, and marks a normal return otherwise.
	defer func() {
		if r := recover(); r != nil {
			panic(r)
		}
		returned = true
	}()

	whoisPartial, whoisNoPrefixes := false, false
	if force != "parse" {
		origPath := feedPath(feed, ".orig")
		switch {
		case reuse: // the source is not asked, a whois or asn feed's neither: the reuse rule below decides
		case f.Custom && !f.WhoisConvert:
			if removeIfExists(feedPath(feed, ResolvedSource)) != nil { // the text replaces the answer the record is of
				return failedFeed(f.ID, "fetch", "custom_source_unavailable")
			}
			same, err := sameFileContents(origPath, f.CustomText)
			if err != nil {
				return failedFeed(f.ID, "fetch", "custom_source_unavailable")
			}
			if !same {
				staged, err := stageOutput(runDir, func(w io.Writer) error {
					_, err := io.WriteString(w, f.CustomText)
					return err
				})
				if err != nil {
					return failedFeed(f.ID, "fetch", "custom_source_unavailable")
				}
				step("custom-staged")
				if rename(staged, origPath) != nil {
					return failedFeed(f.ID, "fetch", "custom_source_unavailable")
				}
				// The digests describe the bytes of the last transfer, which the custom text replaced.
				for _, suffix := range feedfetch.DigestSuffixes() {
					if removeIfExists(feedPath(feed, suffix)) != nil {
						return failedFeed(f.ID, "fetch", "custom_source_unavailable")
					}
				}
				sourceChanged = true
			}
		case f.WhoisConvert || f.Format == "whois" || f.Format == "asn":
			list := s.listSource(f)
			if f.Custom {
				list = f.CustomText
			}
			whois := s.Fetcher.Whois(ctx, feed, feedfetch.WhoisRequest{List: list, IPv6: f.Kind == "ipv6"})
			// A custom WhoisConvert list's marker, left by a failed entry, stands whatever the run does next, as today.
			retire, retireReason, retireStage = []string{".fail"}, "fail_marker_publish_failed", "whois"
			// The former PHP pfb_download() let the whois and asn formats succeed whatever the entries did, and its
			// caller then unlinked the marker (apply.inc:4276); a custom list's whoisconvert never did. A custom list whose
			// every entry is an AS with no prefix of the family succeeded whole, which removes its marker once its list is
			// published (issue #4473).
			if (!f.Custom || whois.NoPrefixesOnly) && ctx.Err() == nil && whois.Reason == "" {
				if removeIfExists(feedPath(feed, ".fail")) != nil {
					return failedFeed(f.ID, "whois", "whois_failed")
				}
				clearFail, clearFailOnPublish = !f.Custom, f.Custom
			}
			// issue #4473: an AS with no prefix of the family is information for the update log, never a failure
			if len(whois.NoPrefixes) > 0 && ctx.Err() == nil && whois.Reason == "" && s.Log != nil {
				family, verb := "IPv4", "has"
				if f.Kind == "ipv6" {
					family = "IPv6"
				}
				if len(whois.NoPrefixes) > 1 {
					verb = "have"
				}
				line := fmt.Sprintf("feed %s: no_prefixes: %s %s no %s prefix; ", f.ID, strings.Join(whois.NoPrefixes, ", "), verb,
					family)
				if !whois.Found {
					fmt.Fprintf(s.Log, "%sthe last list stays, as every other entry failed\n", line)
				} else {
					// The list is replaced only by what the scripts, the parse and the publish make of the copy, known when
					// Run returns.
					noPrefixLine = line
				}
			}
			if ctx.Err() != nil || whois.Reason != "" || !whois.Found {
				return failedFeed(f.ID, "whois", "whois_failed")
			}
			record := feedPath(feed, ResolvedSource)
			if f.Custom && (removeIfExists(record) != nil || newFile(record, func(w io.Writer) error {
				_, err := io.WriteString(w, digest.Bytes([]byte(f.CustomText)))
				return err
			}) != nil) {
				return failedFeed(f.ID, "whois", "whois_failed")
			}
			if s.recordSource(feed, f) != nil {
				return failedFeed(f.ID, "whois", "whois_failed")
			}
			sourceChanged, whoisPartial, whoisNoPrefixes = true, whois.Failed, whois.NoPrefixesOnly
			answered = !whois.Failed
		default:
			if force == "none" && change.Verdict == "" {
				return failedFeed(f.ID, "settings", "verdict_invalid")
			}
			request, reason := s.request(f)
			if reason != "" {
				return failedFeed(f.ID, "settings", reason)
			}
			if force == "none" && change.Verdict == VerdictFailed {
				return failedFeed(f.ID, "probe", s.safeReason(change.Reason, "feed_probe_failed", f))
			}
			if force == "none" && change.Verdict == VerdictUnchanged {
				break // the reuse rule below decides whether the published lists stand
			}
			if force != "none" && clearForcedState(feed, force) != nil {
				return failedFeed(f.ID, "fetch", "feed_force_prepare_failed")
			}
			probeKept := regularExists(feedPath(feed, ".probe"))
			ingested := s.Fetcher.Ingest(ctx, feed, request)
			// A kept body the transfer consumed takes its validators and its source record with it, in the same commit,
			// whatever the transfer did; a body it never read keeps them.
			recordStuck := false
			if probeKept && !regularExists(feedPath(feed, ".probe")) {
				for _, suffix := range probeFiles[1:] {
					recordStuck = removeIfExists(feedPath(feed, suffix)) != nil || recordStuck
				}
			}
			if !ingested.OK {
				// Force both drops the digests before the transfer, whatever its outcome (pfb_force_clear_validators()).
				retire, retireReason, retireStage = forcedSuffixes(force), "validators_retire_failed", "fetch"
				// A failed transfer touches the marker, or past the skipfeed threshold removes it (pfb_download_failure()). A
				// cancelled run did not fail the feed: it neither creates nor removes the marker, as the whois branch. A
				// deadline that passed is a failed download.
				cancelled := errors.Is(ctx.Err(), context.Canceled)
				reason := s.safeReason(ingested.Reason, "feed_fetch_failed", f)
				if f.Request != nil && (ingested.Stage == "size" || ingested.Stage == "fetch") {
					ingested.Detected = f.Source // feedfetch names the URL it was given, which holds the set's values
				}
				if !cancelled && ingested.Stage != "" {
					// ADR-48's reject line, as pfb_validate_log() wrote it to the main log and the error log (owner, 2026-11-29)
					s.sinks().Line(true, "\npfb_validate: REJECT feed=%s stage=%s reason=%s detected=%s\n",
						controlToSpace(f.Name), controlToSpace(ingested.Stage), controlToSpace(ingested.Reason),
						controlToSpace(ingested.Detected))
				}
				switch {
				case cancelled:
					reason = "cancelled"
				case f.SkipFeedPassed || keeps: // a forced download that nothing retries (issue #5857)
					clearFail = true
				default:
					file, err := create(feedPath(feed, ".fail"))
					if err != nil {
						if s.Log != nil {
							fmt.Fprintf(s.Log, "feed %s: fail marker could not be created: %v\n", f.ID, err)
						}
						break
					}
					_ = file.Close()
					retire = append(slices.Clone(retire), ".fail")
				}
				if recordStuck && !cancelled {
					reason, retireReason = "probe_record_remove_failed", "probe_record_remove_failed"
				}
				return failedFeed(f.ID, "fetch", reason)
			}
			if recordStuck {
				retire, retireReason, retireStage = slices.Clone(probeFiles), "probe_record_remove_failed", "fetch"
				return failedFeed(f.ID, "fetch", "probe_record_remove_failed")
			}
			sourceChanged, clearFail, answered = ingested.Status != httpStatusNotModified, true, !probeKept
			if s.recordSource(feed, f) != nil {
				return failedFeed(f.ID, "fetch", "run_folder_failed")
			}
			if probeKept {
				// The ingest consumed the live probe body, which a failure later in the run must not leave to be staged again.
				retire = slices.Clone(probeFiles)
			}
		}
	}
	if ctx.Err() != nil {
		return failedFeed(f.ID, "fetch", "cancelled")
	}
	// A Reload of an ET IQRisk feed splits its kept download again with the categories now selected (#4256), and so does a
	// run that parses an unchanged download again for its script (pfb_list_script_reparse_active()). Its failure is no failed
	// transfer: today's arm logs no FAIL line for it.
	if iqrisk(f) && (force == "parse" || force == "none" && change.Verdict == VerdictUnchanged && scripts && (pre != "" || post != "")) {
		res := s.Fetcher.ReprocessET(ctx, feed)
		switch {
		case errors.Is(ctx.Err(), context.Canceled):
			return failedFeed(f.ID, "fetch", "cancelled")
		case !res.OK:
			return failedFeed(f.ID, "parse", s.safeReason(res.Reason, "et_reprocess_failed", f))
		}
	}
	result.SourceChanged = sourceChanged
	disposition := "reparsed"
	if sourceChanged {
		disposition = "changed"
	}
	if change.Force == "download" && !f.Custom {
		force = "none" // the download was forced, not the parse: a file that turns out unchanged is not processed again (issue #5906)
	}
	result = s.parseAndPublish(ctx, f, feed, pre, post, scripts, force, disposition, whoisPartial, whoisNoPrefixes, result)
	listOutcome = result.Disposition
	if (result.Disposition == "failed" || result.Disposition == "empty") && sourceChanged {
		orig := feedPath(feed, ".orig")
		if info, _ := regularFile(orig); info != nil {
			result.SameCopy, _ = sameCopy(feedPath(live, ".orig"), orig, info) // unreadable: as a new download
		}
	}
	if result.Disposition != "failed" && whoisPartial {
		result.Disposition, result.Stage, result.Reason = "failed", "whois", "whois_partial"
	}
	return result
}

// noPrefixOutcome is what became of the list, for the update log's no_prefixes line of a whois that resolved, given the
// parse's disposition (listOutcome, "" when the run never parsed) and the run's result.
func noPrefixOutcome(listOutcome string, result Result) string {
	switch {
	case result.Reason == "parsed_publish_failed":
		return "the last list stays, as its publish failed"
	case listOutcome == "changed" || listOutcome == "unchanged":
		return "nothing of it is in the list"
	case result.PreScriptFailed:
		return "the last list stays, as the pre-script failed"
	case listOutcome == "empty":
		return "the last list stays, as the run left no address in it"
	}
	return "the last list stays, as the run failed"
}

// validate refuses a feed whose folders or name could reach outside what the caller named, and an input Run does not know.
// An empty verdict is refused only where Run reads it, for a transfer.
func (s *Stage) validate(f Feed, change Change) string {
	switch {
	case !slices.Contains([]string{"none", "parse", "download", "both"}, change.Force):
		return "force_invalid"
	case change.Verdict != "" && !slices.Contains([]Verdict{VerdictChanged, VerdictUnchanged, VerdictFailed}, change.Verdict):
		return "verdict_invalid"
	case !slices.Contains([]string{"ipv4", "ipv6", "dnsbl"}, f.Kind):
		return "feed_kind_invalid"
	case !slices.Contains([]string{"enabled", "disabled", "hold", "flex"}, f.State):
		return "feed_state_invalid"
	case s.Fetcher == nil:
		return "fetcher_missing"
	case s.Paths.FeedDir == "":
		return "feed_directory_missing"
	case !cleanPath(s.Paths.FeedDir):
		return "feed_directory_invalid"
	case !validFeedWord(f.Name):
		return "feed_name_invalid"
	case s.Paths.GeoIPDir != "" && !cleanPath(s.Paths.GeoIPDir):
		return "geoip_directory_invalid"
	case slices.ContainsFunc(s.Paths.ScriptDirs, func(p string) bool { return p != "" && !cleanPath(p) }): // "" is unset, skipped
		return "script_directory_invalid"
	}
	if info, err := os.Lstat(s.Paths.FeedDir); err != nil || !info.IsDir() {
		return "feed_directory_unavailable"
	}
	return ""
}

// The former PHP per-feed blocks and pfb_download() compared the format with these names case-sensitively, and any other value,
// such as the category editor's "Auto" or an empty one, falls through to auto.
var formats = []string{"auto", "regex", "geoip", "whois", "asn", "rsync"}

// Request is the transfer request Run makes for f, which stage 6's probe makes too, and "" or the reason f has none. Run
// transfers nothing for a whois or asn feed or a custom list, whatever Request answers for them.
func (s *Stage) Request(f Feed) (feedfetch.Request, string) {
	if !slices.Contains(formats, f.Format) {
		f.Format = "auto"
	}
	return s.request(f)
}

// ListsPublished reports whether the feed folder dir holds every list a run of f publishes, each a regular file.
func ListsPublished(dir string, f Feed) bool {
	return parsedArtifactsExist(feedfetch.Feed{Dir: dir, Name: f.Name}, f.Kind)
}

// KeepsList reports whether only a forced download of all feeds fetches f again (issue #5857): a feed on Hold, or of a group updated
// Never, that has its list and its saved download; without the download it is as one just added (issue #6055). A whois or asn feed
// downloads no list and needs its list alone. A Custom List keeps what its text was resolved to: one
// with another text, or typed before, is resolved again, and a typed one has nothing to keep.
func KeepsList(dir string, f Feed) bool {
	if !f.Never && f.State != "hold" || !ListsPublished(dir, f) {
		return false
	}
	if !f.Custom {
		return f.Format == "whois" || f.Format == "asn" || regularExists(filepath.Join(dir, f.Name+".orig"))
	}
	record, _ := os.ReadFile(filepath.Join(dir, f.Name+ResolvedSource))
	return f.WhoisConvert && string(record) == digest.Bytes([]byte(f.CustomText))
}

func (s *Stage) request(f Feed) (feedfetch.Request, string) {
	request := feedfetch.Request{Rsync: f.Format == "rsync", Flex: f.State == "flex", Username: f.Username, Password: f.Password,
		URL: f.Source, BindAddr: f.BindAddress, BindAddrV6: f.BindAddressV6}
	if r := f.Request; r != nil {
		request.URL, request.Username, request.Password, request.Headers = r.URL, r.Username, r.Password, r.Headers
		request.Flex = false // a set's secrets never go to a server whose certificate does not hold
	}
	switch {
	case f.Missing != nil:
		return request, "credential_missing"
	case f.Source == "":
		return request, "feed_source_invalid"
	case f.Format == "rsync" && s.Fetcher.RsyncBin == "":
		return request, "rsync_unavailable"
	case f.Format == "geoip":
		list := s.listSource(f)
		if list == "" {
			return request, "feed_source_invalid"
		}
		if s.Paths.GeoIPDir == "" {
			return request, "geoip_directory_missing"
		}
		request.URL = fileURL(list)
	}
	return request, ""
}

// listSource is f.Source as today's feed block rewrites it, before the transfer and the parser's choice, for a feed that is
// no custom list (pfblockerng_apply.inc, "Adjust 'geoip' format" and "Remove 'whois' source field description"): a GeoIP
// feed's country code becomes its country list's path ("" for a code that is no word), and an asn feed's source is cut at
// its first space and trimmed, as the former PHP pfb_download() trimmed it.
func (s *Stage) listSource(f Feed) string {
	if f.Custom {
		return f.Source
	}
	switch f.Format {
	case "geoip":
		country, _, _ := strings.Cut(f.Source, " ")
		if !validFeedWord(country) {
			return ""
		}
		return filepath.Join(s.Paths.GeoIPDir, country+familySuffix(f.Kind)+".txt")
	case "asn":
		number, _, _ := strings.Cut(f.Source, " ")
		return strings.Trim(number, " \t\n\r\x00\x0b")
	}
	return f.Source
}

// safeReason keeps feedfetch's reason when it is short printable text that names no path or credential.
func (s *Stage) safeReason(reason, fallback string, f Feed) string {
	if len(reason) == 0 || len(reason) > 64 {
		return fallback
	}
	for i := range reason {
		if reason[i] < 0x20 || reason[i] > 0x7e || reason[i] == '/' || reason[i] == '\\' {
			return fallback
		}
	}
	if f.Username != "" && strings.Contains(reason, f.Username) || f.Password != "" && strings.Contains(reason, f.Password) {
		return fallback
	}
	if s.Fetcher.Proxy != nil && s.Fetcher.Proxy.User != nil {
		username := s.Fetcher.Proxy.User.Username()
		password, _ := s.Fetcher.Proxy.User.Password()
		if username != "" && strings.Contains(reason, username) || password != "" && strings.Contains(reason, password) {
			return fallback
		}
	}
	return reason
}

func (s *Stage) parseAndPublish(ctx context.Context, f Feed, feed feedfetch.Feed, pre, post string, scripts bool, force, disposition string,
	whoisPartial, whoisNoPrefixes bool, result Result) Result {
	result.Stage = "normalize"
	norm := feedparse.NormalizeFile(feed.Dir, feed.Name)
	result.NormalizedChanged = norm.Changed
	if ctx.Err() != nil {
		return failedFeed(f.ID, "normalize", "cancelled")
	}
	// A list whose every line but blank ones holds a NUL is refused, never published empty: it is text the normalizer does not
	// decode, such as UTF-16 without a byte-order mark, so the last list stays. A comment line or a line of blanks counts as
	// kept, so a list holding one is not refused here: it ends as empty, the published file stays (also behind a pre-script), and the drops are logged.
	if norm.DroppedNUL > 0 && norm.Kept == 0 {
		s.sinks().Line(true, "\n[ %s ] refused: every one of its %d lines holds a NUL (for example UTF-16 without a byte-order mark); the last list stays\n",
			f.Name, norm.DroppedNUL)
		return failedFeed(f.ID, "normalize", "nul_in_every_line")
	}
	if norm.DroppedNUL > 0 {
		s.sinks().Line(true, "\n[ %s ] dropped %d of %d lines holding a NUL\n", f.Name, norm.DroppedNUL, norm.Lines)
	}
	if pre == "" && f.PreScript != "" && f.PreScript != "0" {
		// The raw download would list what the script leaves out, such as every AWS region (issues #4381, #5692).
		s.sinks().Line(true, "\n[ %s ] pre-script '%s' is not a list script of this group type and slot, or its file no longer exists; the last list stays\n", f.Name, f.PreScript)
		result.Disposition, result.Stage, result.Reason, result.PreScriptFailed = "failed", "script", "script_failed", true
		return result
	}
	// Before the reuse below, so that the setting takes effect on a stored download too. A custom list is no download: its text is the
	// administrator's own.
	if s.Config.ConverterScripts && pre == "" && !f.Custom {
		if kind := feedparse.NotPlainText(norm.Path); kind != "" {
			what := map[string]string{"html": "a web page", "xml": "an XML document", "json": "a JSON document"}[kind]
			refused := failedFeed(f.ID, "parse", "converter_script_needed")
			refused.NotPlainText = kind
			refused.Detail = "the download is " + what + ", not a list in plain text: it needs a script that takes the list out of it, selected as the " +
				"feed's Pre-process Script, or an address where the provider has the list in plain text; the Feeds page has the current " +
				"addresses of the feeds pfBlockerNG offers. " + lastListStays
			s.sinks().Line(true, "\n[ %s ] %s\n", f.Name, refused.Detail)
			return refused
		}
	}
	// The input the lists will stand for, so that a changed setting parses an unchanged download once again. Today's reuse has no
	// settings term: a deliberate improvement, which the Go tests cover and no corpus row can (today's block differs by design). When
	// its time comes, a feed with a list script is never reused (issue #1960); until then its scripts do not count (issue #6095).
	source := ""
	if norm.Normalized {
		source = s.parseInput(norm.Path, f, pre != "" || post != "", whoisNoPrefixes)
	}
	live := feedfetch.Feed{Dir: s.Paths.FeedDir, Name: f.Name}
	recorded, _ := recordedSource(live)
	if force == "none" && source != "" && (!scripts || pre == "" && post == "") && !whoisPartial && parsedArtifactsExist(live, f.Kind) &&
		(recorded == source || s.madeOf(live, norm.Path, f, scripts, whoisNoPrefixes) || !result.SourceChanged && s.readOtherwise(f)) {
		result.Disposition, result.Stage, result.Reason = "unchanged", "normalize", "normalized_unchanged"
		return result
	}
	parsePath, probePath := norm.Path, feedPath(feed, ".orig")
	if pre != "" {
		family, staged := cmp.Or(familySuffix(f.Kind), "dnsbl"), feedPath(feed, ".pre")
		var outcome feedparse.PreScriptResult
		if strings.HasSuffix(pre, ".star") {
			outcome = feedparse.RunStarPreScript(ctx, pre, s.Paths.ScriptDirs, norm.Path, staged, output.Program(s.Log), family)
		} else {
			outcome = feedparse.RunPreScript(ctx, pre, norm.Path, staged, output.Program(s.Log), family)
		}
		switch {
		case outcome.OK:
		case outcome.Reason == feedparse.PreScriptCancelled || ctx.Err() != nil:
			return failedFeed(f.ID, "script", "cancelled")
		default:
			result.Disposition, result.Stage, result.Reason, result.PreScriptFailed = "failed", "script", "script_failed", true
			return result
		}
		defer outcome.Cleanup()
		parsePath, probePath = outcome.Path, outcome.Path
	}
	if ctx.Err() != nil {
		result.Disposition, result.Stage, result.Reason = "failed", "parse", "cancelled"
		return result
	}
	sink := feedparse.Sink{
		Message: func(message string) {
			if s.Log != nil {
				fmt.Fprintf(s.Log, "feed %s: %s\n", f.ID, message)
			}
		},
		Fail: func(record feedparse.FailRecord) {
			if s.ParseErrors != nil {
				if s.Redact != nil && s.Redact(record.Raw) != record.Raw {
					record.Line = "[redacted]"
				}
				fmt.Fprintf(s.ParseErrors, "%s,%s,%s,%s,%d\n", time.Now().Format(time.DateTime), f.Name, record.Line, record.Raw,
					record.LineNo)
			}
		},
	}
	input, err := os.Open(parsePath)
	if err != nil {
		return failedFeed(f.ID, "parse", "normalized_feed_unavailable")
	}
	defer input.Close()
	script := feedparse.PostScript{Name: f.PostScript, Dirs: s.Paths.ScriptDirs, Header: f.Name, Log: s.Log, Errors: s.Errors,
		Transcript: s.Transcript}
	if !listScriptName(f.PostScript, f.Kind, "post") { // resolved in no folder: the post-script logs its skip, runs nothing
		script.Dirs = nil
	}
	if f.Kind == "dnsbl" {
		result = s.parseDNSBL(ctx, f, feed, input, script, post != "", source, disposition, result, sink)
	} else {
		result = s.parseIP(ctx, f, feed, input, probePath, script, post != "", source, disposition, whoisNoPrefixes, norm.DroppedNUL > 0, result, sink)
	}
	return result
}

// listScriptName reports whether name is one the Groups editor's picker offers for the feed's kind and slot:
// <ip|dnsbl>_<pre|post>_*.{sh,py,star}, ip for IPv4 and IPv6. The picker offers bare file names, so a name that carries
// a folder is no script either, even when its base would be one. Any other stored name is no script.
func listScriptName(name, kind, slot string) bool {
	var prefix string
	switch kind {
	case "ipv4", "ipv6":
		prefix = "ip_" + slot + "_"
	case "dnsbl":
		prefix = "dnsbl_" + slot + "_"
	default:
		return false
	}
	return name == filepath.Base(name) && strings.HasPrefix(name, prefix) &&
		slices.Contains([]string{".sh", ".py", ".star"}, filepath.Ext(name))
}

// RefusedListScripts is the slots ("pre", "post") whose stored script name f sets but no list-script folder serves as a
// script of f's kind and slot: the run fails f for a pre-script, and skips a post-script.
func (s *Stage) RefusedListScripts(f Feed) []string {
	var refused []string
	for _, slot := range []struct{ name, script string }{{"pre", f.PreScript}, {"post", f.PostScript}} {
		if slot.script == "" || slot.script == "0" {
			continue
		}
		if _, ok := s.listScript(slot.script, f.Kind, slot.name); !ok {
			refused = append(refused, slot.name)
		}
	}
	return refused
}

// listScript is ResolveListScript for a name listScriptName accepts.
func (s *Stage) listScript(name, kind, slot string) (string, bool) {
	if !listScriptName(name, kind, slot) {
		return "", false
	}
	return feedparse.ResolveListScript(name, s.Paths.ScriptDirs)
}

func (s *Stage) sinks() output.Sinks {
	return output.Sinks{Log: s.Log, Transcript: s.Transcript, Errors: s.Errors}
}

// parseInput is the record of what a parse of f makes its lists of: the normalized download at path, the settings the parse reads (parseSettings) and
// whether a list script ran, but not which (issue #6095); "" when the download cannot be read. A whois that resolved only ASes with no prefix of the
// family publishes the list empty where the same input otherwise keeps a custom list's last one, so noPrefixes is part of it (issue #4473).
func (s *Stage) parseInput(path string, f Feed, script, noPrefixes bool) string {
	normalized, err := digest.File(path)
	if err != nil {
		return ""
	}
	// The last term: an earlier Core recorded a download without a usable entry as read (issue #5126).
	key := normalized + "\n" + s.parseSettings(f) + "\nno_usable_entry"
	if script {
		key += "\nscript"
	}
	if noPrefixes {
		key += "\nno_prefixes_only"
	}
	return digest.Bytes([]byte(key))
}

// madeOf reports whether the lists of live are recorded as made of the normalized download at path with the settings of f, and with scripts also
// that no list script made them.
func (s *Stage) madeOf(live feedfetch.Feed, path string, f Feed, scripts, noPrefixes bool) bool {
	recorded, _ := recordedSource(live)
	return recorded != "" && (recorded == s.parseInput(path, f, false, noPrefixes) || !scripts && recorded == s.parseInput(path, f, true, noPrefixes))
}

// SourceIdentity names the source f is downloaded or resolved from, by a digest: the transfer request's URL, user and rsync flag, or the
// names. The password is no part of it, nor any value of a credential set: what the same URL gave the same user is that source's content
// whatever the password. A feed with a credential set is named by its template and its set. A custom list has none, nor a feed whose
// source is refused.
func (s *Stage) SourceIdentity(f Feed) (string, bool) {
	request, reason := s.Request(f)
	var parts []string
	switch {
	case f.Custom:
		return "", false
	case f.Format == "whois" || f.Format == "asn":
		parts = []string{f.Format, s.listSource(f)}
	case f.Request != nil && f.Source != "":
		parts = []string{fmt.Sprintf("%q", f.Template), f.Credential}
	case reason != "":
		return "", false
	default:
		parts = []string{request.URL, request.Username, strconv.FormatBool(request.Rsync)}
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:]), true
}

// recordSource writes the CopySource of the run's download.
func (s *Stage) recordSource(run feedfetch.Feed, f Feed) error {
	source, ok := s.SourceIdentity(f)
	if !ok {
		return nil // a custom list
	}
	return newFile(feedPath(run, CopySource), func(w io.Writer) error { _, err := io.WriteString(w, source); return err })
}

// ofAnotherSource reports whether the saved download of f came from another source than f has now. Without a record of it, it counts as
// this source's.
func (s *Stage) ofAnotherSource(f Feed) bool {
	record := feedPath(feedfetch.Feed{Dir: s.Paths.FeedDir, Name: f.Name}, CopySource)
	if !regularExists(record) {
		return false
	}
	recorded, err := os.ReadFile(record)
	source, _ := s.SourceIdentity(f)
	return err == nil && string(recorded) != source
}

// OtherCountry reports whether f is a country whose saved list is another's.
func (s *Stage) OtherCountry(f Feed) bool {
	_, ok := s.SourceIdentity(f)
	return ok && f.Format == "geoip" && s.ofAnotherSource(f)
}

// DropOtherKind removes every file of the name of f when they are of a country and f is a feed, or the other way round (#6124): neither
// starts with what the other left. The record that says so goes last, so that a removal that fails is tried again.
func (s *Stage) DropOtherKind(f Feed) error {
	live := feedfetch.Feed{Dir: s.Paths.FeedDir, Name: f.Name}
	_, read := recordedSource(live)
	if f.Custom || read == "" || (read == countryReader) == (f.Format == "geoip") {
		return nil
	}
	record := parsedSource + "." + digest.XXH128
	for _, suffix := range published {
		if suffix != record {
			if err := removeIfExists(feedPath(live, suffix)); err != nil {
				return err
			}
		}
	}
	return removeIfExists(feedPath(live, record))
}

// countryReader is what reader says of a country's list.
const countryReader = "geoip"

// iqrisk reports whether the download of f is split as an ET IQRisk file.
func iqrisk(f Feed) bool { return !f.Custom && strings.Contains(f.Source, "iprepdata.txt") }

// reader names what reads a download of f apart from its settings: the IP parser that its format and its URL choose, or that of a GeoIP
// list, which has no CIDR limit, and the split of an ET IQRisk file.
func (s *Stage) reader(f Feed) string {
	reader := f.Kind
	switch {
	case f.Kind == "dnsbl":
	case f.Format == "geoip":
		reader = countryReader
	default:
		reader = feedparse.IPParseType(f.Format, s.listSource(f))
	}
	if iqrisk(f) {
		reader += " iqrisk"
	}
	return reader
}

// readOtherwise reports whether the saved download of f came from another source and something else than now read it, or nothing says what
// did: every changed setting then waits with the source (issue #6095).
func (s *Stage) readOtherwise(f Feed) bool {
	if f.Custom || !s.ofAnotherSource(f) {
		return false
	}
	_, read := recordedSource(feedfetch.Feed{Dir: s.Paths.FeedDir, Name: f.Name})
	return read != s.reader(f)
}

// SettingsChanged reports whether f's lists were made of its saved download with other settings than the parse reads now (issue #5909). A
// list script is none of them: it waits for the feed's own time (issue #6095). The caller made sure that both the lists and the download are there.
func (s *Stage) SettingsChanged(f Feed) bool {
	if !slices.Contains(formats, f.Format) {
		f.Format = "auto"
	}
	return s.settingsChanged(f, false)
}

// settingsChanged is SettingsChanged, and with scripts also whether a list script made the lists (madeOf). Lists
// without a record are left alone: nothing says what they were made with. So are DNSBL lists while no ICANN TLDs are loaded, as a parse would
// leave the Adblock hostnames out, and a feed whose saved download would be read otherwise.
func (s *Stage) settingsChanged(f Feed, scripts bool) bool {
	live := feedfetch.Feed{Dir: s.Paths.FeedDir, Name: f.Name}
	if !regularExists(feedPath(live, parsedSource+"."+digest.XXH128)) || f.Kind == "dnsbl" && s.Config.ICANN.Len() == 0 || s.readOtherwise(f) {
		return false
	}
	norm := feedPath(live, ".norm")
	return !s.madeOf(live, norm, f, scripts, false) && !s.madeOf(live, norm, f, scripts, true)
}

// parseSettings is the settings the parse of f reads, as its configuration, but for the converter requirement and the ET IQRisk categories.
func (s *Stage) parseSettings(f Feed) string {
	if f.Kind == "dnsbl" {
		// A permit feed is not held to the regex caps: its action is part of the input, so that a feed turned to deny
		// parses its download again and meets them. A deny feed's term is unchanged, so its recorded source still matches.
		if f.Permit {
			return fmt.Sprintf("%+v permit", s.dnsblConfig(f))
		}
		// The length cap decides which rules count toward the instruction ceiling: a change of it parses the download
		// again. Off, the term is unchanged, so a deny feed's recorded source still matches.
		if s.Config.RegexCap {
			return fmt.Sprintf("%+v regexCap", s.dnsblConfig(f))
		}
		return fmt.Sprintf("%+v", s.dnsblConfig(f))
	}
	return fmt.Sprintf("%+v", s.ipConfig(f))
}

func (s *Stage) ipConfig(f Feed) feedparse.IPConfig {
	floorV4, floorV6 := s.Config.FloorV4, s.Config.FloorV6
	switch {
	case f.Format == "geoip":
		floorV4, floorV6 = 0, 0
	case f.Kind == "ipv4" && f.SuppressionCIDR > 0:
		floorV4 = f.SuppressionCIDR
	}
	return feedparse.IPConfig{
		VType: familySuffix(f.Kind), PFType: feedparse.IPParseType(f.Format, s.listSource(f)), Custom: f.Custom, Resolved: f.Resolved,
		FloorV4: cidrFloor(floorV4), FloorV6: cidrFloor(floorV6), Suppression: s.Config.Suppression,
	}
}

func (s *Stage) dnsblConfig(f Feed) feedparse.DNSBLConfig {
	return feedparse.DNSBLConfig{DNSBLIP: s.Config.DNSBLIP, ParseMode: s.Config.ParseMode, Custom: f.Custom, Suppression: s.Config.Suppression,
		ICANN: s.Config.ICANN}
}

func (s *Stage) parseIP(ctx context.Context, f Feed, feed feedfetch.Feed, input io.Reader, probePath string,
	post feedparse.PostScript, postNamed bool, source, disposition string, whoisNoPrefixes, nulDropped bool, result Result, sink feedparse.Sink) Result {
	cfg := s.ipConfig(f)
	list := &lazyFile{path: feedPath(feed, ".parsed.ip")}
	// The empty check reads the file after the post-script, so the parse counts no content here.
	parsed, err := feedparse.ParseIPFeed(input, cfg, "", feedparse.NoProbe, list, sink)
	if errors.Join(err, list.Close()) != nil {
		return failedFeed(f.ID, "parse", "ip_parse_failed")
	}
	// One summary line per feed, today's (pfb_ip_parse_fail_warn()); the records went to ParseErrors.
	if parsed.ParseFail > 0 {
		s.sinks().Line(true, "\n[!] Parse Errors [ %s ]: %d\n", f.Name, parsed.ParseFail)
	}

	// The post-script runs on a copy of the download (spec §5), whose output the empty check reads and which the run
	// folder then drops: the script's output never becomes the download. The configured name decides: RunIP resolves the
	// script again and runs one installed since.
	ran := feedparse.PostScriptResult{Skipped: true}
	// The post-script's copy, which the exclusive no-prefix outcome reads beside a pre-script's output.
	postProbe := ""
	if f.PostScript != "" && f.PostScript != "0" { // "0" is no name: a name that resolves to no file still gets the copy
		if copied, err := postCopy(feed); err != nil {
			s.sinks().Line(true, "\n[ %s ] post-script '%s' could not stage its input; skipping\n", f.Name, f.PostScript)
			ran.Skipped, ran.Reason = false, feedparse.PreScriptStage
		} else {
			ran = post.RunIP(ctx, copied, copied+".post", cfg.VType)
			postProbe = copied
			if probePath == feedPath(feed, ".orig") {
				probePath = copied
			}
		}
	}
	if ran.Reason == feedparse.PreScriptCancelled || ctx.Err() != nil {
		return failedFeed(f.ID, "post-script", "cancelled")
	}
	result.PostScriptFailed = ran.Reason != ""
	if !ran.Skipped && !postNamed {
		source = "" // a script that RunIP found though the first lookup did not shaped the list: nothing is reused
	}
	if !ran.Skipped && ran.Reason == "" {
		step("post-script")
	}
	if parsed.Entries == 0 && parsed.Placeholder == "" {
		content := feedparse.CountContent(probePath)
		if whoisNoPrefixes {
			// issue #4473: a whois that resolved only ASes with no prefix of the family publishes the list empty, custom or
			// not, only when no script added content: every copy the scripts left reads whole and holds none. A copy of zero
			// bytes is such a copy; one deleted or unreadable is not, and keeps the last list.
			if noContent(probePath, content) &&
				(postProbe == "" || postProbe == probePath || noContent(postProbe, feedparse.CountContent(postProbe))) {
				parsed.Placeholder = feedparse.PlaceholderEmpty
			}
		} else if !nulDropped {
			// A list that lost lines holding a NUL and has no entry left keeps its last list, as it does without a script.
			// The placeholder rule is ParseIPFeed's: asked again with the content of what the post-script left.
			again, _ := feedparse.ParseIPFeed(strings.NewReader(""), cfg, "", content, io.Discard, feedparse.Sink{})
			parsed.Placeholder = again.Placeholder
		}
	}
	// A post-script that left no content in its copy of the download returned nothing on purpose.
	if parsed.NoUsableEntry() && (ran.Skipped || ran.Reason != "" || feedparse.CountContent(postProbe) > 0) {
		return s.noUsableEntry(f, parsed.Reading, 0, result)
	}
	if parsed.Placeholder != "" { // the list is published empty
		if removeIfExists(list.path) != nil || newFile(list.path, writeLines(nil)) != nil {
			return failedFeed(f.ID, "parse", "ip_parse_failed")
		}
	}
	result.Disposition, result.Stage = disposition, "parse"
	result.Entries, result.ParseFailures = parsed.Entries, parsed.ParseFail
	result.Suppressed, result.Placeholder = parsed.Suppressed, parsed.Placeholder
	if parsed.Entries == 0 && parsed.Placeholder == "" {
		result.Disposition = "empty" // the parse wrote no list: the last one stays, and stands for this input
	}
	return s.withRecord(f, feed, source, result)
}

// noUsableEntry refuses a list with content of which the parser could read none, such as a web page in place of the list
// (issue #5126). As for any failed parse nothing of the run is published, the validators of the download included, so the next
// check asks for the list again. strict is how many lines strict parsing skipped, whose own log line this run never reaches.
func (s *Stage) noUsableEntry(f Feed, read feedparse.Reading, strict int, result Result) Result {
	skipped := ""
	if strict > 0 {
		skipped = fmt.Sprintf(" (the Feed Line Parsing setting skipped %d of them)", strict)
	}
	result.Disposition, result.Stage, result.Reason = "failed", "parse", "no_usable_entry"
	result.Detail = fmt.Sprintf("the list has no entry Core can use, and lines it cannot read: %d%s. %s",
		read.Unread, skipped, lastListStays)
	result.UnreadLines, result.SchemeSkipped = read.Unread, strict
	s.sinks().Line(true, "\n[ %s ] %s\n", f.Name, result.Detail)
	return result
}

// noContent reports whether the copy at path, whose CountContent is content, reads whole and holds no content line.
func noContent(path string, content int) bool {
	return content == 0 || content == feedparse.NoProbe && readsZeroBytes(path)
}

// readsZeroBytes reports whether path is a regular file of zero bytes that opens and reads to its end: a copy that cannot be
// read is no empty copy. A path that is no regular file is not opened, so that a FIFO there cannot block the open.
func readsZeroBytes(path string) bool {
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() || info.Size() != 0 {
		return false
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	n, err := file.Read(make([]byte, 1))
	return n == 0 && err == io.EOF
}

func (s *Stage) parseDNSBL(ctx context.Context, f Feed, feed feedfetch.Feed, input io.ReadSeeker, post feedparse.PostScript,
	postNamed bool, source, disposition string, result Result, sink feedparse.Sink) Result {
	// An Adblock feed is parsed as Adblock (issue #4272): its kind is read from the whole feed first.
	cfg := s.dnsblConfig(f)
	abp, err := feedparse.DNSBLFeedIsABP(input, f.Custom)
	if err == nil {
		_, err = input.Seek(0, io.SeekStart)
	}
	if err != nil {
		return failedFeed(f.ID, "parse", "dnsbl_parse_failed")
	}
	cfg.ABPFeed = abp
	// The rows are written only when the parse yields one: rows the run does not publish are never in its folder.
	rows := &lazyFile{path: feedPath(feed, ".parsed.ndjson")}
	regex := &regexRowCount{w: rows, measure: !f.Permit, capped: s.Config.RegexCap}
	parsed, err := feedparse.ParseDNSBLFeed(input, cfg, regex, sink)
	if errors.Join(err, rows.Close()) != nil {
		return failedFeed(f.ID, "parse", "dnsbl_parse_failed")
	}
	// Every query walks every regex rule served: a download of more than a feed may hold is refused whole, never cut to
	// its first rules, and the feed keeps its last version, or serves nothing without one. A permit feed serves no regex rule.
	if regex.n > regexrules.REGEX_FEED_MAX_RULES && !f.Permit {
		refused, list := failedFeed(f.ID, "parse", "regex_cap_exceeded"), "the download"
		if f.Custom {
			list = "the custom list"
		}
		refused.Detail = fmt.Sprintf("%s holds %d regex rules, over the cap of %d per feed: it is refused, and the feed's "+
			"last version stays", list, regex.n, regexrules.REGEX_FEED_MAX_RULES)
		s.sinks().Line(true, "\n[ %s ] %s\n", f.Name, refused.Detail)
		return refused
	}
	// The instructions of a download's regex rules in all are what each query that reaches them runs: over the ceiling, the
	// download is refused whole as above.
	if regex.insts > regexrules.REGEX_FEED_MAX_INSTS { // a permit feed measures no rule: its sum is 0
		refused, list := failedFeed(f.ID, "parse", "regex_cap_exceeded"), "the download"
		if f.Custom {
			list = "the custom list"
		}
		refused.Detail = fmt.Sprintf("%s holds regex rules of %d instructions in all, over the ceiling of %d per feed: it is "+
			"refused, and the feed's last version stays", list, regex.insts, regexrules.REGEX_FEED_MAX_INSTS)
		s.sinks().Line(true, "\n[ %s ] %s\n", f.Name, refused.Detail)
		return refused
	}
	for _, side := range []struct {
		suffix string
		lines  []string
	}{{".parsed.v4.ip", parsed.IP4}, {".parsed.v6.ip", parsed.IP6}} {
		if newFile(feedPath(feed, side.suffix), writeLines(side.lines)) != nil {
			return failedFeed(f.ID, "parse", "dnsbl_parse_failed")
		}
	}

	// The DNSBL post-script runs on a throwaway copy of the download; nothing reads what it leaves.
	ran := post.RunDNSBL(ctx, feedPath(feed, ".orig"), feedPath(feed, ".post"))
	if ran.Reason == feedparse.PreScriptCancelled || ctx.Err() != nil {
		return failedFeed(f.ID, "post-script", "cancelled")
	}
	result.PostScriptFailed = ran.Reason != ""
	if parsed.NoUsableEntry() {
		return s.noUsableEntry(f, parsed.Reading, parsed.SchemeSkipped, result)
	}
	if !ran.Skipped && !postNamed {
		source = "" // as for an IP feed: a script the first lookup did not find leaves no record
	}
	result.Disposition, result.Stage = disposition, "parse"
	result.DNSBLRows, result.IPv4Count, result.IPv6Count = parsed.Rows, len(parsed.IP4), len(parsed.IP6)
	result.UpdateIP, result.SchemeSkipped, result.HPHostsStop = parsed.UpdateIP, parsed.SchemeSkipped, parsed.Stopped
	// ADR-22: one summary per feed, to the main log only, as pfb_dnsbl_scheme_skip_warn() writes it; the lines are the parse-error log's
	if parsed.SchemeSkipped > 0 {
		s.sinks().Line(false, "\n[ DNSBL ] %s: %d line(s) skipped - strict parsing kept no domain from them (see DNSBL parse-error log)\n",
			f.Name, parsed.SchemeSkipped)
	}
	if parsed.Rows == 0 {
		// No domain: the last rows stay, or an empty list stands for a feed that never had one; the v4 and v6 side lists are
		// still replaced, as today's block unlinks them.
		result.Disposition = "empty"
		if !regularExists(filepath.Join(s.Paths.FeedDir, feed.Name+".parsed.ndjson")) && newFile(rows.path, writeLines(nil)) != nil {
			return failedFeed(f.ID, "parse", "dnsbl_parse_failed")
		}
	}
	return s.withRecord(f, feed, source, result)
}

// regexRowCount passes a DNSBL parse's staged rows on to w and counts those that are regex rules the decider compiles, and
// the instructions of those it serves (a rule over a cap of its own is dropped, and counts none).
type regexRowCount struct {
	w        io.Writer
	partial  []byte // the start of a row a later write ends
	n, insts int
	// measure is off for a permit feed, whose rules the decider never compiles. Past REGEX_FEED_MAX_RULES no rule is
	// measured either: the count refuses the download, and measuring costs a parse.
	measure bool
	// capped is the opt-in length cap: a rule over it is not served, so it adds no instructions.
	capped bool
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

// withRecord writes the record of the input the run's lists stand for ("" for none), and of what read it, beside them in the run folder. One
// COMMIT publishes them with the download, and a KILL inside it is finished forward: no list stands beside another
// download.
func (s *Stage) withRecord(f Feed, feed feedfetch.Feed, source string, result Result) Result {
	if newFile(feedPath(feed, parsedSource+"."+digest.XXH128), func(w io.Writer) error {
		_, err := io.WriteString(w, source+"\n"+s.reader(f)+"\n")
		return err
	}) != nil {
		result.Disposition, result.Stage, result.Reason = "failed", "publish", "parsed_publish_failed"
	}
	return result
}

// postCopy copies the download of the run folder to "<run>/.post/<name>.orig", the file the IP post-script runs on: the
// download's name, in a folder of its own, so that no file the script leaves beside it has a published name.
func postCopy(feed feedfetch.Feed) (string, error) {
	folder := filepath.Join(feed.Dir, ".post")
	if err := mkdir(folder); err != nil {
		return "", err
	}
	staged, err := stageOutput(folder, func(w io.Writer) error {
		in, err := os.Open(feedPath(feed, ".orig"))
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
	copied := filepath.Join(folder, feed.Name+".orig")
	return copied, rename(staged, copied)
}

// recordedSource is what withRecord wrote for feed, "" for what is missing: an earlier version named no reader.
func recordedSource(feed feedfetch.Feed) (source, reader string) {
	record, _ := os.ReadFile(feedPath(feed, parsedSource+"."+digest.XXH128))
	source, reader, _ = strings.Cut(string(record), "\n")
	return strings.TrimSpace(source), strings.TrimSpace(reader)
}

// cleanPath is the rule the loop applies to its paths (update.CheckPath): absolute and clean, valid UTF-8 without a control
// character.
func cleanPath(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && utf8.ValidString(p) && strings.IndexFunc(p, unicode.IsControl) < 0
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

func cidrFloor(value int) string {
	if value <= 0 {
		return "Disabled"
	}
	return strconv.Itoa(value)
}

func familySuffix(kind string) string {
	switch kind {
	case "ipv4":
		return "_v4"
	case "ipv6":
		return "_v6"
	}
	return ""
}

func feedPath(feed feedfetch.Feed, suffix string) string {
	return filepath.Join(feed.Dir, feed.Name+suffix)
}

func fileURL(path string) string { return (&url.URL{Scheme: "file", Path: path}).String() }

// ListFiles are the names, in the feed folder, of the lists a run of the kind's feed name publishes.
func ListFiles(kind, name string) []string {
	if kind == "dnsbl" {
		return []string{name + ".parsed.ndjson", name + ".parsed.v4.ip", name + ".parsed.v6.ip"}
	}
	return []string{name + ".parsed.ip"}
}

func parsedArtifactsExist(feed feedfetch.Feed, kind string) bool {
	for _, name := range ListFiles(kind, feed.Name) {
		if !regularExists(filepath.Join(feed.Dir, name)) {
			return false
		}
	}
	return true
}

// forcedSuffixes are what a forced transfer drops before it runs: the validators and the probe body (retired), and for
// force both the digests too.
func forcedSuffixes(force string) []string {
	if force == "both" {
		return append(slices.Clone(retired), feedfetch.DigestSuffixes()...)
	}
	return retired
}

func clearForcedState(feed feedfetch.Feed, force string) error {
	for _, suffix := range forcedSuffixes(force) {
		if err := removeIfExists(feedPath(feed, suffix)); err != nil {
			return err
		}
	}
	return nil
}

// ValidName reports whether name is a feed's file stem: [A-Za-z0-9_]+, which keeps every path built on it in its folder.
func ValidName(name string) bool { return validFeedWord(name) }

// validFeedWord is the grammar of a feed's file stem and of a GeoIP country code.
func validFeedWord(value string) bool {
	if value == "" {
		return false
	}
	for i := range value {
		c := value[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}
