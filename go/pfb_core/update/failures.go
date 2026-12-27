package update

import (
	"cmp"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/output"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/worklist"
)

// Failure is one failure that Updates left open, as GetUpdateFailures answers it (docs/misc/core-api-protocol.md, issue #5121).
type Failure struct {
	Resource string         `json:"resource"`
	Stage    string         `json:"stage"` // an apply.Issue's
	Code     string         `json:"code"`  // one of failureCodes
	Params   map[string]any `json:"params,omitempty"`
	Message  string         `json:"message"` // holds no secret
	Since    int64          `json:"since"`   // when the Update started that found the resource failing first, in Unix seconds
	// What a text about it names: the feed as the settings do, its group, and an Extra's provider.
	Feed     string `json:"feed,omitempty"`
	Group    string `json:"group,omitempty"`
	Provider string `json:"provider,omitempty"`
}

// openWork is a failure under the work that found it: only an Update that did that work again closes it. The record the metrics
// read (Record.Open) closes more, as pfSense's ledger does.
type openWork struct {
	Work string `json:"work"`
	Failure
}

// failureCodes are the codes a Failure has: the protocol document explains each, and a test holds both to the sources.
var failureCodes = []string{
	"archive_not_publishable", "asn_data_missing", "asn_not_in_data", "baseline_commit_failed", "baseline_unavailable", "below_min_content", "bind_address_family_missing", "bind_address_unspecified", "blacklist_not_archive", "bypass_migration_refused", "cancelled", "category_not_in_data",
	"compressed_mime_not_allowed", "continent_set_failed", "converter_script_needed", "country_conversion_failed", "country_data_missing", "country_data_old", "country_database_missing", "country_lookup_failed", "country_not_in_data",
	"credential_missing", "curl_incomplete", "custom_source_unavailable", "dnsbl_parse_failed", "dnsbl_snapshot_failed",
	"dnsbl_unlocks_unreadable", "download_too_large", "et_reprocess_failed", "extra_failed", "extraction_failed", "fail_marker_publish_failed",
	"fail_marker_remove_failed", "feed_directory_invalid", "feed_directory_missing", "feed_directory_unavailable", "feed_failed",
	"feed_fetch_failed", "feed_folder_unrecoverable", "feed_force_prepare_failed", "feed_host_refused",
	"feed_host_unresolved", "feed_kind_invalid", "feed_lists_not_kept", "feed_name_invalid", "feed_name_refused", "feed_name_taken",
	"feed_probe_failed", "feed_redirect_refused", "feed_source_invalid", "feed_state_invalid", "fetcher_missing", "force_invalid",
	"foreign_member", "geoip_directory_invalid", "geoip_directory_missing", "html_error_page", "http_status", "inner_mime_not_allowed",
	"invalid_filename", "ip_parse_failed", "ip_unlocks_unreadable", "list_name_taken", "list_script_refused", "local_feed_failed",
	"local_too_large", "member_refused", "mime_not_allowed", "names_unanswered", "no_database", "no_usable_entry", "normalized_feed_unavailable", "not_a_maxmind_db",
	"nul_bytes", "nul_in_every_line", "parsed_publish_failed", "policy_group_missing", "policy_top1m_missing", "probe_failed", "probe_record_remove_failed", "probe_source_write_failed",
	"probe_unavailable", "proxy_unusable", "publication_failed", "regex_cap_exceeded", "regex_feed_heavy", "reputation_not_recorded", "rows_left_out", "rsync_failed",
	"rsync_too_large", "rsync_unavailable", "run_folder_failed", "run_folder_unrecoverable", "safesearch_row_refused", "script_directory_invalid",
	"script_failed", "semantic_invalid", "set_id_taken", "set_not_applied", "set_not_read", "set_unpublishable", "staging_space_low",
	"top1m_whitelist_failed", "unsafe_member_name", "validators_retire_failed", "verdict_invalid", "whois_failed", "whois_partial",
	"xlsx_too_many_addresses",
}

var refusedStatus = regexp.MustCompile(`^(?:(\d{3}) |Unknown Failure Code \[(\d+)\]$)`) // feedfetch's statusReason

// failureCode is the code of reason, which may be a download's words for a log, and its params: the status a server answered with;
// other is the code of words that have none.
func failureCode(reason, other string) (code string, params map[string]any) {
	if slices.Contains(failureCodes, reason) {
		return reason, nil
	}
	if m := refusedStatus.FindStringSubmatch(reason); m != nil {
		status, _ := strconv.Atoi(m[1] + m[2])
		return "http_status", map[string]any{"status": status}
	}
	for _, words := range [...]struct{ start, code string }{{"feed host did not resolve", "feed_host_unresolved"}, {"feed host ", "feed_host_refused"},
		{"feed redirect ", "feed_redirect_refused"}, {"too many redirects", "feed_redirect_refused"}, {"feed ftp ", "feed_source_invalid"}, {"feed rsync ", "feed_source_invalid"},
		{"invalid feed URL", "feed_source_invalid"}, {"rsync ", "rsync_failed"}, {"local feed ", "local_feed_failed"}} {
		if strings.HasPrefix(reason, words.start) {
			return words.code, nil
		}
	}
	if strings.Contains(reason, "extraction failed") || strings.HasPrefix(reason, "et processing failed") {
		return "extraction_failed", nil
	}
	return other, nil
}

// ReadFailures are the open failures of the Updater's state in dir, sorted by resource; never nil without an error.
func ReadFailures(dir string) ([]Failure, error) {
	st, err := loadUpdaterState(dir)
	if err != nil {
		return nil, err
	}
	failures := make([]Failure, 0, len(st.OpenWork))
	for _, w := range st.OpenWork {
		failures = append(failures, w.Failure)
	}
	SortFailures(failures)
	return failures, nil
}

// SortFailures puts failures in the order GetUpdateFailures answers them in.
func SortFailures(failures []Failure) {
	slices.SortStableFunc(failures, func(a, b Failure) int {
		return cmp.Or(cmp.Compare(a.Resource, b.Resource), cmp.Compare(a.Stage, b.Stage), cmp.Compare(a.Code, b.Code))
	})
}

// did records that this Update did work, and the failures it found: together with earlier ones of the same work.
func (u *updater) did(work string, found ...Failure) {
	if u.works == nil {
		u.works = map[string][]Failure{}
	}
	u.works[work] = append(u.works[work], found...)
}

// didFeed records the run of item, whose result is r and whose failure is issue, nil for none. A run that never asked the feed's
// source, such as a Reload or one past the retry cap, says nothing about a new download, which Core does not keep when its script or
// its parse fails: it closes only what failed on the copy that Core has, or on a download with the same bytes. One that left a feed of
// a group updated Never as it is says nothing (issue #5857), nor one that the retry cap stopped without a copy to parse (issue #6055).
func (u *updater) didFeed(item worklist.Item, r feedstage.Result, issue *apply.Issue) {
	if r.Disposition == "held" && (r.Kept || item.Outcome == worklist.OutcomeRetryCapReach) {
		return
	}
	var found []Failure
	if issue != nil {
		found = []Failure{feedFailure(item.Feed, *issue)}
	}
	if asked(item, r) {
		if issue != nil && issue.Stage == "download" && !r.SourceChanged { // the run ended before its script and its parse
			u.checked(item.Feed.ID, found...)
			return
		}
		var download []Failure
		if r.SourceChanged && !r.SameCopy {
			download, found = found, nil
		}
		u.did("feed/"+item.Feed.ID, download...) // the source answered; what is left in found failed on the copy
	}
	u.did("reload/"+item.Feed.ID, found...)
}

// checked records a run that did no more than ask the source, and the failure it found: it settles the download, and leaves what a
// script or a parse failed at.
func (u *updater) checked(id string, found ...Failure) {
	work := "feed/" + id
	kept := found
	_, again := u.works[work] // two items can have one ID: a category that the settings select twice
	for _, was := range u.state.OpenWork {
		if !again && was.Work == work && was.Stage != "download" {
			kept = append(kept, was.Failure)
		}
	}
	u.did(work, kept...)
}

// asked is whether item's run asked the feed's source, or settled that none will be asked: a feed stopped, or on hold with its list.
func asked(item worklist.Item, r feedstage.Result) bool {
	f, c := item.Feed, item.Change
	switch {
	case r.Kept, r.Reason == "baseline_unavailable" && c.Force == "parse": // the latter fails before it can ask
		return false
	case item.Stopped != "" || r.SourceChanged || failedTransfer(r) || r.Reason == "whois_failed": // a Reload without a copy downloads
		return true
	case item.Outcome == worklist.OutcomeRetryCapReach || c.Force == "parse":
		return false
	case f.Custom || f.Format == "whois" || f.Format == "asn" || f.State == "hold":
		return true
	}
	return item.Checked || c.Verdict != feedstage.VerdictUnchanged
}

// feedFailure is issue as the feed's own, whose resource may be the set of its group.
func feedFailure(f feedstage.Feed, issue apply.Issue) Failure {
	out := Failure{Resource: "feed/" + f.ID, Stage: issue.Stage, Message: issue.Message, Group: f.Group}
	if out.Code, out.Params = failureCode(issue.Code, "feed_fetch_failed"); out.Code != issue.Code {
		out.Message += ": " + issue.Code // the download's words
	}
	if issue.Params != nil {
		out.Params = issue.Params
	} else if c := issue.Credential; c.Set != "" {
		out.Params = map[string]any{"set": c.Set, "fields": append([]string{}, c.Fields...)} // never null
	}
	if kind, rest, _ := strings.Cut(f.ID, ":"); kind == "blacklist" {
		out.Provider, _, _ = strings.Cut(rest, ":")
	}
	if !f.Custom {
		out.Feed = f.Name
		if f.Kind != "dnsbl" {
			out.Feed = strings.TrimSuffix(f.Name, "_"+short(f.Kind))
		}
	}
	return out
}

// buildFailures are the issues of a build, each under the feed or the group it names.
func (u *updater) buildFailures(issues []apply.Issue) []Failure {
	if len(issues) == 0 {
		return nil
	}
	feeds := map[string]feedstage.Feed{}
	for _, f := range u.enabledFeeds() { // none with shared feeds
		feeds["feed/"+f.Kind+":"+f.Name] = f
	}
	var out []Failure
	for _, issue := range issues {
		if u.shared != nil && issue.Code != "feed_files_removed" { // whose name is that of files that no list has
			if l := u.shared.find(issue.Resource); l != nil {
				out = append(out, listFailure(u.shared.set, l, issue))
				continue
			}
		}
		f, ok := feeds[issue.Resource]
		if !ok { // a set, one of the DNSBL's own resources, or a feed no longer configured
			kind, name, _ := strings.Cut(strings.TrimPrefix(issue.Resource, "feed/"), ":")
			f = feedstage.Feed{Kind: kind, Name: name}
		}
		failure := feedFailure(f, issue)
		if !ok {
			failure.Resource, failure.Group = issue.Resource, setGroup(issue.Resource)
		}
		out = append(out, failure)
	}
	return out
}

// setGroup is the group an ip-set id names, "" for another resource.
func setGroup(id string) string {
	if parts := strings.Split(id, "/"); len(parts) == 3 && parts[0] == "ip-set" {
		return parts[1]
	}
	return ""
}

func (u *updater) enabledFeeds() []feedstage.Feed {
	if u.shared != nil {
		return nil
	}
	return worklist.Enabled(worklist.Input{Settings: u.snap, BlacklistDir: u.loop.DBDir}, "both")
}

// didIPSets records the build of the IP sets: of every one, or of DNSBLIP's alone.
func (u *updater) didIPSets(issues []apply.Issue, dnsblipOnly bool) {
	for _, f := range u.buildFailures(issues) {
		if strings.HasPrefix(f.Resource, apply.DNSBLIPPrefix) {
			u.did("ip-sets/dnsblip", f)
		} else if !dnsblipOnly {
			u.did("ip-sets", f)
		}
	}
	u.did("ip-sets/dnsblip")
	if !dnsblipOnly {
		u.did("ip-sets")
	}
}

// didApply records the sets the apply could not load. Only a whole result shows that the others it was asked for are loaded.
func (u *updater) didApply(whole bool, failed []apply.Failure) {
	for _, was := range u.state.OpenWork {
		if id, ok := strings.CutPrefix(was.Work, "apply/"); ok && whole && (u.scope() != "dnsbl" || strings.HasPrefix(id, apply.DNSBLIPPrefix)) {
			u.did(was.Work)
		}
	}
	for _, f := range failed {
		code := "set_not_applied"
		if f.Stage == "fetch" {
			code = "set_not_read"
		}
		u.did("apply/"+f.ID, Failure{Resource: f.ID, Stage: "apply", Code: code, Message: f.Message, Group: setGroup(f.ID)})
	}
}

// didExtras records the downloads of the Extras that ran, and the country conversion that followed one.
func (u *updater) didExtras(out ExtrasOutcome) {
	for _, row := range out.Rows {
		work := "extra/" + row.Kind
		switch row.Kind {
		case "blacklist":
			work += "/" + row.Provider // never the file's name, which comes from a URL
		case "geoip", "asn":
			work += "/" + row.Download
		}
		if row.OK {
			u.did(work)
			continue
		}
		f := Failure{Resource: work, Stage: "download", Message: "the download failed; the last one stays: " + row.Reason, Provider: row.Provider}
		f.Code, f.Params = failureCode(row.Reason, "extra_failed")
		u.did(work, f)
	}
	if out.Converted != nil {
		u.did(conversionWork)
		if !*out.Converted {
			u.did(conversionWork, Failure{Resource: conversionWork, Stage: "parse", Code: "country_conversion_failed",
				Message: "the GeoIP country lists were not made from the download; the last ones stay"})
		}
	}
}

const conversionWork = "extra/geoip/countries"

// configured is whether the settings still ask for work, or for a failure's resource. Builds and applies are asked for always: the
// next one closes what left.
func (u *updater) configured() func(work string) bool {
	feeds := map[string]bool{}
	for _, f := range u.enabledFeeds() {
		feeds["feed/"+f.ID], feeds["reload/"+f.ID] = true, true
		feeds[scriptWork(f)] = f.PreScript != "" || f.PostScript != ""
	}
	if u.shared != nil {
		for _, l := range u.shared.set.Lists {
			feeds["feed/"+l.ID()], feeds["reload/"+l.ID()] = true, true
			feeds["scripts/"+l.ID()] = l.PreScript != "" || l.PostScript != ""
		}
	}
	x := Extras{Settings: extrasSettings(u.snap)}
	policies := map[string]bool{}
	for _, p := range rows(u.snap["policy/clients"]["policies"]) {
		policies[settingText(p, "id")] = policies[settingText(p, "id")] || settingBool(p, "enabled")
	}
	return func(work string) bool {
		kind, rest, _ := strings.Cut(work, "/")
		switch kind {
		case "feed", "reload":
			id, _ := strings.CutPrefix(rest, "blacklist:") // a category another feed's name stops is still selected
			provider, category, _ := strings.Cut(id, ":")
			return feeds[work] || id != rest && x.Settings.BlacklistEnabled && slices.ContainsFunc(x.Settings.Providers,
				func(p feedfetch.BlacklistProvider) bool {
					return p.ID == provider && p.Selected && slices.Contains(strings.Split(p.Categories, ","), category)
				})
		case "scripts", "group": // an earlier version's group/<kind>:<group> is no work any more, so it closes
			return feeds[work]
		case "policy":
			return policies[rest]
		case countryWork:
			return reputationSettings(u.snap["policy/ip"]).NeedsCountry()
		case "dnsbl":
			return rest != "top1m" || flag(u.snap["policy/dnsbl"], "top1m")
		case "extra":
			kind, name, _ := strings.Cut(rest, "/")
			switch kind {
			case "blacklist":
				return x.Settings.BlacklistEnabled && slices.Contains(x.selected(), name)
			case "top1m":
				return x.Settings.Top1M
			case "asn": // a failure of the asn.csv.gz that an earlier version downloaded closes (issue #291)
				return name == "asn.mmdb" && x.Settings.ASNToken != ""
			}
			return x.Settings.MaxMindAccount != "" && x.Settings.MaxMindKey != ""
		}
		return true
	}
}

// scriptWork is the work of f's list scripts.
func scriptWork(f feedstage.Feed) string { return "scripts/" + f.ID }

// leaveOpen puts what this Update did in the state: the failures of its work replace the earlier ones of that work, and of the
// others those stay whose work the settings still ask for.
func (u *updater) leaveOpen() {
	configured, since, open := u.configured(), map[string]int64{}, []openWork{}
	asked := func(work string, f Failure) bool { return configured(work) && configured(f.Resource) }
	for _, was := range u.state.OpenWork {
		since[was.Resource] = was.Since // of any work: a feed's copy may fail first, then a new download
		if _, again := u.works[was.Work]; !again && asked(was.Work, was.Failure) {
			open = append(open, was)
		}
	}
	hide := u.service
	for _, work := range slices.Sorted(maps.Keys(u.works)) {
		for _, f := range u.works[work] {
			if !asked(work, f) { // such as a conversion that dcc runs for TOP1M alone
				continue
			}
			if hide == nil { // the logs go to files, which show what Core's output does not
				hide = output.NewService(io.Discard)
				hide.Hide(secrets(u.settings))
			}
			f.Message, f.Since = apply.BoundedText(hide.Redact(f.Message)), cmp.Or(since[f.Resource], u.started)
			open = append(open, openWork{work, f})
		}
	}
	u.state.OpenWork = open
}
