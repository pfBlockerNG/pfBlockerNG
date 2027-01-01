package feedrun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/customsource"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

const httpStatusNotModified = 304

// obtain puts the content of the list in the run folder as its ".orig", or answers why there is none.
func (r *run) obtain() *Result {
	if r.list.Origin == feedset.Typed {
		return r.typed()
	}
	if r.job.Ask == Saved {
		return r.splitAgain()
	}
	var refused *Result
	switch r.list.Origin {
	case feedset.Download:
		refused = r.download()
	case feedset.ASN:
		refused = r.asn()
	default:
		refused = r.localFile()
	}
	if refused != nil {
		return refused
	}
	if source, ok := r.sourceIdentity(r.asked); ok && replaceFile(r.files.Dir, feedPath(r.files, sourceRecord), source) != nil {
		return refuse("fetch", "run_folder_failed")
	}
	if r.sourceChanged {
		return nil
	}
	return r.splitAgain()
}

func refuse(stage, reason string) *Result {
	r := failed(stage, reason)
	return &r
}

// download asks the source of a feed. A check asks first whether anything changed, and downloads only then.
func (r *run) download() *Result {
	request, reason := r.Request(r.asked)
	if r.mirror {
		request.FeedURL = r.list.Source
	}
	if reason == "credential_missing" {
		r.mark() // the quarter hour after the value is there makes up for it (issue #4983)
	}
	if reason != "" {
		return refuse("settings", reason)
	}
	// The validators of a copy of another source would let the new one answer that nothing changed (issue #5692).
	if r.job.Ask == Anew || r.OfAnotherSource(r.asked) || r.mirror && !regularExists(feedPath(r.live, sourceRecord)) {
		for _, suffix := range feedfetch.ValidatorSuffixes() {
			if removeIfExists(feedPath(r.files, suffix)) != nil {
				return refuse("fetch", "feed_force_prepare_failed")
			}
		}
	}
	if r.job.Ask == Check && r.HasCopy(r.list) {
		probe := r.Fetcher.Probe(r.ctx, r.files, request)
		switch probe.Decision {
		case feedfetch.Unchanged:
			r.answered = true
			return nil
		case feedfetch.Failed:
			if cancelled(r.ctx) {
				return refuse("probe", "cancelled")
			}
			return refuse("probe", r.safeReason(probe.Reason, "feed_probe_failed"))
		}
	}
	ingested := r.Fetcher.Ingest(r.ctx, r.files, request)
	if ingested.OK {
		r.sourceChanged, r.answered = ingested.Status != httpStatusNotModified, true
		r.keep = []string{failMark} // the download is made whatever its script or its parse does: the mark goes
		return nil
	}
	if cancelled(r.ctx) { // which is no failure of the feed: its mark stays as it is
		r.keep = feedfetch.ValidatorSuffixes()
		return refuse("fetch", "cancelled")
	}
	if ingested.Stage != "" {
		if r.list.Request != nil && (ingested.Stage == "size" || ingested.Stage == "fetch") {
			ingested.Detected = r.list.Source // feedfetch names the URL it was given, which holds the set's values
		}
		// ADR-48's reject line, in the update log and the error log (owner, 2026-11-29)
		r.refusing(func() {
			r.sinks().Line(true, "\npfb_validate: REJECT feed=%s stage=%s reason=%s detected=%s\n",
				controlToSpace(r.list.LogName()), controlToSpace(ingested.Stage), controlToSpace(ingested.Reason), controlToSpace(ingested.Detected))
		})
	}
	r.mark()
	return refuse("fetch", r.safeReason(ingested.Reason, "feed_fetch_failed"))
}

// mark leaves the mark of a failed download, unless the job wants none: a mark of before goes then.
func (r *run) mark() {
	r.keep = append(feedfetch.ValidatorSuffixes(), failMark)
	if r.job.NoRetry {
		return
	}
	file, err := create(feedPath(r.files, failMark))
	if err != nil {
		r.say(r.list, false, "the mark of its failed download could not be made: %v", err)
		r.keep = feedfetch.ValidatorSuffixes()
		return
	}
	_ = file.Close()
}

// data is the file of Core's own data that l is made of, "" for a feed.
func (s *Stage) data(l *feedset.List) string {
	switch l.Origin {
	case feedset.Country:
		return filepath.Join(s.CountryDir, l.Ref+familySuffix(l.Kind)+".txt")
	case feedset.ASN:
		return s.Fetcher.ASNDB
	case feedset.Category:
		return l.Source
	}
	return ""
}

// Try names a try of l in the record of the lists that an Update could not make: by its ID, and for a list of Core's own data by that data
// too, so that new data is another try.
func (s *Stage) Try(l *feedset.List) string {
	if s.data(l) == "" {
		return l.ID()
	}
	source, _ := s.sourceIdentity(l)
	return l.ID() + " " + source
}

// NoData reports whether l is a category of a provider that was never downloaded: nothing can say yet whether the provider has it.
func (s *Stage) NoData(l *feedset.List) bool {
	if l.Origin != feedset.Category {
		return false
	}
	_, err := os.Stat(filepath.Dir(l.Source))
	return errors.Is(err, fs.ErrNotExist)
}

// Stale reports whether l is to be made of Core's own data, which is there, as it was never made of it or the data is new since. So is a
// category that its provider's data has no more: its run says so.
func (s *Stage) Stale(l *feedset.List) bool {
	path := s.data(l)
	if path == "" || !regularExists(path) {
		return path != "" && l.Origin == feedset.Category && !s.NoData(l) && s.HasCopy(l)
	}
	recorded, err := os.ReadFile(filepath.Join(s.Dirs[l.Kind], l.Stem+sourceRecord))
	source, _ := s.sourceIdentity(l)
	return err != nil || string(recorded) != source || !s.HasCopy(l)
}

// localFile takes a country or a category from the data that Core downloaded.
func (r *run) localFile() *Result {
	path, missing := r.data(r.list), "category_not_in_data"
	if r.list.Origin == feedset.Country {
		missing = "country_not_in_data"
	}
	data, _ := regularFile(path)
	if data == nil {
		return refuse("data", missing)
	}
	before, _ := regularFile(feedPath(r.files, ".orig"))
	if data.Size() == 0 && r.list.Origin == feedset.Country {
		// the data has no network for it, as IPinfo's for a represented country (issue #291): an empty list, not the last one
		if r.exact = true; replaceFile(r.files.Dir, feedPath(r.files, ".orig"), "") != nil {
			return refuse("data", "run_folder_failed")
		}
		return r.newCopy(before)
	}
	ingested := r.Fetcher.Ingest(r.ctx, r.files, feedfetch.Request{URL: (&url.URL{Scheme: "file", Path: path}).String()})
	if !ingested.OK {
		return refuse("data", r.safeReason(ingested.Reason, "feed_fetch_failed"))
	}
	return r.newCopy(before)
}

// asn takes the networks of an AS number from the ASN data. One without a network of the list's family is an empty list.
func (r *run) asn() *Result {
	before, _ := regularFile(feedPath(r.files, ".orig"))
	networks := r.Fetcher.Whois(r.ctx, r.files, feedfetch.WhoisRequest{List: r.list.Ref, IPv6: r.list.Kind == "ipv6"})
	switch {
	case r.ctx.Err() != nil:
		return refuse("data", "cancelled")
	case !regularExists(r.Fetcher.ASNDB):
		return refuse("data", "asn_data_missing")
	case networks.Reason != "":
		return refuse("data", "feed_fetch_failed")
	case !networks.Found:
		return refuse("data", "asn_not_in_data")
	}
	r.exact = networks.NoPrefixesOnly
	return r.newCopy(before)
}

// newCopy records whether the copy that the run made of Core's own data has other bytes than the one before it.
func (r *run) newCopy(before os.FileInfo) *Result {
	made, err := regularFile(feedPath(r.files, ".orig"))
	if err != nil || made == nil {
		return refuse("data", "run_folder_failed")
	}
	same := false
	if before != nil {
		same, err = sameCopy(feedPath(r.live, ".orig"), feedPath(r.files, ".orig"), made)
	}
	r.sourceChanged, r.answered = err != nil || !same, true
	return nil
}

// typed makes the content of a Custom Source: its text, and for each domain name in it the addresses that it has.
func (r *run) typed() *Result {
	path := feedPath(r.files, ".orig")
	saved, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return refuse("fetch", "custom_source_unavailable")
	}
	var content string
	content, r.failedNames = r.typedContent(r.ctx, r.list, r.job.Ask != Saved, string(saved))
	r.exact = true
	if cancelled(r.ctx) {
		r.failedNames = nil
		return refuse("fetch", "cancelled")
	}
	if err != nil && len(r.failedNames) > 0 && r.Published(r.list) {
		// Its list was put back without its saved copy, after a reboot: nothing says which addresses in it are those of the name.
		return refuse("names", "names_unanswered")
	}
	if len(r.failedNames) > 0 {
		r.say(r.list, true, "no answer for %s: the last addresses, if any, stay", strings.Join(r.failedNames, ", "))
	}
	r.answered = r.job.Ask != Saved && len(r.failedNames) == 0
	if err == nil && string(saved) == content {
		return nil
	}
	r.sourceChanged = true
	// What a download left beside it describes other bytes: with it the same feed, given its address back, would keep the typed text.
	for _, suffix := range slices.Concat(feedfetch.ValidatorSuffixes(), feedfetch.DigestSuffixes(), []string{sourceRecord}) {
		if removeIfExists(feedPath(r.files, suffix)) != nil {
			return refuse("fetch", "custom_source_unavailable")
		}
	}
	if replaceFile(r.files.Dir, path, content) != nil {
		return refuse("fetch", "custom_source_unavailable")
	}
	step("typed")
	return nil
}

// LookUp looks up the domain names that the runs of jobs ask for, each once and within one minute in all: NamesChanged and Run take the
// answers from it.
func (s *Stage) LookUp(ctx context.Context, jobs map[*feedset.List]Job) {
	ask := map[string][]string{}
	for l, job := range jobs {
		saved, _ := os.ReadFile(filepath.Join(s.Dirs[l.Kind], l.Stem+".orig"))
		_, names := typedNames(l, job.Ask != Saved, savedAddresses(string(saved)))
		ask[l.Kind] = append(ask[l.Kind], names...)
	}
	var families sync.WaitGroup
	var v4, v6 map[string]feedfetch.NameAnswer
	families.Go(func() { v4 = s.Fetcher.Names(ctx, ask["ipv4"], false) })
	families.Go(func() { v6 = s.Fetcher.Names(ctx, ask["ipv6"], true) })
	families.Wait()
	s.answers = map[string]map[string]feedfetch.NameAnswer{"ipv4": v4, "ipv6": v6}
}

// NamesChanged looks up the domain names of the typed list l, and reports whether that makes other content of it than its saved copy, and
// the names that failed, whose last addresses stand. An Update is needed only when something changed (issue #6130).
func (s *Stage) NamesChanged(ctx context.Context, l *feedset.List) (changed bool, failedNames []string) {
	saved, err := os.ReadFile(filepath.Join(s.Dirs[l.Kind], l.Stem+".orig"))
	content, failedNames := s.typedContent(ctx, l, true, string(saved))
	return err != nil || content != string(saved), failedNames
}

// The heading of the addresses of a name in a saved copy, as earlier versions wrote it for a Custom List or a Whois feed.
const nameStart, nameEnd = "### Domain: ", " ###"

// typedNames are the domain names of l, and those that are to be looked up: all of them, or those that last, the former answers, lacks.
func typedNames(l *feedset.List, all bool, last map[string][]string) (lines []customsource.Line, ask []string) {
	if !l.Names {
		return nil, nil
	}
	for _, line := range customsource.Read(l.Text, l.Kind) {
		if line.Kind == customsource.Name {
			lines = append(lines, line)
			if _, known := last[line.Value]; all || !known {
				ask = append(ask, line.Value)
			}
		}
	}
	return lines, ask
}

// typedContent is the text of l, its lines with a domain name replaced by the addresses of each name, below its heading at the end. With all
// every name is looked up, else only one that saved, the former content, has no answer of. A name that fails keeps its addresses of saved.
func (s *Stage) typedContent(ctx context.Context, l *feedset.List, all bool, saved string) (content string, failedNames []string) {
	if !l.Names {
		return l.Text, nil
	}
	rows := strings.Split(strings.TrimSuffix(l.Text, "\n"), "\n")
	var names []string
	last := savedAddresses(saved)
	lines, ask := typedNames(l, all, last)
	for _, line := range slices.Backward(lines) { // from the end, as a row goes
		names, rows = append(names, line.Value), slices.Delete(rows, line.Number-1, line.Number)
	}
	answers := map[string]feedfetch.NameAnswer{}
	ask = slices.DeleteFunc(ask, func(name string) bool {
		answer, known := s.answers[l.Kind][name]
		if known {
			answers[name] = answer
		}
		return known
	})
	maps.Copy(answers, s.Fetcher.Names(ctx, ask, l.Kind == "ipv6"))
	var b strings.Builder
	for _, row := range rows {
		b.WriteString(row + "\n")
	}
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		addrs, known := last[name]
		if answer, asked := answers[name]; asked && !answer.Failed {
			addrs, known = nil, true
			for _, a := range answer.Addrs {
				addrs = append(addrs, a.String())
			}
		} else if asked {
			failedNames = append(failedNames, name)
		}
		if known {
			b.WriteString(nameStart + name + nameEnd + "\n" + strings.Join(append(addrs, ""), "\n"))
		}
	}
	return b.String(), failedNames
}

// savedAddresses are the addresses of each domain name in the saved copy of a typed list.
func savedAddresses(saved string) map[string][]string {
	out := map[string][]string{}
	name := ""
	for line := range strings.SplitSeq(saved, "\n") {
		if head, ok := strings.CutPrefix(line, nameStart); ok {
			name, _ = strings.CutSuffix(head, nameEnd)
			name = strings.ToLower(name)
			out[name] = nil
		} else if line != "" && name != "" {
			out[name] = append(out[name], line)
		}
	}
	for _, addrs := range out {
		slices.SortFunc(addrs, func(a, b string) int {
			x, _ := netip.ParseAddr(a)
			y, _ := netip.ParseAddr(b)
			return x.Compare(y)
		})
	}
	return out
}

// Request is what the download of l asks for, and "" or the reason why it cannot ask.
func (s *Stage) Request(l *feedset.List) (feedfetch.Request, string) {
	request := feedfetch.Request{Rsync: l.Format == "rsync", SkipCertificateCheck: l.SkipCertificateCheck, AllowOldTLS: l.AllowOldTLS,
		Username: l.Username, Password: l.Password,
		URL: l.Source, BindAddr: l.BindAddress, BindAddrV6: l.BindAddressV6}
	if r := l.Request; r != nil {
		request.URL, request.Username, request.Password, request.Headers = r.URL, r.Username, r.Password, r.Headers
		request.SkipCertificateCheck, request.AllowOldTLS = false, false // a set's secrets never go to a server that these are for
	}
	switch {
	case l.Missing != nil:
		return request, "credential_missing"
	case l.Source == "":
		return request, "feed_source_invalid"
	case l.Format == "rsync" && s.Fetcher.RsyncBin == "":
		return request, "rsync_unavailable"
	}
	return request, ""
}

// sourceIdentity names the source of l by a digest: a download's URL, user, rsync flag and weak TLS setting. The password is no part of it, nor any value of a
// credential set: what the same URL gave the same user is that source's content whatever the password. A feed with a credential set is named
// by its template and its set. Core's own data is named with its size and its time, so that new data is another source. A typed list has none,
// nor a download that cannot ask.
func (s *Stage) sourceIdentity(l *feedset.List) (string, bool) {
	var parts []string
	switch l.Origin {
	case feedset.Typed:
		return "", false
	case feedset.Download:
		request, reason := s.Request(l)
		switch {
		case l.Request != nil && l.Source != "":
			parts = []string{fmt.Sprintf("%q", l.Template), l.Credential}
		case reason != "":
			return "", false
		default:
			parts = []string{request.URL, request.Username, strconv.FormatBool(request.Rsync)}
			switch { // what came over a weak connection does not stand for what comes over a safe one
			case request.SkipCertificateCheck:
				parts = append(parts, "flex") // the name of before #6582: another one would download these feeds again
			case request.AllowOldTLS:
				parts = append(parts, "oldtls")
			}
		}
	default:
		info, err := os.Stat(s.data(l))
		if err != nil {
			return "", false
		}
		parts = []string{string(l.Origin), l.Ref, strconv.FormatInt(info.Size(), 10), info.ModTime().UTC().Format(time.RFC3339Nano)}
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:]), true
}

// mirrorsOf returns Source and Mirrors, the addresses in the order Core tries them, when a download feed has mirrors and no credentials: the
// settings refuse both together, and this keeps a run from sending credentials to a mirror whatever they hold.
func mirrorsOf(l *feedset.List) []string {
	if l.Origin != feedset.Download || l.Request != nil || l.Username != "" || l.Password != "" || len(l.Mirrors) == 0 {
		return nil
	}
	return append([]string{l.Source}, l.Mirrors...)
}

// OfAnotherSource reports whether the saved copy of l came from another source than any address l has now. Without a record of it, it counts
// as this source's.
func (s *Stage) OfAnotherSource(l *feedset.List) bool {
	recorded, err := os.ReadFile(filepath.Join(s.Dirs[l.Kind], l.Stem+sourceRecord))
	if err != nil {
		return false
	}
	if addrs := mirrorsOf(l); addrs != nil {
		for _, addr := range addrs {
			one := *l
			one.Source, one.Mirrors = addr, nil
			if source, ok := s.sourceIdentity(&one); ok && string(recorded) == source {
				return false
			}
		}
		return true
	}
	source, _ := s.sourceIdentity(l)
	return string(recorded) != source
}

// iqrisk reports whether the download of l is split as an ET IQRisk file.
func iqrisk(l *feedset.List) bool {
	return l.Origin == feedset.Download && strings.Contains(l.Source, "iprepdata.txt")
}

// splitAgain splits the saved download of an ET IQRisk feed again with the categories now selected, when it is parsed again (#4256). Its
// failure is no failed download.
func (r *run) splitAgain() *Result {
	if !iqrisk(r.list) || !r.job.Parse && (r.job.Ask == Saved || r.list.PreScript == "" && r.list.PostScript == "") {
		return nil
	}
	switch split := r.Fetcher.ReprocessET(r.ctx, r.files); {
	case cancelled(r.ctx):
		return refuse("fetch", "cancelled")
	case !split.OK:
		return refuse("parse", r.safeReason(split.Reason, "et_reprocess_failed"))
	}
	return nil
}

// safeReason keeps feedfetch's reason when it is short printable text that names no path or credential.
func (r *run) safeReason(reason, fallback string) string {
	secrets := []string{r.list.Username, r.list.Password}
	if set := r.list.Request; set != nil {
		secrets = append(secrets, set.Username, set.Password)
		for _, header := range set.Headers {
			_, value, _ := strings.Cut(header, ":")
			secrets = append(secrets, strings.Fields(value)...) // a token may follow the name of its scheme
		}
	}
	if proxy := r.Fetcher.Proxy; proxy != nil && proxy.User != nil {
		password, _ := proxy.User.Password()
		secrets = append(secrets, proxy.User.Username(), password)
	}
	if reason == "" || len(reason) > 64 || strings.ContainsFunc(reason, func(c rune) bool { return c < 0x20 || c > 0x7e || c == '/' || c == '\\' }) ||
		slices.ContainsFunc(secrets, func(s string) bool { return s != "" && strings.Contains(reason, s) }) {
		return fallback
	}
	return reason
}

// controlToSpace is text with each control byte a space, so that a received detail stays on one line.
func controlToSpace(text string) string {
	return strings.Map(func(c rune) rune {
		if c < 0x20 || c == 0x7f {
			return ' '
		}
		return c
	}, text)
}
