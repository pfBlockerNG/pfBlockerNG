package feedfetch

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/output"
)

// The Extras (#3978): the translation of the former PHP pfblockerng_download_extras() and the Extras branches of the former PHP pfb_download(), held
// to the parity corpus in tests/extras/fixtures/parity. A failed or refused Extra keeps what it published before. The
// asn, blacklist, geoip and top1m types are translated; any other kind is refused before it is fetched.

// GeoIPUnconverted is the marker, beside the country database, of one that the country lists were not made from: a download leaves it
// just before it publishes, an Update whose conversion fails leaves it too, and one whose conversion succeeds removes it (issue #5899).
// In the database's folder it is lost only with it, also when Core's database folder is on a RAM disk.
const GeoIPUnconverted = ".geoip.unconverted"

// extrasTimeout is what every pfblockerng.php verb passes the former PHP pfblockerng_download_extras(): the limit of one attempt of a download, of three.
// ExtrasSettings.PassTimeout is the limit of all downloads of a verb's run.
const extrasTimeout = 600 * time.Second

// Extra is one row of the Extras table (pfblockerng.php:166-256).
type Extra struct {
	Kind        string // asn, blacklist, geoip or top1m
	URL         string // one that ends in "token=" (IPinfo, IP2Location): the token is appended, encoded
	Dir         string // the folder: the GeoIP share or the database folder
	Download    string // the download's file name in Dir (file_dwn)
	File        string // the published file's name in Dir
	Provider    string // top1m: the provider (PfbTop1mSource), which also names its row shape; blacklist: the provider's id
	IP2Location bool   // the row is IP2Location's: it takes that token, and its database comes in a zip archive
	// A blacklist row: the provider's title, which names it in the report, and any credentials of its own.
	Name, Username, Password string
}

// ExtrasConfig is what the extras projection and the Core's flags give a run. The secrets are held in memory only.
type ExtrasConfig struct {
	DBDir                      string // where the update markers go ($pfb['dbdir'])
	MaxMindAccount, MaxMindKey string
	ASNToken                   string // IPinfo's
	IP2LocationToken           string
	Top1MToken                 string        // Cloudflare Radar's Bearer token
	Timeout                    time.Duration // per transfer; zero is the verbs' 600 s
	// ASNTable makes the ASN table (geoip.ASNTable) of the database db that an asn row downloaded, before the row publishes it; false
	// refuses the row, which keeps the database in service. Nil makes none.
	ASNTable func(ctx context.Context, db string) bool
	// Detect is the dcc verb: the TOP1M row runs its change detector first and is downloaded only when it changed.
	Detect bool
	// Force downloads the TOP1M list and the category archives without asking their source whether they changed (issue #5906); the other
	// rows never ask.
	Force bool
}

// ExtrasRow is one Extra's outcome. A refused row's Reason, Stage and Detected say why, as Result does for a feed, so the
// verbs can tell a bad key from a full disk. Unlike a feed's, every refusal has a Stage: pfb_validate_log()'s fetch, size,
// mime, plaintext, structural, member or extract, or top1m, publish, aborted (the run's context ended) or unsupported;
// Reason is the code pfb_validate_log() writes wherever today's PHP writes one. No known secret reaches them, except a
// secret under six bytes as plain text: such a secret collides with reason text too often to be told from it. A
// row refused for its own reason just as the run's context ends reads aborted: the run ended. Status is set on a transfer
// refusal only.
type ExtrasRow struct {
	Kind, Download string
	Provider       string // of the Blacklist (its id) or of the TOP1M list
	Result
}

// ExtrasResult is the former PHP pfblockerng_download_extras()'s return and the flags it leaves in $pfb.
type ExtrasResult struct {
	OK           bool
	Rows         []ExtrasRow // one per Extra, in order
	MaxMindError bool        // a geoip row failed, of whatever provider: it blocks the country conversion
	Top1MChanged bool        // dcc downloaded a changed TOP1M list: the DNSBL update is due
	// Top1MLedger is what the TOP1M download ledger entry (dnsbl/top1m/download) is to become: nil leaves it, "" closes it,
	// and any other text opens it with that message.
	Top1MLedger *string
	// Report is the Blacklist report the bls verb prints: "\t<name> ... Completed" or "... Failed", a line per blacklist row.
	Report string
}

// DownloadExtras downloads every Extra in order, as the former PHP pfblockerng_download_extras() did.
func (f *Fetcher) DownloadExtras(ctx context.Context, cfg ExtrasConfig, extras []Extra) ExtrasResult {
	if cfg.Timeout <= 0 {
		cfg.Timeout = extrasTimeout
	}
	res := ExtrasResult{OK: true}
	for i, x := range extras {
		req := Request{URL: x.URL, Timeout: cfg.Timeout}
		var r Result
		switch x.Kind {
		case "top1m":
			r = f.top1m(ctx, cfg, x, req, &res)
		case "blacklist":
			req.Username, req.Password = x.Username, x.Password
			r = f.blacklist(ctx, cfg, x, req)
			outcome := "Completed"
			if !r.OK {
				outcome = "Failed"
			}
			res.Report += "\t" + x.Name + " ... " + outcome + "\n"
		default:
			// What a run that was cut off left can be the country database itself under a second name, which a download would write over.
			os.Remove(filepath.Join(x.Dir, x.Download+".raw"))
			same := slices.IndexFunc(extras[:i], func(earlier Extra) bool { return earlier.URL == x.URL })
			if x.Kind == "asn" && same >= 0 { // IPinfo Lite is both databases: one download serves both rows (issue #6251)
				if r = res.Rows[same].Result; r.OK {
					r = publishASNFrom(ctx, cfg, filepath.Join(extras[same].Dir, extras[same].File), x)
				}
				break
			}
			if x.byToken() {
				req.URL += rawURLEncode(cfg.token(x))
			} else if x.Kind == "geoip" {
				req.Username, req.Password = cfg.MaxMindAccount, cfg.MaxMindKey
			}
			r = f.extra(ctx, cfg, x, req)
		}
		if !r.OK {
			res.OK = false
			if err := context.Cause(ctx); err != nil {
				r = refused("aborted", err.Error(), "") // the run ended, not the feed or its key
				if x.Kind == "top1m" {
					res.Top1MLedger = nil // nor the TOP1M probe or download (#4085 review)
				}
			} else if x.Kind == "geoip" {
				res.MaxMindError = true
			}
			r.Reason, r.Detected = cfg.redact(r.Reason, x), cfg.redact(r.Detected, x)
		}
		res.Rows = append(res.Rows, ExtrasRow{Kind: x.Kind, Download: x.Download, Provider: x.Provider, Result: r})
	}
	return res
}

// byToken tells a row of IPinfo's or IP2Location's, which take the token in the address.
func (x Extra) byToken() bool { return strings.HasSuffix(x.URL, "token=") }

// token is the token of a row byToken tells.
func (cfg ExtrasConfig) token(x Extra) string {
	if x.IP2Location {
		return cfg.IP2LocationToken
	}
	return cfg.ASNToken
}

// refused is a refusal at stage, as pfb_validate_log() records one ("stage=<stage> reason=<reason> detected=<detected>").
func refused(stage, reason, detected string) Result {
	return Result{Reason: reason, Stage: stage, Detected: detected}
}

// accepted is a row that succeeded.
var accepted = Result{OK: true}

// redact is what a refused row may carry: every secret of the run and row, raw, as it travels in a URL or in the Basic
// authorization it makes, gone, the longest form first. A secret under six bytes stays as plain text, where it would
// collide with reason text too often; its Basic authorization, eight bytes or more, still goes, and in the URL of a row
// that takes one the token goes whatever its length. A URL shows as the row has it: a key typed into it is no known secret (#5492).
func (cfg ExtrasConfig) redact(s string, x Extra) string {
	if token := cfg.token(x); x.byToken() && token != "" {
		s = strings.ReplaceAll(s, x.URL+rawURLEncode(token), x.URL+"[redacted]")
	}
	forms := slices.Concat(output.SecretForms(cfg.MaxMindAccount, cfg.MaxMindKey), output.SecretForms("", cfg.ASNToken), output.SecretForms("", cfg.IP2LocationToken),
		output.SecretForms("", cfg.Top1MToken), output.SecretForms(x.Username, x.Password))
	slices.SortFunc(forms, func(a, b string) int { return len(b) - len(a) })
	for _, form := range forms {
		s = strings.ReplaceAll(s, form, "[redacted]")
	}
	return s
}

// extrasEntry is the entry gate and the proxy every Extra passes before it is fetched: the source, or why it is refused.
func (f *Fetcher) extrasEntry(ctx context.Context, req Request) (*source, string) {
	src, reason := f.entry(ctx, req)
	if src == nil {
		return nil, cmp.Or(reason, "invalid feed URL")
	}
	if f.proxyUnusableFor(src) {
		return nil, "proxy_unusable"
	}
	return src, ""
}

// extrasFetch is how every Extra starts: the entry gate, the proxy and the transfer to raw, conditional on cond (nil: not). It returns the source and the
// transfer, or the refusal; a status the row does not accept is the caller's.
func (f *Fetcher) extrasFetch(ctx context.Context, req Request, raw string, cond *validators) (*source, transfer, *Result) {
	src, reason := f.extrasEntry(ctx, req)
	if src == nil {
		r := refused("fetch", reason, "")
		return nil, transfer{}, &r
	}
	t := f.fetch(ctx, src, req, raw, cond)
	if t.reason != "" {
		r := transferFailed(t)
		return nil, t, &r
	}
	return src, t, nil
}

// transferFailed is a transfer that ended with a reason: the transfer ceiling is pfb_validate_log()'s size stage, any
// other reason its fetch stage.
func transferFailed(t transfer) Result {
	stage := "fetch"
	if t.reason == "download_too_large" {
		stage = "size"
	}
	r := refused(stage, t.reason, "")
	r.Status = t.status
	return r
}

// transferRefused is a final status the row does not accept.
func transferRefused(status int) Result {
	r := refused("fetch", statusReason(status), "")
	r.Status = status
	return r
}

// extrasExtraction is the former PHP pfb_download()'s text for each Extra's extraction: its name and the tool that runs it.
var extrasExtraction = map[string]string{
	"top1m gzip": "top1m extraction failed (gunzip exit %d)",
	"top1m tar":  "top1m extraction failed (tar exit %d)",
	"top1m zip":  "top1m zip extraction failed (tar exit %d)",
	"geoip":      "geoip extraction failed (tar exit %d)",
	"blacklist":  "blacklist extraction failed (tar exit %d)",
}

// maxAnswer bounds what a provider says in the log detail.
const maxAnswer = 256

// maxMemberDetail bounds a refused member name in the log detail.
const maxMemberDetail = 128

// extractRefused is the refusal for an extraction err ended, found in detail: a GeoIP member MaxMind does not ship (which
// names itself), a database the row cannot take, a member that leaves its folder, a TOP1M archive that is not one list,
// else the former PHP pfb_download()'s text for what was extracted (an Extra's name in extrasExtraction, or a MIME type). A Blacklist archive with no category reads as PHP's: tar exit 0.
func extractRefused(what string, err error, detail string) Result {
	var foreign foreignMember
	switch {
	case errors.As(err, &foreign):
		return refused("member", "foreign_member", output.OneLine(string(foreign), maxMemberDetail))
	case errors.Is(err, errNotADatabase):
		return refused("structural", "not_a_maxmind_db", detail)
	case errors.Is(err, errNoDatabase):
		return refused("structural", "no_database", detail)
	case errors.Is(err, errUnsafeMember):
		return refused("member", "unsafe_member_name", detail)
	case errors.Is(err, errTop1MArchive):
		return refused("extract", err.Error(), detail)
	}
	return refused("extract", extractionFailure(what, err), detail)
}

// publishRefused is a publication that did not complete; the error's paths stay out of the reason.
var publishRefused = refused("publish", "publication_failed", "")

// accepts tells a final status whose body the row takes: 200, an FTP 226 or a file:// 221.
func accepts(status int) bool { return status == 200 || status == 221 || status == 226 }

// extra is the former PHP pfb_download() for one Extra: the transfer to "<download>.raw", the content gates, the update marker and the
// publication of its type.
func (f *Fetcher) extra(ctx context.Context, cfg ExtrasConfig, x Extra, req Request) Result {
	if x.Kind != "asn" && x.Kind != "geoip" {
		return refused("unsupported", "unknown Extra kind "+x.Kind, "")
	}
	base := filepath.Join(x.Dir, x.Download)
	raw, target := base+".raw", filepath.Join(x.Dir, x.File)
	defer os.Remove(raw)
	src, t, r := f.extrasFetch(ctx, req, raw, nil)
	if r != nil {
		return *r
	}
	if t.status == 304 {
		// Unchanged is a success only while something is in service: PHP also reports it with nothing published.
		_, orig := os.Stat(base + ".orig")
		_, published := os.Stat(target)
		if orig == nil && published == nil {
			return accepted
		}
		return transferRefused(304)
	}
	if !accepts(t.status) {
		return transferRefused(t.status)
	}

	if x.IP2Location {
		if r := f.unzipDatabase(ctx, cfg, x, raw); !r.OK {
			return r
		}
	}
	mime, detected, ok := f.extraVerdict(ctx, raw, x.IP2Location || src.host == "ipinfo.io")
	if !ok {
		return refused("mime", "mime_not_allowed", detected)
	}
	// A type the row cannot publish is refused before the update marker: any archive but a tar.gz or a tar from MaxMind, and any at all from
	// IPinfo, which serves the database itself. One of IP2Location's was unpacked above.
	archive := mime == mimeGzip || mime == mimeTar
	if mime == mimeBzip2 || mime == mimeZip || archive && x.byToken() {
		return refused("extract", "archive_not_publishable", mime)
	}
	// A row takes a MaxMind DB and nothing else: a text page is not one (owner, #4058).
	if !archive && !maxMindDB(raw) {
		return refused("structural", "not_a_maxmind_db", filepath.Base(raw))
	}
	touch(filepath.Join(cfg.DBDir, x.Kind+".update"))
	if !t.lastMod.IsZero() {
		os.Chtimes(raw, t.lastMod, t.lastMod)
	}
	if archive {
		if f.extractShort(raw, x.Dir, cfg.DBDir) {
			return refused("size", "staging_space_low", filepath.Base(raw))
		}
		if structural(ctx, mime, raw, io.Discard) != nil {
			return refused("structural", "probe_failed", mime+" "+filepath.Base(raw))
		}
	}
	if x.Kind == "geoip" && x.byToken() {
		os.WriteFile(filepath.Join(x.Dir, GeoIPUnconverted), nil, 0o644) // as mergeIntoDir leaves it
		return f.publishGeoIP(ctx, mime, raw, x.Dir, target)
	}
	if x.Kind == "geoip" {
		r := f.publishGeoIP(ctx, mime, raw, x.Dir, target)
		if r.OK {
			os.Remove(base) // an older archive, which pfBlockerNG 4.0 kept beside its files (#5907)
			os.Remove(base + ".orig")
			removeCountryCSVs(x.Dir)
		}
		return r
	}
	return publishASN(ctx, cfg, raw, target)
}

// unzipDatabase replaces raw, what IP2Location served for x, with the database in that archive. IP2Location answers with status 200 and a text
// when it serves none: "NO PERMISSION" for a token it does not know, which is refused as a 401.
func (f *Fetcher) unzipDatabase(ctx context.Context, cfg ExtrasConfig, x Extra, raw string) Result {
	in, err := os.Open(raw)
	if err != nil {
		return refused("structural", "probe_failed", filepath.Base(raw))
	}
	defer in.Close()
	b := head(in)
	if mime := classify(b); mime == mimeText || mime == mimeHTML {
		text := output.OneLine(cfg.redact(strings.TrimSpace(string(b)), x), maxAnswer) // redacted before it is cut, which could leave a part of the token
		if strings.HasPrefix(text, "NO PERMISSION") {
			r := transferRefused(http.StatusUnauthorized)
			r.Detected = text
			return r
		}
		return refused("structural", "not_a_maxmind_db", text)
	}
	if f.extractShort(raw, x.Dir) {
		return refused("size", "staging_space_low", filepath.Base(raw))
	}
	archive, err := openZip(in)
	if err != nil {
		return refused("structural", "probe_failed", filepath.Base(raw))
	}
	at := slices.IndexFunc(archive.File, func(m *zip.File) bool { return m.Mode().IsRegular() && isDatabase(strings.ToLower(m.Name)) })
	if at < 0 {
		return extractRefused(x.Kind, errNoDatabase, filepath.Base(raw))
	}
	os.Remove(raw) // in stays open
	out, err := os.OpenFile(raw, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err == nil {
		err = errors.Join(copyZipMember(ctx, archive.File[at], &capWriter{w: out, left: f.ceiling()}), out.Close())
	}
	if err != nil {
		return extractRefused(mimeZip, err, filepath.Base(raw))
	}
	return accepted
}

// extraVerdict is pfb_filter(FILE_MIME) with one exception: where a database is served as it is (ipinfo.io), or Core unpacked it, an octet
// stream is taken for text/plain before any structural recovery.
func (f *Fetcher) extraVerdict(ctx context.Context, raw string, database bool) (mime, detected string, ok bool) {
	if h, err := os.Open(raw); err == nil {
		served := classify(head(h))
		h.Close()
		if served == mimeOctet && database {
			return mimeText, "", true
		}
	}
	return verdict(ctx, raw)
}

// extractShort is pfb_extract_space_shortfall(): one of the directories cannot hold the archive itself.
func (f *Fetcher) extractShort(raw string, dirs ...string) bool {
	info, err := os.Stat(raw)
	if err != nil {
		return false
	}
	free := f.FreeBytes
	if free == nil {
		free = freeBytes
	}
	for _, d := range dirs {
		if avail, known := free(d); known && avail < uint64(info.Size()) {
			return true
		}
	}
	return false
}

// publishASN puts the database raw in service as target. The ASN table is made of it first, which reads it whole, so a damaged database never
// replaces a good one.
func publishASN(ctx context.Context, cfg ExtrasConfig, raw, target string) Result {
	if cfg.ASNTable != nil && !cfg.ASNTable(ctx, raw) || os.Rename(raw, target) != nil {
		return publishRefused
	}
	for _, old := range []string{"asn.csv", "asn.csv.gz", "asn.csv.gz.orig"} { // the same data, which earlier versions kept beside it (issue #291)
		os.Remove(filepath.Join(filepath.Dir(target), old))
	}
	return accepted
}

// publishASNFrom is publishASN for a row whose database is the country database at path: asn.mmdb becomes a second name of that file.
func publishASNFrom(ctx context.Context, cfg ExtrasConfig, path string, x Extra) Result {
	raw := filepath.Join(x.Dir, x.Download+".raw")
	defer os.Remove(raw)
	if os.Link(path, raw) != nil {
		return publishRefused
	}
	return publishASN(ctx, cfg, raw, filepath.Join(x.Dir, x.File))
}

// rawURLEncode is PHP's rawurlencode(): everything but letters, digits and "-_.~" is percent-encoded.
func rawURLEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-_.~", c) >= 0 {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

// maxMindMarker opens a MaxMind DB's metadata section, which the format puts within the file's last 128 KiB.
var maxMindMarker = []byte("\xab\xcd\xefMaxMind.com")

// isDatabase tells the name of a MaxMind DB (GeoLite2-Country.mmdb, asn.mmdb).
func isDatabase(target string) bool { return strings.HasSuffix(target, ".mmdb") }

// maxMindDB tells that the file at path carries the MaxMind DB metadata marker in its last 128 KiB.
func maxMindDB(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return false
	}
	off := max(info.Size()-128<<10, 0)
	tail := make([]byte, info.Size()-off)
	if _, err := f.ReadAt(tail, off); err != nil {
		return false
	}
	return bytes.Contains(tail, maxMindMarker)
}
