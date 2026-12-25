package feedbundle

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// release is a server of bundles as feeds.pfblockerng.com is one, and a Kept that asks it.
type release struct {
	*Kept
	t       *testing.T
	sign    func(string) []byte
	share   string
	state   string
	file    []byte // what the server has
	status  int    // 0: as usual
	padding string // of the ETag
	agent   string // of the last request
	asked   int
	matched int // the 304s
	used    []string
	useErr  error // what OnUse answers
	log     strings.Builder
}

func newRelease(t *testing.T, shippedVersion, mode string) *release {
	t.Helper()
	r := &release{t: t, sign: signer(t), share: t.TempDir(), state: t.TempDir()}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.asked++
		r.agent = req.UserAgent()
		etag := `"` + string(r.file[:20]) + r.padding + `"`
		switch {
		case r.status != 0:
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(r.status)
		case req.Header.Get("If-None-Match") == etag:
			r.matched++
			w.WriteHeader(http.StatusNotModified)
		default:
			w.Header().Set("ETag", etag)
			w.Write(r.file)
		}
	}))
	t.Cleanup(srv.Close)
	real := address
	address = srv.URL
	t.Cleanup(func() { address = real })
	r.write(filepath.Join(r.share, "feeds.bundle"), r.bundle(shippedVersion))
	r.file = r.bundle(shippedVersion)
	r.start(mode)
	return r
}

// start is a Core that starts over the same folders.
func (r *release) start(mode string) {
	r.Kept = &Kept{Share: r.share, Dir: r.state, Proxy: func() (*url.URL, error) { return nil, nil }, Logf: func(format string, args ...any) { r.t.Logf(format, args...); r.log.WriteString(format + "\n") },
		OnUse: func(b *Bundle) error { r.used = append(r.used, b.Version); return r.useErr }}
	r.Start(mode)
}

// Check is Check and then the settings read again, as Core does it.
func (r *release) Check(ctx context.Context) {
	r.Kept.Check(ctx)
	r.Follow(r.mode)
}

func (r *release) bundle(version string) []byte {
	c := content(r.t)
	c["version"] = version
	return r.sign(text(r.t, c))
}

func (r *release) write(path string, file []byte) {
	r.t.Helper()
	if err := os.WriteFile(path, file, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// tomorrow has the last check be a day ago.
func (r *release) tomorrow() {
	r.t.Helper()
	day := time.Now().Add(-24 * time.Hour)
	if err := os.Chtimes(filepath.Join(r.state, "feeds.check"), day, day); err != nil {
		r.t.Fatal(err)
	}
}

func (r *release) is(when, inUse, waiting string) {
	r.t.Helper()
	b, w := r.InUse()
	if version(b) != inUse || w != waiting {
		r.t.Errorf("%s: in use %s, waiting %q; want %s and %q", when, version(b), w, inUse, waiting)
	}
}

func version(b *Bundle) string {
	if b == nil {
		return "none"
	}
	return b.Version
}

const (
	v1  = "v2026-12-23.1.aaaaaaa"
	v2  = "v2026-12-23.2.bbbbbbb"
	v10 = "v2026-12-23.10.ccccccc"
)

// WHEN the setting is notify THEN a new bundle waits, over a restart too, until the administrator accepts that very one.
func TestNotifyChangesNothingBeforeItIsAccepted(t *testing.T) {
	r := newRelease(t, v1, "notify")
	r.Check(t.Context())
	r.is("without news", v1, "")
	r.file = r.bundle(v2)
	r.tomorrow()
	r.Check(t.Context())
	r.is("downloaded", v1, v2)
	if r.agent != "pfBlockerNG" {
		t.Errorf("the request names %q: it must not tell one firewall from another", r.agent)
	}
	r.start("notify")
	r.is("after a restart", v1, v2)
	r.tomorrow()
	r.Check(t.Context())
	if r.matched != 1 {
		t.Error("a bundle that waits is downloaded again every day")
	}
	r.file = r.bundle(v10)
	r.tomorrow()
	r.Check(t.Context())
	r.is("a newer one", v1, v10)
	r.file = r.bundle(v2)
	r.tomorrow()
	r.Check(t.Context())
	r.is("one between the two, of an old cache", v1, v10)
	if err := r.Accept(v2); !errors.Is(err, ErrNotWaiting) {
		t.Error("the page showed v2, and accepting it took another")
	}
	r.is("a stale accept", v1, v10)
	if err := errors.Join(r.Accept(v10), r.Accept(v10)); err != nil {
		t.Errorf("Accept, or a second click on it: %v", err)
	}
	r.is("accepted", v10, "")
	r.start("notify")
	r.is("after another restart", v10, "")
	if !slices.Equal(r.used, []string{v1, v1, v10, v10}) {
		t.Errorf("OnUse got %s", r.used)
	}
}

// WHEN the setting is auto THEN a new bundle is used at once, and so is one that waited.
func TestAutoUsesANewBundleAtOnce(t *testing.T) {
	r := newRelease(t, v1, "auto")
	r.file = r.bundle(v2)
	r.Check(t.Context())
	r.is("auto", v2, "")
	r.Follow("notify")
	r.file = r.bundle(v10)
	r.tomorrow()
	r.Check(t.Context())
	r.is("notify", v2, v10)
	r.Follow("auto")
	r.is("auto again", v10, "")
}

// WHEN the setting is off THEN no request is sent, and only the shipped copy is used, also after a restart.
func TestOffUsesOnlyTheShippedCopyAndAsksNothing(t *testing.T) {
	r := newRelease(t, v1, "auto")
	r.file = r.bundle(v2)
	r.Check(t.Context())
	r.Follow("notify")
	r.file = r.bundle(v10)
	r.tomorrow()
	r.Check(t.Context())
	r.is("before", v2, v10)
	asked := r.asked
	r.Follow("off")
	r.Check(t.Context())
	r.is("off", v1, "")
	if r.asked != asked {
		t.Error("off asked the server")
	}
	if files, _ := os.ReadDir(r.state); len(files) != 0 {
		t.Errorf("off kept %v", files)
	}
	r.start("off")
	r.Check(t.Context())
	r.is("a restart", v1, "")
	r.Follow("notify")
	r.Check(t.Context())
	r.is("on again", v1, v10)

	r.start("off") // switched off while Core was stopped
	r.is("a start with off", v1, "")
}

// WHEN what the server has is not a newer valid bundle THEN the copies kept stay as they are.
func TestWhatIsNotANewerValidBundleIsRefused(t *testing.T) {
	r := newRelease(t, v2, "auto")
	broken := content(t)
	broken["version"], broken["format"] = v10, 2
	for name, file := range map[string][]byte{
		"older": r.bundle(v1), "another commit": r.bundle("v2026-12-23.2.ddddddd"), "a later format": r.sign(text(t, broken)),
		"a wrong signature": append(r.bundle(v10), ' '), "no bundle": []byte("<html>a captive portal</html>"),
		"too large": bytes.Repeat([]byte("a"), maxFile+1),
	} {
		r.log.Reset()
		r.file = file
		_ = os.Remove(filepath.Join(r.state, "feeds.check"))
		r.Check(t.Context())
		r.is(name, v2, "")
		if r.log.Len() == 0 {
			t.Errorf("%s: nothing was logged", name)
		}
		// it is no news tomorrow either, but an updated Core may read it: it is asked for whole
		r.tomorrow()
		r.Check(t.Context())
	}
	if r.matched != 0 {
		t.Errorf("%d answers were 304: the ETag of a refused file was sent", r.matched)
	}
}

// WHEN a check was answered THEN the next one is a day later, and says what Core has; WHEN it was not, the next try is not held back.
func TestOneCheckADay(t *testing.T) {
	r := newRelease(t, v1, "notify")
	r.Check(t.Context())
	r.Check(t.Context())
	r.start("notify")
	r.Check(t.Context())
	if r.asked != 1 {
		t.Errorf("%d requests on one day", r.asked)
	}
	r.tomorrow()
	r.Check(t.Context())
	r.Check(t.Context())
	if r.asked != 2 || r.matched != 1 {
		t.Errorf("%d requests, %d of them 304; want 2 and 1", r.asked, r.matched)
	}
	r.tomorrow()
	r.log.Reset()
	for _, r.status = range []int{503, 302, 404} {
		r.Check(t.Context())
	}
	if r.asked != 5 || strings.Count(r.log.String(), "\n") != 1 {
		t.Errorf("%d requests and the log %q; want each failed one tried again, and one line", r.asked, r.log.String())
	}
	r.status = 0
	later := time.Now().Add(48 * time.Hour) // the clock was set back
	if err := os.Chtimes(filepath.Join(r.state, "feeds.check"), later, later); err != nil {
		t.Fatal(err)
	}
	r.Check(t.Context())
	if r.asked != 6 {
		t.Error("a check in the future holds back the next one")
	}
	// the waiting copy is lost: its ETag must not keep Core from getting it again
	r.file = r.bundle(v2)
	r.tomorrow()
	r.Check(t.Context())
	r.is("waiting", v1, v2)
	if err := os.Remove(filepath.Join(r.state, "feeds.bundle.new")); err != nil {
		t.Fatal(err)
	}
	r.start("notify")
	r.tomorrow()
	r.Check(t.Context())
	r.is("downloaded again", v1, v2)
}

// WHEN the setting leaves auto during a download THEN the new bundle is not used; WHEN the setting cannot be read, nothing changes.
func TestASettingThatChangesDuringADownloadIsFollowed(t *testing.T) {
	r := newRelease(t, v1, "auto")
	r.file = r.bundle(v2)
	r.Kept.Check(t.Context())
	r.is("downloaded", v1, v2)
	r.Follow("notify")
	r.is("notify by now", v1, v2)
	r.Follow("off")
	r.Follow("")
	r.log.Reset()
	r.Follow("off")
	r.is("off", v1, "")
	if r.log.Len() != 0 {
		t.Errorf("off after an unreadable setting started over: %s", r.log.String())
	}
}

// WHEN a bundle's scripts cannot be written THEN accepting it says so and it waits on, over a restart too, until they can.
func TestABundleThatCannotBePutInUseWaitsOn(t *testing.T) {
	r := newRelease(t, v1, "notify")
	r.file = r.bundle(v2)
	r.Check(t.Context())
	r.useErr = os.ErrPermission
	if err := r.Accept(v2); !errors.Is(err, os.ErrPermission) {
		t.Errorf("Accept = %v, want the fault", err)
	}
	r.is("not accepted", v1, v2)
	if !slices.Equal(r.used, []string{v1, v2, v1}) {
		t.Errorf("OnUse got %s, want the scripts of the one in use put back", r.used)
	}
	r.start("notify")
	r.is("after a restart", v1, v2)
	r.useErr = nil
	if err := r.Accept(v2); err != nil {
		t.Error(err)
	}
	r.is("accepted", v2, "")
}

// WHEN a good bundle cannot be stored THEN that is no refusal: the next check, an hour later, asks for it again.
func TestABundleThatCannotBeStoredIsAskedForAgain(t *testing.T) {
	r := newRelease(t, v1, "notify")
	r.file = r.bundle(v2)
	inTheWay := filepath.Join(r.state, "feeds.bundle.new.tmp", "folder")
	if err := os.MkdirAll(inTheWay, 0o700); err != nil {
		t.Fatal(err)
	}
	r.Check(t.Context())
	r.is("a full disk", v1, "")
	if strings.Contains(r.log.String(), "refused") {
		t.Errorf("the log blames the bundle: %s", r.log.String())
	}
	if err := os.RemoveAll(filepath.Dir(inTheWay)); err != nil {
		t.Fatal(err)
	}
	r.Check(t.Context())
	r.is("an hour later", v1, v2)
}

// WHEN an answer has an ETag too long to send back THEN the next check goes without it: a server would refuse it every day.
func TestAnOversizedETagIsNotSentBack(t *testing.T) {
	r := newRelease(t, v1, "notify")
	r.padding = strings.Repeat("x", 4096)
	r.Check(t.Context())
	r.tomorrow()
	r.Check(t.Context())
	if r.asked != 2 || r.matched != 0 {
		t.Errorf("%d requests, %d with the long ETag", r.asked, r.matched)
	}
}

// WHEN what lies at a bundle's name in Core's state is no plain file, or too large, THEN it is refused unread: root reads there
// too, for the hooks outside an Update.
func TestABundleThatIsNoPlainFileIsNotRead(t *testing.T) {
	r := newRelease(t, v1, "notify")
	accepted := filepath.Join(r.state, "feeds.bundle")
	if err := syscall.Mkfifo(accepted, 0o600); err != nil {
		t.Fatal(err)
	}
	used := make(chan string, 1)
	go func() { used <- version(Installed(r.share, r.state, r.Logf)) }()
	select {
	case got := <-used:
		if got != v1 {
			t.Errorf("in use %s", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a pipe in the state folder holds the reader")
	}
	if err := os.Remove(accepted); err != nil {
		t.Fatal(err)
	}
	r.write(accepted, append(r.bundle(v2), bytes.Repeat([]byte(" "), maxFile)...))
	r.log.Reset()
	Installed(r.share, r.state, func(format string, args ...any) { fmt.Fprintf(&r.log, format, args...) })
	if !strings.Contains(r.log.String(), "larger than") {
		t.Errorf("the log %q does not say that the file is too large", r.log.String())
	}
}

// WHEN the platform's proxy cannot be used THEN Core does not go around it.
func TestAProxyThatCannotBeUsedIsNotBypassed(t *testing.T) {
	r := newRelease(t, v1, "notify")
	r.Proxy = func() (*url.URL, error) { return nil, os.ErrInvalid }
	r.Check(t.Context())
	if r.asked != 0 || r.log.Len() == 0 {
		t.Errorf("%d requests, log %q", r.asked, r.log.String())
	}
	proxy, err := url.Parse(address) // the server as an HTTP proxy
	if err != nil {
		t.Fatal(err)
	}
	r.Proxy = func() (*url.URL, error) { return proxy, nil }
	address = "http://feeds.example/feeds.bundle"
	r.file = r.bundle(v2)
	r.Check(t.Context())
	r.is("through the proxy", v1, v2)
}

// WHEN a package ships a bundle as new as the one that waits THEN there is nothing left to accept.
func TestAPackageCatchesUpWithTheBundleThatWaits(t *testing.T) {
	r := newRelease(t, v1, "notify")
	r.file = r.bundle(v2)
	r.Check(t.Context())
	r.write(filepath.Join(r.share, "feeds.bundle"), r.bundle(v2))
	r.start("notify")
	r.is("the package's", v2, "")
}

// WHEN the catalog renames a field of a credential set THEN Names has its former names by set and field.
func TestTheCatalogNamesItsRenamedFields(t *testing.T) {
	sign := signer(t)
	c := content(t)
	fields := c["catalog"].(map[string]any)["credentials"].(map[string]any)["acme"].(map[string]any)["fields"].(map[string]any)
	fields["token"].(map[string]any)["was"] = []string{"api_key", "key"}
	b, err := Open(sign(text(t, c)))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(b.Names().Renamed["acme"]["token"], " "); got != "api_key key" {
		t.Errorf("Renamed = %v", b.Names().Renamed)
	}
	if (*Bundle)(nil).Names().Renamed != nil {
		t.Error("no bundle renames something")
	}
}
