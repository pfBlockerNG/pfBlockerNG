package feedbundle

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// address is where the feeds repository publishes its newest bundle. A variable for the tests alone.
var address = "https://feeds.pfblockerng.com/feeds.bundle"

const (
	fileName = "feeds.bundle" // the copy the package ships in Core's share, and the accepted one in Core's state
	maxFile  = 8 << 20
	between  = 24 * time.Hour // checks
	patience = time.Minute    // for one download
	maxETag  = 256
)

// ErrNotWaiting is an Accept of a version that does not wait.
var ErrNotWaiting = errors.New("this version does not wait to be accepted")

// Installed is the bundle a Core with these folders uses, or nil.
func Installed(share, stateDir string, logf func(string, ...any)) *Bundle {
	return Newest(logf, filepath.Join(share, fileName), filepath.Join(stateDir, fileName))
}

// InstalledCatalog is the Catalog of the installed bundle, for a process that reads the settings beside Core: an Update, the hooks
// outside one, and a check of settings. Core logs a bundle that cannot be used, so this does not. A variable for the tests alone.
var InstalledCatalog = func(share, stateDir string) Catalog {
	return Installed(share, stateDir, func(string, ...any) {}).Names()
}

// Kept is the feeds bundle Core uses, with the newer one it downloaded that waits for the administrator. How it follows the
// feeds repository is its mode: with "notify" a new bundle waits until Accept, with "auto" it is used at once, and with "off"
// Core asks for none and uses only the shipped copy. With any other mode it keeps what it has and asks for nothing.
// Follow and Check are for one goroutine; InUse and Accept for any. Check only downloads: Follow, with the settings read again
// after it, is what puts the new bundle in use with "auto".
type Kept struct {
	Share, Dir string                   // Core's share and state
	Proxy      func() (*url.URL, error) // an error: no request
	OnUse      func(*Bundle) error      // told each bundle put in use, before InUse answers it; after an error a new one waits on
	Logf       func(string, ...any)

	failing bool // the last check had no answer

	mu             sync.Mutex
	mode           string
	inUse, waiting *Bundle
}

// checked is the file feeds.check: the last answer, whose time is the file's own.
type checked struct {
	Version string `json:"version"` // "": a file that Core refused
	ETag    string `json:"etag"`
}

func (k *Kept) accepted() string   { return filepath.Join(k.Dir, fileName) }
func (k *Kept) downloaded() string { return filepath.Join(k.Dir, fileName+".new") }
func (k *Kept) lastCheck() string  { return filepath.Join(k.Dir, "feeds.check") }

// Start puts the newest installed bundle in use, and finds the one that waits.
func (k *Kept) Start(mode string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.mode = mode
	if mode == "off" {
		k.forget()
	}
	k.open()
	if file, err := read(k.downloaded()); !errors.Is(err, os.ErrNotExist) {
		var b *Bundle
		if err == nil {
			b, err = Open(file)
		}
		switch {
		case err != nil:
			k.Logf("cannot use the feeds bundle %s: %v", k.downloaded(), err)
		case b.after(k.inUse):
			k.waiting = b
		}
		if k.waiting == nil {
			k.remove(k.downloaded())
		}
	}
	k.adoptIfAuto()
}

// Follow changes the mode; "", when the setting cannot be read, leaves it.
func (k *Kept) Follow(mode string) {
	if mode == "" {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if mode == "off" && k.mode != mode {
		k.forget()
		k.open()
	}
	k.mode = mode
	k.adoptIfAuto()
}

// InUse is the bundle in use (nil: Core has none), and the version of the one that waits, or "".
func (k *Kept) InUse() (inUse *Bundle, waiting string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.waiting != nil {
		waiting = k.waiting.Version
	}
	return k.inUse, waiting
}

// Accept puts the bundle that waits in use, when it is version. One already in use is accepted.
func (k *Kept) Accept(version string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.inUse != nil && k.inUse.Version == version {
		return nil
	}
	if k.waiting == nil || k.waiting.Version != version {
		return ErrNotWaiting
	}
	return k.adopt()
}

// Check asks the feeds repository for a newer bundle, when the mode asks for it and the last answer is a day old. A check
// without an answer changes nothing, so the next call tries again.
func (k *Kept) Check(ctx context.Context) {
	k.mu.Lock()
	mode, inUse, waiting := k.mode, k.inUse, k.waiting
	k.mu.Unlock()
	if mode != "notify" && mode != "auto" {
		return
	}
	if info, err := os.Stat(k.lastCheck()); err == nil {
		if age := time.Since(info.ModTime()); age >= 0 && age < between {
			return
		}
	}
	var last checked
	if text, err := os.ReadFile(k.lastCheck()); err == nil {
		_ = json.Unmarshal(text, &last) // one that cannot be read has no ETag to send
	}
	has := func(b *Bundle) bool { return b != nil && b.Version == last.Version }
	if !has(inUse) && !has(waiting) {
		last = checked{} // of a file that Core does not have: it is asked for whole
	}
	file, etag, err := k.download(ctx, last.ETag)
	var refused error
	if err == nil && file != nil {
		last = checked{}
		var b *Bundle
		if b, refused, err = k.take(file); b != nil {
			if len(etag) > maxETag {
				etag = "" // a server may refuse a request with a long one, every day again
			}
			last = checked{b.Version, etag}
		}
	}
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		if !k.failing {
			k.Logf("cannot check for a new feeds catalog, and tries again every hour: %v", err)
		}
		k.failing = true
		return
	}
	k.failing = false
	if refused != nil {
		k.Logf("refused the feeds bundle of %s: %v", address, refused)
	}
	text, err := json.Marshal(last)
	if err == nil {
		err = write(k.lastCheck(), text)
	}
	if err != nil {
		k.Logf("cannot note the check for a new feeds catalog: %v", err)
	}
}

// download is the published file and its ETag, or a nil file when it is still the one of etag.
func (k *Kept) download(ctx context.Context, etag string) ([]byte, string, error) {
	proxy, err := k.Proxy()
	if err != nil {
		return nil, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "pfBlockerNG") // not the one of feeds, which names the firewall: nobody chose this host
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	client := http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true, DisableCompression: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }} // the address never moves
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified:
		return nil, "", nil
	case http.StatusOK:
		file, err := io.ReadAll(io.LimitReader(resp.Body, maxFile+1))
		return file, resp.Header.Get("ETag"), err
	}
	return nil, "", fmt.Errorf("%s answered %d", address, resp.StatusCode)
}

// take is the bundle in file, kept when it is newer than those Core has. Some cache servers answer with the whole file
// whatever the ETag, so one that Core has already is no news. refused is a fault of the file, err one of Core's own storage.
func (k *Kept) take(file []byte) (b *Bundle, refused, err error) {
	if len(file) > maxFile {
		return nil, fmt.Errorf("it is larger than %d bytes", maxFile), nil
	}
	if b, refused = Open(file); refused != nil {
		return nil, refused, nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	newest := cmp.Or(k.waiting, k.inUse)
	if newest != nil && b.Version == newest.Version {
		return b, nil, nil
	}
	if !b.after(newest) {
		return nil, fmt.Errorf("%s is not newer than %s", b.Version, newest.Version), nil
	}
	if err := write(k.downloaded(), file); err != nil {
		return nil, nil, err
	}
	k.waiting = b
	if k.mode == "notify" {
		k.Logf("feeds catalog %s is downloaded, and waits to be accepted", b.Version)
	}
	return b, nil, nil
}

func (k *Kept) adoptIfAuto() {
	if k.mode != "auto" || k.waiting == nil {
		return
	}
	if err := k.adopt(); err != nil {
		k.Logf("cannot use the feeds catalog %s: %v", k.waiting.Version, err)
	}
}

// adopt puts the bundle that waits in use, or leaves it waiting and the one in use as it was.
func (k *Kept) adopt() error {
	err := k.OnUse(k.waiting)
	if err == nil {
		err = os.Rename(k.downloaded(), k.accepted())
	}
	if err != nil {
		if k.inUse != nil {
			if back := k.OnUse(k.inUse); back != nil {
				k.Logf("cannot go back to the feeds catalog %s: %v", k.inUse.Version, back)
			}
		}
		return err
	}
	k.inUse, k.waiting = k.waiting, nil
	k.Logf("feeds catalog %s", k.inUse.Version)
	return nil
}

// open puts the newest installed bundle in use, whatever OnUse says: there is no other.
func (k *Kept) open() {
	k.inUse = Installed(k.Share, k.Dir, k.Logf)
	if k.inUse == nil {
		return
	}
	k.Logf("feeds catalog %s", k.inUse.Version)
	if err := k.OnUse(k.inUse); err != nil {
		k.Logf("%v", err)
	}
}

// forget drops all that was downloaded.
func (k *Kept) forget() {
	k.waiting = nil
	for _, path := range []string{k.accepted(), k.downloaded(), k.lastCheck()} {
		k.remove(path)
	}
}

func (k *Kept) remove(path string) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		k.Logf("cannot remove %s: %v", path, err)
	}
}

// read is the bundle file at path. In Core's state its account may put anything there, and root reads it too.
func read(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	switch {
	case err != nil:
		return nil, err
	case !info.Mode().IsRegular():
		return nil, errors.New("it is no plain file")
	case info.Size() > maxFile:
		return nil, fmt.Errorf("it is larger than %d bytes", maxFile)
	}
	return io.ReadAll(io.LimitReader(f, maxFile))
}

// write replaces path at once. It does not wait for the disk: what a power loss cuts short is a bundle whose signature does
// not match, or a check without an ETag, and is downloaded again.
func write(path string, data []byte) error {
	if err := os.WriteFile(path+".tmp", data, 0o600); err != nil {
		_ = os.Remove(path + ".tmp") // what a full disk took of it
		return err
	}
	return os.Rename(path+".tmp", path)
}
