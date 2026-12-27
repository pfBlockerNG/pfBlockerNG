package update

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
)

// renamedEnv has the Update, which runs as this binary, find a feeds catalog that renamed the field api_key of my_set to key.
const renamedEnv = "PFB_CORE_TEST_RENAMED_FIELD"

// A variable, as the worker runs in an init function.
var _ = func() bool {
	if os.Getenv(renamedEnv) != "" {
		feedbundle.InstalledCatalog = func(share, stateDir string) feedbundle.Catalog {
			if share == "" || stateDir == "" {
				return feedbundle.Catalog{} // the bundle could not be found
			}
			return feedbundle.Catalog{Renamed: map[string]map[string][]string{"my_set": {"key": {"api_key"}}}}
		}
	}
	return true
}()

// TestNoFileOfAnUpdateHoldsACredentialSetsValue runs one Update whose feeds name a credential set (issue #4983): one takes the
// value in its query and a header, one whose URL holds it in the path is refused (403), one's transfer breaks, and one's
// set has no value. The server gets the values, no file the run wrote holds them in any form, the refused feed's issue and
// the one without a value name their set, and no request leaves for the latter.
func TestNoFileOfAnUpdateHoldsACredentialSetsValue(t *testing.T) {
	const value = "S3cret Seed.9q/x"
	t.Setenv(renamedEnv, "1") // the set still has the field by its former name (#5692)
	c := e2eCaseNamed(t, "both_first_run_then_unchanged_then_changed")
	var snap bytes.Buffer
	if err := json.Compact(&snap, c.Expect[0].Snapshot); err != nil {
		t.Fatal(err)
	}
	text := snap.String()
	replace := func(old, new string, count int) {
		t.Helper()
		if n := strings.Count(text, old); n != count {
			t.Fatalf("the corpus snapshot holds %q %d times, want %d", old, n, count)
		}
		text = strings.ReplaceAll(text, old, new)
	}
	replace(`"credentials":""`, `"credential":"my_set","headers":[{"name":"X-Key","value":"{key}"}]`, 4)
	replace(`{{FEEDS}}/e2e1_v4a"`, `{{FEEDS}}/e2e1_v4a?k={key}"`, 1)
	replace(`{{FEEDS}}/e2e1_v4b"`, `{{FEEDS}}/{key}/refused"`, 1)
	replace(`{{FEEDS}}/e2e1_dns"`, `{{FEEDS}}/{key}/broken"`, 1)
	replace(`"feeds/ipv6":`, `"credentials":{"sets":[{"id":"my_set","values":[{"name":"api_key","value":"`+value+`"}]},{"id":"empty_set","values":[]}]},"feeds/ipv6":`, 1)
	v6 := strings.Index(text, `"feeds/ipv6":`)
	text = text[:v6] + strings.Replace(text[v6:], `"credential":"my_set"`, `"credential":"empty_set"`, 1)
	c.Expect[0].Snapshot = json.RawMessage(text)

	sb := newE2ESandbox(t, c, "127.0.0.2")
	sb.loop.LogDir = filepath.Join(sb.root, "var/log/pfblockerng")
	served := sb.server.Config.Handler
	var seen []string
	sb.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sb.mu.Lock()
		seen = append(seen, r.URL.RequestURI()+" X-Key="+r.Header.Get("X-Key"))
		sb.mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/refused"):
			w.WriteHeader(http.StatusForbidden)
		case strings.HasSuffix(r.URL.Path, "/broken"):
			panic(http.ErrAbortHandler)
		default:
			served.ServeHTTP(w, r)
		}
	})
	if err := sb.run(t, c, 0); err != nil {
		t.Fatalf("the Update: %v\n%s", err, logText(t, sb.log))
	}

	sb.mu.Lock()
	sent := strings.Join(seen, "\n")
	sb.mu.Unlock()
	for _, want := range []string{"/e2e1_v4a?k=S3cret+Seed.9q%2Fx X-Key=" + value, "/S3cret%20Seed.9q%2Fx/refused X-Key=" + value,
		"/S3cret%20Seed.9q%2Fx/broken X-Key=" + value} {
		if !strings.Contains(sent, want) {
			t.Errorf("the server was not asked %q:\n%s", want, sent)
		}
	}
	if strings.Contains(sent+"\n", "X-Key=\n") || strings.Contains(sent, "v6") {
		t.Errorf("a request left for the feed whose set has no value:\n%s", sent)
	}

	scanned := scanRun(t, sb, []string{value, url.PathEscape(value), url.QueryEscape(value), "S3cret"})
	for _, name := range []string{"index.json", "pfblockerng.log", "error.log", feedID("ipv4", "E2E1B") + ".fail", filepath.Base(sb.log.Name()), "requests"} {
		if !scanned[name] {
			t.Errorf("the scan never read %s: the run's files are not where the test looks", name)
		}
	}
	if log := readOr(t, filepath.Join(sb.loop.LogDir, "pfblockerng.log")); !strings.Contains(log, "detected="+sb.server.URL+"/{key}/broken\n") {
		t.Errorf("the main log does not name the broken feed's URL template:\n%s", log)
	}
	requests := readOr(t, filepath.Join(sb.dir, "requests"))
	for _, want := range []string{"the server refused access: check the credential set my_set", "the credential set empty_set has no usable value for key",
		`"credential":{"set":"empty_set","fields":["key"]}`} {
		if !strings.Contains(requests, want) {
			t.Errorf("no issue says %q:\n%s", want, requests)
		}
	}
}
