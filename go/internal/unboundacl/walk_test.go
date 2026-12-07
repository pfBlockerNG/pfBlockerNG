package unboundacl

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
)

// After a good walk, a walk that fails keeps sending the good rows: Core may restart in between and has only the section the
// Outpost sends, so a failed section there would leave pfB-DNS serving nothing until the config loads again (#4448).
func TestAWalkThatFailsAfterAGoodOneKeepsTheGoodSection(t *testing.T) {
	dir := confTree(t, map[string]string{"unbound.conf": "access-control: 10.0.0.0/8 deny\n"})
	conf := filepath.Join(dir, "unbound.conf")
	log := &capturedLog{}
	w := New(conf, log.logf)
	good := w.Section()
	if good.State != platform.Loaded {
		t.Fatalf("before-state: section %+v, want loaded", good)
	}

	rewriteFile(t, conf, "access-control: 10.0.0.0/8 deny\ninclude: "+filepath.Join(dir, "absent.conf")+"\n")
	w.Refresh()
	if got := w.Section(); !reflect.DeepEqual(got, good) {
		t.Errorf("section after a failed walk = %+v, want the last good %+v", got, good)
	}
}
