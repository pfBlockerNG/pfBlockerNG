package update

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The ASN conversion Core runs after a new asn.csv writes an unreadable file to the same error log the Update writes.
func TestTheASNConversionLogsAnUnreadableFileToTheErrorLog(t *testing.T) {
	root := t.TempDir()
	var errlog strings.Builder
	u := &updater{loop: Loop{GeoIPDir: root, ASNTable: filepath.Join(root, "pfblockerng_asn.txt")}, errors: &errlog}
	os.WriteFile(filepath.Join(root, "asn.csv"), []byte("start_ip,end_ip,asn,name,domain\n1.0.0.0,1.0.0.255,AS1,\"Open,x\n"), 0o644)
	u.asnConversion(time.Date(2026, 12, 13, 9, 30, 5, 0, time.UTC)).Run(t.Context())
	if want := "ASN Lookup Table not updated, " + filepath.Join(root, "asn.csv") + " could not be read as CSV [ 2026-12-13 09:30:05 ]\n"; errlog.String() != want {
		t.Errorf("error log = %q, want %q", errlog.String(), want)
	}
}
