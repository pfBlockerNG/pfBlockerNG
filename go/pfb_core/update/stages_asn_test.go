package update

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The ASN conversion that Core runs of a new database writes an unreadable one to the same error log the Update writes.
func TestTheASNConversionLogsAnUnreadableFileToTheErrorLog(t *testing.T) {
	root := t.TempDir()
	db := filepath.Join(root, "asn.mmdb")
	var errlog strings.Builder
	u := &updater{loop: Loop{GeoIPDir: root, ASNTable: filepath.Join(root, "pfblockerng_asn.txt")}, errors: &errlog}
	os.WriteFile(db, []byte("no database"), 0o644)
	if u.asnConversion(time.Date(2026, 12, 13, 9, 30, 5, 0, time.UTC)).Run(t.Context(), db) {
		t.Error("the conversion of an unreadable file succeeded")
	}
	if want := "ASN Lookup Table not updated, " + db + " could not be read as an ASN database [ 2026-12-13 09:30:05 ]\n"; errlog.String() != want {
		t.Errorf("error log = %q, want %q", errlog.String(), want)
	}
}
