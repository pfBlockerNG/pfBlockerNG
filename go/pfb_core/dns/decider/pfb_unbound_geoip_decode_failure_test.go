package decider

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mmdbString, mmdbUint and mmdbMap write one value of the MaxMind DB data section format.
func mmdbString(s string) []byte { return append([]byte{2<<5 | byte(len(s))}, s...) }

func mmdbUint(typ byte, size int, v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	b = b[8-size:]
	if typ > 7 { // extended type: control byte with type 0, then type-7
		return append([]byte{byte(size), typ - 7}, b...)
	}
	return append([]byte{typ<<5 | byte(size)}, b...)
}

func mmdbMap(pairs ...[]byte) []byte {
	out := []byte{7<<5 | byte(len(pairs)/2)}
	for _, p := range pairs {
		out = append(out, p...)
	}
	return out
}

// countryIsAString writes an IPv6 database of one node whose every address finds {"country": "x"}: a record the reader
// cannot decode into a country map, so each lookup fails on Decode.
func countryIsAString(t *testing.T) string {
	t.Helper()
	const nodeCount = 1
	var db bytes.Buffer
	record := []byte{0, 0, nodeCount + 16} // 24-bit record: the data at offset 0
	db.Write(record)                       // left
	db.Write(record)                       // right
	db.Write(make([]byte, 16))             // data section separator
	db.Write(mmdbMap(mmdbString("country"), mmdbString("x")))
	db.WriteString("\xab\xcd\xefMaxMind.com")
	db.Write(mmdbMap(
		mmdbString("binary_format_major_version"), mmdbUint(5, 1, 2),
		mmdbString("binary_format_minor_version"), mmdbUint(5, 1, 0),
		mmdbString("build_epoch"), mmdbUint(9, 4, 1766000000),
		mmdbString("database_type"), mmdbString("Test"),
		mmdbString("description"), mmdbMap(),
		mmdbString("ip_version"), mmdbUint(5, 1, 6),
		mmdbString("languages"), []byte{0, 11 - 7},
		mmdbString("node_count"), mmdbUint(6, 1, nodeCount),
		mmdbString("record_size"), mmdbUint(5, 1, 24),
	))
	path := filepath.Join(t.TempDir(), "country-is-a-string.mmdb")
	if err := os.WriteFile(path, db.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A lookup whose record does not decode names the address as the scope failure does: a long value (here, a scope with
// leading zeros, which is still a valid scope id) is cut to its first bytes and its length.
func TestAGeoIPRecordThatDoesNotDecodeNamesALongAddressCut(t *testing.T) {
	m, _ := geoModule(t, "true", countryIsAString(t))
	settings := m.snapshot.Load().settings
	drainPyError()

	value := "2001:4860:4860::8888%" + strings.Repeat("0", 100) + "5"
	if got := m.geoIPCode(settings, value); got != "unk" {
		t.Errorf("geoIPCode(%q) = %q, want unk", value, got)
	}
	got := drainPyError()
	if n := strings.Count(got, "\n"); n != 1 || !strings.HasPrefix(got, "[pfBlockerNG]: MaxMind Reader failed: ") {
		t.Fatalf("py_error.log = %q, want one failure row", got)
	}
	shown := value[:geoIPShownMax]
	if want := fmt.Sprintf("IP: %s...(%d bytes)\n", shown, len(value)); !strings.HasSuffix(got, want) {
		t.Fatalf("the failure row %q does not end %q", got, want)
	}
}
