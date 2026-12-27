package feedfetch

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// listed is an archive of n empty members, each with a name of size bytes, on disk.
func listed(t *testing.T, mime string, n, size int) string {
	t.Helper()
	var b bytes.Buffer
	zw, tw := zip.NewWriter(&b), tar.NewWriter(&b)
	for i := range n {
		name := fmt.Sprintf("%0*d", size, i)
		var err error
		if mime == mimeZip {
			_, err = zw.CreateHeader(&zip.FileHeader{Name: name})
		} else {
			err = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644})
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	end := io.Closer(tw)
	if mime == mimeZip {
		end = zw
	}
	if err := end.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "archive")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Scenario: listing an archive takes a bounded amount of memory, whatever its provider put in it.
//
// Given an archive with more members, or longer names, than any real feed has, when it is listed, then that fails, as for
// a broken archive; and given one with as many members as a large category archive, then every name is listed.
func TestListingAnArchiveIsBounded(t *testing.T) {
	list := func(mime, path string) ([]string, bool) {
		if mime == mimeZip {
			return zipNames(path)
		}
		return tarNames(context.Background(), mime, path)
	}
	for _, mime := range []string{mimeZip, mimeTar} {
		for _, row := range []struct {
			what    string
			n, size int
			want    bool
		}{
			{"5000 members", 5000, 40, true},
			{"100000 members", 100000, 8, false},
			{"100 members with names of 60000 bytes", 100, 60000, false},
		} {
			names, ok := list(mime, listed(t, mime, row.n, row.size))
			if ok != row.want || ok && len(names) != row.n {
				t.Errorf("%s, %s: listed %d names, ok %v, want ok %v", mime, row.what, len(names), ok, row.want)
			}
		}
	}
	if err := structural(context.Background(), mimeZip, listed(t, mimeZip, 100000, 8), io.Discard); err == nil {
		t.Error("the structural test, which every feed passes first, accepts a zip of 100000 members")
	}
}

// The limit is the listing's alone: a member larger than it is read whole.
func TestAMemberLargerThanTheListingLimitIsRead(t *testing.T) {
	data := make([]byte, 6<<20)
	_, _ = rand.Read(data)
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, err := zw.CreateHeader(&zip.FileHeader{Name: strings.Repeat("a", 8), Method: zip.Store})
	if err == nil {
		_, err = w.Write(data)
	}
	if err != nil || zw.Close() != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "archive")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := structural(context.Background(), mimeZip, path, &out); err != nil || !bytes.Equal(out.Bytes(), data) {
		t.Errorf("read %d bytes of %d, %v", out.Len(), len(data), err)
	}
}

// Scenario: a tar member's extended header can hold 1 MiB beside its name, and the list keeps the name alone.
func TestTheListOfATarKeepsNoHeaderText(t *testing.T) {
	const members = 100
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	filler := strings.Repeat("x", 1<<19)
	for i := range members {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: fmt.Sprintf("é%d", i), Mode: 0o644, PAXRecords: map[string]string{"comment": filler}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "archive")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	heap := func() int64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	before := heap()
	names, ok := tarNames(context.Background(), mimeTar, path)
	kept := heap() - before
	if !ok || len(names) != members || names[7] != "é7" {
		t.Fatalf("listed %d names, ok %v", len(names), ok)
	}
	if kept > 10<<20 { // the headers' text is 50 MiB
		t.Errorf("the list of %d short names keeps %d MiB", members, kept>>20)
	}
	runtime.KeepAlive(b)
	runtime.KeepAlive(names)
}
