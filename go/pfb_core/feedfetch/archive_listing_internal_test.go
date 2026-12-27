package feedfetch

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// zipNames is the names of a zip's members, as openZip lists them.
func zipNames(path string) ([]string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	zr, err := openZip(f)
	if err != nil {
		return nil, false
	}
	names := make([]string, 0, len(zr.File))
	for _, zf := range zr.File {
		names = append(names, zf.Name)
	}
	return names, true
}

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
		t.Error("the structural test, which every zip feed passes first, accepts a zip of 100000 members")
	}
}

// Scenario: a zip64 end record can declare any number of members, and memory for all of them is set aside before one is read.
//
// Given a zip that holds one member and declares 131073, a number that passes for 1 where 16 bits of it are compared, when it
// is read, then that fails.
func TestAZipThatDeclaresTooManyMembersIsRefused(t *testing.T) {
	const declared = 2<<16 + 1
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, err := zw.CreateHeader(&zip.FileHeader{Name: "list.txt", Method: zip.Store})
	if err == nil {
		_, err = w.Write(make([]byte, 30*declared)) // archive/zip believes a number the file has the room for
	}
	if err != nil || zw.Close() != nil {
		t.Fatal(err)
	}
	data, end := b.Bytes()[:b.Len()-22], b.Bytes()[b.Len()-22:]
	size, offset := binary.LittleEndian.Uint32(end[12:]), binary.LittleEndian.Uint32(end[16:])
	at := uint64(len(data))
	le := binary.LittleEndian
	archive := func(members uint64) string {
		z := append(bytes.Clone(data), "PK\x06\x06"...)
		z = le.AppendUint64(z, 44)
		z = append(z, 45, 0, 45, 0)
		z = append(z, make([]byte, 8)...)
		// on this disk, which archive/zip does not look at; in all; the directory's size and offset
		for _, v := range []uint64{1, members, uint64(size), uint64(offset)} {
			z = le.AppendUint64(z, v)
		}
		z = append(z, "PK\x06\x07\x00\x00\x00\x00"...)
		z = le.AppendUint64(z, at)
		z = le.AppendUint32(z, 1)
		z = append(z, "PK\x05\x06\x00\x00\x00\x00"...)
		z = append(z, bytes.Repeat([]byte{0xff}, 12)...)
		z = append(z, 0, 0)
		path := filepath.Join(t.TempDir(), "archive")
		if err := os.WriteFile(path, z, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	if names, ok := zipNames(archive(1)); !ok || len(names) != 1 {
		t.Fatalf("a zip64 that declares its one member: listed %d names, ok %v", len(names), ok)
	}
	if names, ok := zipNames(archive(declared)); ok {
		t.Errorf("a zip that declares %d members and holds %d is listed", declared, len(names))
	}
}

// Scenario: what reads as a zip64 end record inside a member declares nothing.
//
// Given a zip whose last 1024 bytes, where its end record is searched for, begin inside a member, with the first bytes of a zip64
// end record of too many members, when it is listed, then its one member is.
func TestAZip64EndRecordInsideAMemberDeclaresNothing(t *testing.T) {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, err := zw.CreateHeader(&zip.FileHeader{Name: "list.txt", Method: zip.Store})
	if err == nil {
		_, err = w.Write(bytes.Repeat([]byte{1}, 2000))
	}
	if err != nil || zw.Close() != nil {
		t.Fatal(err)
	}
	copy(b.Bytes()[b.Len()-1024:], "PK\x06\x06") // a listing checks no member's sum
	path := filepath.Join(t.TempDir(), "archive")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if names, ok := zipNames(path); !ok || len(names) != 1 {
		t.Errorf("listed %d names, ok %v, want its one member", len(names), ok)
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
