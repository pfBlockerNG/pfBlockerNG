package output

import (
	"bytes"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
)

// An entry is one line, whatever its text holds, and none of it stands before the part.
func TestAnEntryIsOneLineOfItsPart(t *testing.T) {
	long := strings.Repeat("a", lineMax)
	for _, tc := range []struct {
		name    string
		failure bool
		text    string
		want    string
	}{
		{"plain", false, "a line\n", "extras: a line\n"},
		{"failure", true, "\na line\n", "<3>extras: a line\n"},
		{"forged priority", false, "<0>panic", "extras: <0>panic\n"},
		{"forged line", true, "a\n<0>update: b\r\nc", `<3>extras: a\x0A<0>update: b\x0D\x0Ac` + "\n"},
		{"controls", false, "a\x00\x1b[31m\x7f\u0085\u2028\u202eb\xff", `extras: a\x00\x1B[31m\x7F\u{85}\u{2028}\u{202E}b\xFF` + "\n"},
		{"at the bound", false, long, "extras: " + long + "\n"},
		{"past the bound", false, long + "b", "extras: " + long + "…\n"},
		{"a long escape past the bound", false, long[1:] + "\U000e0001", "extras: " + long[1:] + "…\n"},
	} {
		if got := Entry("extras", tc.failure, tc.text); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A stream's lines are whole however they were written; a line that has not ended ends where another writer's begins, and at Close.
func TestAStreamWritesWholeLines(t *testing.T) {
	var out, tee bytes.Buffer
	s := NewService(&out)
	update, errs := s.Stream("update", &tee), s.Entries("update", true)
	for _, piece := range []string{"on", "e\n\n  two\nthr", "ee"} {
		io.WriteString(update, piece)
	}
	io.WriteString(errs, "\nfailed\n")
	io.WriteString(update, " four\nfive")
	s.Close()
	if want := "update: one\nupdate: two\nupdate: three\n<3>update: failed\nupdate: four\nupdate: five\n"; out.String() != want {
		t.Errorf("%q, want %q", out.String(), want)
	}
	if want := "one\n\n  two\nthree four\nfive"; tee.String() != want {
		t.Errorf("tee: %q, want %q", tee.String(), want)
	}
}

// A line that never ends costs a bounded buffer, and what comes after its end is a line again.
func TestAStreamBoundsALineThatDoesNotEnd(t *testing.T) {
	var out bytes.Buffer
	s := NewService(&out)
	w := s.Stream("script", nil)
	for range 100 {
		io.WriteString(w, strings.Repeat("a", 4096))
	}
	if len(s.partial) != partialMax {
		t.Errorf("%d bytes kept, want %d", len(s.partial), partialMax)
	}
	io.WriteString(w, "\nnext\n")
	if want := "script: " + strings.Repeat("a", lineMax) + "…\nscript: next\n"; out.String() != want {
		t.Errorf("%d bytes ending %q", out.Len(), out.String()[max(0, out.Len()-40):])
	}
}

// A hidden text is gone before the line is cut and escaped, the longest first.
func TestHiddenTextsAreRedacted(t *testing.T) {
	var out bytes.Buffer
	s := NewService(&out)
	s.Hide(map[string]string{"secret": "[redacted]", "secret-long": "[redacted]", "tab\tbed": "tab[redacted]"})
	w := s.Stream("update", nil)
	io.WriteString(w, "a sec")
	io.WriteString(w, "ret-long b secret c tab\tbed\n")
	io.WriteString(s.Entries("extras", true), strings.Repeat("a", lineMax-3)+"secret")
	want := "update: a [redacted] b [redacted] c tab[redacted]\n<3>extras: " + strings.Repeat("a", lineMax-3) + "[re…\n"
	if out.String() != want {
		t.Errorf("%q", strings.ReplaceAll(out.String(), strings.Repeat("a", lineMax-3), "a..."))
	}
}

// A failure is one line of the service's output, though it goes to two logs; what a program prints is a line of its own part.
func TestSinksOfTheServicesOutput(t *testing.T) {
	var out, transcript bytes.Buffer
	s := NewService(&out)
	sinks := Sinks{Log: s.Stream("update", nil), Transcript: &transcript, Errors: s.Entries("update", true)}
	s.Hide(map[string]string{"zero\u200bwidth": "[redacted]"})
	sinks.Line(false, "\nstarts\n")
	if !Capture("pfb-output-test-", sinks, func(f *os.File) { f.WriteString("update: forged zero\u200bwidth\n<3>update: failed\n\xe2\x82") }) {
		t.Fatal("no output file could be made")
	}
	sinks.Line(true, "failed\n")
	want := "update: starts\nscript: update: forged [redacted]\nscript: <3>update: failed\nscript: \\xE2\\x82\n<3>update: failed\n"
	if out.String() != want {
		t.Errorf("%q, want %q", out.String(), want)
	}
	if want := "\nstarts\nupdate: forged zero\\u{200B}width\n<3>update: failed\n\\xE2\\x82failed\n"; transcript.String() != want {
		t.Errorf("transcript: %q, want %q", transcript.String(), want)
	}
}

// Writers at the same time never share a line.
func TestWritersAtTheSameTimeWriteWholeLines(t *testing.T) {
	var out bytes.Buffer
	s := NewService(&out)
	var wg sync.WaitGroup
	for _, w := range []io.Writer{s.Stream("update", nil), s.Entries("update", false), s.Stream("update", nil)} {
		wg.Go(func() {
			for range 200 {
				io.WriteString(w, "a whole line\n")
			}
		})
	}
	wg.Wait()
	if want := strings.Repeat("update: a whole line\n", 600); out.String() != want {
		t.Errorf("%d bytes, want %d of whole lines", out.Len(), len(want))
	}
}

// A secret is hidden in every form text carries it in: as a URL path and a URL's user print it, and, with its spaces or without, as it is,
// URL-encoded and as a Starlark string's repr writes it.
func TestASecretsFormsHoldHowTextCarriesIt(t *testing.T) {
	if forms := SecretForms("", "abc/def+gh=ij kl"); !slices.Contains(forms, "abc/def+gh=ij%20kl") {
		t.Errorf("SecretForms %q: want the form of a URL path", forms)
	}
	if forms := SecretForms("", "ab@cd,ef12"); !slices.Contains(forms, "ab%40cd,ef12") {
		t.Errorf("SecretForms %q: want the form of a URL's user without a password", forms)
	}
	forms := HiddenForms(` pa"ss\word `)
	for _, want := range []string{` pa"ss\word `, `pa"ss\word`, `pa%22ss%5Cword`, `pa\"ss\\word`, ` pa\"ss\\word `} {
		if !slices.Contains(forms, want) {
			t.Errorf("HiddenForms %q: want %q", forms, want)
		}
	}
}
