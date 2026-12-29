package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// The Outpost reads pfB-DNS's certificate file as root and hands its content to Core with each answer that holds a DoT, DoH or
// DoQ socket (#4303), so that Core never reads the root-only key and a renewal reaches it with its next request.

// certAnswer is the certificate part of an Up's answer, with its descriptors closed.
func certAnswer(t *testing.T, l *listeners) ([]byte, string) {
	t.Helper()
	b, files, _ := l.ask(link.ListenersUp)
	held(t, b, files)
	return b.Cert, b.CertErr
}

// Scenario: given DoT on and the certificate file written, when Core asks, then the answer carries the file's content; when the
// file is renewed, then the next answer carries the renewed content.
func TestTheAnswerCarriesTheCertificateFileAsItIsAtEachRequest(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freeport.Get(t), dot: freeport.Get(t)}
	l := newTestListeners(t, p)
	l.pem = filepath.Join(t.TempDir(), "tls.pem")
	first, renewed := []byte("first chain and key\n"), []byte("renewed chain and key\n")
	if err := os.WriteFile(l.pem, first, 0o600); err != nil {
		t.Fatal(err)
	}

	if cert, why := certAnswer(t, l); !bytes.Equal(cert, first) || why != "" {
		t.Fatalf("the answer carries %q (reason %q), want the file's %q", cert, why, first)
	}
	if err := os.WriteFile(l.pem, renewed, 0o600); err != nil {
		t.Fatal(err)
	}
	if cert, why := certAnswer(t, l); !bytes.Equal(cert, renewed) || why != "" {
		t.Fatalf("after the renewal the answer carries %q (reason %q), want %q", cert, why, renewed)
	}
}

// Scenario: given DoT on, when the certificate file cannot be used (absent, or larger than any chain and key), then the answer
// carries no certificate and says why, naming the file.
func TestAnUnusableCertificateFileIsAnsweredWithItsReason(t *testing.T) {
	for name, content := range map[string][]byte{"absent": nil, "too large": bytes.Repeat([]byte("x"), dnslisten.MaxPEM+1)} {
		t.Run(name, func(t *testing.T) {
			p := &fakePlatform{mode: "unbound", port: freeport.Get(t), dot: freeport.Get(t)}
			l := newTestListeners(t, p)
			l.pem = filepath.Join(t.TempDir(), "tls.pem")
			if content != nil {
				if err := os.WriteFile(l.pem, content, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if cert, why := certAnswer(t, l); cert != nil || !strings.HasPrefix(why, l.pem+": ") {
				t.Fatalf("the answer carries %d bytes and the reason %q, want none and a reason naming %s", len(cert), why, l.pem)
			}
		})
	}
}

// Scenario: given no encrypted transport on, when Core asks, then the answer carries no certificate and no reason: the file is
// not read for a gateway that serves no TLS.
func TestNoTLSSocketNoCertificate(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freeport.Get(t)}
	l := newTestListeners(t, p)
	l.pem = filepath.Join(t.TempDir(), "tls.pem")
	if err := os.WriteFile(l.pem, []byte("chain and key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cert, why := certAnswer(t, l); cert != nil || why != "" {
		t.Fatalf("the answer carries %q (reason %q), want neither", cert, why)
	}
}
