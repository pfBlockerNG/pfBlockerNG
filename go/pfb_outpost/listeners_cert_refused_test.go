package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// Scenario: given DoT on and its port taken by another program, when Core asks, then the answer refuses DoT and still carries the
// certificate: the status names the port, not a certificate that is fine.
func TestARefusedTLSSocketStillGetsTheCertificate(t *testing.T) {
	taken, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	port := taken.Addr().(*net.TCPAddr).Port
	if taken6, err := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", port)); err == nil { // with no IPv6 the Outpost's bind is refused anyway
		defer taken6.Close()
	}
	p := &fakePlatform{mode: "unbound", port: freeport.Get(t), dot: port}
	l := newTestListeners(t, p)
	l.pem = filepath.Join(t.TempDir(), "tls.pem")
	content := []byte("chain and key\n")
	if err := os.WriteFile(l.pem, content, 0o600); err != nil {
		t.Fatal(err)
	}

	b, files, _ := l.ask(link.ListenersUp)
	held(t, b, files)
	for _, addr := range []string{fmt.Sprintf("127.0.0.1:%d", port), fmt.Sprintf("[::1]:%d", port)} {
		if _, ok := b.Refused["dot "+addr]; !ok {
			t.Fatalf("DoT on the taken %s is not refused: %v (sockets %v)", addr, b.Refused, b.Sockets)
		}
	}
	if !bytes.Equal(b.Cert, content) || b.CertErr != "" {
		t.Fatalf("the answer carries %q (reason %q), want the file's %q", b.Cert, b.CertErr, content)
	}
}
