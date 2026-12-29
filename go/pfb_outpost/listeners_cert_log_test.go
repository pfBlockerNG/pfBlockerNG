package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
)

// Scenario: given DoT on and a certificate file that cannot be read, when Core asks again and again (each reconcile), then the
// Outpost's log says why once, and again only when the reason changes: Core keeps the certificate it serves and says nothing.
func TestAnUnusableCertificateFileIsLoggedOncePerReason(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freeport.Get(t), dot: freeport.Get(t)}
	l := newTestListeners(t, p)
	var mu sync.Mutex
	var lines []string
	l.logf = func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	l.pem = filepath.Join(t.TempDir(), "tls.pem")
	for range 3 {
		certAnswer(t, l)
	}
	l.pem = filepath.Join(t.TempDir(), "other.pem")
	certAnswer(t, l)

	mu.Lock()
	defer mu.Unlock()
	for _, pem := range []string{"tls.pem", "other.pem"} {
		n := 0
		for _, line := range lines {
			if strings.Contains(line, pem+": cannot read") {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s's reason is logged %d times, want once:\n%s", pem, n, strings.Join(lines, "\n"))
		}
	}
}
