package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

// pfB-DNS gets the certificate the Outpost read with the sockets it handed, or the Outpost's reason there is none (#4303): Core
// never reads the file itself.
func TestUpHandsPfbDNSTheOutpostsCertificateAndItsReason(t *testing.T) {
	for _, want := range []link.Bound{{Cert: []byte("chain and key\n")}, {CertErr: "/var/etc/pfb_dns/tls.pem: cannot read: no such file or directory"}} {
		core := linktest.Outpost(t, func(link.Job, *net.UnixConn, []*os.File) link.Outcome {
			return link.Outcome{Exit: 127, Err: "the fake Outpost runs no job"}
		}, func(string) (link.Bound, []*os.File) { return want, nil })
		process.SetLink(core)
		t.Cleanup(func() { process.SetLink(nil) })

		h, err := (&outpostListeners{spoa: &spoaEngine{}, logf: t.Logf}).Up(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(h.Cert, want.Cert) || h.CertErr != want.CertErr {
			t.Fatalf("pfB-DNS got the certificate %q and the reason %q, want %q and %q", h.Cert, h.CertErr, want.Cert, want.CertErr)
		}
	}
}
