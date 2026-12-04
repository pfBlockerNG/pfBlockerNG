package dns

import (
	"encoding/binary"
	"os"
	"strings"
	"testing"
)

// send writes one frame on a connection of its own and returns the reply.
func (k *ctlRig) send(t *testing.T, frame []byte) string {
	t.Helper()
	c := dialCtl(t, k.path)
	_, _ = c.Write(frame) // a server that refuses the peer has closed already: the reply is what tells
	return ctlReply(t, c)
}

// The control socket serves the applied status only: any other message (a retired verb, a certificate push's length, a line
// of text) is refused with an error, and the status is still served after it.
func TestAnythingButTheStatusRequestIsRefused(t *testing.T) {
	k := newCtlRig(t)
	for name, frame := range map[string][]byte{
		"the retired restart verb":   binary.BigEndian.AppendUint32(nil, 0xffffffff),
		"a certificate push":         append(binary.BigEndian.AppendUint32(nil, 5), "hello"...),
		"zero":                       binary.BigEndian.AppendUint32(nil, 0),
		"HTTP":                       []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
		"a command":                  []byte("reload\n"),
		"the status request, a body": append(append([]byte{}, statusRequest...), 'x'),
	} {
		if got := k.send(t, frame); !strings.HasPrefix(got, "error: ") {
			t.Fatalf("%s: reply %q, want an error", name, got)
		}
	}
	if got := k.ask(t); !isStatus(got) {
		t.Fatalf("the status after the refused messages: %q", got)
	}
}

// The control socket is there without TLS, in every mode: whoever applies a change reads the status on it.
func TestTheControlSocketIsBoundWithoutATLSTransport(t *testing.T) {
	cfg, logs, sock := ctlConfig(t)
	cfg.dotListen = nil
	srv, err := startBound(cfg, logs.logf)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.shutdown()
	if info, err := os.Lstat(sock); err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("control socket of a gateway with no TLS: %v (err %v), want a socket", info, err)
	}
}
