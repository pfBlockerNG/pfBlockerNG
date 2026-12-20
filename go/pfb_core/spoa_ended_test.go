package main

import (
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

// brokenListener is a listener that takes no connection any more.
type brokenListener struct{ net.Listener }

func (brokenListener) Accept() (net.Conn, error) { return nil, errors.New("the listener is broken") }

// GIVEN a SPOA listener WHEN it ends for good THEN GetSPOAStatus does not claim that Core listens, and the next time the settings or the
// Outpost are followed Core listens again (#4391). Core's own listener gives the reason in listenError.
func TestASPOAListenerThatEndedIsNotReportedAsListening(t *testing.T) {
	serveBroken := func(eng *spoaEngine, addr string) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		eng.srvMu.Lock()
		eng.serve(addr, brokenListener{ln})
		eng.srvMu.Unlock()
	}
	t.Run("the Outpost's", func(t *testing.T) {
		eng, _, _ := spoaOver(t, t.TempDir(), &csBackend{values: spoaWith("")})
		defer eng.close()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		f, _ := ln.(*net.TCPListener).File()
		_ = ln.Close()
		addr := ln.Addr().String()
		serveBroken(eng, addr)
		waitFor(t, func() bool { return eng.status().Listen == "" })
		eng.use(addr, f, "") // the Outpost hands over the same address again
		if got := eng.status().Listen; got != addr || !spoaAnswers(addr) {
			t.Errorf("once the Outpost handed %s over again the status names %q, want Core to listen there", addr, got)
		}
	})
	t.Run("Core's own", func(t *testing.T) {
		eng, _, settingsChanged := spoaOver(t, t.TempDir(), &csBackend{values: spoaWith("")})
		defer eng.close()
		socket := filepath.Join(scratchDir(t), "spoa", "core.sock")
		eng.own = &spoaSocket{path: socket, gid: -1}
		serveBroken(eng, socket)
		waitFor(t, func() bool { return eng.status().Listen == "" })
		if why := eng.status().ListenErr; !strings.Contains(why, "the listener is broken") {
			t.Errorf("listenError %q, want the reason the listener ended", why)
		}
		settingsChanged()
		if st := eng.status(); st.Listen != socket || st.ListenErr != "" {
			t.Errorf("after the next settings change: listen %q, listenError %q; want %s and no error", st.Listen, st.ListenErr, socket)
		}
	})
}
