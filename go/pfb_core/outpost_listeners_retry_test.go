package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

// GIVEN an Outpost that cannot give Core its SPOA listener, as the port is taken or the settings cannot be read WHEN the cause is gone,
// with no settings change THEN Core asked again and serves, and the cause is logged once however often Core asked (#4391).
func TestCoreAsksAgainForASPOAListenerTheOutpostCouldNotGive(t *testing.T) {
	for name, failure := range map[string]func(addr string) link.Bound{
		"a refused address": func(addr string) link.Bound {
			return link.Bound{Refused: map[string]string{"spoa " + addr: "the cause"}}
		},
		"unreadable settings": func(string) link.Bound { return link.Bound{Err: "the cause"} },
	} {
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			addr := ln.Addr().String()
			var mu sync.Mutex
			asked, logged := 0, 0
			core := linktest.Outpost(t, func(link.Job, *net.UnixConn, []*os.File) link.Outcome { return link.Outcome{Exit: 127} },
				func(string) (link.Bound, []*os.File) {
					mu.Lock()
					defer mu.Unlock()
					if asked++; asked < 3 {
						return failure(addr), nil
					}
					f, err := ln.(*net.TCPListener).File()
					if err != nil {
						t.Error(err)
					}
					return link.Bound{Sockets: []link.Socket{{Kind: "spoa", Addr: addr}}}, []*os.File{f}
				})
			process.SetLink(core)
			t.Cleanup(func() { process.SetLink(nil) })
			logf := func(format string, a ...any) {
				mu.Lock()
				defer mu.Unlock()
				if strings.Contains(fmt.Sprintf(format, a...), "the cause") {
					logged++
				}
			}
			eng := newSPOAEngine(context.Background(), t.TempDir(), nil, logf)
			defer eng.close()
			o := newOutpostListeners(context.Background(), eng, logf)
			defer o.stop()

			waitFor(t, func() bool { return eng.status().Listen == addr })

			mu.Lock()
			defer mu.Unlock()
			if asked != 3 || logged != 1 {
				t.Errorf("asked %d times and logged the cause %d times; want 3 and 1", asked, logged)
			}
		})
	}
}
