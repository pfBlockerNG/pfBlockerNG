package main

import (
	"maps"
	"net"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// An answer is Core's once it is made, and may still be on its way while the next request runs: a Down that drops the DNS
// refusals leaves the refusals of the answer before it as they were.
func TestAnAnswerKeepsItsRefusalsWhenALaterDownDropsThem(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freeport.Get(t)}
	taken, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p.port})
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	l := newTestListeners(t, p)
	b, files, _ := l.ask(link.ListenersUp)
	closeAll(files)
	before := maps.Clone(b.Refused)
	if len(before) == 0 {
		t.Fatalf("the Up's answer %+v refuses nothing, want plain DNS refused as in use", b)
	}
	_, files, _ = l.ask(link.ListenersDown)
	closeAll(files)
	if !maps.Equal(b.Refused, before) {
		t.Errorf("the Up's answer refuses %v after the Down, want %v as it was answered", b.Refused, before)
	}
}
