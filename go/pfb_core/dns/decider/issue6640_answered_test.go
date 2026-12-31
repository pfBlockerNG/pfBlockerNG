package decider

import (
	"slices"
	"testing"
)

// Scenario (#6640): a reply that pfB-DNS gave without the decider is logged and counted as any other
// GIVEN DNS Reply Logging and the resolver's counter on, with DNSBL on and with DNSBL off, and a name on No AAAA
// WHEN pfB-DNS answered a client and the firewall itself from its local records
// THEN each reply has one row of the type local that names no policy, and is counted once with DNSBL on, unless the firewall asked.
func TestAnAnswerThatTheDeciderWasNotAskedForIsLoggedAndCounted(t *testing.T) {
	b := baseline("nas.example")
	b.noAAAA("nas.example")
	b.with(kid, layer("p.kid", nil, func(*Layer) {}))
	on := b.open(t)
	off, offRows := replyLogRows(t, "")
	neither := openOK(t, Options{LogDir: testLogDir, NoModule: true})
	queue := make(chan dbTask, 8)
	worker := on.module.dbWorker.Swap(newDbWorker(on.module, queue))
	t.Cleanup(func() { on.module.dbWorker.Store(worker) }) // which Close stops
	on.module.sqlite3ResolverCon.Store(true)

	a := qtypeWire(t, "nas.example.", RR_TYPE_A)
	aaaa := qtypeWire(t, "nas.example.", RR_TYPE_AAAA)
	for _, c := range []struct {
		client      string
		wire, reply []byte
		row         string // after the type, up to the interface
	}{
		{kid, a, replyTo(t, a, RCODE_NOERROR, opRR(t, "nas.example. 300 IN A 192.0.2.77")), "local,A,A,300,nas.example," + kid + ",192.0.2.77,unk,DoT,192.0.2.1,em0"},
		{other, aaaa, replyTo(t, aaaa, RCODE_NOERROR), "local,AAAA,AAAA,0,nas.example," + other + ",NXDOMAIN,unk,DoT,192.0.2.1,em0"},
		{"127.0.0.1", a, replyTo(t, a, RCODE_NOERROR, opRR(t, "nas.example. 300 IN A 192.0.2.77")), "local,A,A,300,nas.example,127.0.0.1,192.0.2.77,unk,DoT,192.0.2.1,em0"},
	} {
		b.rows, *offRows = nil, nil
		for _, f := range []*Frontend{on, off, neither} {
			f.Answered(c.wire, c.client, c.reply, "DoT", "192.0.2.1", "em0")
		}
		if !slices.Equal(b.rows, []string{"DNS-reply," + c.row}) || !slices.Equal(*offRows, []string{"DNS-reply,2026-10-18 12:00:00," + c.row}) {
			t.Errorf("%s: rows %q with DNSBL on and %q with DNSBL off, want one of %q each", c.client, b.rows, *offRows, c.row)
		}
		if len(queue) != 1 {
			t.Errorf("%s: counted %d times, want 1", c.client, len(queue))
		}
		for len(queue) > 0 {
			<-queue
		}
	}
	b.rows = nil
	on.Answered(a, "127.0.0.1", replyTo(t, a, RCODE_NOERROR), "UDP", "", "")
	if len(b.rows) != 1 || len(queue) != 0 {
		t.Errorf("the firewall's own: rows %q, counted %d times, want one and 0", b.rows, len(queue))
	}
	on.Answered(a[:10], other, nil, "UDP", "", "") // no query: nothing to log
	if len(b.rows) != 1 {
		t.Errorf("a query that cannot be read: rows %q, want the one before it", b.rows)
	}
}
