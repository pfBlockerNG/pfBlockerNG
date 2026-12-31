package decider

import "testing"

// Scenario (#6634): a query is counted once, however many rows it has
// GIVEN DNSBL with a block, DNS Reply Logging on and off, and the resolver's counter
// WHEN a client, and one of a loopback address over DoT, ask for names that Unbound fails to resolve, does not answer or answers, that
// begin as a control command does, blocked or not, and for the block
// THEN each query is counted once, and the rows stay as they were.
func TestAQueryIsCountedOnce(t *testing.T) {
	b := baseline("ads.example", "python_control.bad.example")
	f := b.open(t)
	queue := make(chan dbTask, 8)
	worker := f.module.dbWorker.Swap(newDbWorker(f.module, queue))
	t.Cleanup(func() { f.module.dbWorker.Store(worker) }) // which Close stops
	f.module.sqlite3ResolverCon.Store(true)
	servfail := func(wire []byte) []byte { return replyTo(t, wire, RCODE_SERVFAIL) }
	for _, logging := range []bool{true, false} {
		f.module.snapshot.Load().settings.pythonReply = logging
		for _, client := range []struct{ ip, transport string }{{other, "UDP"}, {"127.0.0.1", "DoT"}} {
			for _, c := range []struct {
				name        string
				reply       forward
				rows, quiet int // with DNS Reply Logging and without it
			}{
				{"broken.example", servfail, 2, 0},
				{"cut.example", func(wire []byte) []byte { return servfail(wire)[:14] }, 1, 0},
				{"silent.example", func([]byte) []byte { return nil }, 1, 0},
				{"free.example", upstream(t), 1, 0},
				{"python_control.example.net", upstream(t), 2, 0},
				{"python_control.bad.example", upstream(t), 2, 1},
				{"ads.example", upstream(t), 1, 1},
			} {
				b.rows = nil
				f.Resolve(qtypeWire(t, c.name+".", RR_TYPE_A), client.ip, c.reply, client.transport, "192.0.2.1", "em0")
				want := c.rows
				if !logging {
					want = c.quiet
				}
				if len(queue) != 1 || len(b.rows) != want {
					t.Errorf("%s over %s asks %s, DNS Reply Logging %t: counted %d times and rows %q, want 1 and %d rows", client.ip, client.transport, c.name, logging, len(queue), b.rows, want)
				}
				for len(queue) > 0 {
					<-queue
				}
			}
		}
	}
}
