package decider

import (
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/paritycorpus"
)

// Issue #5031: an upstream that sends no reply, about the SafeSearch name itself or about its target, is no reason for a SERVFAIL while a
// last good address of the type asked for is held: the client has that address after 500 ms, and Core is told to look its target up again.
// Every other query waits for upstream as long as the gateway does: its forward gives up on each question after 5 s here, on a clock of its own.
func TestASafeSearchNameIsAnsweredWhileUpstreamIsSilent(t *testing.T) {
	module := ssBoot(t)
	onlyV4 := func(string) (v4, v6 string) { return "198.51.100.7", "" }
	onlyV6 := func(string) (v4, v6 string) { return "", "2001:db8::7" }
	after := func(d time.Duration, answer func([]byte) []byte) func([]byte) []byte {
		return func(wire []byte) []byte { time.Sleep(d); return answer(wire) }
	}
	silent := after(5*time.Second, func([]byte) []byte { return nil })
	slow := after(400*time.Millisecond, func(wire []byte) []byte {
		return replyTo(t, wire, 0, dnswire.RR{Name: ssTarget, Rtype: dnswire.TYPE_A, Rclass: dnswire.CLASS_IN, TTL: 300, Rdata: ssTargetA})
	})
	addr := func(name string, qtype uint16, addr string) []ssRR {
		return []ssRR{{name, qtype, string(netip.MustParseAddr(addr).AsSlice())}}
	}
	type upstream = map[string]func([]byte) []byte
	for _, row := range []struct {
		what, name string
		qtype      uint16
		upstream   upstream
		held       func(string) (v4, v6 string) // nil: the table's own
		took       time.Duration
		rcode      int
		answers    []ssRR
		logged     int
		late       string // the target Core is told of
	}{
		{"the name is silent", "silent.example.", dnswire.TYPE_A, upstream{"silent.example.": silent}, nil,
			500 * time.Millisecond, 0, addr("silent.example.", dnswire.TYPE_A, "198.51.100.12"), 0, "silent-target.example"},
		{"the target is silent", ssDuck, dnswire.TYPE_AAAA, upstream{ssTarget: silent}, nil,
			500 * time.Millisecond, 0, addr(ssDuck, dnswire.TYPE_AAAA, "2001:db8::7"), 0, "safe.duck.example"},
		{"both are silent, the name in capitals", "DUCK.example.", dnswire.TYPE_A, upstream{ssDuck: silent, ssTarget: silent}, nil,
			500 * time.Millisecond, 0, addr("DUCK.example.", dnswire.TYPE_A, "198.51.100.7"), 0, "safe.duck.example"},
		{"the target answers in time", ssDuck, dnswire.TYPE_A, upstream{ssTarget: slow}, nil,
			400 * time.Millisecond, 0, []ssRR{ssCname(t, ssDuck, ssTarget), {ssTarget, dnswire.TYPE_A, string(ssTargetA)}}, 0, ""},
		{"the address held is of the other type", ssDuck, dnswire.TYPE_AAAA, upstream{ssDuck: silent}, onlyV4,
			5 * time.Second, RCODE_SERVFAIL, nil, 1, ""},
		{"the address held is of the other type, for an A query", ssDuck, dnswire.TYPE_A, upstream{ssDuck: silent}, onlyV6,
			5 * time.Second, RCODE_SERVFAIL, nil, 1, ""},
		{"no address is held for a silent target", "nobaked.example.", dnswire.TYPE_A, upstream{"nodata-target.example.": silent}, nil,
			5 * time.Second, 0, []ssRR{ssCname(t, "nobaked.example.", "nodata-target.example.")}, 0, ""},
		{"a query for no address", ssDuck, dnswire.TYPE_TXT, upstream{ssDuck: silent}, nil,
			5 * time.Second, RCODE_SERVFAIL, nil, 1, ""},
		{"a name not redirected", "chain.example.", dnswire.TYPE_A, upstream{"chain.example.": silent}, nil,
			5 * time.Second, RCODE_SERVFAIL, nil, 1, ""},
	} {
		t.Run(row.what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				out := captureLog(t)
				late := ""
				module.safeSearchAddrs, module.safeSearchLate = row.held, func(target string) { late += target }
				asked := time.Now()
				reply := ssResolve(t, module, ssQuery(t, row.name, row.qtype, ssQ{}), ssForward(t, paritycorpus.NewFakeUnbound(ssZone()), row.upstream), "UDP")
				if took := time.Since(asked); took != row.took {
					t.Errorf("answered after %s, want %s", took, row.took)
				}
				if reply.Rcode() != row.rcode {
					t.Errorf("rcode %d, want %d", reply.Rcode(), row.rcode)
				}
				ssWantAnswers(t, row.what, reply, row.answers...)
				if lines := logLines(out); len(lines) != row.logged {
					t.Errorf("logged %q, want %d lines", lines, row.logged)
				}
				if late != row.late {
					t.Errorf("Core is told to look up %q again, want %q", late, row.late)
				}
				time.Sleep(10 * time.Second) // a forward given up on ends inside the bubble
			})
		})
	}
}

// A panic of the gateway's forward reaches Resolve's caller, which answers it, though the forward runs on a goroutine of its own.
func TestAPanicOfAnImpatientForwardReachesTheCaller(t *testing.T) {
	defer func() {
		if r := recover(); r != "broken forward" {
			t.Errorf("recovered %v, want the forward's panic", r)
		}
	}()
	ssResolveWire(t, ssBoot(t), ssQuery(t, ssDuck, dnswire.TYPE_A, ssQ{}), func([]byte) []byte { panic("broken forward") }, "UDP")
	t.Error("Resolve returned")
}

// A panic of a forward already given up on has no caller to reach: it is logged, and not on every query.
func TestAPanicOfAForwardGivenUpOnIsLogged(t *testing.T) {
	module := ssBoot(t)
	synctest.Test(t, func(t *testing.T) {
		out := captureLog(t)
		f := newFrontend(module)
		for range 2 {
			reply := f.Resolve(ssQuery(t, ssDuck, dnswire.TYPE_A, ssQ{}), "192.0.2.1",
				func([]byte) []byte { time.Sleep(2 * time.Second); panic("broken forward") }, "UDP", "", "")
			if reply == nil {
				t.Error("no answer from the held address")
			}
			time.Sleep(2 * time.Second) // the forward ends
			synctest.Wait()
		}
		if lines := logLines(out); len(lines) != 1 || !strings.Contains(lines[0], "broken forward") {
			t.Errorf("logged %q, want one line with the panic", lines)
		}
	})
}
