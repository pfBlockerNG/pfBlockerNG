package decider

import (
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/paritycorpus"
)

// Issue #5031: an upstream that sends no reply, about the SafeSearch name itself or about its target, is no reason for a SERVFAIL while a
// last good address is held, and the client has that address before it gives up. The gateway's forward gives up on each question after
// 5 s here, on a clock of its own.
func TestASafeSearchNameIsAnsweredWhileUpstreamIsSilent(t *testing.T) {
	module := ssBoot(t)
	silence := func([]byte) []byte { time.Sleep(5 * time.Second); return nil }
	noBaked := []ssRR{ssCname(t, "nobaked.example.", "nodata-target.example.")}
	baked := func(name string, qtype uint16, addr string) []ssRR {
		return []ssRR{{name, qtype, string(netip.MustParseAddr(addr).AsSlice())}}
	}
	for _, row := range []struct {
		what, name string
		qtype      uint16
		silent     []string
		rcode      int
		answers    []ssRR
		within     time.Duration
	}{
		{"the name is silent", "silent.example.", dnswire.TYPE_A, []string{"silent.example."}, 0,
			baked("silent.example.", dnswire.TYPE_A, "198.51.100.12"), 2 * time.Second},
		{"the target is silent", ssDuck, dnswire.TYPE_AAAA, []string{ssTarget}, 0,
			baked(ssDuck, dnswire.TYPE_AAAA, "2001:db8::7"), 2 * time.Second},
		{"both are silent", ssDuck, dnswire.TYPE_A, []string{ssDuck, ssTarget}, 0,
			baked(ssDuck, dnswire.TYPE_A, "198.51.100.7"), 2 * time.Second},
		{"no address is held for a silent target", "nobaked.example.", dnswire.TYPE_A, []string{"nodata-target.example."}, 0,
			noBaked, 5 * time.Second},
		{"no address is held for a silent name", "nobaked.example.", dnswire.TYPE_A, []string{"nobaked.example."}, RCODE_SERVFAIL,
			nil, 5 * time.Second},
		{"another name is silent", "chain.example.", dnswire.TYPE_A, []string{"chain.example."}, RCODE_SERVFAIL,
			nil, 5 * time.Second},
	} {
		t.Run(row.what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				over := map[string]func([]byte) []byte{}
				for _, name := range row.silent {
					over[name] = silence
				}
				asked := time.Now()
				reply := ssResolve(t, module, ssQuery(t, row.name, row.qtype, ssQ{}), ssForward(t, paritycorpus.NewFakeUnbound(ssZone()), over), "UDP")
				if took := time.Since(asked); took > row.within {
					t.Errorf("answered after %s, want %s at most", took, row.within)
				}
				if reply.Rcode() != row.rcode {
					t.Errorf("rcode %d, want %d", reply.Rcode(), row.rcode)
				}
				ssWantAnswers(t, row.what, reply, row.answers...)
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
