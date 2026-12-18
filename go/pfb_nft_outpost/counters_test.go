//go:build linux

package main

import (
	"context"
	"errors"
	"math"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// nftCounters is what nft -j list counters prints for the counters given.
func nftCounters(counters ...string) string {
	return `{"nftables": [` + strings.Join(append([]string{`{"metainfo": {"version": "1.1.3", "json_schema_version": 1}}`}, counters...), ", ") + "]}\n"
}

// nftCounter is one counter as nft prints it, its numbers as given.
func nftCounter(name, packets, octets string) string {
	return `{"counter": {"family": "inet", "name": "` + name + `", "table": "andaru", "handle": 7, "packets": ` + packets + `, "bytes": ` + octets + `}}`
}

// Both operations answer from one listing of the table's counters, which names no set: counters the two CrowdSec families, a
// missing counter being zero as a family without a rule is on pfSense, and set-counters each counter named as a set of
// pfBlockerNG's, a missing one left out.
func TestTheCountersOfTheTableAreAnsweredPerFamilyAndPerSet(t *testing.T) {
	type counters = map[string]link.RuleCounters
	failed := errors.New("exit status 1")
	for _, c := range []struct {
		name, out  string
		err        error
		families   counters
		sets       counters
		wantFailed string // in both operations' error
	}{
		{name: "both families and two sets", out: nftCounters(nftCounter("crowdsec_v4", "7", "420"), nftCounter("pfB_Abuse_v4", "3", "180"),
			nftCounter("crowdsec_v6", "2", "160"), nftCounter("pfB_Deny_Aggregated_v6", "0", "0")),
			families: counters{"v4": {Packets: 7, Bytes: 420}, "v6": {Packets: 2, Bytes: 160}},
			sets:     counters{"pfB_Abuse_v4": {Packets: 3, Bytes: 180}, "pfB_Deny_Aggregated_v6": {}}},
		{name: "one family", out: nftCounters(nftCounter("crowdsec_v6", "2", "160")),
			families: counters{"v4": {}, "v6": {Packets: 2, Bytes: 160}}},
		{name: "no counter", out: nftCounters(), families: counters{"v4": {}, "v6": {}}},
		{name: "foreign counters", out: nftCounters(nftCounter("crowdsec_v5", "1", "1"), nftCounter("wan_in", "2", "2"), nftCounter("pfB_v4", "3", "3"),
			nftCounter("pfB__v4", "4", "4"), nftCounter("pfB_Abuse", "5", "5"), nftCounter("xpfB_Abuse_v4", "6", "6"), nftCounter("pfB_Abuse_v4x", "7", "7"),
			nftCounter("pfB_Ab-use_v4", "8", "8"), nftCounter("pfB_"+strings.Repeat("a", 25)+"_v4", "9", "9"), nftCounter("pfB_"+strings.Repeat("a", 24)+"_v4", "10", "11")),
			families: counters{"v4": {}, "v6": {}}, sets: counters{"pfB_" + strings.Repeat("a", 24) + "_v4": {Packets: 10, Bytes: 11}}},
		{name: "the largest values, which nft prints signed", out: nftCounters(nftCounter("crowdsec_v4", "9223372036854775807", "-9223372036854775808"),
			nftCounter("pfB_Abuse_v4", "-1", "-2"), nftCounter("pfB_Abuse_v6", "9007199254740993", "1")),
			families: counters{"v4": {Packets: math.MaxInt64, Bytes: 1 << 63}, "v6": {}},
			sets:     counters{"pfB_Abuse_v4": {Packets: math.MaxUint64, Bytes: math.MaxUint64 - 1}, "pfB_Abuse_v6": {Packets: 1<<53 + 1, Bytes: 1}}},
		{name: "the largest values, printed unsigned", out: nftCounters(nftCounter("crowdsec_v4", "18446744073709551615", "9223372036854775808")),
			families: counters{"v4": {Packets: math.MaxUint64, Bytes: 1 << 63}, "v6": {}}},
		{name: "a table that does not exist", err: failed, families: counters{"v4": {}, "v6": {}},
			out: "Error: No such file or directory\nlist counters table inet andaru\n                         ^^^^^^\n"},

		{name: "nft that fails", err: failed, out: "Error: Operation not permitted\n", wantFailed: "Operation not permitted"},
		{name: "nft that fails after its answer", err: failed, out: nftCounters(nftCounter("crowdsec_v4", "7", "420")), wantFailed: "exit status 1"},
		{name: "nothing printed", wantFailed: "does not read"},
		{name: "output cut inside a counter", out: strings.TrimSuffix(nftCounters(nftCounter("crowdsec_v4", "7", "420")), "20}}]}\n"), wantFailed: "does not read"},
		{name: "output cut before its end", out: strings.TrimSuffix(nftCounters(nftCounter("crowdsec_v4", "7", "420")), "}\n"), wantFailed: "does not read"},
		{name: "text after the answer", out: nftCounters() + "warning\n", wantFailed: "does not read"},
		{name: "no JSON", out: "table inet andaru {\n}\n", wantFailed: "does not read"},
		{name: "JSON of another kind", out: "{}\n", wantFailed: "does not read"},
		{name: "a counter without its bytes", out: nftCounters(`{"counter": {"name": "pfB_Abuse_v4", "packets": 3}}`), wantFailed: "does not read"},
		{name: "a counter without its name", out: nftCounters(`{"counter": {"packets": 3, "bytes": 180}}`), wantFailed: "does not read"},
		{name: "a number with a fraction", out: nftCounters(nftCounter("crowdsec_v4", "7.5", "420")), wantFailed: "does not read"},
		{name: "a number over 64 bits", out: nftCounters(nftCounter("crowdsec_v4", "7", "18446744073709551616")), wantFailed: "does not read"},
		{name: "a number that is null", out: nftCounters(nftCounter("crowdsec_v4", "null", "420")), wantFailed: "does not read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			s, nft := newTestServer(t, dir)
			nft.listed = func(string) ([]byte, error) { return []byte(c.out), c.err }
			dial := listening(t, s)
			for op, want := range map[string]link.TablesAnswer{"counters": {Counters: c.families}, "set-counters": {SetCounters: c.sets}} {
				a, err := askFor(t, dial, []string{op}, nil)
				if c.wantFailed != "" {
					if err == nil || !strings.Contains(err.Error(), c.wantFailed) || a.Counters != nil || a.SetCounters != nil {
						t.Errorf("%s = %+v, %v; want the error %q and no counter", op, a, err, c.wantFailed)
					}
				} else if err != nil || !reflect.DeepEqual(a, want) {
					t.Errorf("%s = %+v, %v; want %+v", op, a, err, want)
				}
			}
			nft.mu.Lock()
			defer nft.mu.Unlock()
			list := []string{"-j", "list", "counters", "table", "inet", "andaru"}
			if !reflect.DeepEqual(nft.lists, [][]string{list, list}) || len(nft.scripts) > 0 {
				t.Errorf("nft ran %q and the scripts %q; want %q once for each operation", nft.lists, nft.scripts, list)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) > 0 {
				t.Errorf("reading the counters left %v in the set folder (%v)", entries, err)
			}
		})
	}
}

// Every set that Core can have the apply load has its counter answered: the Outpost's rule for their names takes each alias.
func TestSetCountersTakesEveryAliasOfCores(t *testing.T) {
	var printed []string
	want := map[string]link.RuleCounters{}
	for _, id := range []string{"ip-set/Abuse2/ipv4", "ip-set/DNSBLIP/ipv6", "ip-set/a/ipv4", "ip-set/_/ipv6", "ip-set/" + strings.Repeat("a", 24) + "/ipv4",
		"ip-aggregate/deny/ipv4", "ip-aggregate/permit/ipv6", "ip-aggregate/match/ipv4", "ip-aggregate/native/ipv6"} {
		alias, ok := apply.Alias(id)
		if !ok {
			t.Fatalf("%s has no alias", id)
		}
		printed = append(printed, nftCounter(alias, "1", "40"))
		want[alias] = link.RuleCounters{Packets: 1, Bytes: 40}
	}
	s, nft := newTestServer(t, t.TempDir())
	nft.listed = func(string) ([]byte, error) { return []byte(nftCounters(printed...)), nil }
	if a, err := askFor(t, listening(t, s), []string{"set-counters"}, nil); err != nil || !reflect.DeepEqual(a.SetCounters, want) {
		t.Errorf("set-counters = %+v, %v; want %+v", a, err, want)
	}
}

// The nft run that reads the counters has a bound of its own: it has a deadline when its request, here without one, gives none.
func TestTheReadOfTheCountersIsBounded(t *testing.T) {
	for _, op := range []string{"counters", "set-counters"} {
		s, nft := newTestServer(t, t.TempDir())
		nft.listed = func(string) ([]byte, error) { return []byte(nftCounters()), nil }
		if _, err := s.do(context.Background(), link.Job{Args: []string{op}}, nil); err != nil || len(nft.bounds) != 1 || !nft.bounds[0] {
			t.Errorf("%s = %v, its nft runs bounded: %v; want one run, with a deadline", op, err, nft.bounds)
		}
	}
}

// Reading the counters takes no set lock: both operations answer while the platform holds it.
func TestTheCountersAreReadWhileThePlatformHoldsTheSetLock(t *testing.T) {
	dir := t.TempDir()
	s, nft := newTestServer(t, dir)
	s.waiting = func() { t.Error("the operation waits for the set lock") }
	nft.listed = func(string) ([]byte, error) { return []byte(nftCounters()), nil }
	dial := listening(t, s)
	holdLock(t, dir)
	for _, op := range []string{"counters", "set-counters"} {
		if _, err := askFor(t, dial, []string{op}, nil); err != nil {
			t.Errorf("%s = %v", op, err)
		}
	}
}

// Core hanging up ends the nft run that reads the counters, and the next request runs.
func TestAHangUpEndsTheReadOfTheCounters(t *testing.T) {
	for _, op := range []string{"counters", "set-counters"} {
		s, _ := newTestServer(t, t.TempDir())
		inNft, ended := make(chan struct{}), make(chan error, 1)
		s.nft = func(ctx context.Context, _ []byte, args ...string) ([]byte, error) {
			if args[0] == "-j" {
				close(inNft)
				<-ctx.Done()
				ended <- ctx.Err()
				return nil, ctx.Err()
			}
			return nil, nil
		}
		dial := listening(t, s)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		c, gone := dial(), make(chan error, 1)
		go func() {
			_, err := link.AskTables(ctx, c, []string{op}, nil)
			gone <- err
		}()
		await(t, inNft, gone, "its nft ran")
		cancel() // Core gives up: AskTables closes the control channel
		<-gone
		if err := <-ended; !errors.Is(err, context.Canceled) {
			t.Errorf("%s: its nft ended by %v; want the hang-up to end it", op, err)
		}
		if _, err := askFor(t, dial, []string{"counts"}, nil); err != nil {
			t.Errorf("counts after the abandoned %s = %v", op, err)
		}
	}
}

// liveCounters counts real packets in the platform's counters: part of TestLiveNftables, in its network namespace, the
// loopback interface up. The rules are on the output path, where a dropped packet fails its send: the count is then done. They
// match the test's own packets alone: the earlier parts' connections to listed addresses still retransmit and reset.
func liveCounters(t *testing.T, nftPath string, s *server, dial func() *net.UnixConn) {
	t.Helper()
	nftRun(t, nftPath, `table inet andaru
delete table inet andaru
table inet andaru {
	set crowdsec_v4 { type ipv4_addr; flags interval; auto-merge; }
	set crowdsec_v6 { type ipv6_addr; flags interval; auto-merge; }
	set pfB_Abuse_v4 { type ipv4_addr; flags interval; auto-merge; }
	counter crowdsec_v4 { packets 0 bytes 0; }
	counter crowdsec_v6 { packets 0 bytes 0; }
	counter pfB_Abuse_v4 { packets 0 bytes 0; }
	counter pfB_Full_v6 { packets 18446744073709551615 bytes 9223372036854775808; }
	counter others { packets 0 bytes 0; }
	chain blocked {
		type filter hook output priority 0;
		ip saddr @crowdsec_v4 udp dport 7009 counter name "crowdsec_v4" drop
		ip6 saddr @crowdsec_v6 udp dport 7009 counter name "crowdsec_v6" drop
		ip saddr @pfB_Abuse_v4 udp dport 7009 counter name "pfB_Abuse_v4" drop
		counter name "others"
	}
}
table ip andaru {
	counter crowdsec_v4 { packets 99 bytes 99; }
	counter pfB_Far_v4 { packets 99 bytes 99; }
}
`)
	defer nftRun(t, nftPath, "delete table ip andaru\n")
	want := map[string]link.RuleCounters{"crowdsec_v4": {}, "crowdsec_v6": {}, "pfB_Abuse_v4": {}}
	check := func(when string) {
		t.Helper()
		a, err := askFor(t, dial, []string{"counters"}, nil)
		if w := map[string]link.RuleCounters{"v4": want["crowdsec_v4"], "v6": want["crowdsec_v6"]}; err != nil || !reflect.DeepEqual(a.Counters, w) {
			t.Errorf("%s: counters = %+v, %v; want %+v", when, a, err, w)
		}
		a, err = askFor(t, dial, []string{"set-counters"}, nil)
		w := map[string]link.RuleCounters{"pfB_Abuse_v4": want["pfB_Abuse_v4"], "pfB_Full_v6": {Packets: math.MaxUint64, Bytes: 1 << 63}}
		if err != nil || !reflect.DeepEqual(a.SetCounters, w) {
			t.Errorf("%s: set-counters = %+v, %v; want %+v", when, a, err, w)
		}
	}
	refill := func() {
		t.Helper()
		for fam, list := range map[string]string{"v4": "127.0.0.2\n", "v6": "::1\n"} {
			if err := ask(t, dial, []string{"replace", fam}, []byte(list)); err != nil {
				t.Fatalf("replace %s = %v", fam, err)
			}
		}
		if err := s.load(t.Context(), "pfB_Abuse_v4", []byte("127.0.0.3\n"), false); err != nil {
			t.Fatalf("the refill of pfB_Abuse_v4 = %v", err)
		}
	}
	refill()
	check("before any packet")
	for _, p := range []struct {
		from, to, counter string
		bytes             uint64 // the packet's IP header, its UDP header and one byte
	}{
		{"127.0.0.2", "127.0.0.1", "crowdsec_v4", 20 + 8 + 1},
		{"::1", "::1", "crowdsec_v6", 40 + 8 + 1},
		{"127.0.0.3", "127.0.0.1", "pfB_Abuse_v4", 20 + 8 + 1},
		{"127.0.0.3", "127.0.0.1", "pfB_Abuse_v4", 20 + 8 + 1},
		{"127.0.0.4", "127.0.0.1", "", 0},
	} {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(p.from)})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.WriteToUDP([]byte("x"), &net.UDPAddr{IP: net.ParseIP(p.to), Port: 7009})
		_ = c.Close()
		if dropped := errors.Is(err, unix.EPERM); dropped != (p.counter != "") || err != nil && !dropped {
			t.Fatalf("a packet from %s: %v; want it dropped by the rule of %q", p.from, err, p.counter)
		}
		if p.counter != "" {
			n := want[p.counter]
			want[p.counter] = link.RuleCounters{Packets: n.Packets + 1, Bytes: n.Bytes + p.bytes}
		}
		check("after a packet from " + p.from)
	}
	refill()
	check("after a refill of every set")

	nftRun(t, nftPath, "delete table inet andaru\n")
	for _, op := range []string{"counters", "set-counters"} {
		a, err := askFor(t, dial, []string{op}, nil)
		if err != nil || len(a.SetCounters) > 0 || a.Counters["v4"] != (link.RuleCounters{}) || a.Counters["v6"] != (link.RuleCounters{}) {
			t.Errorf("%s without the table = %+v, %v; want no counts and no error", op, a, err)
		}
	}
}
