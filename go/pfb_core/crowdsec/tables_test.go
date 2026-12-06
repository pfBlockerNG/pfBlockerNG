package crowdsec

import (
	"context"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

// asked is one tables request as an Outpost read it.
type asked struct {
	args []string
	list string
}

// fakeOutpost links this process to an Outpost that answers every tables request with answer and reports each request it
// read on the returned channel.
func fakeOutpost(t *testing.T, answer link.TablesAnswer) <-chan asked {
	t.Helper()
	outpost, core, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	process.SetLink(core)
	t.Cleanup(func() { process.SetLink(nil); _ = core.Close(); _ = outpost.Close() })
	got := make(chan asked, 16)
	go func() {
		for {
			j, ctrl, files, err := link.ReadJob(outpost)
			if err != nil {
				return
			}
			a := asked{args: j.Args}
			if len(files) == 1 {
				list, _ := link.ReadList(files[0], j.Args[len(j.Args)-1])
				a.list = string(list)
			}
			_ = link.WriteTables(ctrl, answer)
			_ = ctrl.Close()
			for _, f := range files {
				_ = f.Close()
			}
			got <- a
		}
	}()
	return got
}

func size(list string) string { return strconv.Itoa(len(list)) }

func prefixes(values ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, v := range values {
		out = append(out, netip.MustParsePrefix(v))
	}
	return out
}

// Each call reaches the Outpost as its operation, its family's name and its list: a single address without its length, a
// patch's adds marked + and its deletes -.
func TestEachCallReachesTheOutpostAsItsRequest(t *testing.T) {
	got := fakeOutpost(t, link.TablesAnswer{})
	ctx := context.Background()
	var tables outpostTables
	calls := []func() error{
		func() error { return tables.Ensure(ctx, inet) },
		func() error { return tables.Flush(ctx, inet6) },
		func() error { return tables.Replace(ctx, inet6, prefixes("2001:db8::1/128", "2001:db8:beef::/48")) },
		func() error { return tables.Replace(ctx, inet, nil) },
		func() error {
			return tables.Patch(ctx, inet, prefixes("192.0.2.1/32", "10.0.0.0/8"), prefixes("198.51.100.0/24"))
		},
		func() error {
			return tables.KillStates(ctx, []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")})
		},
	}
	want := []asked{
		{[]string{"ensure", "v4"}, ""},
		{[]string{"flush", "v6"}, ""},
		{[]string{"replace", "v6", size("2001:db8::1\n2001:db8:beef::/48\n")}, "2001:db8::1\n2001:db8:beef::/48\n"},
		{[]string{"replace", "v4", "0"}, ""},
		{[]string{"patch", "v4", size("+192.0.2.1\n+10.0.0.0/8\n-198.51.100.0/24\n")}, "+192.0.2.1\n+10.0.0.0/8\n-198.51.100.0/24\n"},
		{[]string{"kill", size("192.0.2.1\n2001:db8::1\n")}, "192.0.2.1\n2001:db8::1\n"},
	}
	for i, call := range calls {
		if err := call(); err != nil {
			t.Fatalf("call %d = %v", i, err)
		}
		if a := <-got; !slices.Equal(a.args, want[i].args) || a.list != want[i].list {
			t.Errorf("call %d reached the Outpost as %q with %q; want %q with %q", i, a.args, a.list, want[i].args, want[i].list)
		}
	}
}

// Counts and Counters come back keyed by family: a family the answer leaves out is a missing table with no counters.
func TestCountsAndCountersComeBackByFamily(t *testing.T) {
	fakeOutpost(t, link.TablesAnswer{
		Counts:   map[string]link.TableCount{"v6": {N: 2, Exists: true}},
		Counters: map[string]link.RuleCounters{"v4": {Packets: 7, Bytes: 420}},
	})
	ctx := context.Background()
	var tables outpostTables
	counts, err := tables.Counts(ctx)
	if want := map[Family]TableCount{inet: {}, inet6: {N: 2, Exists: true}}; err != nil || !reflect.DeepEqual(counts, want) {
		t.Errorf("Counts = %v, %v; want %v", counts, err, want)
	}
	counters, err := tables.Counters(ctx)
	if want := map[Family]RuleCounters{inet: {Packets: 7, Bytes: 420}, inet6: {}}; err != nil || !reflect.DeepEqual(counters, want) {
		t.Errorf("Counters = %v, %v; want %v", counters, err, want)
	}
}

// The Outpost's refusal or failure is the call's error: Counts that fails reports no table missing.
func TestTheOutpostsFailureIsTheCallsError(t *testing.T) {
	fakeOutpost(t, link.TablesAnswer{Err: "pfctl -vvs Tables: exit status 1: pfctl: Operation not permitted"})
	counts, err := outpostTables{}.Counts(context.Background())
	if err == nil || !strings.Contains(err.Error(), "Operation not permitted") || counts != nil {
		t.Fatalf("Counts = %v, %v; want the Outpost's error and no counts", counts, err)
	}
}

// Without the Outpost there is no table to empty, and none to create: Flush is a no-op and the rest fail.
func TestWithoutTheOutpostFlushIsANoOp(t *testing.T) {
	process.SetLink(nil)
	ctx := context.Background()
	if err := (outpostTables{}).Flush(ctx, inet); err != nil {
		t.Errorf("Flush without the Outpost = %v; want nothing done", err)
	}
	if err := (outpostTables{}).Ensure(ctx, inet); err == nil {
		t.Error("Ensure without the Outpost = nil; want it refused")
	}
}

// Turning the bouncer off empties both families' tables (the driver flushes those that exist).
func TestFlushEmptiesBothFamilies(t *testing.T) {
	tables := newFakeTables()
	tables.setTable("crowdsec_v4", "192.0.2.1")
	if err := flush(tables); err != nil {
		t.Fatal(err)
	}
	if got, want := callStrings(tables.takeCalls()), []string{"flush crowdsec_v4", "flush crowdsec_v6"}; !slices.Equal(got, want) {
		t.Fatalf("calls = %q; want %q", got, want)
	}
	assertTable(t, tables, "crowdsec_v4")
}

// State kills go in requests of at most 256 addresses, each with its own wait: a wave of bans does not run one request past
// its deadline, as each address's pfctl runs once had their own.
func TestKillStatesSendsTheAddressesInBatches(t *testing.T) {
	got := fakeOutpost(t, link.TablesAnswer{})
	var addrs []netip.Addr
	for i := range 300 {
		addrs = append(addrs, netip.AddrFrom4([4]byte{192, 0, 2 + byte(i/256), byte(i)}))
	}
	if err := (outpostTables{}).KillStates(context.Background(), addrs); err != nil {
		t.Fatal(err)
	}
	var sizes []int
	for range 2 {
		select {
		case a := <-got:
			sizes = append(sizes, strings.Count(a.list, "\n"))
		case <-time.After(10 * time.Second):
			t.Fatalf("kill requests of %v addresses, then none for 10 s; want [256 44]", sizes)
		}
	}
	if want := []int{256, 44}; !slices.Equal(sizes, want) {
		t.Fatalf("kill requests of %v addresses; want %v", sizes, want)
	}
}

// A batch that fails ends the kills: a wedged or refusing Outpost costs one wait, not one per batch.
func TestKillStatesStopsAtTheFirstBatchThatFails(t *testing.T) {
	got := fakeOutpost(t, link.TablesAnswer{Err: "pfctl: Operation not permitted"})
	var addrs []netip.Addr
	for i := range 600 {
		addrs = append(addrs, netip.AddrFrom4([4]byte{192, 0, 2 + byte(i/256), byte(i)}))
	}
	err := (outpostTables{}).KillStates(context.Background(), addrs)
	if err == nil || strings.Count(err.Error(), "Operation not permitted") != 1 {
		t.Fatalf("KillStates = %v; want the first batch's error, once", err)
	}
	<-got
	select {
	case a := <-got:
		t.Fatalf("a batch after the failed one reached the Outpost: %q", a.args)
	default:
	}
}
