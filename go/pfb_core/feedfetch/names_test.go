package feedfetch

import (
	"context"
	"net"
	"net/netip"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

// #6130: the answers come sorted and once each, of the family asked for. A name with addresses of the other family alone did not fail; one
// that does not exist, or whose server does not answer, did.
func TestNamesAnswersOneFamilySorted(t *testing.T) {
	none := &net.DNSError{Err: "no such host", IsNotFound: true}
	f := &Fetcher{Lookup: func(_ context.Context, network, host string) ([]netip.Addr, error) {
		switch host + " " + network {
		case "two.example ip4":
			return []netip.Addr{netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("::ffff:192.0.2.1"), netip.MustParseAddr("192.0.2.9")}, nil
		case "two.example ip6", "six.example ip6":
			return []netip.Addr{netip.MustParseAddr("2001:db8::1")}, nil
		case "down.example ip4", "down.example ip6":
			return nil, &net.DNSError{Err: "server misbehaving", IsTemporary: true}
		case "half.example ip4": // its server fails for one family: nothing says that it has none of it
			return nil, &net.DNSError{Err: "timeout", IsTimeout: true}
		case "half.example ip6":
			return []netip.Addr{netip.MustParseAddr("2001:db8::2")}, nil
		}
		return nil, none
	}}
	names := []string{"two.example", "six.example", "down.example", "gone.example", "half.example", "two.example"}
	v4 := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.9")}
	want := map[string]NameAnswer{"two.example": {Addrs: v4}, "six.example": {}, "down.example": {Failed: true}, "gone.example": {Failed: true}, "half.example": {Failed: true}}
	if got := f.Names(t.Context(), names, false); !reflect.DeepEqual(got, want) {
		t.Errorf("IPv4 answers = %v, want %v", got, want)
	}
	if got := f.Names(t.Context(), []string{"six.example"}, true); len(got["six.example"].Addrs) != 1 {
		t.Errorf("IPv6 answers = %v, want its address", got)
	}
}

// Many names that do not answer end with the time of the whole call, however long each may take.
func TestNamesEndsInItsTime(t *testing.T) {
	var asked, atOnce, most atomic.Int32
	f := &Fetcher{Lookup: func(ctx context.Context, _, host string) ([]netip.Addr, error) {
		asked.Add(1)
		if n := atOnce.Add(1); n > most.Load() {
			most.Store(n)
		}
		defer atOnce.Add(-1)
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	var names []string
	for i := range 100 {
		names = append(names, "n"+string(rune('a'+i%26))+string(rune('a'+i/26))+".example")
	}
	start := time.Now()
	answers := f.names(t.Context(), names, false, time.Hour, 50*time.Millisecond)
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("took %s, want the time of the whole call", took)
	}
	for _, name := range names {
		if !answers[name].Failed {
			t.Fatalf("%s did not fail", name)
		}
	}
	if len(answers) != 100 || most.Load() > namesAtOnce {
		t.Errorf("%d answers, %d lookups at once; want 100 and at most %d", len(answers), most.Load(), namesAtOnce)
	}
}
