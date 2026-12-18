//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/eventsend"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
)

const blockPrefix = "pfB block pfB_Abuse_v4 source 1770001234"

var readTime = time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

// message is a netlink message of kind.
func message(kind uint16, body []byte) []byte {
	b := binary.NativeEndian.AppendUint32(nil, uint32(16+len(body)))
	b = binary.NativeEndian.AppendUint16(b, kind)
	return join(b, make([]byte, 10), body)
}

// packetMessage is the kernel's message of a packet that came in on interface 2, and the further attributes given.
func packetMessage(seq uint32, prefix string, packet []byte, more ...[]byte) []byte {
	return message(unix.NFNL_SUBSYS_ULOG<<8|nfulnlMsgPacket, join(append([][]byte{{2, 0, 0, 5}, attribute(nfulaSeq, be32(seq)...),
		attribute(nfulaPrefix, append([]byte(prefix), 0)...), attribute(nfulaIfindexIndev, be32(2)...), attribute(nfulaPayload, packet...)}, more...)...))
}

// ackMessage is the kernel's answer to the bind: errno 0 is a success.
func ackMessage(errno int32) []byte {
	return message(unix.NLMSG_ERROR, binary.NativeEndian.AppendUint32(nil, uint32(-errno)))
}

// datagram is one Read of a fake group.
type datagram struct {
	b       []byte
	foreign bool // not the kernel's
	err     error
}

// fakeGroup gives out the datagrams the test hands it, one a Read: a second one is taken only once the reader is done with the first.
type fakeGroup struct {
	in     chan datagram
	closed chan struct{}
	once   sync.Once
}

func (g *fakeGroup) Read(b []byte) (int, bool, error) {
	select {
	case d := <-g.in:
		return copy(b, d.b), !d.foreign, d.err
	case <-g.closed:
		return 0, false, os.ErrClosed
	}
}

func (g *fakeGroup) Close() error {
	g.once.Do(func() { close(g.closed) })
	return nil
}

type eventsCall struct {
	RequestID string           `json:"requestId"`
	Lost      int              `json:"lost"`
	Events    []firewall.Event `json:"events"`
}

// nflogRig runs a reader of a fake group on ticks the test gives, in the test's synctest bubble. Core's calls come on calls, and each is answered from answers.
type nflogRig struct {
	t           *testing.T
	l           *nflog
	in          chan datagram
	tick, retry chan time.Time
	calls       chan eventsCall
	answers     chan int
	stop        context.CancelFunc
	ended       chan struct{}

	mu      sync.Mutex
	now     time.Time
	openErr error
	opened  int
	lookups []int
	names   map[int]string
	logged  []string
}

func newNflogRig(t *testing.T) *nflogRig {
	r := &nflogRig{t: t, in: make(chan datagram), tick: make(chan time.Time), retry: make(chan time.Time), calls: make(chan eventsCall),
		answers: make(chan int), ended: make(chan struct{}), now: readTime, names: map[int]string{2: "eth0", 3: "eth1"}}
	r.l = newNflog(5, func(ctx context.Context, body []byte) (int, error) {
		var c eventsCall
		if err := json.Unmarshal(body, &c); err != nil {
			t.Errorf("Core cannot read %s: %v", body, err)
		}
		for i := range c.Events {
			if err := c.Events[i].Check(); err != nil {
				t.Errorf("Core would refuse %+v: %v", c.Events[i], err)
			}
		}
		select {
		case r.calls <- c:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
		select {
		case status := <-r.answers:
			return status, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}, func(format string, args ...any) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.logged = append(r.logged, fmt.Sprintf(format, args...))
	})
	r.l.tick, r.l.retry = r.tick, r.retry
	r.l.now = func() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return r.now }
	r.l.ifName = func(index int) (string, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.lookups = append(r.lookups, index)
		if n := r.names[index]; n != "" {
			return n, nil
		}
		return "", errors.New("no such network interface")
	}
	r.l.open = func(group uint16) (source, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.opened++; group != 5 {
			t.Errorf("group %d was opened, want 5", group)
		}
		if r.openErr != nil {
			return nil, r.openErr
		}
		return &fakeGroup{in: r.in, closed: make(chan struct{})}, nil
	}
	ctx, stop := context.WithCancel(context.Background())
	r.stop = stop
	go func() { defer close(r.ended); r.l.run(ctx) }()
	t.Cleanup(func() { stop(); take(t, r.ended, "the reader's end") })
	return r
}

// with changes the rig's platform while nothing reads it.
func (r *nflogRig) with(change func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	change()
}

// give sends v on c and take receives from c; the watchdog fails a stuck run only.
func give[T any](t *testing.T, c chan<- T, v T, what string) {
	t.Helper()
	select {
	case c <- v:
	case <-time.After(time.Minute):
		t.Fatalf("STUCK: nothing took %s within a minute", what)
	}
}

func take[T any](t *testing.T, c <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(time.Minute):
		t.Fatalf("STUCK: %s did not come within a minute", what)
		panic("unreachable")
	}
}

func (r *nflogRig) read(d datagram) { r.t.Helper(); give(r.t, r.in, d, "a datagram") }

// settled returns once the reader is done with every datagram before.
func (r *nflogRig) settled() { r.t.Helper(); r.read(datagram{}) }

func (r *nflogRig) packet(seq uint32, more ...[]byte) {
	r.t.Helper()
	r.read(datagram{b: packetMessage(seq, blockPrefix, join(ip4(6, 0), tcp(2)), more...)})
}

// call is the one call at Core of everything read so far, after a tick, answered with 200. It returns once the sender
// is idle: a packet read before that would go to Core without a tick.
func (r *nflogRig) call() eventsCall {
	r.t.Helper()
	r.settled()
	give(r.t, r.tick, readTime, "a tick")
	c := take(r.t, r.calls, "a call")
	give(r.t, r.answers, http.StatusOK, "Core's answer")
	synctest.Wait()
	return c
}

func (r *nflogRig) logs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.logged)
}

func TestAPacketReachesCoreAsAnEvent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newNflogRig(t)
		r.read(datagram{b: ackMessage(0)})
		r.read(datagram{b: join( // one datagram holds several messages
			packetMessage(0, blockPrefix, join(ip4(6, 0), tcp(2)), attribute(nfulaIfindexOutdev, be32(3)...), attribute(nfulaTimestamp, kernelTime(1770001234, 5)...)),
			packetMessage(1, blockPrefix, join(ip4(6, 0), tcp(2))))})
		r.read(datagram{b: message(unix.NFNL_SUBSYS_ULOG<<8|nfulnlMsgPacket, join([]byte{10, 0, 0, 5}, attribute(nfulaSeq, be32(2)...),
			attribute(nfulaPrefix, []byte("pfB match pfB_Top_v6 destination 7\x00")...), attribute(nfulaIfindexOutdev, be32(3)...), attribute(nfulaPayload, join(ip6(17), udp)...)))})
		forwarded := firewall.Event{Time: time.Unix(1770001234, 5000).UTC(), Rule: firewall.Rule{ID: "1770001234", List: "pfB_Abuse_v4", Side: firewall.Source},
			Action: firewall.Block, Interface: "eth0", Direction: firewall.In, Protocol: firewall.Protocol{Number: 6, Name: "tcp"},
			Source: src4, Destination: dst4, Ports: testPort, TCPFlags: "S"}
		untimed := forwarded
		untimed.Time = readTime
		own := firewall.Event{Time: readTime, Rule: firewall.Rule{ID: "7", List: "pfB_Top_v6", Side: firewall.Destination}, Action: firewall.Match,
			Interface: "eth1", Direction: firewall.Out, Protocol: firewall.Protocol{Number: 17, Name: "udp"}, Source: src6, Destination: dst6, Ports: testPort}
		c := r.call()
		if want := []firewall.Event{forwarded, untimed, own}; !reflect.DeepEqual(c.Events, want) || c.Lost != 0 {
			t.Errorf("Core got %+v and %d lost, want %+v and none", c.Events, c.Lost, want)
		}
		if got := r.logs(); len(got) != 0 {
			t.Errorf("logged %q, want nothing", got)
		}
	})
}

// Every gap in the kernel's numbers is counted, from the first number after the bind on and over their wrap. ENOBUFS is the
// kernel's word that there is one, and not the end of the reading.
func TestTheKernelsLossesAreCounted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newNflogRig(t)
		lost := func(want int, what string) {
			t.Helper()
			if c := r.call(); c.Lost != want {
				t.Errorf("%s: %d lost, want %d", what, c.Lost, want)
			}
		}
		r.packet(3)
		lost(3, "the first packet is the fourth")
		r.packet(4)
		lost(0, "no gap")
		r.read(datagram{err: unix.ENOBUFS})
		r.packet(10)
		lost(5, "after ENOBUFS")
		r.packet(1<<32 - 2) // a number that goes back
		lost(0, "a number from before")
		r.packet(1<<32 - 1)
		r.packet(2)
		lost(2, "a gap over the wrap")
		r.with(func() {
			if r.opened != 1 {
				t.Errorf("the group was bound %d times, want once", r.opened)
			}
		})
	})
}

func TestOnlyTheKernelsMessagesCount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newNflogRig(t)
		r.read(datagram{b: packetMessage(7, blockPrefix, join(ip4(17, 0), udp)), foreign: true})
		r.read(datagram{b: ackMessage(int32(unix.EPERM)), foreign: true})
		r.packet(0)
		if c := r.call(); len(c.Events) != 1 || c.Events[0].Protocol.Name != "tcp" || c.Lost != 0 {
			t.Errorf("Core got %+v and %d lost, want the kernel's packet alone", c.Events, c.Lost)
		}
	})
}

// Scenario: another reader holds the group, which is logged once, and tried again until it is free. The numbers of the new bind
// start again, and a group that is taken away later is logged again.
func TestABusyGroupIsTriedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newNflogRig(t)
		again := func() { t.Helper(); give(t, r.retry, readTime, "a retry") }
		for range 3 {
			r.read(datagram{b: ackMessage(int32(unix.EPERM))})
			again()
		}
		if got := r.logs(); len(got) != 1 || !strings.Contains(got[0], "another reader holds the group, or the Outpost lacks CAP_NET_ADMIN") {
			t.Fatalf("logged %q, want the reason once", got)
		}
		r.read(datagram{b: ackMessage(0)})
		r.packet(0)
		r.read(datagram{err: unix.EBADF})
		again()
		if got := r.logs(); len(got) != 2 {
			t.Fatalf("logged %q, want the new failure too", got)
		}
		r.read(datagram{b: ackMessage(0)})
		r.packet(0)
		if c := r.call(); len(c.Events) != 2 || c.Lost != 0 {
			t.Errorf("Core got %d events and %d lost, want one of each bind and none", len(c.Events), c.Lost)
		}
		r.with(func() { r.openErr = errors.New("no netlink") })
		r.read(datagram{err: unix.EBADF})
		again()
		again() // taken once the failed open was logged
		if got := r.logs(); len(got) != 4 || !strings.Contains(got[3], "no netlink") {
			t.Errorf("logged %q, want the open's failure last", got)
		}
	})
}

// A bind the kernel refuses for another reason is logged with that reason, and tried again.
func TestABindRefusedForAnotherReasonIsTriedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newNflogRig(t)
		r.read(datagram{b: ackMessage(int32(unix.EINVAL))})
		give(t, r.retry, readTime, "a retry")
		r.packet(0)
		if c := r.call(); len(c.Events) != 1 {
			t.Errorf("Core got %d events after the second bind, want 1", len(c.Events))
		}
		if got := r.logs(); len(got) != 1 || !strings.Contains(got[0], unix.EINVAL.Error()) {
			t.Errorf("logged %q, want the kernel's reason once", got)
		}
	})
}

// A message that says it is longer than its datagram is not read: what follows the datagram in the buffer is of an earlier one.
func TestAMessageLongerThanItsDatagramIsNotRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newNflogRig(t)
		r.packet(0)
		r.read(datagram{b: packetMessage(1, blockPrefix, join(ip4(6, 0), tcp(2)))[:24]}) // the buffer still holds the rest of the first
		if c := r.call(); len(c.Events) != 1 || c.Lost != 0 {
			t.Errorf("Core got %d events and %d lost, want the whole message's alone", len(c.Events), c.Lost)
		}
	})
}

// Scenario: Core does not answer. Packets are read on into the queue, the oldest are dropped past its bound, and Core learns how many.
func TestReadingGoesOnWhileCoreIsSlow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newNflogRig(t)
		r.packet(0)
		r.settled()
		give(t, r.tick, readTime, "a tick")
		if c := take(t, r.calls, "the first call"); len(c.Events) != 1 {
			t.Fatalf("the first call has %d events, want 1", len(c.Events))
		}
		seq := uint32(1)
		for seq < eventsend.Queued+8 { // 7 over the bound, in datagrams of many packets as the kernel sends them
			var b []byte
			for ; len(b) < 4000 && seq < eventsend.Queued+8; seq++ {
				b = append(b, packetMessage(seq, blockPrefix, join(ip4(6, 0), tcp(2)))...)
			}
			r.read(datagram{b: b})
		}
		r.settled()
		give(t, r.answers, http.StatusOK, "Core's answer")
		events, lost := 0, 0
		for events < eventsend.Queued {
			c := take(t, r.calls, "a call")
			events, lost = events+len(c.Events), lost+c.Lost
			give(t, r.answers, http.StatusOK, "Core's answer")
		}
		if events != eventsend.Queued || lost != 7 {
			t.Errorf("Core got %d events and %d lost, want %d and 7", events, lost, eventsend.Queued)
		}
	})
}

// A whole call goes to Core without a tick, but not one that Core has not taken: a tick repeats that.
func TestAWholeCallIsSentAtOnceAndAFailedOneAtATick(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newNflogRig(t)
		for seq := range uint32(eventsend.Batch) {
			r.packet(seq)
		}
		first := take(t, r.calls, "a call without a tick")
		give(t, r.answers, http.StatusServiceUnavailable, "Core's answer")
		for seq := range uint32(eventsend.Batch) {
			r.packet(eventsend.Batch + seq)
		}
		r.settled()
		give(t, r.tick, readTime, "a tick") // a call before it would be under way, and nothing takes a tick then
		again := take(t, r.calls, "the repeat")
		give(t, r.answers, http.StatusOK, "Core's answer")
		next := take(t, r.calls, "the call after it")
		give(t, r.answers, http.StatusOK, "Core's answer")
		if len(first.Events) != eventsend.Batch || !reflect.DeepEqual(again, first) || len(next.Events) != eventsend.Batch || next.RequestID == first.RequestID {
			t.Errorf("calls %q, %q and %q with %d, %d and %d events; want a repeat of the first, then another", first.RequestID, again.RequestID,
				next.RequestID, len(first.Events), len(again.Events), len(next.Events))
		}
		if got := r.logs(); len(got) != 1 || !strings.Contains(got[0], "Core cannot take them now") {
			t.Errorf("logged %q, want Core's refusal once", got)
		}
	})
}

func TestAStopEndsACallUnderWay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newNflogRig(t)
		r.packet(0)
		r.settled()
		give(t, r.tick, readTime, "a tick")
		take(t, r.calls, "a call")
		r.stop()
		take(t, r.ended, "the reader's end")
		if got := r.logs(); len(got) != 0 {
			t.Errorf("a stop logged %q, want nothing", got)
		}
	})
}

// A flood asks for a name once, a renamed interface gets its new name later, and one that is gone keeps its last or is named by its index.
func TestInterfaceNamesAreLookedUpOncePerWhile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newNflogRig(t)
		seq := uint32(0)
		named := func(index uint32, want string) {
			t.Helper()
			r.read(datagram{b: packetMessage(seq, blockPrefix, join(ip4(6, 0), tcp(2)), attribute(nfulaIfindexIndev, be32(index)...))})
			seq++
			if c := r.call(); c.Events[0].Interface != want {
				t.Errorf("interface %d is %q, want %q", index, c.Events[0].Interface, want)
			}
		}
		for range 300 {
			r.packet(seq)
			seq++
		}
		r.call()
		r.with(func() {
			if !slices.Equal(r.lookups, []int{2}) {
				t.Errorf("300 packets looked up %v, want interface 2 once", r.lookups)
			}
			r.names[2] = "wan0"
		})
		named(2, "eth0")
		r.with(func() { r.now = r.now.Add(nameKept) })
		named(2, "wan0")
		r.with(func() { delete(r.names, 2); r.now = r.now.Add(nameKept) })
		named(2, "wan0")
		named(9, "if9")
		named(9, "if9")
		r.with(func() {
			if want := []int{2, 2, 2, 9}; !slices.Equal(r.lookups, want) {
				t.Errorf("looked up %v, want %v", r.lookups, want)
			}
		})
	})
}

// A prefix that is not the platform's, or makes an event Core would refuse, makes none, and is logged once.
func TestAPrefixWithoutEventsIsLoggedOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newNflogRig(t)
		long := strings.Repeat("x", 65)
		tcp4 := join(ip4(6, 0), tcp(2))
		bad := []string{"", "pfB", "pfB ", "another rule", "pfb block pfB_A_v4 source 1", "pfB drop pfB_A_v4 source 1", "pfB block pfB_A_v4 left 1",
			"pfB block pfB_A_v4 source", "pfB block pfB_A_v4 source ", "pfB block pfB_A_v4 source 1 ", "pfB block pfB_A_v4 source 1 2",
			"pfB  block pfB_A_v4 source 1", " pfB block pfB_A_v4 source 1", "pfB block  source 1", "pfB block pfB_A,v4 source 1",
			"pfB block pfB_\xff source 1", "pfB block pfB_A_v4 source 1\n", "pfB block " + long + " source 1", "pfB block pfB_A_v4 source " + long}
		seq := uint32(0)
		for range 2 {
			for _, prefix := range bad {
				r.read(datagram{b: packetMessage(seq, prefix, tcp4)})
				seq++
			}
			r.read(datagram{b: packetMessage(seq, "pfB block pfB_Cut_v4 source 1", tcp4[:19])}) // no addresses
			seq++
		}
		r.read(datagram{b: packetMessage(seq, blockPrefix, tcp4)})
		if c := r.call(); len(c.Events) != 1 || c.Events[0].Rule.List != "pfB_Abuse_v4" || c.Lost != 0 {
			t.Errorf("Core got %+v and %d lost, want the one good packet", c.Events, c.Lost)
		}
		got := r.logs()
		if len(got) != len(bad)+1 {
			t.Fatalf("logged %d lines, want %d: %q", len(got), len(bad)+1, got)
		}
		for i, prefix := range bad {
			if !strings.Contains(got[i], fmt.Sprintf("%q", prefix)) {
				t.Errorf("line %d is %q, want it to name %q", i, got[i], prefix)
			}
		}
		for i := range 2 * maxRefused {
			seq++
			r.read(datagram{b: packetMessage(seq, fmt.Sprintf("other %d", i), tcp4)})
		}
		r.settled()
		if got := r.logs(); len(got) != maxRefused+1 || !strings.Contains(got[maxRefused], "the others are not logged") {
			t.Errorf("logged %d lines, want %d prefixes and that there are more", len(got), maxRefused)
		}
	})
}

// The events go to Core's FirewallEvents as they are, and its status comes back.
func TestEventsAreSentToCoresSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "nft") // short: a socket path is at most 107 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "api"))
	if err != nil {
		t.Fatal(err)
	}
	status, got := http.StatusOK, []string{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("the request's body: %v", err)
		}
		got = append(got, r.Method+" "+r.URL.Path+" "+string(b))
		w.WriteHeader(status)
	}))
	srv.Listener = ln
	srv.Start()
	defer srv.Close()
	api := newCoreAPI(ln.Addr().String())
	const body = `{"requestId":"A","lost":0,"events":[{"a":"\u003c"}]}`
	for _, status = range []int{http.StatusOK, http.StatusServiceUnavailable, http.StatusBadRequest} {
		if code, err := api.sendEvents(t.Context(), []byte(body)); code != status || err != nil {
			t.Errorf("sendEvents = %d, %v; want %d", code, err, status)
		}
	}
	if want := slices.Repeat([]string{"POST /v1/FirewallEvents " + body}, 3); !slices.Equal(got, want) {
		t.Errorf("Core got %q, want %q", got, want)
	}
	srv.Close()
	if _, err := api.sendEvents(t.Context(), []byte(body)); err == nil {
		t.Error("a Core that is down took the events")
	}
}

// The kernel's messages are read without a panic however they are cut or built.
func FuzzMessages(f *testing.F) {
	for _, p := range packets {
		f.Add(packetMessage(7, "pfB block pfB_A_v4 source 1", p.packet))
	}
	f.Add(ackMessage(0))
	f.Add(ackMessage(1))
	f.Fuzz(func(t *testing.T, b []byte) {
		l := newNflog(5, nil, func(string, ...any) {})
		l.ifName = func(int) (string, error) { return "eth0", nil }
		l.now = func() time.Time { return time.Unix(1770001234, 0) }
		next := uint32(0)
		_ = l.messages(b, &next)
	})
}
