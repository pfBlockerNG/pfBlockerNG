//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/userdata"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
	"golang.org/x/sys/unix"
)

// What the kernel is given: the list's addresses as the fewest ranges, by address.
func TestARefillGivesTheKernelTheFewestRanges(t *testing.T) {
	for _, c := range []struct{ name, body, want string }{
		{"nothing", "", ""},
		{"one host", "192.0.2.7\n", "192.0.2.7-192.0.2.7"},
		{"by address, not by text", "10.0.0.1\n192.0.2.7\n9.0.0.0/8\n", "9.0.0.0-9.255.255.255 10.0.0.1-10.0.0.1 192.0.2.7-192.0.2.7"},
		{"next to each other", "10.0.0.0/25\n10.0.0.128/25\n10.0.1.0\n192.0.2.6\n192.0.2.7\n192.0.2.9\n", "10.0.0.0-10.0.1.0 192.0.2.6-192.0.2.7 192.0.2.9-192.0.2.9"},
		{"a line twice", "192.0.2.7\n192.0.2.7\n", "192.0.2.7-192.0.2.7"},
		{"the network's first and last address", "10.0.0.0\n10.0.0.0/8\n10.255.255.255\n11.0.0.1\n", "10.0.0.0-10.255.255.255 11.0.0.1-11.0.0.1"},
		{"networks within networks", "10.0.0.0/16\n10.0.0.0/8\n10.1.0.0/16\n10.1.2.3\n192.0.2.0/25\n192.0.2.0/24\n", "10.0.0.0-10.255.255.255 192.0.2.0-192.0.2.255"},
		{"after a network within a network", "10.0.0.0/8\n10.0.0.1\n11.0.0.0\n", "10.0.0.0-11.0.0.0"},
		{"every address", "0.0.0.0\n0.0.0.0/0\n128.0.0.0/1\n255.255.255.255\n", "0.0.0.0-255.255.255.255"},
		{"every address, in halves", "0.0.0.0/1\n128.0.0.0/1\n", "0.0.0.0-255.255.255.255"},
		{"IPv6", "2001:db8:1::1\n2001:db8::/32\n2001:db9::\nfe80::1\nfe80::/10\n", "2001:db8::-2001:db9:: fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
		{"every IPv6 address", "2001:db8::1\n::/0\nffff::\n", "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
	} {
		got, err := ranges([]byte(c.body))
		var all []string
		for _, r := range got {
			all = append(all, r.first.String()+"-"+r.last.String())
		}
		if s := strings.Join(all, " "); err != nil || s != c.want {
			t.Errorf("%s: %q, %v; want %q", c.name, s, err, c.want)
		}
	}
	if got, err := ranges([]byte("192.0.2.7\nno address\n")); err == nil {
		t.Errorf("a line that is no address = %v; want an error", got)
	}
}

// sentElements is the set and the elements of a message that adds some, each its address, with a ")" after it for an interval's
// end and "..." for a start marked as having none.
func sentElements(t *testing.T, m netlink.Message) (set string, elements []string) {
	t.Helper()
	var each func(kind string, b []byte, f func(typ uint16, b []byte))
	each = func(kind string, b []byte, f func(uint16, []byte)) {
		ad, err := netlink.NewAttributeDecoder(b)
		if err != nil {
			t.Fatalf("the %s: %v", kind, err)
		}
		for ad.Next() {
			f(ad.Type(), ad.Bytes())
		}
		if ad.Err() != nil {
			t.Fatalf("the %s: %v", kind, ad.Err())
		}
	}
	each("message", m.Data[sizeofNfgenmsg:], func(typ uint16, b []byte) {
		switch typ {
		case unix.NFTA_SET_ELEM_LIST_SET:
			set = strings.TrimSuffix(string(b), "\x00")
		case unix.NFTA_SET_ELEM_LIST_ELEMENTS:
			each("elements", b, func(_ uint16, b []byte) {
				key, end := "", ""
				each("element", b, func(typ uint16, b []byte) {
					switch typ {
					case unix.NFTA_SET_ELEM_KEY:
						each("key", b, func(_ uint16, b []byte) {
							a, _ := netip.AddrFromSlice(b)
							key = a.String()
						})
					case unix.NFTA_SET_ELEM_FLAGS:
						if !slices.Equal(b, []byte{0, 0, 0, unix.NFT_SET_ELEM_INTERVAL_END}) {
							t.Errorf("the flags of an element = %v", b)
						}
						end = ")"
					case unix.NFTA_SET_ELEM_USERDATA:
						if !slices.Equal(b, userdata.AppendUint32(nil, userdata.NFTNL_UDATA_SET_ELEM_FLAGS, userdata.NFTNL_UDATA_SET_ELEM_F_INTERVAL_OPEN)) {
							t.Errorf("the user data of an element = %v", b)
						}
						end = "..."
					}
				})
				elements = append(elements, key+end)
			})
		}
	})
	return set, elements
}

// A refill is one batch that names its set alone: the flush, then the ranges, perMessage a message, each range whole in one.
func TestARefillIsOneBatchOfAFlushAndItsRanges(t *testing.T) {
	for name, c := range map[string]struct {
		body     string
		messages []int // the elements of each
	}{
		"none":                          {"", nil},
		"one, up to the last address":   {"255.255.255.0/24\n", []int{1}},
		"one message":                   {hosts("10.0.0.0", perMessage), []int{2 * perMessage}},
		"one more":                      {hosts("10.0.0.0", perMessage+1), []int{2 * perMessage, 2}},
		"IPv6, whose ranges are larger": {hosts("2001:db8::", 2*perMessage+3), []int{2 * perMessage, 2 * perMessage, 6}},
	} {
		t.Run(name, func(t *testing.T) {
			batches := 0
			replace := replaceOverNetlink("inet andaru", nftables.WithTestDial(func(sent []netlink.Message) ([]netlink.Message, error) {
				if len(sent) == 0 {
					return nil, nil
				}
				batches++
				kind := func(m netlink.Message) int { return int(m.Header.Type) }
				if kind(sent[0]) != unix.NFNL_MSG_BATCH_BEGIN || kind(sent[len(sent)-1]) != unix.NFNL_MSG_BATCH_END {
					t.Fatal("the messages are not between a batch's begin and end")
				}
				sent = sent[1 : len(sent)-1]
				if set, elements := sentElements(t, sent[0]); kind(sent[0]) != unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_DELSETELEM || set != "pfB_A" || elements != nil {
					t.Fatalf("the first message is of kind %#x, for %q, with %d elements; want the set flushed", kind(sent[0]), set, len(elements))
				}
				var counts []int
				var all []string
				for _, m := range sent[1:] {
					set, elements := sentElements(t, m)
					if kind(m) != unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWSETELEM || set != "pfB_A" {
						t.Fatalf("a message of kind %#x for %q; want elements of pfB_A", kind(m), set)
					}
					if strings.HasSuffix(elements[0], ")") {
						t.Errorf("a message starts with an interval's end, %s", elements[0])
					}
					counts, all = append(counts, len(elements)), append(all, elements...)
				}
				if !slices.Equal(counts, c.messages) {
					t.Errorf("the messages have %v elements; want %v", counts, c.messages)
				}
				var want []string
				for _, line := range strings.Fields(c.body) {
					if line == "255.255.255.0/24" { // up to the last address: no end, and marked so
						want = append(want, "255.255.255.0...")
						continue
					}
					want = append(want, line, netip.MustParseAddr(line).Next().String()+")")
				}
				if !slices.Equal(all, want) {
					t.Errorf("the elements = %.300v; want %.300v", all, want)
				}
				return nil, nil
			}))
			if err := replace(t.Context(), "pfB_A", []byte(c.body)); err != nil || batches != 1 {
				t.Errorf("the refill = %v in %d batches; want one", err, batches)
			}
		})
	}
}

// The kernel's error number comes through, whichever message it answers: a missing set is told from any other failure.
func TestTheKernelsErrorNumberOfARefillComesThrough(t *testing.T) {
	for _, errno := range []unix.Errno{unix.ENOENT, unix.EEXIST, unix.ENOMEM, unix.ENOBUFS, unix.EPERM} {
		for _, message := range []int{0, 1, 2} { // the batch, the flush, the range
			answered := false
			replace := replaceOverNetlink("inet andaru", nftables.WithTestDial(func(sent []netlink.Message) ([]netlink.Message, error) {
				if len(sent) > 0 {
					return nltest.Error(int(errno), sent[message:message+1])
				}
				answered = true
				return nil, nil
			}))
			err := replace(t.Context(), "pfB_A", []byte("192.0.2.7\n"))
			if !errors.Is(err, errno) || strings.Contains(err.Error(), "\n") {
				t.Errorf("%v for message %d = %v (%v); want the number, on one line", errno, message, err, answered)
			}
		}
	}
}

// A refill whose request ended before the send sends nothing.
func TestARefillOfAnEndedRequestSendsNothing(t *testing.T) {
	replace := replaceOverNetlink("inet andaru", nftables.WithTestDial(func([]netlink.Message) ([]netlink.Message, error) {
		t.Error("something was sent")
		return nil, nil
	}))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, body := range []string{"", "192.0.2.7\n"} {
		if err := replace(ctx, "pfB_A", []byte(body)); !errors.Is(err, context.Canceled) {
			t.Errorf("the refill with %q = %v; want it cancelled", body, err)
		}
	}
}

// A refill whose request ends while it is sent answers what the kernel did.
func TestARefillWhoseRequestEndsDuringTheSendSaysWhatTheKernelDid(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	replace := replaceOverNetlink("inet andaru", nftables.WithTestDial(func([]netlink.Message) ([]netlink.Message, error) {
		cancel()
		return nil, nil
	}))
	if err := replace(ctx, "pfB_A", []byte("192.0.2.7\n")); err != nil || ctx.Err() == nil {
		t.Errorf("the refill = %v, its request ended: %v; want the kernel's success", err, ctx.Err())
	}
}

// The library waits for the kernel's answer with select, which takes no descriptor from FD_SETSIZE on and ends the process: a
// refill that gets one fails before it is sent, and closes it. The test fills the descriptors below in a process of its own.
func TestARefillOnADescriptorOverSelectsLimitFailsBeforeTheSend(t *testing.T) {
	const child = "PFB_NFT_OUTPOST_DESCRIPTORS"
	if os.Getenv(child) == "" {
		cmd := exec.Command(os.Args[0], "-test.run", "^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), child+"=1")
		if out, err := cmd.CombinedOutput(); err != nil || !bytes.Contains(out, []byte("--- PASS: "+t.Name())) {
			t.Fatalf("%v:\n%s", err, out)
		}
		return
	}
	next := func() uintptr {
		f, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f.Fd()
	}
	last := next()
	for last < unix.FD_SETSIZE-1 {
		last = next()
	}
	if err := replaceOverNetlink("inet andaru")(t.Context(), "pfB_A", []byte("192.0.2.7\n")); err == nil || !strings.Contains(err.Error(), "too many open files") {
		t.Errorf("the refill = %v; want it to name the open files", err)
	}
	if got := next(); got != last+1 {
		t.Errorf("the next descriptor after the refill = %d; want %d, the refill's own closed", got, last+1)
	}
}
