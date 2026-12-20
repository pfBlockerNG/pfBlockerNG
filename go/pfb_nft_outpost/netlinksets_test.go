//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
	"golang.org/x/sys/unix"
)

// What the kernel is given: the lines that no other line covers, by address. Lines next to each other stay separate.
func TestARefillLeavesOutOnlyWhatAnotherLineCovers(t *testing.T) {
	for _, c := range []struct{ name, body, want string }{
		{"nothing", "", ""},
		{"one host", "192.0.2.7\n", "192.0.2.7/32"},
		{"by address, not by text", "10.0.0.1\n192.0.2.7\n9.0.0.0/8\n", "9.0.0.0/8 10.0.0.1/32 192.0.2.7/32"},
		{"next to each other", "10.0.0.0/25\n10.0.0.128/25\n192.0.2.6\n192.0.2.7\n", "10.0.0.0/25 10.0.0.128/25 192.0.2.6/32 192.0.2.7/32"},
		{"a line twice", "192.0.2.7\n192.0.2.7\n", "192.0.2.7/32"},
		{"the network's first and last address", "10.0.0.0\n10.0.0.0/8\n10.255.255.255\n11.0.0.0\n", "10.0.0.0/8 11.0.0.0/32"},
		{"networks within networks", "10.0.0.0/16\n10.0.0.0/8\n10.1.0.0/16\n10.1.2.3\n192.0.2.0/25\n192.0.2.0/24\n", "10.0.0.0/8 192.0.2.0/24"},
		{"every address", "0.0.0.0\n0.0.0.0/0\n128.0.0.0/1\n255.255.255.255\n", "0.0.0.0/0"},
		{"IPv6", "2001:db8:1::1\n2001:db8::/32\n2001:db9::\nfe80::1\nfe80::/10\n", "2001:db8::/32 2001:db9::/128 fe80::/10"},
		{"every IPv6 address", "2001:db8::1\n::/0\nffff::\n", "::/0"},
	} {
		got, err := uncovered([]byte(c.body))
		if s := strings.Trim(fmt.Sprint(got), "[]"); err != nil || s != c.want {
			t.Errorf("%s: %q, %v; want %q", c.name, s, err, c.want)
		}
	}
	if got, err := uncovered([]byte("192.0.2.7\nno address\n")); err == nil {
		t.Errorf("a line that is no address = %v; want an error", got)
	}
}

// The address after an entry's last one, where its interval ends: none after the last address of the family.
func TestTheEndOfAnEntryIsTheAddressAfterIt(t *testing.T) {
	for entry, want := range map[string]string{
		"192.0.2.7/32": "192.0.2.8", "192.0.2.255/32": "192.0.3.0", "10.0.0.0/8": "11.0.0.0", "10.0.0.128/25": "10.0.1.0", "0.0.0.0/1": "128.0.0.0",
		"127.255.255.255/32": "128.0.0.0", "255.255.255.254/32": "255.255.255.255", "255.255.255.255/32": "", "255.0.0.0/8": "", "128.0.0.0/1": "", "0.0.0.0/0": "",
		"2001:db8::1/128": "2001:db8::2", "2001:db8::/32": "2001:db9::", "::ffff:ffff/128": "::1:0:0", "ffff::/16": "", "::/0": "",
		"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128": "",
	} {
		got := ""
		if end, ok := netip.AddrFromSlice(after(netip.MustParsePrefix(entry))); ok {
			got = end.String()
		}
		if got != want {
			t.Errorf("after %s = %q; want %q", entry, got, want)
		}
	}
}

// sentElements is the set and the elements of a message that adds some, each its address, an interval's end with a ")" after it.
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
					}
				})
				elements = append(elements, key+end)
			})
		}
	})
	return set, elements
}

// A refill is one batch that names its set alone: the flush, then the entries, perMessage a message, each entry whole in one.
func TestARefillIsOneBatchOfAFlushAndItsEntries(t *testing.T) {
	for name, c := range map[string]struct {
		body     string
		messages []int // the elements of each
	}{
		"none":                           {"", nil},
		"one, up to the last address":    {"255.255.255.0/24\n", []int{1}},
		"one message":                    {hosts("10.0.0.0", perMessage), []int{2 * perMessage}},
		"one more":                       {hosts("10.0.0.0", perMessage+1), []int{2 * perMessage, 2}},
		"IPv6, whose entries are larger": {hosts("2001:db8::", 2*perMessage+3), []int{2 * perMessage, 2 * perMessage, 6}},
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
				entries, err := uncovered([]byte(c.body))
				if err != nil {
					t.Fatal(err)
				}
				for _, p := range entries {
					want = append(want, p.Addr().String())
					if end, ok := netip.AddrFromSlice(after(p)); ok {
						want = append(want, end.String()+")")
					}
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
		for _, message := range []int{0, 1, 2} { // the batch, the flush, the entries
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
