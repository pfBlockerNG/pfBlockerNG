package crowdsec

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

// Scenario (#4300): the bouncer says which ban of its set holds an address, and that it cannot tell before its first pull.
func TestTheBouncerSaysWhichBanHoldsAnAddress(t *testing.T) {
	const more = `{"new":[
	 {"id":9,"origin":"lists","type":"ban","scope":"Range","value":"203.0.113.128/25","duration":"4h","scenario":"narrower"},
	 {"id":10,"origin":"CAPI","type":"captcha","scope":"Ip","value":"192.0.2.9","duration":"4h","scenario":"c"},
	 {"id":11,"origin":"from lapi-key-1","type":"ban","scope":"Ip","value":"192.0.2.10","duration":"4h","scenario":"s"}
	],"deleted":[{"id":1,"origin":"crowdsec","type":"ban","scope":"Ip","value":"198.51.100.10","duration":"4h","scenario":"s"}]}`
	h := newHarness(t, ok(startupBody), ok(more))
	h.cfg.APIKey = "lapi-key-1"
	b := &Bouncer{d: h.d}
	if ban, known := b.Banned(netip.MustParseAddr("203.0.113.9")); known || ban.Entry.IsValid() {
		t.Errorf("before the first pull: %+v, known %t", ban, known)
	}
	if err := h.d.pull(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ban, _ := b.Banned(netip.MustParseAddr("198.51.100.10")); ban.Entry.String() != "198.51.100.10/32" {
		t.Errorf("after the first pull: %+v", ban)
	}
	if err := h.d.pull(context.Background()); err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]string{
		"203.0.113.9":       "203.0.113.0/24 crowdsec s",
		"203.0.113.200":     "203.0.113.0/24 crowdsec s",
		"198.51.100.11":     "198.51.100.11/32 cscli manual",
		"198.51.100.10":     "invalid Prefix  ", // deleted
		"192.0.2.9":         "invalid Prefix  ", // a captcha is in no table
		"192.0.2.10":        "192.0.2.10/32 (hidden) s",
		"2001:db8:beef::77": "2001:db8:beef::/48 crowdsec s",
		"2001:db8::1":       "invalid Prefix  ",
	} {
		ban, known := b.Banned(netip.MustParseAddr(addr))
		if got := ban.Entry.String() + " " + ban.Origin + " " + ban.Scenario; got != want || !known {
			t.Errorf("%s: %q, known %t; want %q", addr, got, known, want)
		}
	}
}

// Scenario (#4300): Core asks about a ban while the bouncer takes a pull's decisions.
func TestABanIsAskedAboutDuringAPull(t *testing.T) {
	h := newHarness(t, ok(startupBody), ok(emptyDelta), ok(startupBody), ok(emptyDelta))
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 1000 {
			(&Bouncer{d: h.d}).Banned(netip.MustParseAddr("203.0.113.9"))
		}
	}()
	for range 4 {
		if err := h.d.pull(context.Background()); err != nil {
			t.Error(err)
		}
	}
	<-done
}

// Scenario (#4300): what the bouncer knows says nothing about a table that it could not write, until a later pull has repaired that table.
func TestABanIsNotKnownWhileItsTableCouldNotBeWritten(t *testing.T) {
	h := newHarness(t, ok(startupBody), ok(emptyDelta))
	h.pf.failOn = func(c tablesCall) error {
		if c.op == "replace" && c.table == "crowdsec_v4" {
			return errors.New("the table is refused")
		}
		return nil
	}
	b := &Bouncer{d: h.d}
	known := func() (v4, v6 bool) {
		if err := h.d.pull(context.Background()); err != nil {
			t.Fatal(err)
		}
		_, v4 = b.Banned(netip.MustParseAddr("203.0.113.9"))
		_, v6 = b.Banned(netip.MustParseAddr("2001:db8::1"))
		return v4, v6
	}
	if v4, v6 := known(); v4 || !v6 {
		t.Errorf("the IPv4 table was refused: known %t for IPv4, %t for IPv6", v4, v6)
	}
	h.pf.failOn = nil
	if v4, v6 := known(); !v4 || !v6 {
		t.Errorf("repaired: known %t for IPv4, %t for IPv6", v4, v6)
	}
}
