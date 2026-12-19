package dns

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// ssUpstream answers an A or AAAA question with the addresses it holds for the name, SERVFAIL for a name it does not hold.
type ssUpstream map[string][]string

func (u ssUpstream) ask(_ context.Context, wire []byte) []byte {
	var m dnsmessage.Message
	if m.Unpack(wire) != nil || len(m.Questions) != 1 {
		return nil
	}
	q := m.Questions[0]
	m.Response = true
	addrs, ok := u[strings.TrimSuffix(q.Name.String(), ".")]
	if !ok {
		m.RCode = dnsmessage.RCodeServerFailure
	}
	for _, s := range addrs {
		a := netip.MustParseAddr(s)
		h := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60}
		switch {
		case q.Type == dnsmessage.TypeA && a.Is4():
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: a.As4()}})
		case q.Type == dnsmessage.TypeAAAA && a.Is6():
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: a.As16()}})
		}
	}
	reply, _ := m.Pack()
	return reply
}

func requireSafeSearch(t *testing.T, s *safeSearch, when, wantV4, wantV6 string) {
	t.Helper()
	if v4, v6 := s.lookup("safe.example"); v4 != wantV4 || v6 != wantV6 {
		t.Errorf("%s: last good addresses %q %q, want %q %q", when, v4, v6, wantV4, wantV6)
	}
}

func TestSafeSearchKeepsTheLastGoodAddresses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "addresses.json")
	s := newSafeSearch(path, t.Logf)
	requireSafeSearch(t, s, "before any answer", "", "")
	for _, step := range []struct {
		when           string
		upstream       ssUpstream
		wantV4, wantV6 string
	}{
		{"the first answer", ssUpstream{"safe.example": {"198.51.100.1", "198.51.100.2", "2001:db8::1"}}, "198.51.100.1", "2001:db8::1"},
		{"the same addresses in another order", ssUpstream{"safe.example": {"198.51.100.2", "198.51.100.1", "2001:db8::1"}}, "198.51.100.1", "2001:db8::1"},
		{"a failed lookup", ssUpstream{}, "198.51.100.1", "2001:db8::1"},
		{"a blocking upstream's null addresses", ssUpstream{"safe.example": {"0.0.0.0", "::"}}, "198.51.100.1", "2001:db8::1"},
		{"a moved IPv4 address alone", ssUpstream{"safe.example": {"198.51.100.9"}}, "198.51.100.9", "2001:db8::1"},
	} {
		s.refresh(t.Context(), []string{"safe.example"}, step.upstream.ask)
		requireSafeSearch(t, s, step.when, step.wantV4, step.wantV6)
		requireSafeSearch(t, newSafeSearch(path, t.Logf), step.when+", read back by the next Core", step.wantV4, step.wantV6)
	}
}

func TestSafeSearchStartsEmptyFromADamagedFileAndReplacesIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "addresses.json")
	for _, damaged := range []string{"", "null", "[]", `{"safe.example":{"v4":"198.51`, `{"safe.example":{"v4":"not an address"}}`} {
		if err := os.WriteFile(path, []byte(damaged), 0o600); err != nil {
			t.Fatal(err)
		}
		s := newSafeSearch(path, t.Logf)
		requireSafeSearch(t, s, "from "+damaged, "", "")
		s.refresh(t.Context(), []string{"safe.example"}, ssUpstream{"safe.example": {"198.51.100.1"}}.ask)
		requireSafeSearch(t, newSafeSearch(path, t.Logf), "after "+damaged, "198.51.100.1", "")
	}
}

func TestSafeSearchSavesAtTheNextRefreshWhatItCouldNotSave(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "absent")
	s := newSafeSearch(filepath.Join(dir, "addresses.json"), t.Logf)
	up := ssUpstream{"safe.example": {"198.51.100.1"}}
	s.refresh(t.Context(), []string{"safe.example"}, up.ask)
	requireSafeSearch(t, s, "unsaved", "198.51.100.1", "")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s.refresh(t.Context(), []string{"safe.example"}, up.ask)
	requireSafeSearch(t, newSafeSearch(s.path, t.Logf), "once the folder is back", "198.51.100.1", "")
}

func TestSafeSearchResolvesAtStartAtAWakeAndAtATick(t *testing.T) {
	s := newSafeSearch("", t.Logf)
	asked, tick := make(chan struct{}), make(chan time.Time)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.run(ctx, func() []string { asked <- struct{}{}; return nil }, nil, tick)
	}()
	requireAsked := func(when string) {
		t.Helper()
		select {
		case <-asked:
		case <-time.After(30 * time.Second):
			t.Fatalf("the targets are not resolved %s", when)
		}
	}
	requireAsked("at start")
	s.wake()
	requireAsked("at a wake")
	tick <- time.Time{}
	requireAsked("at a tick")
	cancel()
	<-done
}
