package decider

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
)

// A regex or match-all rule preserves its action and options. Classifying the canonical options is idempotent.
func FuzzABPRegexRule(f *testing.F) {
	for _, line := range []string{"/ads[0-9]/", "@@/ads/$important", `/a\/b/$badfilter,important`, "/ads/$third-party", "/a/$b/$important", "||example.com^", "/ads/$denyallow=skip.example.org", "*$denyallow=example.*", "@@*$important,denyallow=net", "$denyallow=net", "example.org^|$denyallow=skip.example.org"} {
		f.Add(line)
	}
	f.Fuzz(func(t *testing.T, line string) {
		kind, inner, opts, ok := dnsblParseAbpRegex(line)
		if !ok {
			return
		}
		prefix := map[string]string{DNSBL_KIND_ALLOW: "@@", DNSBL_KIND_BLOCK: ""}[kind]
		rule := prefix + "/" + inner + "/"
		anchor, _, conditional := strings.Cut(line, "$")
		shorthand := conditional && !strings.HasPrefix(strings.TrimPrefix(line, "@@"), "/")
		if shorthand {
			rule = anchor
		}
		if inner == "" || !shorthand && strings.Contains(opts, "/$") || line != rule+"$"+opts && (line != rule || opts != "") {
			t.Fatalf("%q reads as %s of %q with the options %q", line, kind, inner, opts)
		}
		kept, exclusions, important, badfilter, ok := dnsblClassifyOptions(opts)
		if !ok {
			return
		}
		denyAllowOption := "denyallow=" + strings.Join(exclusions, "|")
		if slices.Contains(kept, "important") != important ||
			(len(exclusions) > 0) != slices.Contains(kept, denyAllowOption) ||
			slices.ContainsFunc(kept, func(opt string) bool { return opt != "important" && opt != denyAllowOption }) ||
			badfilter && !strings.Contains(opts, "badfilter") {
			t.Fatalf("the options %q read as %q, important %t, badfilter %t", opts, kept, important, badfilter)
		}
		again, _, imp, bad, ok := dnsblClassifyOptions(strings.Join(kept, ","))
		if !ok || imp != important || bad || !slices.Equal(again, kept) {
			t.Fatalf("the kept options %q of %q read as %q", kept, opts, again)
		}
	})
}

// A reply to a UDP client is as it was, or cut to the query's question under its id with TC set; either way the client can take it.
func FuzzFitUDP(f *testing.F) {
	query := []byte("\x00\x07\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01")
	edns := append(bytes.Clone(query), 0, 0, 41, 4, 0, 0, 0, 0x80, 0, 0, 0)
	edns[11] = 1
	for _, q := range [][]byte{query, edns} {
		for _, size := range []uint16{512, 513, 1024, 1025, 1232, 1233, 65535} {
			f.Add(q, uint16(0x8180), size)
		}
	}
	f.Fuzz(func(t *testing.T, query []byte, flags, size uint16) {
		q, err := dnswire.Parse(query)
		if err != nil || len(q.Questions) != 1 || size < 12 {
			return // the gateway answers these itself
		}
		reply := make([]byte, size)
		copy(reply, query[:2])
		binary.BigEndian.PutUint16(reply[2:], flags|dnswire.QR)
		out := FitUDP(query, reply)
		limit := 512 // what every client takes (RFC 1035 4.2.1)
		if i := slices.IndexFunc(q.Additional, func(rr dnswire.RR) bool { return rr.Rtype == dnswire.TYPE_OPT }); i >= 0 {
			limit = min(max(int(q.Additional[i].Rclass), 512), 1232) // RFC 6891 6.2.3, and no more than pfB-DNS's own size
		}
		if len(out) > limit {
			t.Fatalf("a client of %x that takes %d bytes gets %d", query, limit, len(out))
		}
		if bytes.Equal(out, reply) {
			return
		}
		m, err := dnswire.Parse(out)
		if err != nil || int(size) <= limit || m.ID != q.ID || m.Flags != flags|dnswire.QR|dnswire.TC || !slices.Equal(m.Questions, q.Questions) || len(m.Answers)+len(m.Authority) != 0 {
			t.Fatalf("a reply of %d bytes to %x was cut to %x (%v)", size, query, out, err)
		}
	})
}
