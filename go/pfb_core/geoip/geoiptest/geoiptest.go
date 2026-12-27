// Package geoiptest writes the small MaxMind DB files that the tests of the ASN data read.
package geoiptest

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

// WriteASN writes a database shaped like IPinfo's asn.mmdb to path. Each line of rows is a range of addresses, its AS and the name of that
// AS: "198.51.100.0,198.51.100.255,AS64500,Example, Inc.". The name is the rest of the line, and may be left out. Where ranges overlap,
// the smaller network has the address, as in every such database.
func WriteASN(t testing.TB, path, rows string) {
	t.Helper()
	type network struct {
		prefix netip.Prefix
		record [][2]string
	}
	var networks []network
	for row := range strings.Lines(rows) {
		field := strings.SplitN(strings.TrimSuffix(row, "\n"), ",", 4)
		if len(field) < 3 {
			t.Fatalf("row %q: a start, an end and an AS are needed", row)
		}
		name := ""
		if len(field) == 4 {
			name = field[3]
		}
		for _, p := range prefixes(netip.MustParseAddr(field[0]), netip.MustParseAddr(field[1])) {
			networks = append(networks, network{p, [][2]string{{"asn", field[2]}, {"name", name}, {"domain", "as.example"}}})
		}
	}
	slices.SortStableFunc(networks, func(a, b network) int { return bits(a.prefix) - bits(b.prefix) })

	tree := [][2]int{{}} // a child is 0 (nothing), the number of a node, or -1-<the offset of a record>
	var data bytes.Buffer
	for _, n := range networks {
		leaf := -1 - data.Len()
		writeMap(&data, len(n.record))
		for _, kv := range n.record {
			writeString(&data, kv[0])
			writeString(&data, kv[1])
		}
		at, addr := 0, treeAddr(n.prefix.Addr())
		for i := range bits(n.prefix) {
			side := int(addr[i/8] >> (7 - i%8) & 1)
			if i == bits(n.prefix)-1 {
				tree[at][side] = leaf
				break
			}
			if next := tree[at][side]; next <= 0 { // nothing or a wider network's record: both halves start with it
				tree = append(tree, [2]int{next, next})
				tree[at][side] = len(tree) - 1
			}
			at = tree[at][side]
		}
	}
	var out bytes.Buffer
	for _, node := range tree {
		for _, child := range node {
			switch {
			case child == 0:
				child = len(tree)
			case child < 0:
				child = len(tree) + 16 + (-1 - child)
			}
			binary.Write(&out, binary.BigEndian, uint32(child))
		}
	}
	out.Write(make([]byte, 16))
	out.Write(data.Bytes())
	out.WriteString("\xab\xcd\xefMaxMind.com")
	writeMap(&out, 6)
	for key, n := range map[string]uint16{"binary_format_major_version": 2, "binary_format_minor_version": 0, "record_size": 32, "ip_version": 6} {
		writeString(&out, key)
		out.WriteByte(5<<5 | 2) // a uint16 of two bytes
		binary.Write(&out, binary.BigEndian, n)
	}
	writeString(&out, "node_count")
	out.WriteByte(6<<5 | 4) // a uint32 of four bytes
	binary.Write(&out, binary.BigEndian, uint32(len(tree)))
	writeString(&out, "database_type")
	writeString(&out, "test ASN")
	// renamed into place as a download is, so that it is another file than the one before it
	if err := os.WriteFile(path+".new", out.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
}

// DamageTree points the last network, in address order, of the ASN database at path at a record outside the file. path has a network.
func DamageTree(t testing.TB, path string) {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	nodes := uint32((bytes.Index(body, []byte("\xe3Casn")) - 16) / 8) // the first record is after the tree and 16 bytes of zero
	for node := uint32(0); ; {
		at := node*8 + 4
		if node = binary.BigEndian.Uint32(body[at:]); node == nodes { // nothing on the right
			at -= 4
			node = binary.BigEndian.Uint32(body[at:])
		}
		if node > nodes {
			binary.BigEndian.PutUint32(body[at:], 1<<31-1)
			break
		}
	}
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatal(err)
	}
}

// bits is the length of p in the tree, which holds the IPv4 addresses as ::/96.
func bits(p netip.Prefix) int { return p.Bits() + 128 - p.Addr().BitLen() }

func treeAddr(a netip.Addr) [16]byte {
	if a.Is4() {
		b := a.As4()
		return [16]byte{12: b[0], b[1], b[2], b[3]}
	}
	return a.As16()
}

// prefixes are the networks that make the range from first to last.
func prefixes(first, last netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for a := first; a.IsValid() && a.Compare(last) <= 0; {
		for n := 0; ; n++ {
			p := netip.PrefixFrom(a, n)
			if end := lastOf(p); p.Masked() == p && end.Compare(last) <= 0 {
				out, a = append(out, p), end.Next()
				break
			}
		}
	}
	return out
}

func lastOf(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// writeMap opens a map of n pairs, fewer than 29.
func writeMap(w *bytes.Buffer, n int) { w.WriteByte(7<<5 | byte(n)) }

func writeString(w *bytes.Buffer, s string) {
	switch n := len(s); {
	case n < 29:
		w.WriteByte(2<<5 | byte(n))
	case n < 29+256:
		w.Write([]byte{2<<5 | 29, byte(n - 29)})
	default: // up to 65,820 bytes
		w.Write([]byte{2<<5 | 30, byte((n - 285) >> 8), byte(n - 285)})
	}
	w.WriteString(s)
}
