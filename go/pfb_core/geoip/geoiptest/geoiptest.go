// Package geoiptest writes the small MaxMind DB files that the tests of the ASN and country data read.
package geoiptest

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"maps"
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
	var networks []Network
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
			networks = append(networks, Network{p, map[string]any{"asn": field[2], "name": name, "domain": "as.example"}})
		}
	}
	Write(t, path, nil, networks)
}

// places are the countries and the continents that WriteCountries knows.
var places = map[string]struct {
	id                                     int
	en, fr, code, continentEn, continentFr string
}{
	"US":      {6252001, "United States", "États-Unis", "NA", "North America", "Amérique du Nord"},
	"CA":      {6251999, "Canada", "Canada", "NA", "North America", "Amérique du Nord"},
	"CN":      {1814991, "China", "Chine", "AS", "Asia", "Asie"},
	"DE":      {2921044, "Germany", "Allemagne", "EU", "Europe", "Europe"},
	"RU":      {2017370, "Russia", "Russie", "EU", "Europe", "Europe"},
	"6255147": {6255147, "", "", "AS", "Asia", "Asie"},
	"6255148": {6255148, "", "", "EU", "Europe", "Europe"},
}

// WriteCountries writes a database shaped like GeoLite2-Country.mmdb to path, with English and French names. Each line of rows is a network,
// the country it is located in, the country it is registered in, and "proxy" or "satellite" for such a network: "3.0.0.0/15,US,US". Any of
// the last three may be empty or left out. The locations 6255147 (Asia) and 6255148 (Europe) name a continent alone.
func WriteCountries(t testing.TB, path, rows string) {
	t.Helper()
	var networks []Network
	for row := range strings.Lines(rows) {
		field := append(strings.Split(strings.TrimSpace(row), ","), "", "", "")
		record := map[string]any{}
		country := func(code string) map[string]any {
			p, ok := places[code]
			if !ok {
				t.Fatalf("row %q: no country %q", row, code)
			}
			return map[string]any{"geoname_id": p.id, "iso_code": code, "names": map[string]any{"en": p.en, "fr": p.fr}}
		}
		if code := field[1]; code != "" {
			located := country(code)
			p := places[code]
			record["continent"] = map[string]any{"code": p.code, "geoname_id": 6255146, "names": map[string]any{"en": p.continentEn, "fr": p.continentFr}}
			if p.en == "" {
				record["continent"].(map[string]any)["geoname_id"] = p.id
			} else {
				record["country"] = located
			}
		}
		if code := field[2]; code != "" {
			record["registered_country"] = country(code)
		}
		switch field[3] {
		case "proxy":
			record["traits"] = map[string]any{"is_anonymous_proxy": true}
		case "satellite":
			record["traits"] = map[string]any{"is_satellite_provider": true}
		}
		networks = append(networks, Network{netip.MustParsePrefix(field[0]), record})
	}
	Write(t, path, []any{"en", "fr"}, networks)
}

// WriteLite writes a database shaped like IPinfo Lite to path. Each line of rows is a network, its country and its AS: "3.0.0.0/15,US,AS64500".
func WriteLite(t testing.TB, path, rows string) {
	t.Helper()
	var networks []Network
	for row := range strings.Lines(rows) {
		field := strings.Split(strings.TrimSpace(row), ",")
		if len(field) != 3 {
			t.Fatalf("row %q: a network, a country and an AS are needed", row)
		}
		networks = append(networks, Network{netip.MustParsePrefix(field[0]), map[string]any{"country": "Name of " + field[1], "country_code": field[1],
			"continent": "A continent", "continent_code": "XX", "asn": field[2], "as_name": "Example, Inc.", "as_domain": "as.example"}})
	}
	Write(t, path, []any{"en"}, networks)
}

// Network is a network of a database and its record.
type Network struct {
	Prefix netip.Prefix
	Record any // a map[string]any, a []any, a string, a bool, or a number below 2^32
}

// Write writes a database of the networks to path, with names in the languages. Where networks overlap, the smaller one has the address.
func Write(t testing.TB, path string, languages []any, networks []Network) {
	t.Helper()
	networks = slices.Clone(networks)
	slices.SortStableFunc(networks, func(a, b Network) int { return bits(a.Prefix) - bits(b.Prefix) })

	tree := [][2]int{{}} // a child is 0 (nothing), the number of a node, or -1-<the offset of a record>
	var data bytes.Buffer
	offsets := map[string]int{} // equal records are one, as in every such database
	for _, n := range networks {
		var record bytes.Buffer
		writeValue(t, &record, n.Record)
		offset, ok := offsets[record.String()]
		if !ok {
			offset = data.Len()
			offsets[record.String()] = offset
			data.Write(record.Bytes())
		}
		leaf := -1 - offset
		at, addr := 0, treeAddr(n.Prefix.Addr())
		for i := range bits(n.Prefix) {
			side := int(addr[i/8] >> (7 - i%8) & 1)
			if i == bits(n.Prefix)-1 {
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
	writeValue(t, &out, map[string]any{"binary_format_major_version": 2, "binary_format_minor_version": 0, "record_size": 32, "ip_version": 6,
		"node_count": len(tree), "database_type": "test", "languages": languages, "build_epoch": int(crc32.ChecksumIEEE(data.Bytes()))}) // others for other data
	// renamed into place as a download is, so that it is another file than the one before it
	if err := os.WriteFile(path+".new", out.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
}

// DamageTree points the last network, in address order, of the database at path at a record outside the file. path has a network.
func DamageTree(t testing.TB, path string) {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	nodes := binary.BigEndian.Uint32(body[bytes.LastIndex(body, []byte("node_count"))+len("node_count")+1:])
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

// ShareTree writes a database to path whose last 24 nodes have the next one on both sides, so a few hundred bytes hold 2^24 networks. write
// writes one of the network 1.0.0.0/24 alone.
func ShareTree(t testing.TB, path string, write func(t testing.TB, path, rows string), rows string) {
	t.Helper()
	write(t, path, rows)
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for node := 120 - 24; node < 120; node++ {
		at := node * 8
		child := min(binary.BigEndian.Uint32(body[at:]), binary.BigEndian.Uint32(body[at+4:]))
		if node == 119 { // the record, beside nothing
			child = max(binary.BigEndian.Uint32(body[at:]), binary.BigEndian.Uint32(body[at+4:]))
		}
		binary.BigEndian.PutUint32(body[at:], child)
		binary.BigEndian.PutUint32(body[at+4:], child)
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

func writeValue(t testing.TB, w *bytes.Buffer, v any) {
	t.Helper()
	switch v := v.(type) {
	case map[string]any:
		writeControl(w, 7, len(v))
		for _, key := range slices.Sorted(maps.Keys(v)) {
			writeValue(t, w, key)
			writeValue(t, w, v[key])
		}
	case []any:
		writeControl(w, 11, len(v))
		for _, item := range v {
			writeValue(t, w, item)
		}
	case string:
		writeControl(w, 2, len(v))
		w.WriteString(v)
	case bool:
		size := 0
		if v {
			size = 1
		}
		writeControl(w, 14, size)
	case float64: // a number of a JSON fixture
		writeValue(t, w, int(v))
	case int:
		writeControl(w, 6, 4)
		binary.Write(w, binary.BigEndian, uint32(v))
	default:
		t.Fatalf("no value of a database: %T", v)
	}
}

// writeControl writes the type and the size, up to 65,820, that come before a value.
func writeControl(w *bytes.Buffer, kind, size int) {
	first, ext := byte(kind)<<5, []byte(nil)
	if kind > 7 {
		first, ext = 0, []byte{byte(kind - 7)}
	}
	switch {
	case size < 29:
		w.Write(append([]byte{first | byte(size)}, ext...))
	case size < 29+256:
		w.Write(append(append([]byte{first | 29}, ext...), byte(size-29)))
	default:
		w.Write(append(append([]byte{first | 30}, ext...), byte((size-285)>>8), byte(size-285)))
	}
}
