package dnsbl

import (
	"bufio"
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// ReadPublished reconstructs the DNSBL inputs held by the current manifest. Read the named generations so a feed that
// changed after the last published manifest cannot replace the rows of that manifest during a snapshot rebuild.
func ReadPublished(store *resources.Store) (Set, error) {
	manifest, err := store.Get(ManifestID, nil)
	if err != nil {
		return Set{}, err
	}
	lines, err := publishedMembers(store, memberRow{Resource: ManifestID, Generation: strconv.FormatUint(manifest.Generation, 10)})
	if err != nil {
		return Set{}, err
	}
	type row struct {
		Kind, Domain, BuiltinLogFlag, Feed, Group, LogFlag, Provenance, Mode, Content string
		Position                                                                      int
		Top1m, Top1mEnabled                                                           bool
		memberRow
	}
	var set Set
	var feeds []row
	for _, line := range lines {
		var r row
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return Set{}, fmt.Errorf("%s: %w", ManifestID, err)
		}
		switch r.Kind {
		case "config":
			set.BuiltinLogFlag, set.Top1mEnabled = r.BuiltinLogFlag, r.Top1mEnabled
		case "tld_exclusion":
			set.TLDExclusions = append(set.TLDExclusions, r.Domain)
		case "feed":
			feeds = append(feeds, r)
		case "member":
			switch r.Resource {
			case Top1mID:
				set.Top1m, err = publishedMembers(store, r.memberRow)
			case PSLID:
				var lines []string
				lines, err = publishedMembers(store, r.memberRow)
				if err == nil {
					set.PSL, err = publishedPSL(lines)
				}
			}
			if err != nil {
				return Set{}, err
			}
		}
	}
	slices.SortFunc(feeds, func(a, b row) int { return cmp.Compare(a.Position, b.Position) })
	bodies := make(map[memberRow][]string)
	for _, f := range feeds {
		rows, ok := bodies[f.memberRow]
		if !ok {
			rows, err = publishedMembers(store, f.memberRow)
			if err != nil {
				return Set{}, err
			}
			bodies[f.memberRow] = rows
		}
		set.Feeds = append(set.Feeds, Feed{Name: f.Feed, Group: f.Group, LogFlag: f.LogFlag, Provenance: f.Provenance,
			Mode: f.Mode, Content: f.Content, Top1m: f.Top1m, Rows: rows})
	}
	return set, nil
}

func publishedMembers(store *resources.Store, member memberRow) ([]string, error) {
	generation, err := strconv.ParseUint(member.Generation, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%s generation: %w", member.Resource, err)
	}
	f, _, err := store.Body(member.Resource, generation, resources.PartMembers, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var rows []string
	scan := bufio.NewScanner(f)
	scan.Buffer(nil, resources.MaxMemberLength+1)
	for scan.Scan() {
		rows = append(rows, scan.Text())
	}
	return rows, scan.Err()
}

func publishedPSL(lines []string) ([]byte, error) {
	var icann, private strings.Builder
	for _, line := range lines {
		var r struct{ Section, Rule string }
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return nil, fmt.Errorf("%s: %w", PSLID, err)
		}
		switch r.Section {
		case "icann":
			fmt.Fprintln(&icann, r.Rule)
		case "private":
			fmt.Fprintln(&private, r.Rule)
		}
	}
	return []byte(PSLICANNBegin + "\n" + icann.String() + PSLICANNEnd + "\n" +
		PSLPrivateBegin + "\n" + private.String() + PSLPrivateEnd + "\n"), nil
}
