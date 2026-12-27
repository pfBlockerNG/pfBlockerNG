package feedset

import "strings"

// Move is a feed or Custom Source that the settings know by another ID than before: the upgrade to shared feeds gives a feed of an earlier
// version one (issue #6119), and a sync may give it the catalog's.
type Move struct {
	FromID, ToID     string // as List.ID
	FromStem, ToStem string // as List.Stem
	Kind             string
}

// Moves are the moves that ids asks for, the platform's [before, after] pairs of each type in the order in which they were made: before is a
// header of an earlier version or an ID. A feed that moved twice goes to its last ID at once. One whose last ID is no feed of the settings
// stays as it is, and so does one that the settings have by the ID before.
func Moves(ids map[string][][2]string, settings map[string]map[string]any) []Move {
	var out []Move
	for _, kind := range []string{"ipv4", "ipv6", "dnsbl"} {
		feeds := map[string]bool{}
		for _, f := range list(settings["feeds/"+kind], "feeds") {
			feeds[text(f, "id")] = true
		}
		for i, pair := range ids[kind] {
			from, to := pair[0], pair[1]
			for _, later := range ids[kind][i+1:] {
				if later[0] == to {
					to = later[1]
				}
			}
			if !feeds[to] || feeds[from] || !ValidStem(from) {
				continue
			}
			m := Move{Kind: kind, FromID: kind + ":" + from, FromStem: from, ToID: kind + ":" + to, ToStem: to}
			suffix := map[string]string{"ipv4": "_v4", "ipv6": "_v6"}[kind]
			if header := !strings.Contains(from, "-"); header { // an ID has hyphens
				m.FromID, m.FromStem = m.FromID+suffix, m.FromStem+suffix
			} else if kind == "ipv6" {
				m.FromStem += "-v6"
			}
			if kind == "ipv6" {
				m.ToStem += "-v6"
			}
			out = append(out, m)
		}
	}
	return out
}
