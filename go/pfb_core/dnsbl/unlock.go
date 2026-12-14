package dnsbl

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// Unlock is one temporary unlock: the domain, and its type, the label the Alerts page shows and sends back on Lock (#3977:
// Core's set is the page's source of truth). pfB-DNS reads the domain and Lock.
type Unlock struct {
	Domain  string `json:"domain"`
	Type    string `json:"type"`
	Expires int64  `json:"expires,omitempty"` // Unix seconds: the unlock ends at this time (issue #1508)
	// Lock makes it a temporary lock instead (the Alerts page's Relock of a whitelisted domain, issue #1508): pfB-DNS blocks
	// the domain a feed lists though the whitelist allows it, until the expiry.
	Lock bool `json:"lock,omitempty"`
}

// row is u as its manifest row: kind "lock" for a lock, "unlock" otherwise.
func (u Unlock) row() string {
	kind := "unlock"
	if u.Lock {
		kind = "lock"
	}
	return jsonLine(unlockRow{kind, u.Domain, u.Type, u.Expires})
}

type unlockRow struct {
	Kind    string `json:"kind"`
	Domain  string `json:"domain"`
	Type    string `json:"type,omitempty"`
	Expires int64  `json:"expires,omitempty"`
}

// Unlocks are the unlock and lock rows of the current dnsbl/manifest, in row order: the temporary unlocks and locks Core holds. A store that
// holds no manifest holds none.
func Unlocks(store *resources.Store) ([]Unlock, error) {
	_, rows, err := currentManifest(store)
	if errors.Is(err, resources.ErrNotFound) {
		return []Unlock{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []Unlock{}
	for _, line := range rows {
		var r unlockRow
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return nil, err
		}
		if r.Kind == "unlock" || r.Kind == "lock" {
			out = append(out, Unlock{Domain: r.Domain, Type: r.Type, Expires: r.Expires, Lock: r.Kind == "lock"})
		}
	}
	return out, nil
}

// MaxUnlock is the longest an unlock lasts (issue #1508, owner 2026-12-14).
const MaxUnlock = 24 * time.Hour

// LiveUnlocks are the unlocks whose expiry is after now, in their order: an unlock ends at its expiry, and one with no expiry
// has ended.
func LiveUnlocks(unlocks []Unlock, now time.Time) []Unlock {
	live, t := []Unlock{}, now.Unix()
	for _, u := range unlocks {
		if u.Expires > t {
			live = append(live, u)
		}
	}
	return live
}

// SetUnlocks republishes dnsbl/manifest with unlocks as its unlock and lock rows, and its other rows and its metadata as they are
// (issue #4264): the Alerts page's temporary unlocks, which Core holds and pfB-DNS takes through its poll. A DNSBL build
// keeps the unexpired ones (issue #1508). A store that holds no manifest has nothing to unlock in: nothing is
// written, and ok is false. The same unlocks again advance no generation. The caller is the store's one writer (it holds
// the Update gate).
func SetUnlocks(store *resources.Store, unlocks []Unlock) (generation uint64, ok bool, err error) {
	cur, all, err := currentManifest(store)
	if errors.Is(err, resources.ErrNotFound) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	var rows []string
	for _, line := range all {
		var row struct {
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			return 0, false, fmt.Errorf("%s %d: %w", ManifestID, cur.Generation, err)
		}
		if row.Kind != "unlock" && row.Kind != "lock" {
			rows = append(rows, line)
		}
	}
	for _, u := range unlocks {
		rows = append(rows, u.row())
	}
	var raw map[string]json.RawMessage // kept verbatim: the same rows advance no generation
	if err := json.Unmarshal(cur.Metadata, &raw); err != nil {
		return 0, false, fmt.Errorf("%s %d metadata: %w", ManifestID, cur.Generation, err)
	}
	meta := make(map[string]any, len(raw))
	for k, v := range raw {
		meta[k] = v
	}
	if generation, err = store.Publish(ManifestID, rows, meta); err != nil {
		return 0, false, err
	}
	return generation, true, nil
}

// EndUnlock republishes dnsbl/manifest without u, the one temporary unlock or lock Core undoes at its expiry (issue #1508): a
// row with the same domain, type, expiry and kind. tried is whether the manifest held it, so a write was tried. The caller is the
// store's one writer.
func EndUnlock(store *resources.Store, u Unlock) (tried bool, err error) {
	held, err := Unlocks(store)
	if err != nil {
		return false, err
	}
	kept := slices.DeleteFunc(slices.Clone(held), func(h Unlock) bool { return h == u })
	if len(kept) == len(held) {
		return false, nil
	}
	_, _, err = SetUnlocks(store, kept)
	return true, err
}

// currentManifest is the current dnsbl/manifest and its rows; resources.ErrNotFound when the store holds none.
func currentManifest(store *resources.Store) (resources.Reply, []string, error) {
	var cur resources.Reply
	var f *os.File
	for round := 0; f == nil; round++ {
		var err error
		if cur, err = store.Current(ManifestID); err != nil {
			return cur, nil, err
		}
		f, _, err = store.Body(ManifestID, cur.Generation, resources.PartMembers, 0)
		if errors.Is(err, resources.ErrNotFound) && round < 8 {
			continue // a write published the next generation in between: not a store without a manifest
		}
		if err != nil {
			return cur, nil, err
		}
	}
	defer f.Close()
	var rows []string
	lines := bufio.NewScanner(f)
	lines.Buffer(nil, resources.MaxMemberLength+1)
	for lines.Scan() {
		rows = append(rows, lines.Text())
	}
	return cur, rows, lines.Err()
}
