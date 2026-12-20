package crowdsec

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

// The SPOA decisions are kept in Config.DecisionsFile across restarts of Core, so that a new Core answers from them until its first
// pull, as the pf tables keep their bans (#4391).
const (
	savedVersion = 1                // the file's format; a file of another is not used
	saveEvery    = 10 * time.Minute // changes are written at most this often (the whole set: flash wear), and when the bouncer stops
)

type savedFile struct {
	Version   int             `json:"version"`
	LAPI      string          `json:"lapi"` // lapiID of the connection the decisions came from
	Decisions []savedDecision `json:"decisions"`
}

type savedDecision struct {
	Value    string `json:"value"` // an address or a prefix
	Type     string `json:"type"`  // ban or captcha
	Origin   string `json:"origin"`
	Scenario string `json:"scenario"`
	Until    int64  `json:"until"` // Unix seconds when its last decision expires
}

// lapiID names a LAPI connection as SameLAPI compares it, without storing its key.
func lapiID(c *lapiClient) string {
	sum := sha256.Sum256([]byte(c.streamURL + "\n" + c.key))
	return hex.EncodeToString(sum[:])
}

// saved is what the SPOA answers from (buildSPOATrees), with when each value expires, in a fixed order: the same set gives the
// same bytes.
func (s *banSet) saved(secret string) []savedDecision {
	out := []savedDecision{}
	add := func(entries map[string]*banEntry, typ string) {
		for _, e := range entries {
			var until time.Time
			for _, m := range e.ids {
				if m.until.After(until) {
					until = m.until
				}
			}
			m := e.lowestMeta()
			out = append(out, savedDecision{Value: e.key, Type: typ, Origin: redactOrigin(m.origin, secret), Scenario: m.scenario, Until: until.Unix()})
		}
	}
	add(s.entries, "ban")
	add(s.captchas, "captcha")
	slices.SortFunc(out, func(a, b savedDecision) int {
		return cmp.Or(strings.Compare(a.Type, b.Type), strings.Compare(a.Value, b.Value))
	})
	return out
}

// loadSaved has a new bouncer's SPOA answer from the saved decisions that have not expired; with the SPOA off it removes them, which
// would be stale by the time it is turned on. A file it cannot use is logged, and the SPOA starts empty.
func (d *daemon) loadSaved() {
	path := d.cfg.DecisionsFile
	if path == "" {
		return
	}
	if d.spoa == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			d.log.Warn("removing the saved SPOA decisions: {err}", "err", err)
		}
		return
	}
	n, err := d.readSaved(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		d.log.Warn("the saved SPOA decisions are not used: {err}", "err", err)
	default:
		d.log.Info("the SPOA answers from {count} saved decisions until the first pull", "count", n)
	}
}

func (d *daemon) readSaved(path string) (int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var f savedFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	if f.Version != savedVersion {
		return 0, fmt.Errorf("%s: format version %d, not %d", path, f.Version, savedVersion)
	}
	if f.LAPI != lapiID(d.api) {
		return 0, fmt.Errorf("%s: saved from another LAPI address or key", path)
	}
	now := d.now().Unix()
	trees := map[string]*spoa.RadixBuilder[spoaDecision]{"ban": spoa.NewRadixBuilder[spoaDecision](), "captcha": spoa.NewRadixBuilder[spoaDecision]()}
	n := 0
	for _, s := range f.Decisions {
		b, err := parseAddressPrefix(s.Value)
		tree := trees[s.Type]
		if err != nil || tree == nil {
			return 0, fmt.Errorf("%s: a %q decision of %q", path, s.Type, s.Value)
		}
		if s.Until > now {
			tree.Insert(b.prefix, spoaDecision{Remediation: s.Type, Origin: s.Origin, Scenario: s.Scenario}, true)
			n++
		}
	}
	d.spoa.swap(trees["ban"].Build(), trees["captcha"].Build())
	return n, nil
}

// saveDecisions writes the decisions when a pull changed them, at most once every saveEvery unless final (the bouncer stops).
func (d *daemon) saveDecisions(final bool) {
	if !d.unsaved || d.spoa == nil || d.cfg.DecisionsFile == "" || !final && d.now().Sub(d.savedAt) < saveEvery {
		return
	}
	raw, err := json.Marshal(savedFile{Version: savedVersion, LAPI: lapiID(d.api), Decisions: d.bans.saved(d.cfg.APIKey)})
	sum := sha256.Sum256(raw)
	if err == nil && sum == d.savedSum { // a pull may name decisions and change none: no write, and no new wait
		d.unsaved = false
		return
	}
	d.savedAt = d.now()
	if err == nil {
		err = writePrivate(d.cfg.DecisionsFile, raw)
	}
	if err != nil {
		d.log.Error("saving the SPOA decisions: {err}", "err", err)
		return
	}
	d.unsaved, d.savedSum = false, sum
}

// writePrivate replaces path with data, mode 0600, through a temporary file in its folder.
func writePrivate(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path) // CreateTemp made it 0600
}
