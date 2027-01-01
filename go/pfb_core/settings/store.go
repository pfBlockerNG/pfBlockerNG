package settings

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"
)

// FieldError names one field at fault: "<projection>.<field>", a projection id, or a parameter.
// Message is for people; Code says the same to a program, with the Params its text needs (reasons.go). Both are Core's own: an
// adapter's reply cannot set them.
type FieldError struct {
	Field   string
	Message string
	Code    string         `json:"-"`
	Params  map[string]any `json:"-"`
}

// ValidationError rejects a change set or request whole: nothing was changed.
type ValidationError struct{ Fields []FieldError }

func (e *ValidationError) Error() string {
	return fmt.Sprintf("%d invalid settings, first {%s %s}", len(e.Fields), e.Fields[0].Field, e.Fields[0].Message)
}

// ConflictError refuses a call the store's state does not allow: a backend that refuses a write over a configuration that
// moved, a second initialization, or a save before the first.
type ConflictError struct{ Message string }

func (e *ConflictError) Error() string { return e.Message }

// ProjectionValue is one projection as a read shows it: a secret field is {"present": bool}, never its value.
type ProjectionValue struct {
	ResourceID string         `json:"resourceId"`
	Generation uint64         `json:"generation"`
	Value      map[string]any `json:"value"`
}

// Snapshot is what GetSettings answers.
type Snapshot struct {
	Initialized bool              `json:"initialized"`
	Revision    uint64            `json:"revision"`
	Projections []ProjectionValue `json:"projections"`
}

// Result is what an accepted Initialize (every projection) or Save (the projections whose value changed) answers.
type Result struct {
	Revision    uint64            `json:"revision"`
	Projections []ProjectionValue `json:"projections"`
}

// Store is Core's settings in memory, loaded from a Backend; it is safe for concurrent use and every call sees one whole
// revision. Initialize, Save and Reload hold wmu across their backend call and mu only to swap the state in, so a slow
// backend never blocks Get or Validate.
type Store struct {
	wmu          sync.Mutex
	mu           sync.Mutex // guards the state below; it changes only with wmu and mu both held
	backend      Backend
	schema       Schema
	initialized  bool
	revision     uint64
	values       map[string]map[string]any // projection → field → value; replaced whole, never changed in place
	pendingToken json.RawMessage           // Stored.PendingToken of the last read
	pendingApply bool                      // Stored.PendingApply of the last read
	fileToken    string                    // Stored.FileToken of the last read
	feedIDs      map[string][][2]string    // Stored.FeedIDs of the last read
	lifecycle    [2]string                 // Stored.Lifecycle and Stored.PkgOp of the last read
	renamed      Renamed                   // what the last read sanitised (nil: nothing); every write names it until a read finds none
	notifier     Notifier                  // nil: no one is told
	nmu          sync.Mutex                // held across a call of the notifier, so that the last one told is the latest
	faults       []string                  // what the last load left out
	reported     []string                  // what the host finds wrong (Report)
	refuse       Refusal                   // nil: the host refuses nothing
	data         DataCheck                 // UseData
	notified     *[]string                 // the faults the notifier last took (at start: none)
	watch        []func()                  // who is told a revision moved
	catalog      feedbundle.Catalog        // what GetClear takes from the feeds catalog
	// applySettings is Stored.ApplySettings of the last read
	applySettings []byte
}

// UseCatalog has GetClear answer the settings as an Update runs them with the feeds catalog c (#5692): fromCatalog. What the store holds
// stays as stored.
func (s *Store) UseCatalog(c feedbundle.Catalog) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.catalog = c
}

// byEachName adds to the sets of the credentials projection the names they lack. The value under a new name is the one in force.
func byEachName(sets []any, fields map[string]map[string][]string) {
	for _, item := range sets {
		set := item.(map[string]any)
		values, _ := set["values"].([]any)
		held := map[string]any{}
		for _, v := range values {
			held[v.(map[string]any)["name"].(string)] = v.(map[string]any)["value"]
		}
		id, _ := set["id"].(string)
		for name, former := range fields[id] {
			names := append([]string{name}, former...)
			i := slices.IndexFunc(names, func(n string) bool { _, ok := held[n]; return ok })
			if i < 0 {
				continue
			}
			for _, n := range names {
				if _, ok := held[n]; !ok {
					values = append(values, map[string]any{"name": n, "value": held[names[i]]})
				}
			}
		}
		set["values"] = values
	}
}

// Load reads b once. An empty FileBackend is an uninitialized Core; a configuration that does not read whole under schema
// is an error, never an uninitialized Core.
func Load(b Backend, schema Schema) (*Store, error) { return LoadOn(Platform{Settings: b}, schema) }

// Open is Load over the FileBackend of the state directory dir.
func Open(dir string, schema Schema) (*Store, error) { return Load(NewFileBackend(dir), schema) }

// fetch replaces the state with what the backend holds now; on any error the state is as it was. A value the load sanitised
// (Field.Sanitize) is written back once, and the state is what the backend then holds; a write-back the backend refuses
// leaves the sanitised values at the stored revision, and the next load writes them again. The notifier is told what it left out.
// With quarterHour it can take in less: see load.
func (s *Store) fetch(ctx context.Context, quarterHour bool) error {
	if err := s.load(ctx, true, quarterHour); err != nil {
		return err
	}
	s.Notify(ctx)
	return nil
}

// load is fetch without its notice. With quarterHour (ReloadScheduled) it takes in only the off switch while that is on.
func (s *Store) load(ctx context.Context, writeBack, quarterHour bool) error {
	stored, err := s.backend.Read(ctx)
	if err != nil {
		return err
	}
	var r read
	if stored.Initialized {
		if r = readDocument(s.schema, stored.Projections, stored.Projections, nil); r.errs != nil {
			return fmt.Errorf("the stored settings are not valid: %s: %s", r.errs[0].Field, r.errs[0].Message)
		}
		if r.unknown != nil {
			return fmt.Errorf("the stored settings hold projection %s, which this Core does not know", r.unknown[0])
		}
	}
	if quarterHour && s.initialized && r.values["ingest"]["scheduledWorkDisabled"] == true { // the caller holds wmu
		held := maps.Clone(s.values)
		for _, id := range []string{"ingest", "maintenance"} {
			held[id] = cloneValues(held[id])
			held[id]["scheduledWorkDisabled"] = r.values[id]["scheduledWorkDisabled"]
		}
		// Not set, which tells the watchers: one that reads the configuration itself would take in the rest of the change.
		s.mu.Lock()
		s.values = held
		s.mu.Unlock()
		return nil
	}
	if writeBack && renamesAny(r.renamed) {
		if _, err := s.backend.Write(ctx, stored.Revision, r.values, r.renamed); err == nil {
			return s.load(ctx, false, quarterHour)
		}
	}
	s.set(stored.Initialized, stored.Revision, r.values)
	s.mu.Lock()
	s.pendingToken, s.pendingApply, s.renamed = stored.PendingToken, stored.PendingApply, nil
	s.applySettings = stored.ApplySettings
	s.lifecycle = [2]string{stored.Lifecycle, stored.PkgOp}
	s.feedIDs = stored.FeedIDs
	if len(r.renamed) > 0 {
		s.renamed = r.renamed
	}
	s.fileToken = stored.FileToken
	s.faults = messages(r.faults)
	if stored.TokenFault != "" {
		s.faults = append(s.faults, stored.TokenFault)
	}
	s.mu.Unlock()
	return nil
}

// read is what a load makes of a whole stored document: its values, what it sanitised, the faults it notifies, its field
// errors, and the projections (sorted) the schema does not know.
type read struct {
	values  map[string]map[string]any
	renamed Renamed
	faults  []*reason.Reason
	errs    []FieldError
	unknown []string
	left    leftOut
}

// leftOut is where a load left rows out of each list, by the list's path: the places, ascending, in the document it was given.
type leftOut map[string][]int

// index is the place in the document of the row at i of the list it read.
func (l leftOut) index(list string, i int) int {
	for _, gone := range l[list] {
		if gone <= i {
			i++
		}
	}
	return i
}

// under is under(prefix, errs), each field, a path Core's own checks made from the lists read, naming the rows of the document.
func (l leftOut) under(prefix string, errs []FieldError) []FieldError {
	errs = under(prefix, errs)
	if len(l) == 0 {
		return errs
	}
	for i, e := range errs {
		path, rest := prefix, strings.TrimPrefix(e.Field, prefix)
		for {
			list, after, _ := strings.Cut(rest, "[")
			index, more, ok := strings.Cut(after, "]")
			n, err := strconv.Atoi(index)
			if !ok || err != nil {
				break
			}
			path += list
			path, rest = fmt.Sprintf("%s[%d]", path, l.index(path, n)), more
		}
		errs[i].Field = path + rest
	}
	return errs
}

// readDocument reads projections, a backend's whole document, under schema: a projection or field it does not hold is its
// default, a retired field is dropped, a legacy token read as its current value, and anything else schema does not know is an
// error, as dropping a stored setting needs a migration. A value is sanitised or converted only
// where stored, the document in force, holds it in the same place. A load gives projections themselves as stored, and no
// inForce: it adds no item, so no list item is held to its Admit. With inForce, what a load makes of stored, an added one is.
func readDocument(schema Schema, projections, stored map[string]map[string]json.RawMessage, inForce map[string]map[string]any) read {
	r := read{values: make(map[string]map[string]any, len(schema.Projections)), renamed: Renamed{}, left: leftOut{}}
	for _, p := range schema.Projections {
		z := newSanitizer(p, projections[p.ID])
		base := defaults(p)
		if inForce != nil {
			base = inForce[p.ID]
		}
		v, errs := applyAs(p, base, upgraded(p, projections[p.ID], stored[p.ID], z), p.ID, inForce != nil, true, z.left)
		r.errs = append(r.errs, errs...)
		r.values[p.ID] = v
		if len(z.renamed) > 0 {
			r.renamed[p.ID] = z.renamed
		}
		r.faults = append(r.faults, z.faults...)
		maps.Copy(r.left, z.left)
	}
	for _, id := range slices.Sorted(maps.Keys(projections)) {
		if _, ok := r.values[id]; !ok {
			r.unknown = append(r.unknown, id)
		}
	}
	return r
}

// Check is a load's verdict on projections, a candidate for a backend's whole document, with no backend or Store (#4548):
// every field at fault, then each projection schema does not know (none: a load accepts it), and the faults that load would
// notify, the values it leaves out. The values are read whatever the verdict, secrets in clear, and are what that load
// would hold only when no field is at fault (#4839). With current, the document in force, which a load accepts (nil: none),
// what projections add to it or change in it is held to a save's rules (#4752).
func Check(schema Schema, projections, current map[string]map[string]json.RawMessage) (errs []FieldError, faults []*reason.Reason,
	values map[string]map[string]any) {
	return check(schema, projections, current, nil)
}

// check is Check, with references (nil: none), further checks of the change from what current holds, or from nothing.
func check(schema Schema, projections, current map[string]map[string]json.RawMessage, references func(before, after map[string]map[string]any) []FieldError) (
	[]FieldError, []*reason.Reason, map[string]map[string]any) {
	stored, inForce := projections, map[string]map[string]any(nil)
	if current != nil {
		stored, inForce = current, readDocument(schema, current, current, nil).values
	}
	r := readDocument(schema, projections, stored, inForce)
	for _, id := range r.unknown {
		r.errs = append(r.errs, at(id, unknownProjection.With()))
	}
	if r.errs == nil {
		var errs []FieldError
		if current != nil && schema.Check != nil {
			errs = schema.Check(inForce, r.values)
		}
		if references != nil {
			errs = append(errs, references(inForce, r.values)...)
		}
		place := func(e FieldError) int {
			id, _, _ := strings.Cut(e.Field, ".")
			return slices.IndexFunc(schema.Projections, func(p Projection) bool { return p.ID == id })
		}
		slices.SortStableFunc(errs, func(a, b FieldError) int { return place(a) - place(b) })
		r.errs = r.left.under("", errs)
	}
	return r.errs, r.faults, r.values
}

// renamesAny reports whether r renames a stored value to a clean one: a value left out ("") is no reason to write.
func renamesAny(r Renamed) bool {
	for _, fields := range r {
		for _, values := range fields {
			for _, clean := range values {
				if clean != "" {
					return true
				}
			}
		}
	}
	return false
}

// sanitizer is a load's sanitising of one projection (Field.Sanitize): what it renamed (field → stored → clean, "" for a
// stored value it left out), the values of each field already held, why it left each value out, and which rows of each list went with one.
type sanitizer struct {
	projection string
	renamed    map[string]map[string]string
	taken      map[string]map[string]bool
	faults     []*reason.Reason
	left       leftOut
}

// newSanitizer holds every stored value that needs no sanitising: a value stripped to one of them is another's.
func newSanitizer(p Projection, given map[string]json.RawMessage) *sanitizer {
	z := &sanitizer{projection: p.ID, renamed: map[string]map[string]string{}, taken: map[string]map[string]bool{}, left: leftOut{}}
	for _, f := range p.Fields {
		if raw, ok := given[f.Name]; ok {
			z.hold(f, raw)
		}
	}
	return z
}

func (z *sanitizer) hold(f Field, raw json.RawMessage) {
	var items []map[string]json.RawMessage
	var token string
	switch {
	case f.Type == TypeList && json.Unmarshal(raw, &items) == nil:
		for _, item := range items {
			for _, sub := range f.Items {
				if v, ok := item[sub.Name]; ok {
					z.hold(sub, v)
				}
			}
		}
	case f.Sanitize != nil && json.Unmarshal(raw, &token) == nil && f.Sanitize(token) == token:
		z.take(f.Name, token)
	}
}

func (z *sanitizer) take(field, value string) {
	if z.taken[field] == nil {
		z.taken[field] = map[string]bool{}
	}
	z.taken[field][value] = true
}

func (z *sanitizer) rename(field, stored, clean string) {
	if z.renamed[field] == nil {
		z.renamed[field] = map[string]string{}
	}
	z.renamed[field][stored] = clean
}

// keep is item's Sanitize fields stripped, or false when one strips to a value that cannot be a setting (empty or
// another's): the item is left out, and named with no clean value, so the backend leaves the stored one as it is. A value
// stored, the same item as stored, does not hold stays as given.
func (z *sanitizer) keep(fields []Field, item, stored map[string]json.RawMessage) bool {
	for _, sub := range fields {
		var token string
		if sub.Sanitize == nil || json.Unmarshal(item[sub.Name], &token) != nil {
			continue
		}
		clean := sub.Sanitize(token)
		if clean == token || !holds(stored[sub.Name], token) {
			continue
		}
		var why *reason.Reason
		switch {
		case clean == "":
			why = leftOutEmpty.With(z.projection, sub.Name, token)
		case z.taken[sub.Name][clean]:
			why = leftOutTaken.With(z.projection, sub.Name, token, clean)
		}
		if why != nil {
			z.rename(sub.Name, token, "")
			z.faults = append(z.faults, why)
			return false
		}
		z.take(sub.Name, clean)
		z.rename(sub.Name, token, clean)
		item[sub.Name], _ = json.Marshal(clean)
	}
	return true
}

// upgraded is what a load validates of a projection's stored values: the fields of an earlier version replaced (Upgrade), its retired fields dropped, each legacy token, in list
// items too, read as its current value, each OutOfRangeDefault integer outside its range read as the default, and each
// Sanitize field stripped (z), each only where stored holds the same value (readDocument). The API never applies it.
func upgraded(p Projection, given, stored map[string]json.RawMessage, z *sanitizer) map[string]json.RawMessage {
	out := maps.Clone(given)
	if p.Upgrade != nil {
		p.Upgrade(out, stored)
	}
	for _, name := range p.Retired {
		delete(out, name)
	}
	for _, f := range p.Fields {
		if raw, ok := out[f.Name]; ok {
			out[f.Name] = upgradedValue(f, p.ID+"."+f.Name, raw, stored[f.Name], z)
		}
	}
	return out
}

// holds reports whether stored is the value v.
func holds[T comparable](stored json.RawMessage, v T) bool {
	var s *T // nil for null
	return json.Unmarshal(stored, &s) == nil && s != nil && *s == v
}

// upgradedValue is upgraded for the value of f, which path names.
func upgradedValue(f Field, path string, raw, stored json.RawMessage, z *sanitizer) json.RawMessage {
	if f.Type == TypeList {
		var items []map[string]json.RawMessage
		if json.Unmarshal(raw, &items) != nil {
			return raw // not a list of items: apply refuses it as stored
		}
		inForce := map[string][]map[string]json.RawMessage{} // stored's items by key, each the place of one item
		key := func(item map[string]json.RawMessage) (k string) { _ = json.Unmarshal(item[f.Key], &k); return k }
		var held []map[string]json.RawMessage
		_ = json.Unmarshal(stored, &held) // no list: it holds none
		for _, item := range held {
			inForce[key(item)] = append(inForce[key(item)], item)
		}
		kept := make([]map[string]json.RawMessage, 0, len(items))
		changed := false
		for i, item := range items {
			before := maps.Clone(item)
			var was map[string]json.RawMessage
			if k := key(item); len(inForce[k]) > 0 {
				was, inForce[k] = inForce[k][0], inForce[k][1:]
			}
			if !z.keep(f.Items, item, was) {
				changed = true
				z.left[path] = append(z.left[path], i)
				continue
			}
			if f.Upgrade != nil {
				f.Upgrade(item, was)
			}
			for _, name := range f.Retired {
				delete(item, name)
			}
			for _, sub := range f.Items {
				if v, ok := item[sub.Was]; ok && sub.Was != "" {
					delete(item, sub.Was)
					if _, ok := item[sub.Name]; !ok {
						item[sub.Name] = v
					}
				}
				if v, ok := item[sub.Name]; ok {
					if u := upgradedValue(sub, fmt.Sprintf("%s[%d].%s", path, i, sub.Name), v, was[sub.Name], z); !bytes.Equal(u, v) {
						item[sub.Name] = u
					}
				}
			}
			changed = changed || !maps.EqualFunc(before, item, func(a, b json.RawMessage) bool { return bytes.Equal(a, b) })
			kept = append(kept, item)
		}
		if !changed {
			return raw
		}
		if b, err := json.Marshal(kept); err == nil {
			return b
		}
		return raw
	}
	var n int64
	if f.OutOfRangeDefault && f.Min != nil && f.Max != nil && json.Unmarshal(raw, &n) == nil && (n < *f.Min || n > *f.Max) && holds(stored, n) {
		b, _ := json.Marshal(f.Default)
		return b
	}
	var token string
	if len(f.Legacy) > 0 && json.Unmarshal(raw, &token) == nil {
		if current, ok := f.Legacy[token]; ok && holds(stored, token) {
			b, _ := json.Marshal(current)
			return b
		}
	}
	return raw
}

// PendingToken is the platform's opaque token of the last backend read, as its JSON value (nil: none): an Update hands it back
// to the platform as it is.
func (s *Store) PendingToken() json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.pendingToken)
}

// ApplySettings is Stored.ApplySettings of the last read: the settings an Update started with, for its apply (issue #5990).
func (s *Store) ApplySettings() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.applySettings)
}

// FileToken is Stored.FileToken of the last read.
func (s *Store) FileToken() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fileToken
}

// PendingApply is whether the platform held a change that waits for an apply at the last backend read (issue #4038).
func (s *Store) PendingApply() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pendingApply
}

// FeedIDs are the feeds that had another ID than now at the last backend read (Stored.FeedIDs); the caller changes nothing in it.
func (s *Store) FeedIDs() map[string][][2]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.feedIDs
}

// RecordedLifecycle is the install lifecycle and package operation the platform recorded for the next apply at the last backend
// read (issue #4599), empty for none. Core checks them before it uses them.
func (s *Store) RecordedLifecycle() (lifecycle, pkgOp string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lifecycle[0], s.lifecycle[1]
}

func (s *Store) set(initialized bool, revision uint64, values map[string]map[string]any) {
	s.mu.Lock()
	moved := initialized != s.initialized || revision != s.revision || !reflect.DeepEqual(values, s.values)
	s.initialized, s.revision, s.values = initialized, revision, values
	watch := s.watch
	s.mu.Unlock()
	if moved {
		for _, fn := range watch {
			fn()
		}
	}
}

// Watch has fn called each time the settings Core holds change (revision or values), whatever changed them: a save, its read
// back of what the backend normalized, or a read that finds the configuration changed behind Core's back (issue #4623). fn
// is told beside the ones set before (issue #4454). Each runs on the caller's goroutine with wmu held (mu is not), so it must
// not block nor call Initialize, Save, Reload or ReloadScheduled; Get and GetClear are safe.
func (s *Store) Watch(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.watch = append(s.watch, fn)
}

// Refusal names the fields, as the projection names them, of a projection's valid new values that this host cannot hold. before is
// what it held; a dry run gives values there, as they may be what the platform stores and Core has not loaded.
type Refusal func(projection string, before, values map[string]any) []FieldError

// Refuse has every later save and dry run of a projection ask refuse about its values (#1621). A stored value is never refused: what
// cannot be used of it is the host's to Report. refuse must not call the store.
func (s *Store) Refuse(refuse Refusal) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refuse = refuse
}

func (s *Store) refused(projection string, before, values map[string]any) []FieldError {
	return append(under(projection+".", s.newEntries(before, values)), s.refusedByHost(projection, before, values)...)
}

func (s *Store) refusedByHost(projection string, before, values map[string]any) []FieldError {
	if s.refuse == nil {
		return nil
	}
	return under(projection+".", s.refuse(projection, before, values))
}

// DataCheck says of a country's code, an AS number or a "<provider>/<category>", by the kind of its entry in a group, whether the data that
// Core has of that kind names it, and whether Core has any.
type DataCheck func(kind, ref string) (named, loaded bool)

// UseData has every later save and dry run take a new entry of a group, of a kind that Core's own data makes, only when that data names it
// (issues #6119, #6124); a dry run before the first read of the settings takes any (issue #6638). An entry that the settings have already stays valid when it leaves the data. Without data only a country is
// refused: a category can be chosen before its provider's first download. check must not call the store.
func (s *Store) UseData(check DataCheck) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data = check
}

// newEntries refuses the entries of the groups of values that before has in no group and that the data does not name.
func (s *Store) newEntries(before, values map[string]any) []FieldError {
	if s.data == nil {
		return nil
	}
	held := map[string]bool{}
	for _, g := range items(before, "groups") {
		for _, ref := range texts(g, "entries", "ref") {
			held[ref] = true
		}
	}
	var errs []FieldError
	for i, g := range items(values, "groups") {
		for j, entry := range items(g, "entries") {
			kind, ref := entry["kind"].(string), entry["ref"].(string)
			unknown, own := map[string]reason.Kind{"country": unknownCountry, "asn": unknownASN, "category": unknownCategory}[kind]
			if !own || held[ref] {
				continue
			}
			switch named, loaded := s.data(kind, ref); {
			case named:
			case loaded:
				errs = append(errs, at(fmt.Sprintf("groups[%d].entries[%d].ref", i, j), unknown.With(ref)))
			case kind == "country":
				errs = append(errs, at(fmt.Sprintf("groups[%d].entries[%d].ref", i, j), noCountryData.With(ref)))
			}
		}
	}
	return errs
}

// Schema is the store's schema.
func (s *Store) Schema() Schema { return s.schema }

func (s *Store) projection(id string) (Projection, bool) {
	for _, p := range s.schema.Projections {
		if p.ID == id {
			return p, true
		}
	}
	return Projection{}, false
}

// Get reads the named projections, every one when ids is empty. An uninitialized store holds none.
func (s *Store) Get(ids []string) (Snapshot, error) {
	var errs []FieldError
	for i, id := range ids {
		if _, ok := s.projection(id); !ok {
			errs = append(errs, at(fmt.Sprintf("projectionIds[%d]", i), unknownProjection.With()))
		}
	}
	if errs != nil {
		return Snapshot{}, &ValidationError{Fields: errs}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := Snapshot{Projections: []ProjectionValue{}}
	if !s.initialized {
		return snap, nil
	}
	snap.Initialized, snap.Revision = true, s.revision
	for _, p := range s.schema.Projections {
		if len(ids) == 0 || slices.Contains(ids, p.ID) {
			snap.Projections = append(snap.Projections, show(p, s.values[p.ID]))
		}
	}
	return snap, nil
}

// GetClear is Get for one projection with every secret in clear, in list items too, for code inside Core's process (the feed
// phase needs a feed's credentials and the proxy's password). No API method may answer it: the API shows secrets as their
// presence only. The values are a copy the caller may change.
func (s *Store) GetClear(id string) (map[string]any, error) {
	if _, ok := s.projection(id); !ok {
		return nil, &ValidationError{Fields: []FieldError{at("projectionId", unknownProjection.With())}}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.initialized {
		return nil, &ConflictError{Message: "the settings are not initialized yet"}
	}
	values := cloneValues(s.values[id])
	fromCatalog(id, values, s.catalog)
	return values, nil
}

// cloneValues is values copied through its lists, so that nothing a caller changes reaches the store's own.
func cloneValues(values map[string]any) map[string]any {
	c := make(map[string]any, len(values))
	for name, v := range values {
		if list, ok := v.([]any); ok {
			items := make([]any, len(list))
			for i, item := range list {
				items[i] = cloneValues(item.(map[string]any))
			}
			v = items
		}
		c[name] = v
	}
	return c
}

// show is a projection's values as a read shows them, every secret as its presence.
func show(p Projection, values map[string]any) ProjectionValue {
	value := hide(p.Fields, values)
	return ProjectionValue{ResourceID: "settings/" + p.ID, Generation: generation(value), Value: value}
}

// hide is values with every secret, in list items too, replaced by its presence.
func hide(fields []Field, values map[string]any) map[string]any {
	value := maps.Clone(values)
	for _, f := range fields {
		switch {
		case f.Secret:
			value[f.Name] = map[string]bool{"present": values[f.Name] != f.Default}
		case f.Type == TypeList:
			items := values[f.Name].([]any)
			shown := make([]any, len(items))
			for i, item := range items {
				shown[i] = hide(f.Items, item.(map[string]any))
			}
			value[f.Name] = shown
		}
	}
	return value
}

// generation derives a projection's generation from its values as a read shows them (53 bits, exact in a JSON number):
// equal values give the same one in any Core, a change of what a read shows moves it, and nothing is stored. A secret
// counts only by its presence, so the generation never confirms a guess of it.
func generation(values map[string]any) uint64 {
	raw, _ := json.Marshal(values) // bools, ints and strings: cannot fail; keys are sorted
	sum := sha256.Sum256(raw)
	return binary.BigEndian.Uint64(sum[:8]) >> 11
}

// write has the backend store values at the revision the store holds. The new values are the state as soon as the backend
// took them, even when it then reports an error, and not before: a refused or failed write changes nothing, except that a *ConflictError (the
// configuration moved under Core) has the state re-read, best effort: a failed read keeps the state. The caller holds wmu.
func (s *Store) write(ctx context.Context, values map[string]map[string]any) (uint64, error) {
	s.mu.Lock()
	renamed := s.renamed
	s.mu.Unlock()
	revision, err := s.backend.Write(ctx, s.revision, values, renamed)
	if revision != 0 {
		s.set(true, revision, values)
	}
	var conflict *ConflictError
	if errors.As(err, &conflict) {
		_ = s.fetch(ctx, false)
	}
	return revision, err
}

// refuseWrite is the refusal of a change of settings the platform owns, whatever the change holds.
func (s *Store) refuseWrite() error {
	if _, ok := s.backend.(*PlatformFile); ok {
		return errPlatformOwns
	}
	return nil
}

// Initialize accepts the first settings: every projection is its defaults with the given values over them. An initialized
// store, whatever its backend, refuses it.
func (s *Store) Initialize(ctx context.Context, settings map[string]map[string]json.RawMessage) (Result, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if err := s.refuseWrite(); err != nil {
		return Result{}, err
	}
	if s.initialized {
		return Result{}, &ConflictError{Message: "the settings are already initialized"}
	}
	values := make(map[string]map[string]any, len(s.schema.Projections))
	var errs []FieldError
	for _, p := range s.schema.Projections {
		change, refused := changeFor(p, settings)
		v, perr := apply(p, defaults(p), change, p.ID)
		errs = append(errs, refused...)
		errs = append(errs, perr...)
		if len(change) > 0 && perr == nil {
			errs = append(errs, s.refused(p.ID, defaults(p), v)...)
		}
		values[p.ID] = v
	}
	errs = append(errs, unknownProjections(s, settings)...)
	if errs == nil && s.schema.Check != nil {
		errs = s.schema.Check(nil, values)
	}
	if errs != nil {
		return Result{}, &ValidationError{Fields: errs}
	}
	revision, err := s.write(ctx, values)
	if err != nil {
		return Result{}, err
	}
	res := Result{Revision: revision}
	for _, p := range s.schema.Projections {
		res.Projections = append(res.Projections, show(p, values[p.ID]))
	}
	return res, nil
}

// Save applies changes (projection → field → value; null resets a field to its default) to the configuration as the backend
// holds it when the save starts, and the backend is asked to write it at that revision (issue #5330: a client sends none, the
// last writer wins). A failed read fails the save, as Reload. The whole result is validated before the backend is asked: any error rejects it all. An accepted save moves
// to the revision the backend answers, then reads the backend again (best effort: a failed read keeps the written values)
// so Core holds what it stored, which it may have normalized. The result is that state: its revision, and the projections
// whose values differ from before the save.
func (s *Store) Save(ctx context.Context, changes map[string]map[string]json.RawMessage) (Result, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if err := s.readToWrite(ctx); err != nil {
		return Result{}, err
	}
	return s.save(ctx, changes)
}

// readToWrite starts a change of stored settings: it refuses one of settings the platform owns, and reads the backend. What that
// read sanitised is left to the write that follows, and what it left out to the read after that, which notifies. The caller holds wmu.
func (s *Store) readToWrite(ctx context.Context) error {
	if err := s.refuseWrite(); err != nil {
		return err
	}
	return readError(s.load(ctx, false, false))
}

// save is Save after readToWrite. The caller holds wmu.
func (s *Store) save(ctx context.Context, changes map[string]map[string]json.RawMessage) (Result, error) {
	if !s.initialized {
		return Result{}, &ConflictError{Message: "the settings are not initialized yet"}
	}
	values := make(map[string]map[string]any, len(s.schema.Projections))
	var errs []FieldError
	for _, p := range s.schema.Projections {
		change, refused := changeFor(p, changes)
		v, perr := apply(p, s.values[p.ID], change, p.ID)
		errs = append(errs, refused...)
		errs = append(errs, perr...)
		if len(change) > 0 && perr == nil {
			errs = append(errs, s.refused(p.ID, s.values[p.ID], v)...)
		}
		values[p.ID] = v
	}
	errs = append(errs, unknownProjections(s, changes)...)
	if errs == nil && s.schema.Check != nil {
		errs = s.schema.Check(s.values, values)
	}
	if errs != nil {
		return Result{}, &ValidationError{Fields: errs}
	}
	before := s.values
	if _, err := s.write(ctx, values); err != nil {
		return Result{}, err
	}
	_ = s.fetch(ctx, false)
	res := Result{Revision: s.revision, Projections: []ProjectionValue{}}
	for _, p := range s.schema.Projections {
		if !reflect.DeepEqual(s.values[p.ID], before[p.ID]) {
			res.Projections = append(res.Projections, show(p, s.values[p.ID]))
		}
	}
	return res, nil
}

// ReloadScheduled is Reload for the quarter hour's checks: while the platform's scheduled-work off switch is on, the store takes that
// in and nothing else, and tells no watcher, so that the quarter hour changes nothing (issue #6327). A notice still owed is told.
func (s *Store) ReloadScheduled(ctx context.Context) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return readError(s.fetch(ctx, true))
}

// Reload reads the backend again, as when the configuration was changed behind Core's back, and answers what Get(nil)
// would. A backend that fails, or a configuration that does not validate, is a *BackendError and the last values stay,
// except that a call ctx ended keeps the error that says so.
func (s *Store) Reload(ctx context.Context) (Snapshot, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if err := readError(s.fetch(ctx, false)); err != nil {
		return Snapshot{}, err
	}
	return s.Get(nil)
}

// readError is a load's error as a caller gets it: a *BackendError, except that a call its context ended keeps the error that says so.
func readError(err error) error {
	var b *BackendError
	if err == nil || errors.As(err, &b) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return &BackendError{Err: err}
}

// Validate is Save's validation without the write: changes are checked over the current settings (the defaults while
// uninitialized), and the store, its revision and its generations stay as they are. A list field's Admit is left to the write:
// a page's dry run sends the whole projection as the platform holds it, which may carry an item Core has not loaded.
func (s *Store) Validate(changes map[string]map[string]json.RawMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	values := make(map[string]map[string]any, len(s.schema.Projections))
	var errs []FieldError
	for _, p := range s.schema.Projections {
		base := defaults(p)
		if s.initialized {
			base = s.values[p.ID]
		}
		change, refused := changeFor(p, changes)
		v, perr := applyAs(p, base, change, p.ID, false, false, nil)
		values[p.ID] = v
		errs = append(errs, refused...)
		errs = append(errs, perr...)
		if len(change) > 0 && perr == nil {
			if s.initialized { // else which entry is new cannot be told
				errs = append(errs, under(p.ID+".", s.newEntries(base, v))...)
			}
			errs = append(errs, s.refusedByHost(p.ID, v, v)...)
		}
	}
	errs = append(errs, unknownProjections(s, changes)...)
	if errs == nil && s.schema.Check != nil {
		errs = s.schema.Check(s.values, values)
	}
	if errs != nil {
		return &ValidationError{Fields: errs}
	}
	return nil
}

// changeFor is the part of a change set that names p. A read-only projection may not be named, whatever the change holds (none,
// null, valid or not): one field error says so, and nothing of it is applied.
func changeFor(p Projection, set map[string]map[string]json.RawMessage) (map[string]json.RawMessage, []FieldError) {
	if _, named := set[p.ID]; named && p.ReadOnly {
		return nil, []FieldError{at(p.ID, readOnlyProjection.With())}
	}
	return set[p.ID], nil
}

func unknownProjections(s *Store, given map[string]map[string]json.RawMessage) []FieldError {
	var errs []FieldError
	for _, id := range slices.Sorted(maps.Keys(given)) {
		if _, ok := s.projection(id); !ok {
			errs = append(errs, at(id, unknownProjection.With()))
		}
	}
	return errs
}

func defaults(p Projection) map[string]any {
	values := make(map[string]any, len(p.Fields))
	for _, f := range p.Fields {
		values[f.Name] = f.Default
	}
	return values
}

// apply returns base with given over it, validated, and with each Requires rule enforced; base is not modified. A scalar field's
// Check sees the decoded value as {name: value} and refuses it with errors naming the field. An item a list gains (its key not in
// base's list) must also pass the list field's Admit.
func apply(p Projection, base map[string]any, given map[string]json.RawMessage, prefix string) (map[string]any, []FieldError) {
	return applyAs(p, base, given, prefix, true, false, nil)
}

// applyAs is apply, with admit saying whether an item a list gains is held to its field's Admit, and whole whether given is
// everything: what it leaves out is then the default, in list items too, and base only says which items a list does not gain. left
// is where a load left rows out of given, for the paths of the errors to name the rows of the document.
func applyAs(p Projection, base map[string]any, given map[string]json.RawMessage, prefix string, admit, whole bool, left leftOut) (map[string]any, []FieldError) {
	values := maps.Clone(base)
	if whole {
		values = defaults(p)
	}
	var errs []FieldError
	for _, name := range slices.Sorted(maps.Keys(given)) {
		i := slices.IndexFunc(p.Fields, func(f Field) bool { return f.Name == name })
		if i < 0 {
			errs = append(errs, at(prefix+"."+name, unknownField.With()))
			continue
		}
		f := p.Fields[i]
		if f.Type == TypeList {
			v, lerrs := decodeList(f, base[name].([]any), given[name], prefix+"."+name, admit, whole, left)
			errs = append(errs, lerrs...)
			if lerrs == nil {
				values[name] = v
			}
			continue
		}
		if f.Trim && whole && admit && holds(given[name], base[name].(string)) {
			f.Trim = false
		}
		v, why := decode(f, given[name])
		if why != nil {
			errs = append(errs, at(prefix+"."+name, why))
			continue
		}
		if f.Check != nil {
			if cerrs := f.Check(map[string]any{name: v}); cerrs != nil {
				errs = append(errs, under(prefix+".", cerrs)...)
				continue
			}
		}
		values[name] = v
	}
	for _, f := range p.Fields {
		if f.Requires != "" && values[f.Requires] == false {
			values[f.Name] = false
		}
	}
	if errs == nil && p.Check != nil {
		errs = left.under(prefix+".", p.Check(values))
	}
	return values, errs
}

// decodeList reads a list field over the current list: each item is the current item with the same key (else the item
// fields' defaults, as always when whole is set) with the given fields over it, so a secret a client cannot read survives an
// edit that omits it. It is validated, has a unique non-empty key and passes f.Check, and the whole list f.CheckList; when
// admit is set, an item whose key current does not hold passes f.Admit too. JSON null is the default list.
func decodeList(f Field, current []any, raw json.RawMessage, prefix string, admit, whole bool, left leftOut) ([]any, []FieldError) {
	if string(bytes.TrimSpace(raw)) == "null" {
		return f.Default.([]any), nil
	}
	var given []json.RawMessage
	if json.Unmarshal(raw, &given) != nil {
		return nil, []FieldError{at(prefix, notAList.With())}
	}
	items := Projection{Fields: f.Items}
	keyField := items.Fields[slices.IndexFunc(items.Fields, func(i Field) bool { return i.Name == f.Key })]
	keyField.Trim = keyField.Trim && !whole // a check finds the item in force that kept its white space
	list := make([]any, 0, len(given))
	keys := make(map[any]bool, len(given))
	var errs []FieldError
	for i, raw := range given {
		place := fmt.Sprintf("%s[%d]", prefix, left.index(prefix, i))
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || fields == nil {
			errs = append(errs, at(place, notAnObject.With()))
			continue
		}
		base, held := defaults(items), false
		if key, why := decode(keyField, fields[f.Key]); why == nil && fields[f.Key] != nil {
			if i := slices.IndexFunc(current, func(c any) bool { return c.(map[string]any)[f.Key] == key }); i >= 0 {
				base, held = current[i].(map[string]any), true
			}
		}
		read := func(items Projection) (map[string]any, []FieldError) {
			item, errs := applyAs(items, base, fields, place, admit, whole, left)
			if errs == nil && f.Check != nil {
				errs = under(place+".", f.Check(item))
			}
			return item, errs
		}
		item, ierrs := read(items)
		if ierrs != nil && whole && !admit {
			if kept, errs := read(Projection{Fields: untrimmed(f.Items)}); errs == nil {
				item, ierrs = kept, nil
			}
		}
		if ierrs == nil && admit && !held && f.Admit != nil {
			ierrs = under(place+".", f.Admit(item))
		}
		switch key := item[f.Key]; {
		case ierrs != nil:
		case key == "":
			ierrs = []FieldError{at(place+"."+f.Key, required.With())}
		case keys[key]:
			ierrs = []FieldError{at(place+"."+f.Key, duplicateKey.With())}
		}
		errs = append(errs, ierrs...)
		keys[item[f.Key]] = true
		list = append(list, item)
	}
	if errs == nil && f.CheckList != nil {
		errs = left.under(prefix, f.CheckList(list))
	}
	return list, errs
}

// untrimmed is fields without their Trim, those of their items too.
func untrimmed(fields []Field) []Field {
	fields = slices.Clone(fields)
	for i := range fields {
		fields[i].Trim, fields[i].Items = false, untrimmed(fields[i].Items)
	}
	return fields
}

// nonWord is what PHP's /\W/ strips without the u flag: every byte that is not an ASCII letter, digit or underscore (an
// invalid or multi-byte sequence goes whole).
var nonWord = regexp.MustCompile(`[^A-Za-z0-9_]`)

// stripWord is preg_replace('/\W/', ”, $s): the PHP update pass's rule for an alias name.
func stripWord(s string) string { return nonWord.ReplaceAllString(s, "") }

var patterns sync.Map // pattern → *regexp.Regexp: a list of thousands of feeds compiles each once

func pattern(p string) *regexp.Regexp {
	if re, ok := patterns.Load(p); ok {
		return re.(*regexp.Regexp)
	}
	re, _ := patterns.LoadOrStore(p, regexp.MustCompile(p))
	return re.(*regexp.Regexp)
}

// decode reads one value as f's type and checks its constraints; JSON null is f's default.
func decode(f Field, raw json.RawMessage) (any, *reason.Reason) {
	if string(bytes.TrimSpace(raw)) == "null" {
		return f.Default, nil
	}
	switch f.Type {
	case TypeBool:
		var b bool
		if json.Unmarshal(raw, &b) != nil {
			return nil, notABoolean.With()
		}
		return b, nil
	case TypeInt:
		var n int64
		if json.Unmarshal(raw, &n) != nil {
			return nil, notAnInteger.With()
		}
		if f.Min != nil && n < *f.Min {
			return nil, belowMinimum.With(*f.Min)
		}
		if f.Max != nil && n > *f.Max {
			return nil, aboveMaximum.With(*f.Max)
		}
		return n, nil
	case TypeEnum, TypeString:
		var str string
		if json.Unmarshal(raw, &str) != nil {
			return nil, notAString.With()
		}
		if f.Trim {
			str = strings.TrimSpace(str)
		}
		switch {
		case f.Type == TypeEnum && !slices.Contains(f.Enum, str):
			return nil, notAllowed.With(f.Enum)
		case f.Pattern != "" && !pattern(f.Pattern).MatchString(str):
			return nil, patternMismatch.With(f.Pattern)
		case slices.Contains(f.Reserved, str):
			return nil, reservedValue.With(str)
		}
		return str, nil
	}
	return nil, unsupportedType.With(string(f.Type))
}
