//go:build linux

package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
	"github.com/zeebo/xxh3"
)

// The apply job of an Update (#4829): Core's version 2 request on fd 0, the Update log on fds 1 and 2, the result line on fd
// 3 (docs/misc/core-api-protocol.md "Update command, version 2"). The Outpost fetches each set the request names from Core's
// API, keeping its cursors, and refills each changed set whole; pfb_outpost_apply() on pfSense is the reference for the order
// of the steps and the result (docs/misc/nft-outpost.md "The apply job").

const (
	applyJob    = "apply"
	cursorFile  = ".cursors.json"  // the cursors, in the set folder: no set is named so (each is pfB_ or crowdsec_)
	maxCursors  = 1 << 20          // the largest cursor file read, as PHP's PFB_OUTPOST_CURSOR_MAX
	callWait    = 30 * time.Second // bounds each Core API call, body included, as PHP's
	perCall     = 16               // the resources of one GetResources call
	memberLine  = 65               // the protocol's bound of a member line; the longest canonical one is 44 bytes with its newline
	maxReply    = 1 << 20          // a GetResources or SaveDNSBLStats reply, which carries no body
	maxEnvelope = 64 << 10         // an error envelope
	deferred    = 75               // the apply's exit status when Core did not serve: Core tries the Update again
	stopped     = "the apply was stopped"
)

var digestRule = regexp.MustCompile(`^[0-9a-f]{32}$`)

// digestOf is Core's digest of a body: its xxh128, lower-case hex, as PHP's hash('xxh128') writes it.
func digestOf(b []byte) string {
	h := xxh3.New128()
	_, _ = h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// cursor is what the Outpost applied of a resource: the generation and digest Core gave, and the body's entries.
type cursor struct {
	Generation string `json:"generation"`
	Digest     string `json:"digest"`
	Entries    int    `json:"entries"`
}

// readCursors reads the cursor file, {"schema":1,"resources":{id: cursor}}. A file that is missing, not a regular file, too
// large, or not of schema 1, or that holds one entry that is not a cursor, is no cursors: every set is fetched whole. why
// says why, "" when the file is missing.
func readCursors(dir string) (cursors map[string]cursor, why string) {
	path := filepath.Join(dir, cursorFile)
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]cursor{}, ""
	}
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxCursors {
		return map[string]cursor{}, "the cursor file is not a regular file of at most 1 MiB: no cursor is trusted"
	}
	var doc struct {
		Schema    int               `json:"schema"`
		Resources map[string]cursor `json:"resources"`
	}
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &doc) != nil || doc.Schema != 1 || doc.Resources == nil {
		return map[string]cursor{}, "the cursor file is not of schema 1: no cursor is trusted"
	}
	for id, c := range doc.Resources {
		if !isResourceID(id) || !isGeneration(c.Generation) || !digestRule.MatchString(c.Digest) || c.Entries < 0 {
			return map[string]cursor{}, "the cursor file holds an entry that is not a cursor: no cursor is trusted"
		}
	}
	return doc.Resources, ""
}

func writeCursors(dir string, cursors map[string]cursor) error {
	b, err := json.Marshal(map[string]any{"schema": 1, "resources": cursors})
	if err == nil {
		err = writeSet(dir, cursorFile, append(b, '\n'))
	}
	if err != nil {
		return fmt.Errorf("the cursor file cannot be written: %w", err)
	}
	return nil
}

// generationCmp compares two generations by value: "007" is generation 7.
func generationCmp(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return len(a) - len(b)
	}
	return strings.Compare(a, b)
}

// unserved is Core not serving: no whole reply, or the store unavailable once the generation is known. The apply defers.
type unserved struct{ error }

// bodyError is a part Core answered with something other than the part (over its bound, not plain text, an error envelope
// of code, "" for none).
type bodyError struct {
	error
	code string
}

// errPruned is a part the store no longer holds: a publish pruned it under the apply.
var errPruned = errors.New("GetResourceBody answered not_found: the part was pruned")

// coreAPI calls Core's API at its Unix socket (docs/misc/core-api-protocol.md "Transport").
type coreAPI struct{ client *http.Client }

func newCoreAPI(socket string) *coreAPI {
	var d net.Dialer
	return &coreAPI{&http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return d.DialContext(ctx, "unix", socket)
	}}}}
}

// call posts params to method and hands the reply to read, all within callWait. A call that gets no whole reply is unserved.
func (c *coreAPI) call(ctx context.Context, method string, params any, read func(*http.Response) error) error {
	ctx, cancel := context.WithTimeout(ctx, callWait)
	defer cancel()
	body, err := json.Marshal(params)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://core/v1/"+method, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return unserved{fmt.Errorf("%s: %w", method, err)}
	}
	defer resp.Body.Close()
	return read(resp)
}

// read reads at most most bytes of r; more is an error. A read that fails is Core not serving.
func read(r io.Reader, most int64) ([]byte, error) {
	most = min(most, math.MaxInt64-1) // the one byte past it tells a longer reply
	b, err := io.ReadAll(io.LimitReader(r, most+1))
	switch {
	case err != nil:
		return nil, unserved{fmt.Errorf("the reply did not arrive whole: %w", err)}
	case int64(len(b)) > most:
		return nil, fmt.Errorf("the reply is longer than %d bytes", most)
	}
	return b, nil
}

// failure is a reply that is not a success: its error envelope's code ("" when it has none) and an error naming it. A code
// of unavailable is Core not serving.
func failure(method string, resp *http.Response) (string, error) {
	b, err := read(resp.Body, maxEnvelope)
	if err != nil {
		return "", err
	}
	var env struct {
		Error struct{ Code string } `json:"error"`
	}
	_ = json.Unmarshal(b, &env)
	err = fmt.Errorf("%s answered HTTP %d (%q)", method, resp.StatusCode, cmp.Or(env.Error.Code, "no error code"))
	if env.Error.Code == "unavailable" {
		return env.Error.Code, unserved{err}
	}
	return env.Error.Code, err
}

// answer is one resource of a GetResources reply (docs/misc/core-api-protocol.md "Resources").
type answer struct {
	Kind          string          `json:"kind"`
	Generation    string          `json:"generation"`
	From          string          `json:"from"`
	Digest        string          `json:"digest"`
	Entries       *int            `json:"entries"`
	AddEntries    *int            `json:"addEntries"`
	RemoveEntries *int            `json:"removeEntries"`
	Metadata      json.RawMessage `json:"metadata"`
	Error         *struct {
		Code string `json:"code"`
	} `json:"error"`
}

// resources asks GetResources for the ids of sent, each with its cursor (nil: none).
func (c *coreAPI) resources(ctx context.Context, sent map[string]*cursor) (map[string]answer, error) {
	asked := map[string]any{}
	for id, cur := range sent {
		asked[id] = struct{}{}
		if cur != nil {
			asked[id] = struct {
				Generation string `json:"generation"`
				Digest     string `json:"digest"`
			}{cur.Generation, cur.Digest}
		}
	}
	var reply struct {
		Resources map[string]json.RawMessage `json:"resources"`
	}
	err := c.call(ctx, "GetResources", map[string]any{"resources": asked}, func(resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			_, err := failure("GetResources", resp)
			return err
		}
		b, err := read(resp.Body, maxReply)
		if err == nil && json.Unmarshal(b, &reply) != nil {
			err = errors.New("GetResources answered no resources object")
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	// an item missing, or of the wrong shape, is the zero answer: its own resource fails as no answer to its cursor
	items := map[string]answer{}
	for id := range sent {
		var it answer
		if json.Unmarshal(reply.Resources[id], &it) != nil {
			it = answer{}
		}
		items[id] = it
	}
	return items, nil
}

// part fetches one part of a body with GetResourceBody: at most most bytes, plain text.
func (c *coreAPI) part(ctx context.Context, params map[string]string, most int64) ([]byte, error) {
	var body []byte
	err := c.call(ctx, "GetResourceBody", params, func(resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			code, err := failure("GetResourceBody", resp)
			switch {
			case code == "not_found":
				return errPruned
			case errors.As(err, new(unserved)): // unavailable, or a reply cut short
				return err
			}
			return bodyError{err, code}
		}
		if t, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); t != "text/plain" {
			return bodyError{fmt.Errorf("GetResourceBody answered %q, not plain text", resp.Header.Get("Content-Type")), ""}
		}
		if resp.ContentLength > most {
			return bodyError{fmt.Errorf("GetResourceBody answered more than %d bytes, the bound of this part", most), ""}
		}
		var err error
		if body, err = read(resp.Body, most); err != nil && !errors.As(err, new(unserved)) {
			err = bodyError{fmt.Errorf("GetResourceBody answered more than %d bytes, the bound of this part", most), ""}
		}
		return err
	})
	return body, err
}

// saveStats is the Update's DNSBL statistics step (SaveDNSBLStats): each group Core published as DNSBL_<name>, its count
// and now. The Outpost holds no settings, so it sends configured null (Core deletes no group's row) and none of the
// built-in rows (IDN, TLD Allow, Regex): Core keeps their rows and counts, marked disabled.
func (c *coreAPI) saveStats(ctx context.Context, groups []apply.Group, now time.Time) error {
	type row struct {
		Name      string `json:"name"`
		Timestamp string `json:"timestamp"`
		Entries   string `json:"entries"`
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	p := struct {
		RequestID  string   `json:"requestId"`
		Groups     []row    `json:"groups"`
		Active     []string `json:"active"`
		Configured []string `json:"configured"` // null: Core deletes no row
	}{RequestID: hex.EncodeToString(id), Groups: []row{}, Active: []string{}}
	for _, g := range groups {
		p.Groups = append(p.Groups, row{"DNSBL_" + g.Name, now.Format(time.DateTime), fmt.Sprint(g.Entries)})
		p.Active = append(p.Active, "DNSBL_"+g.Name)
	}
	return c.call(ctx, "SaveDNSBLStats", p, func(resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			_, err := failure("SaveDNSBLStats", resp)
			return err
		}
		_, err := read(resp.Body, maxReply)
		return err
	})
}

// load is one set the request names: its resource, its alias (the set's name), the cursor sent (nil: none) with the set
// file it was sent for, and what the fetch got: unchanged (body nil), or the new body and its cursor.
type load struct {
	id, alias string
	asked     string // the request's generation, echoed in applied
	sent      *cursor
	base      []byte
	unchanged bool
	body      []byte
	next      cursor
	gone      bool // Core no longer has the resource
}

// kind is the kind of it as an answer to the cursor sent, "" for no valid answer (PHP's pfb_outpost_reply_kind()).
func kind(it answer, sent *cursor) string {
	if !isGeneration(it.Generation) {
		return ""
	}
	if it.Kind == "unchanged" {
		if sent != nil && generationCmp(it.Generation, sent.Generation) == 0 {
			return it.Kind
		}
		return ""
	}
	if !digestRule.MatchString(it.Digest) || it.Entries == nil || *it.Entries < 0 || !bytes.HasPrefix(it.Metadata, []byte("{")) {
		return ""
	}
	switch {
	case it.Kind == "full":
		return it.Kind
	case it.Kind == "delta" && sent != nil && it.AddEntries != nil && *it.AddEntries >= 0 && it.RemoveEntries != nil &&
		*it.RemoveEntries >= 0 && isGeneration(it.From) && generationCmp(it.From, sent.Generation) == 0 &&
		generationCmp(it.Generation, sent.Generation) > 0:
		return it.Kind
	}
	return ""
}

// bound is the bytes of a part of n IP members at most.
func bound(n int) int64 {
	if n > math.MaxInt64/memberLine {
		return math.MaxInt64
	}
	return int64(n) * memberLine
}

// errVerify is a delta that is not what GetResources described: discarded for the full body.
var errVerify = errors.New("the new body is not the one GetResources described")

// fetch brings l to the generation Core serves, starting from it, GetResources' answer to l.sent: unchanged, a new body, or
// gone. A pruned part is asked for again once, and a delta that does not fit is discarded for the full body (as
// pfb_outpost_fetch() does). An unserved error defers the apply; any other fails the resource.
func (c *coreAPI) fetch(ctx context.Context, l *load, it answer) error {
	fam := "v4"
	if strings.HasSuffix(l.alias, "_v6") {
		fam = "v6"
	}
	raced := false
	for {
		if it.Error != nil {
			switch it.Error.Code {
			case "not_found":
				l.gone = true
				return nil
			case "unavailable":
				return errors.New("the store cannot serve the resource")
			}
			return errors.New("the item holds an unknown error")
		}
		k := kind(it, l.sent)
		if k == "" {
			return errors.New("the item is not an answer to the cursor sent")
		}
		if k == "unchanged" {
			l.unchanged, l.next = true, *l.sent
			return nil
		}
		body, err := c.body(ctx, l, it, k, fam)
		if err == nil {
			l.body, l.next = body, cursor{it.Generation, it.Digest, *it.Entries}
			return nil
		}
		var be bodyError
		switch {
		case errors.Is(err, errPruned) && !raced:
			raced = true
		case errors.Is(err, errPruned): // pruned again: Core no longer has the generation asked for
			l.gone = true
			return nil
		case k == "delta" && (errors.Is(err, errVerify) || errors.As(err, &be) && be.code == ""):
			l.sent, l.base = nil, nil
		default:
			return err
		}
		items, err := c.resources(ctx, map[string]*cursor{l.id: l.sent})
		if err != nil {
			return err
		}
		it = items[l.id]
	}
}

// body fetches the full body or the delta it describes and returns the set's new body, checked: every line a member of the
// set's family in its one spelling, a full body in byte order as sent, and the body the count and digest GetResources named.
func (c *coreAPI) body(ctx context.Context, l *load, it answer, k, fam string) ([]byte, error) {
	get := func(part string, n int) ([]byte, []string, error) {
		p := map[string]string{"id": l.id, "generation": it.Generation, "part": part}
		if k == "delta" {
			p["from"] = it.From
		}
		b, err := c.part(ctx, p, bound(n))
		if err != nil {
			return nil, nil, err
		}
		ms, err := members(b, fam, false)
		if err != nil {
			return nil, nil, fmt.Errorf("the %s part: %w", part, err)
		}
		return b, ms[0], nil
	}
	var next []byte
	if k == "full" {
		b, ms, err := get("members", *it.Entries)
		if err != nil {
			return nil, err
		}
		for i := 1; i < len(ms); i++ {
			if ms[i-1] >= ms[i] {
				return nil, errors.New("the body is not its members in byte order, each once")
			}
		}
		next = b
	} else {
		_, add, err := get("add", *it.AddEntries)
		if err != nil {
			return nil, err
		}
		_, remove, err := get("remove", *it.RemoveEntries)
		if err != nil {
			return nil, err
		}
		gone := map[string]bool{}
		for _, m := range remove {
			gone[m] = true
		}
		kept := slices.DeleteFunc(strings.Split(strings.TrimSuffix(string(l.base), "\n"), "\n"), func(m string) bool { return m == "" || gone[m] })
		next = body(append(kept, add...))
	}
	if bytes.Count(next, []byte("\n")) != *it.Entries || digestOf(next) != it.Digest {
		if k == "delta" {
			return nil, errVerify
		}
		return nil, errors.New("the body is not the count and digest GetResources named")
	}
	return next, nil
}

// answerApply runs one apply job and answers its outcome. Core's TERM stops it: what runs then fails, and the result line is
// still written. A hang-up is ignored, as on pfSense: the apply runs to its end.
func (s *server) answerApply(j link.Job, ctrl *net.UnixConn, files []*os.File) {
	if len(j.Args) > 0 || len(j.Env) > 0 || len(files) != 4 {
		_ = json.NewEncoder(ctrl).Encode(link.Outcome{Exit: 126,
			Err: "refused: the apply job takes no data, and its request, output, error and result descriptors"})
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		b := make([]byte, 1)
		for {
			if _, err := ctrl.Read(b); err != nil {
				return
			}
			if b[0] == link.Term {
				cancel()
			}
		}
	}()
	holds := true
	select {
	case s.pass <- struct{}{}:
	default: // an iphole job runs
		s.waiting()
		select {
		case s.pass <- struct{}{}:
		case <-ctx.Done(): // TERM came first: the apply fails every step of its own, changing no set, and writes its line
			holds = false
		}
	}
	exit := s.apply(ctx, files[0], files[2], files[3])
	if holds { // given back before the answer: Core may send an iphole job as soon as it has it
		<-s.pass
	}
	_ = ctrl.SetWriteDeadline(time.Now().Add(answerWait))
	if err := json.NewEncoder(ctrl).Encode(link.Outcome{Exit: exit}); err != nil {
		s.logf("cannot answer the apply job: %v", err)
	}
}

// apply runs a version 2 request read from in, logging to log and writing the result line to out, and returns the exit
// status: 0 applied, 75 deferred (no line), 2 refused (no line), 1 anything else.
func (s *server) apply(ctx context.Context, in io.Reader, log, out io.Writer) int {
	logf := func(format string, a ...any) { fmt.Fprintf(log, "Outpost apply: "+format+"\n", a...) }
	stdin, err := io.ReadAll(io.LimitReader(in, apply.MaxRequest+1))
	if err != nil {
		logf("the request cannot be read: %v", err)
		return 1
	}
	req, err := decodeRequest(stdin)
	if err != nil {
		fmt.Fprintf(log, "Core Update request refused: %v\n", err)
		return 2
	}
	for _, is := range req.Issues {
		logf("Core reports %s %s %s: %s", is.Resource, is.Stage, is.Code, is.Message)
	}
	var rep report
	write := func() bool {
		line, err := writeResult(rep)
		if err == nil {
			_, err = out.Write(line)
		}
		if err != nil {
			logf("the result line is not written: %v", err)
		}
		return err == nil
	}
	if req.PendingOutsideWindow {
		logf("outside the apply window: the changes stay pending")
		if !write() {
			return 1
		}
		return 0
	}
	if req.Scope == "dnsbl" { // a dnsbl Update acts on DNSBLIP's sets alone (issue #4564)
		notDNSBLIP := func(it item) bool { return !strings.HasPrefix(it.ID, apply.DNSBLIPPrefix) }
		req.Resources, req.Removed = slices.DeleteFunc(req.Resources, notDNSBLIP), slices.DeleteFunc(req.Removed, notDNSBLIP)
	}
	fail := func(id, stage, msg string) {
		rep.Failed = append(rep.Failed, apply.Failure{ID: id, Stage: stage, Message: msg})
		logf("%s is not applied (%s): %s", id, stage, msg)
	}
	cursors, why := readCursors(s.dir)
	if why != "" {
		logf("%s", why)
	}
	api := newCoreAPI(s.core)
	defer api.client.CloseIdleConnections()

	// Every set is fetched before any changes: a deferral leaves every set, file and cursor as it was.
	var loads []*load
	for _, r := range req.Resources {
		if r.Alias == "" { // the geo-catalog: nothing on this platform reads it (owner, 2026-12-17)
			rep.Applied = append(rep.Applied, appliedAt{r.ID, r.Generation})
			continue
		}
		l := &load{id: r.ID, alias: r.Alias, asked: r.Generation}
		if c, ok := cursors[r.ID]; ok && !req.Reload { // a reload refills every set from its full body: no cursor is sent
			l.sent = &c
		}
		loads = append(loads, l)
	}
	var fetched []*load
	for chunk := range slices.Chunk(loads, perCall) {
		// a cursor is sent only for the set file it describes; the files of one call alone are held
		sent := map[string]*cursor{}
		for _, l := range chunk {
			if l.sent != nil {
				if base, err := os.ReadFile(filepath.Join(s.dir, l.alias)); err == nil && digestOf(base) == l.sent.Digest {
					l.base = base
				} else {
					l.sent = nil
				}
			}
			sent[l.id] = l.sent
		}
		items, callErr := api.resources(ctx, sent)
		for _, l := range chunk {
			err := callErr
			if err == nil {
				err = api.fetch(ctx, l, items[l.id])
			}
			l.base = nil
			switch {
			case errors.As(err, new(unserved)) && ctx.Err() == nil:
				logf("deferred: the Core API did not serve %s: %v", l.id, err)
				return deferred
			case err != nil:
				fail(l.id, "fetch", err.Error())
			case l.gone:
				fail(l.id, "apply", "Core no longer has the resource: it stays pending")
			default:
				fetched = append(fetched, l)
			}
		}
	}
	if ctx.Err() != nil {
		logf("%s", stopped)
	}

	statsSaved := true
	if req.Scope != "ip" {
		changed := false
		if req.DNSBL != nil {
			err := api.saveStats(ctx, req.DNSBL.Groups, s.now())
			if errors.As(err, new(unserved)) && ctx.Err() == nil { // nothing has changed yet
				logf("deferred: the Core API did not save the DNSBL statistics: %v", err)
				return deferred
			}
			if err != nil {
				logf("the DNSBL statistics are not saved: %v", err)
				statsSaved = false
			}
			changed = slices.ContainsFunc(req.DNSBL.Groups, func(g apply.Group) bool { return g.Changed })
		}
		rep.DNSBLChanged = &changed
	}

	// On nftables the full refill of every set stands for pfSense's filter reload (owner, 2026-12-17). A dnsbl Update refills
	// DNSBLIP's sets alone: the reload stays owed.
	reload := req.Reload && req.Scope != "dnsbl"
	// ipChanged is pfSense's "a rule changed" (issue #5113): a set is new or gone, or a reload was asked for. New contents
	// alone are in changedAliases.
	ipChanged, setFailed := reload, false
	for _, gone := range req.Removed {
		if gone.Alias != "" {
			if err := s.remove(ctx, gone.Alias); err != nil {
				fail(gone.ID, "apply", err.Error())
				setFailed = true
				continue
			}
			ipChanged = true
		}
		if _, ok := cursors[gone.ID]; ok {
			delete(cursors, gone.ID)
			if err := writeCursors(s.dir, cursors); err != nil {
				fail(gone.ID, "apply", err.Error())
				continue
			}
		}
		rep.Removed = append(rep.Removed, gone.ID)
	}

	for _, l := range fetched {
		if !l.unchanged {
			_, statErr := os.Stat(filepath.Join(s.dir, l.alias))
			rctx, cancel := context.WithTimeout(ctx, requestWait)
			err := s.load(rctx, l.alias, l.body, false)
			cancel()
			l.body = nil
			if err != nil {
				fail(l.id, "apply", err.Error())
				setFailed = true
				continue
			}
			rep.ChangedAliases = append(rep.ChangedAliases, l.alias)
			ipChanged = ipChanged || errors.Is(statErr, os.ErrNotExist)
			cursors[l.id] = l.next
			if err := writeCursors(s.dir, cursors); err != nil {
				fail(l.id, "apply", err.Error())
				continue
			}
		}
		if generationCmp(l.next.Generation, l.asked) == 0 {
			rep.Applied = append(rep.Applied, appliedAt{l.id, l.asked})
		}
	}
	rep.IPChanged = &ipChanged
	// The reload is launched when no refill or removal tried failed and TERM did not stop the apply; else nothing is reported
	// applied (core-api-protocol.md).
	if reload {
		launched := !setFailed && ctx.Err() == nil
		rep.ReloadLaunched = &launched
		if !launched {
			for _, a := range rep.Applied {
				fail(a.ID, "apply", "the firewall reload could not be launched")
			}
			rep.Applied = nil
		}
	}
	if !write() || len(rep.Failed) > 0 || !statsSaved || rep.ReloadLaunched != nil && !*rep.ReloadLaunched {
		return 1
	}
	return 0
}

// remove takes a set Core no longer publishes away: it refills the set empty (a set nft does not hold is fine) and deletes
// its file.
func (s *server) remove(ctx context.Context, set string) error {
	ctx, cancel := context.WithTimeout(ctx, requestWait)
	defer cancel()
	unlock, err := s.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	s.mu.Lock()
	delete(s.unheld, set)
	s.mu.Unlock()
	if out, err := s.runNft(ctx, script(s.table, set, nil), "-f", "-"); err != nil && !missing(out) {
		return fmt.Errorf("nft: %v: %s", err, bytes.TrimSpace(out))
	}
	if err := os.Remove(filepath.Join(s.dir, set)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(s.dir) // the removal is reported only once it is durable
}
