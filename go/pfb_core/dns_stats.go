package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
)

// statsBusy is how long a statistics read or clear waits for the decider's writer: never its 100 s.
const statsBusy = 5 * time.Second

// statsDetailMaxRows is the most rows a detail read carries from one detail table. The table grows with every query type,
// listener and client counted and its rows never expire, so a read past it is refused: the metrics source of that database is
// down until the DNSBL statistics are cleared, and every other source is still collected.
const statsDetailMaxRows = 20000

// detailRows is the rows of the detail table, at most statsDetailMaxRows of them; more is an error naming the table, logged once.
func (s *dnsStats) detailRows(ctx context.Context, c *sql.Conn, table string) ([]map[string]any, error) {
	rows, err := statsRows(ctx, c, table, "SELECT * FROM "+table+" LIMIT "+strconv.Itoa(statsDetailMaxRows+1))
	if err != nil {
		return nil, err
	}
	if len(rows) > statsDetailMaxRows {
		err = fmt.Errorf("%s holds more than %d rows; clearing the DNSBL statistics empties it", table, statsDetailMaxRows)
	}
	s.noteCapped(table, err != nil, err)
	if err != nil {
		return nil, err
	}
	return rows, nil
}

// dnsStats is the DNSBL and Resolver statistics (#4449): the databases pfB-DNS's decider counts into, which pfBlockerNG reads,
// validates and clears only through Core's API. zone is the zone of the clear stamps (nil: the local zone).
type dnsStats struct {
	dnsbl, resolver string
	zone            func() *time.Location
	now             func() time.Time

	logMu  sync.Mutex
	logf   func(string, ...any) // nil: nothing is logged
	capped map[string]bool      // the detail tables whose refused read is logged, until a read of them fits again
}

// setLog sets where a detail read past the row limit is logged.
func (s *dnsStats) setLog(logf func(string, ...any)) {
	s.logMu.Lock()
	s.logf = logf
	s.logMu.Unlock()
}

// noteCapped logs a detail table past the row limit once, and again only after a read of it has fit.
func (s *dnsStats) noteCapped(table string, capped bool, err error) {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	was := s.capped[table]
	if s.capped == nil {
		s.capped = map[string]bool{}
	}
	s.capped[table] = capped
	if capped && !was && s.logf != nil {
		s.logf("DNS statistics: %v", err)
	}
}

func newDNSStats(dir string, zone func() *time.Location) *dnsStats {
	return &dnsStats{dnsbl: filepath.Join(dir, decider.DNSBLStatsFile), resolver: filepath.Join(dir, decider.ResolverStatsFile), zone: zone, now: time.Now}
}

// moveDNSStats moves each database dir does not have yet from the folder an earlier install kept it in (from), with its
// counters. from may be another file system (pfSense mounts /var/unbound apart), so each file is copied into dir, its
// write-ahead log before the database: the database appears last and whole, and a move cut short is redone at the next start.
// Then the old files go; the shared-memory index, which SQLite rebuilds, is not copied. Only regular files are copied, opened
// without following a link: from is not Core's folder, and a link there would have Core copy whatever it names. What does not
// move is logged, and that database starts over.
func moveDNSStats(from, dir string, logf func(string, ...any)) {
	for _, name := range []string{decider.DNSBLStatsFile, decider.ResolverStatsFile} {
		src, dst := filepath.Join(from, name), filepath.Join(dir, name)
		if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
			continue
		}
		if _, err := os.Lstat(src); errors.Is(err, os.ErrNotExist) {
			continue
		}
		os.Remove(dst + "-wal") // a log the folder holds without its database would be replayed into the one copied in
		err := copyRegularFile(src+"-wal", dst+"-wal")
		if errors.Is(err, os.ErrNotExist) {
			err = nil // a database with no log
		}
		if err == nil {
			err = copyRegularFile(src, dst)
		}
		if err != nil {
			os.Remove(dst + "-wal") // a log without its database would be replayed into the one the decider makes
			logf("DNS statistics: %s was not moved into %s: %v", src, dir, err)
			continue
		}
		for _, suffix := range []string{"", "-wal", "-shm"} {
			os.Remove(src + suffix)
		}
	}
}

// copyRegularFile copies the regular file src, opened without following a link or waiting on a FIFO, to dst through a synced
// temporary file renamed over it.
func copyRegularFile(src, dst string) error {
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	if info, err := in.Stat(); err != nil {
		return err
	} else if !info.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	out, err := os.CreateTemp(filepath.Dir(dst), ".pfbstats_")
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err = errors.Join(err, out.Sync(), out.Close()); err == nil {
		err = os.Rename(out.Name(), dst)
	}
	if err != nil {
		os.Remove(out.Name())
	}
	return err
}

// statsTx runs work in one transaction on the database at path, opened in mode (ro, rw or rwc): a snapshot for reads, the writer
// lock first for writes. busy bounds the wait for another writer. A database that does not exist is no error for ro and rw: work
// does not run.
func statsTx(ctx context.Context, path, mode string, busy time.Duration, work func(c *sql.Conn) error) error {
	if mode != "rwc" {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
	pool, err := sql.Open("sqlite3", "file:"+(&url.URL{Path: path}).EscapedPath()+"?mode="+mode+"&_pragma=busy_timeout("+
		strconv.FormatInt(busy.Milliseconds(), 10)+")")
	if err != nil {
		return err
	}
	defer pool.Close()
	c, err := pool.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	// A database Core may create is WAL, as the decider opens it, so its readers never block the writes
	if mode == "rwc" {
		if _, err := c.ExecContext(ctx, "PRAGMA journal_mode=WAL"); err != nil {
			return err
		}
	}
	begin := "BEGIN"
	if mode != "ro" {
		begin = "BEGIN IMMEDIATE"
	}
	if _, err := c.ExecContext(ctx, begin); err != nil {
		return err
	}
	if err := work(c); err != nil {
		_, _ = c.ExecContext(ctx, "ROLLBACK")
		return err
	}
	_, err = c.ExecContext(ctx, "COMMIT")
	return err
}

func statsTable(ctx context.Context, c *sql.Conn, table string) (bool, error) {
	var n int
	err := c.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?", table).Scan(&n)
	return n > 0, err
}

// statsRows is the rows query reads from table, each a map of its columns as SQLite stores them; none when the table does not exist.
func statsRows(ctx context.Context, c *sql.Conn, table, query string) ([]map[string]any, error) {
	out := []map[string]any{}
	if ok, err := statsTable(ctx, c, table); !ok || err != nil {
		return out, err
	}
	rows, err := c.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		values := make([]any, len(columns))
		targets := make([]any, len(columns))
		for i := range values {
			targets[i] = &values[i]
		}
		if err := rows.Scan(targets...); err != nil {
			return nil, err
		}
		row := make(map[string]any, len(columns))
		for i, column := range columns {
			if b, ok := values[i].([]byte); ok {
				values[i] = string(b)
			}
			row[column] = values[i]
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

var statsEpochPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// statsClientEpoch is the epoch under which the database grants client addresses, "" when it grants none. A policy that is not
// exactly one row 0 with client_ip 0 or 1 and a 32-hex-digit epoch is an error.
func statsClientEpoch(ctx context.Context, c *sql.Conn) (string, error) {
	rows, err := statsRows(ctx, c, "dns_metric_settings", "SELECT row, client_ip, epoch FROM dns_metric_settings")
	if err != nil || len(rows) == 0 {
		return "", err
	}
	epoch, _ := rows[0]["epoch"].(string)
	on := rows[0]["client_ip"]
	if len(rows) != 1 || rows[0]["row"] != int64(0) || (on != int64(0) && on != int64(1)) || !statsEpochPattern.MatchString(epoch) {
		return "", errors.New("the client metric policy is invalid")
	}
	if on == int64(1) {
		return epoch, nil
	}
	return "", nil
}

type dnsblStats struct {
	Groups      []map[string]any `json:"groups"` // table dnsbl, in its order
	Totals      []map[string]any `json:"totals"` // dns_metric_totals, with detail only
	Owners      []map[string]any `json:"owners"` // dnsbl_group_epochs, with detail only
	Detail      []map[string]any `json:"detail"` // dns_metric_blocks, with detail only
	ClientEpoch string           `json:"clientEpoch"`
}

// readDNSBL reads the groups and the client epoch; with detail also the totals, the owners and the details, which grow with every
// client and query dimension: only the metrics job reads them.
func (s *dnsStats) readDNSBL(ctx context.Context, detail bool) (st dnsblStats, err error) {
	st = dnsblStats{Groups: []map[string]any{}, Totals: []map[string]any{}, Owners: []map[string]any{}, Detail: []map[string]any{}}
	err = statsTx(ctx, s.dnsbl, "ro", statsBusy, func(c *sql.Conn) (err error) {
		if st.Groups, err = statsRows(ctx, c, "dnsbl", "SELECT groupname, timestamp, entries, counter FROM dnsbl ORDER BY rowid"); err != nil {
			return err
		}
		if detail {
			if st.Totals, err = statsRows(ctx, c, "dns_metric_totals", "SELECT owner, origin, groupname, count FROM dns_metric_totals"); err != nil {
				return err
			}
			if st.Owners, err = statsRows(ctx, c, "dnsbl_group_epochs", "SELECT owner, origin, epoch FROM dnsbl_group_epochs"); err != nil {
				return err
			}
			if st.Detail, err = s.detailRows(ctx, c, "dns_metric_blocks"); err != nil {
				return err
			}
		}
		st.ClientEpoch, err = statsClientEpoch(ctx, c)
		return err
	})
	return st, err
}

type resolverStats struct {
	Resolver  []map[string]any `json:"resolver"` // table resolver, row 0
	Detail    []map[string]any `json:"detail"`   // dns_metric_queries, with detail only
	LastClear struct {
		IP    string `json:"ip"`
		DNSBL string `json:"dnsbl"`
	} `json:"lastClear"` // "" until cleared
	ClientEpoch string `json:"clientEpoch"`
}

// readResolver reads the query count, the clear stamps and the client epoch; with detail also the details.
func (s *dnsStats) readResolver(ctx context.Context, detail bool) (st resolverStats, err error) {
	st = resolverStats{Resolver: []map[string]any{}, Detail: []map[string]any{}}
	err = statsTx(ctx, s.resolver, "ro", statsBusy, func(c *sql.Conn) (err error) {
		if st.Resolver, err = statsRows(ctx, c, "resolver", "SELECT totalqueries, queries FROM resolver WHERE row = 0"); err != nil {
			return err
		}
		if detail {
			if st.Detail, err = s.detailRows(ctx, c, "dns_metric_queries"); err != nil {
				return err
			}
		}
		clear, err := statsRows(ctx, c, "lastclear", "SELECT lastipclear, lastdnsblclear FROM lastclear WHERE row = 0")
		if err != nil {
			return err
		}
		if len(clear) > 0 {
			st.LastClear.IP, _ = clear[0]["lastipclear"].(string)
			st.LastClear.DNSBL, _ = clear[0]["lastdnsblclear"].(string)
		}
		st.ClientEpoch, err = statsClientEpoch(ctx, c)
		return err
	})
	return st, err
}

// epochsValid is whether every database named, dnsbl or resolver, still grants client addresses under its epoch.
func (s *dnsStats) epochsValid(ctx context.Context, epochs map[string]string) (bool, error) {
	valid := true
	for name, epoch := range epochs {
		var granted string // "" while the database does not exist: it grants nothing
		if err := statsTx(ctx, map[string]string{"dnsbl": s.dnsbl, "resolver": s.resolver}[name], "ro", statsBusy, func(c *sql.Conn) (err error) {
			granted, err = statsClientEpoch(ctx, c)
			return err
		}); err != nil {
			return false, err
		}
		valid = valid && granted != "" && granted == epoch
	}
	return valid, nil
}

// clear clears the DNSBL counters (the per-group counters, totals and details, and the Resolver's query counts) and stamps the
// clears it made. Only the statistics: pf's and the Resolver's own counters are the platform's.
func (s *dnsStats) clear(ctx context.Context, ip, dnsbl bool) error {
	stamp := s.now().In(zoneOf(s.zone)).Format(time.DateTime)
	exec := func(c *sql.Conn, table, statement string, args ...any) error {
		ok, err := statsTable(ctx, c, table)
		if ok {
			_, err = c.ExecContext(ctx, statement, args...)
		}
		return err
	}
	if dnsbl {
		if err := statsTx(ctx, s.dnsbl, "rw", statsBusy, func(c *sql.Conn) error {
			return errors.Join(exec(c, "dns_metric_blocks", "DELETE FROM dns_metric_blocks"), exec(c, "dns_metric_totals", "DELETE FROM dns_metric_totals"),
				exec(c, "dnsbl", "UPDATE dnsbl SET counter = 0"))
		}); err != nil {
			return err
		}
	}
	return statsTx(ctx, s.resolver, "rwc", statsBusy, func(c *sql.Conn) error {
		if dnsbl {
			if err := errors.Join(exec(c, "dns_metric_queries", "DELETE FROM dns_metric_queries"),
				exec(c, "resolver", "UPDATE resolver SET totalqueries = 0, queries = 0")); err != nil {
				return err
			}
		}
		for _, statement := range []string{
			"CREATE TABLE IF NOT EXISTS lastclear ( row INTEGER, lastipclear TEXT, lastdnsblclear TEXT )",
			"INSERT INTO lastclear (row, lastipclear, lastdnsblclear) SELECT 0, 'Unknown', 'Unknown' WHERE NOT EXISTS (SELECT 1 FROM lastclear WHERE row = 0)",
		} {
			if _, err := c.ExecContext(ctx, statement); err != nil {
				return err
			}
		}
		if ip {
			if _, err := c.ExecContext(ctx, "UPDATE lastclear SET lastipclear = ? WHERE row = 0", stamp); err != nil {
				return err
			}
		}
		if dnsbl {
			_, err := c.ExecContext(ctx, "UPDATE lastclear SET lastdnsblclear = ? WHERE row = 0", stamp)
			return err
		}
		return nil
	})
}

// counters is the counters lane's own half (#4449): Core clears the statistics of the verbs due before the platform's
// program runs, or alone on a platform without one.
func (s *dnsStats) counters(logf func(string, ...any)) func(verbs []string) {
	return func(verbs []string) {
		if err := s.clear(context.Background(), slices.Contains(verbs, "clearip"), slices.Contains(verbs, "cleardnsbl")); err != nil {
			logf("the counters lane cannot clear the DNS statistics: %v", err)
		}
	}
}

// wrap adds the statistics methods: GetDNSBLStats, GetResolverStats, ValidateClientEpochs and ClearDNSCounters, and the writes
// (dns_stats_write.go): SaveDNSBLStats and MetricsClientReconcile.
func (s *dnsStats) wrap(methods map[string]method) {
	s.wrapWrites(methods)
	type statsParams struct {
		Detail bool `json:"detail"` // the detail tables too: the metrics job's read
	}
	methods["GetDNSBLStats"] = method{call: func(ctx context.Context, params []byte) (any, error) {
		var p statsParams
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		st, err := s.readDNSBL(ctx, p.Detail)
		if err != nil {
			return nil, newError(codeUnavailable, "the DNSBL statistics cannot be read: "+err.Error())
		}
		return st, nil
	}}
	methods["GetResolverStats"] = method{call: func(ctx context.Context, params []byte) (any, error) {
		var p statsParams
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		st, err := s.readResolver(ctx, p.Detail)
		if err != nil {
			return nil, newError(codeUnavailable, "the Resolver statistics cannot be read: "+err.Error())
		}
		return st, nil
	}}
	methods["ValidateClientEpochs"] = method{call: func(ctx context.Context, params []byte) (any, error) {
		var p struct {
			Epochs map[string]string `json:"epochs"`
		}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		if len(p.Epochs) == 0 {
			return nil, newError(codeInvalidArgument, "no epoch to validate", fieldError{Field: "epochs", Message: "required"})
		}
		for name := range p.Epochs {
			if name != "dnsbl" && name != "resolver" {
				return nil, newError(codeInvalidArgument, "the request names an unknown database",
					fieldError{Field: "epochs." + name, Message: "must be dnsbl or resolver"})
			}
		}
		valid, err := s.epochsValid(ctx, p.Epochs)
		if err != nil {
			return nil, newError(codeUnavailable, "the client epochs cannot be read: "+err.Error())
		}
		return struct {
			Valid bool `json:"valid"`
		}{valid}, nil
	}}
	methods["ClearDNSCounters"] = method{mutating: true, call: func(ctx context.Context, params []byte) (any, error) {
		var p struct {
			RequestID string `json:"requestId"`
			IP        bool   `json:"ip"`
			DNSBL     bool   `json:"dnsbl"`
		}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		if !p.IP && !p.DNSBL {
			return nil, newError(codeInvalidArgument, "nothing to clear", fieldError{Field: "ip", Message: "ip or dnsbl must be true"})
		}
		if err := s.clear(ctx, p.IP, p.DNSBL); err != nil {
			return nil, newError(codeUnavailable, "the DNS statistics cannot be cleared: "+err.Error())
		}
		return struct{}{}, nil
	}}
}
