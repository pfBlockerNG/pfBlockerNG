package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"
)

// statsBuiltinOwners are the synthetic DNSBL groups, which own their statistics whatever the configuration (the decider's
// dbBuiltinOwners).
var statsBuiltinOwners = []string{"Upstream", "DNSBL_IDN", "DNSBL_Homoglyph", "DNSBL_Homoglyph_Suspect", "DNSBL_TLD_Allow", "DNSBL_Regex", "DNSBL_TLD"}

// statsGroup is one DNSBL group's row as the Update counted it: entries is a count, or "disabled".
type statsGroup struct {
	Name      string `json:"name"`
	Timestamp string `json:"timestamp"`
	Entries   string `json:"entries"`
}

func statsSet(names []string) map[string]bool {
	set := make(map[string]bool, len(names))
	for _, name := range names {
		set[name] = true
	}
	return set
}

// statsStrings is the first column of every row query selects.
func statsStrings(ctx context.Context, c *sql.Conn, query string) ([]string, error) {
	rows, err := c.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v sql.NullString
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v.String)
	}
	return out, rows.Err()
}

// saveDNSBL writes the groups' rows and gives every owner an epoch, in one transaction (#4449). A group not in active keeps its row
// and counter, marked disabled. configured names every DNSBL feed group; a custom owner configured no more loses its counts, its
// epoch and its row, so one created again under that name starts fresh. nil configured (the configuration could not be read)
// deletes nothing.
func (s *dnsStats) saveDNSBL(ctx context.Context, groups []statsGroup, active, configured []string) error {
	stamp := s.now().In(zoneOf(s.zone)).Format(time.DateTime)
	on, builtin := statsSet(active), statsSet(statsBuiltinOwners)
	return statsTx(ctx, s.dnsbl, "rwc", statsBusy, func(c *sql.Conn) error {
		exec := func(query string, args ...any) error {
			_, err := c.ExecContext(ctx, query, args...)
			return err
		}
		for _, statement := range []string{
			"CREATE TABLE IF NOT EXISTS dnsbl ( groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER )",
			"CREATE TABLE IF NOT EXISTS dnsbl_group_epochs (owner TEXT, origin TEXT, epoch TEXT NOT NULL, PRIMARY KEY(owner,origin))",
			"CREATE TABLE IF NOT EXISTS dns_metric_totals (owner TEXT, origin TEXT, groupname TEXT, count INTEGER, PRIMARY KEY(owner,origin,groupname))",
		} {
			if err := exec(statement); err != nil {
				return err
			}
		}
		rows, err := statsStrings(ctx, c, "SELECT groupname FROM dnsbl")
		if err != nil {
			return err
		}
		var existing []string // the rows' groups, in table order, then the ones this save adds
		for _, name := range rows {
			if !slices.Contains(existing, name) {
				existing = append(existing, name)
			}
		}
		details, err := statsTable(ctx, c, "dns_metric_blocks")
		if err != nil {
			return err
		}
		var keep map[string]bool // nil: every group is kept
		if configured != nil {
			keep = statsSet(configured)
			for name := range builtin {
				keep[name] = true
			}
			owners, err := statsStrings(ctx, c, "SELECT owner FROM dnsbl_group_epochs WHERE origin = 'custom'")
			if err != nil {
				return err
			}
			for _, owner := range owners {
				if slices.Contains(configured, owner) {
					continue
				}
				statements := []string{"UPDATE dnsbl SET counter = counter - COALESCE((SELECT count FROM dns_metric_totals WHERE owner = ? AND " +
					"origin = 'custom' AND dns_metric_totals.groupname = dnsbl.groupname), 0)"}
				if details {
					statements = append(statements, "DELETE FROM dns_metric_blocks WHERE owner = ? AND origin = 'custom'")
				}
				statements = append(statements, "DELETE FROM dns_metric_totals WHERE owner = ? AND origin = 'custom'",
					"DELETE FROM dnsbl_group_epochs WHERE owner = ? AND origin = 'custom'")
				for _, statement := range statements {
					if err := exec(statement, owner); err != nil {
						return err
					}
				}
			}
			for _, name := range slices.Clone(existing) {
				if !keep[name] && strings.HasPrefix(name, "DNSBL_") {
					if err := exec("DELETE FROM dnsbl WHERE groupname = ?", name); err != nil {
						return err
					}
					existing = slices.DeleteFunc(existing, func(n string) bool { return n == name })
				}
			}
		}
		// The rows to write, in the order they first appear; a later group of the same name wins
		var names []string
		rowOf := map[string]statsGroup{}
		put := func(g statsGroup) {
			if _, ok := rowOf[g.Name]; !ok {
				names = append(names, g.Name)
			}
			rowOf[g.Name] = g
		}
		for _, g := range groups {
			if keep == nil || keep[g.Name] {
				put(g)
			}
		}
		for _, name := range configured {
			if _, ok := rowOf[name]; !ok {
				put(statsGroup{name, stamp, "0"})
			}
		}
		// A built-in group whose feature is off keeps its row and counter, marked disabled
		for _, name := range existing {
			if builtin[name] && !on[name] {
				put(statsGroup{name, stamp, "disabled"})
			}
		}
		for _, name := range names {
			g := rowOf[name]
			if !on[name] {
				g.Entries = "disabled"
			}
			if slices.Contains(existing, name) {
				err = exec("UPDATE dnsbl SET timestamp = ?, entries = ? WHERE groupname = ?", g.Timestamp, g.Entries, name)
			} else {
				err = exec("INSERT INTO dnsbl (groupname, timestamp, entries, counter) VALUES (?, ?, ?, 0)", name, g.Timestamp, g.Entries)
				existing = append(existing, name)
			}
			if err != nil {
				return err
			}
		}
		type owner struct{ name, origin string }
		var owners []owner
		for _, name := range statsBuiltinOwners {
			owners = append(owners, owner{name, "builtin"})
		}
		custom := configured
		if custom == nil {
			custom = existing
		}
		for _, name := range custom {
			if configured != nil || (strings.HasPrefix(name, "DNSBL_") && !builtin[name]) {
				owners = append(owners, owner{name, "custom"})
			}
		}
		for _, o := range owners {
			var n int
			if err := c.QueryRowContext(ctx, "SELECT count(*) FROM dnsbl_group_epochs WHERE owner = ? AND origin = ?", o.name, o.origin).Scan(&n); err != nil {
				return err
			}
			for n == 0 {
				epoch := statsNewEpoch()
				var used int
				if err := c.QueryRowContext(ctx, "SELECT count(*) FROM dnsbl_group_epochs WHERE epoch = ?", epoch).Scan(&used); err != nil {
					return err
				}
				if used == 0 {
					if err := exec("INSERT INTO dnsbl_group_epochs VALUES (?, ?, ?)", o.name, o.origin, epoch); err != nil {
						return err
					}
					n = 1
				}
			}
		}
		return nil
	})
}

func statsNewEpoch() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // never fails (crypto/rand)
	return hex.EncodeToString(b)
}

// statsPurgeClients sums table's rows over their client addresses, so no row keeps one; a table without them is left alone.
func statsPurgeClients(ctx context.Context, c *sql.Conn, table string) error {
	info, err := statsRows(ctx, c, table, "PRAGMA table_info("+table+")")
	if err != nil {
		return err
	}
	var columns []string
	clients := false
	for _, column := range info {
		switch name, _ := column["name"].(string); name {
		case "client_ip":
			clients = true
		case "count":
		default:
			columns = append(columns, `"`+strings.ReplaceAll(name, `"`, `""`)+`"`)
		}
	}
	if !clients {
		return nil
	}
	group := strings.Join(columns, ",")
	for _, statement := range []string{
		"CREATE TEMP TABLE pfb_private_details AS SELECT " + group + ", '' AS client_ip, SUM(count) AS count FROM " + table + " GROUP BY " + group,
		"DELETE FROM " + table,
		"INSERT INTO " + table + " (" + group + ",client_ip,count) SELECT " + group + ",client_ip,count FROM pfb_private_details",
		"DROP TABLE pfb_private_details",
	} {
		if _, err := c.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

// reconcileClient is the database half of the client-IP setting (#4449). on: every database grants client addresses under an
// epoch, created when missing; one that already grants keeps its epoch. off: every existing database sums its details over the
// client addresses and grants none, under a new epoch. Each database commits on its own, so a failure leaves the databases before
// it reconciled; wait bounds each one's wait for the writer.
func (s *dnsStats) reconcileClient(ctx context.Context, on bool, wait time.Duration) error {
	mode, policy := "rw", 0
	if on {
		mode, policy = "rwc", 1
	}
	for _, db := range []struct{ name, path, table string }{{"DNSBL", s.dnsbl, "dns_metric_blocks"}, {"Resolver", s.resolver, "dns_metric_queries"}} {
		if err := statsTx(ctx, db.path, mode, wait, func(c *sql.Conn) error {
			if on {
				ok, err := statsTable(ctx, c, "dns_metric_settings")
				var granted any
				if ok {
					err = c.QueryRowContext(ctx, "SELECT client_ip FROM dns_metric_settings WHERE row = 0").Scan(&granted)
				}
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return err
				}
				if granted == int64(1) {
					return nil
				}
			} else if err := statsPurgeClients(ctx, c, db.table); err != nil {
				return err
			}
			if _, err := c.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS dns_metric_settings (row INTEGER PRIMARY KEY, client_ip INTEGER NOT NULL, epoch TEXT NOT NULL)"); err != nil {
				return err
			}
			_, err := c.ExecContext(ctx, "INSERT OR REPLACE INTO dns_metric_settings VALUES (0, ?, lower(hex(randomblob(16))))", policy)
			return err
		}); err != nil {
			return errors.New("the " + db.name + " statistics: " + err.Error())
		}
	}
	return nil
}

// wrapWrites adds SaveDNSBLStats and MetricsClientReconcile.
func (s *dnsStats) wrapWrites(methods map[string]method) {
	methods["SaveDNSBLStats"] = method{mutating: true, call: func(ctx context.Context, params []byte) (any, error) {
		var p struct {
			RequestID  string       `json:"requestId"`
			Groups     []statsGroup `json:"groups"`
			Active     []string     `json:"active"`
			Configured []string     `json:"configured"` // null: unknown, so nothing is deleted
		}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		if err := s.saveDNSBL(ctx, p.Groups, p.Active, p.Configured); err != nil {
			return nil, newError(codeUnavailable, "the DNSBL statistics cannot be saved: "+err.Error())
		}
		return struct{}{}, nil
	}}
	methods["MetricsClientReconcile"] = method{mutating: true, call: func(ctx context.Context, params []byte) (any, error) {
		var p struct {
			RequestID string `json:"requestId"`
			On        *bool  `json:"on"`
			WaitMs    int64  `json:"waitMs"` // each database's wait for the writer, at most statsBusy (the default)
		}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		if p.On == nil {
			return nil, newError(codeInvalidArgument, "on is required", fieldError{Field: "on", Message: "required"})
		}
		wait := statsBusy
		if p.WaitMs > 0 {
			wait = min(time.Duration(p.WaitMs)*time.Millisecond, statsBusy)
		}
		if err := s.reconcileClient(ctx, *p.On, wait); err != nil {
			return nil, newError(codeUnavailable, err.Error())
		}
		return struct{}{}, nil
	}}
}
