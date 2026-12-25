package main

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/turn"
)

// The pf rules of pfB-ZTA (#5744). The anchor ztaAnchor tags each new connection of a protected client as denied, and the anchors in it,
// which the clients share, tag it as allowed when a table of the client holds the destination: pf goes by the last match rule. Rules
// of the administrator, or pfBlockerNG's own, act on the tags.
//
// A packet has one tag. pfSense's anchor userrules comes after the rules that need another's (Captive Portal, NAT reflection), and
// before the administrator's.
//
// pfSense allows 512 anchors, so a client has none of its own. In one anchor for all, each new client would load everyone's rules.
const (
	zta        = "pfb_zta"
	ztaAnchor  = "userrules/" + zta
	ztaBuckets = 64
	ztaAllowed = "pfb_zta_allowed"
	ztaDenied  = "pfb_zta_denied"
	// enforceAnchor holds the rules that reject, so that they can go alone. pf evaluates userrules/* in the order of the names: after ztaAnchor.
	enforceAnchor = ztaAnchor + "_enforce"
	enforceTable  = zta + "_enforce" // its clients
	// the tables in ztaAnchor of clients that share, and of what is open to all of them; each name ends in their ID
	sharedFrom = zta + "_shared_from_"
	sharedTo   = zta + "_shared_to_"
)

// pinholesTurn queues the pinholes requests: one at a time, in arrival order. A DNS reply waits for its own, so it waits for no
// tables request.
var pinholesTurn turn.Queue

// answerPinholes answers a pinholes request on its control channel.
func answerPinholes(j link.Job, ctrl *net.UnixConn, files []*os.File, p *pfTables, logf func(string, ...any)) {
	defer ctrl.Close()
	ctx, cancel := context.WithTimeout(context.Background(), requestWait)
	defer cancel()
	_ = ctrl.SetWriteDeadline(time.Now().Add(requestWait + answerWait))
	if err := link.AnswerPinholes(j, ctrl, files, func(op string, c link.PinholeChange) ([]link.Pinhole, error) {
		return p.pinholes(ctx, op, c)
	}); err != nil {
		logf("cannot answer the pinholes request: %v", err)
	}
}

// pinholes runs one pinholes operation.
func (p *pfTables) pinholes(ctx context.Context, op string, c link.PinholeChange) ([]link.Pinhole, error) {
	if err := preflight(p.pfctl, p.device); err != nil {
		if op == link.PinholesReplace && len(c.Interfaces) == 0 {
			return nil, nil // no pf: nothing to turn off
		}
		return nil, err
	}
	switch op {
	case link.PinholesReplace:
		return nil, p.replacePinholes(ctx, c)
	case link.PinholesPatch:
		return nil, p.patchPinholes(ctx, c)
	}
	return p.listPinholes(ctx)
}

// clientTable is the name of a client's table: pf allows 31 characters, and the client's 16 bytes take 22 in base64.
func clientTable(client netip.Addr) string {
	b := client.As16()
	return zta + "_" + base64.RawURLEncoding.EncodeToString(b[:])
}

// tableClient is the client whose table is named name.
func tableClient(name string) (netip.Addr, bool) {
	text, ok := strings.CutPrefix(name, zta+"_")
	b, err := base64.RawURLEncoding.DecodeString(text)
	if !ok || err != nil || len(b) != 16 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom16([16]byte(b)).Unmap(), true
}

// bucketOf is the anchor that holds a client's rule and table.
func bucketOf(client netip.Addr) string {
	b := client.As16()
	return fmt.Sprintf("%s/b%d", ztaAnchor, b[15]%ztaBuckets)
}

// byShare is the destinations of those of holes that are shared, by ID.
func byShare(holes []link.Pinhole) map[string][]netip.Addr {
	all := map[string][]netip.Addr{}
	for _, h := range holes {
		if h.Shared != "" {
			all[h.Shared] = append(all[h.Shared], h.Destination)
		}
	}
	return all
}

// byClient is the destinations of the others, by anchor and client.
func byClient(holes []link.Pinhole) map[string]map[netip.Addr][]netip.Addr {
	all := map[string]map[netip.Addr][]netip.Addr{}
	for _, h := range holes {
		if h.Shared != "" {
			continue
		}
		b := bucketOf(h.Client)
		if all[b] == nil {
			all[b] = map[netip.Addr][]netip.Addr{}
		}
		all[b][h.Client] = append(all[b][h.Client], h.Destination)
	}
	return all
}

// loadBucket loads the anchor bucket with a rule and a table for each of clients: the table holds the client's addresses, or keeps
// those that it holds when there are none.
func (p *pfTables) loadBucket(ctx context.Context, bucket string, clients map[netip.Addr][]netip.Addr) error {
	var tables, rules strings.Builder
	for client, addresses := range clients {
		name, family := clientTable(client), "inet6"
		if client.Is4() {
			family = "inet"
		}
		fmt.Fprintf(&tables, "table <%s> persist", name)
		if len(addresses) > 0 {
			fmt.Fprintf(&tables, " { %s }", spaced(addresses))
		}
		tables.WriteByte('\n')
		fmt.Fprintf(&rules, "match in %s from %s to <%s> tag \"%s\"\n", family, client, name, ztaAllowed)
	}
	return p.withFile(ctx, tables.String()+rules.String(), "-q", "-a", bucket)
}

func spaced[T fmt.Stringer](addresses []T) string {
	text := make([]string, len(addresses))
	for i, a := range addresses {
		text[i] = a.String()
	}
	return strings.Join(text, " ")
}

// killTable removes a table, which pf keeps once no rule names it. One that is not there is no error.
func (p *pfTables) killTable(ctx context.Context, anchor, table string) error {
	_, err := p.run(ctx, "-q", "-a", anchor, "-t", table, "-T", "kill")
	return err
}

// enforce makes rules all that rejects, or none while that is suspended. Without rules it leaves their table to killTable.
func (p *pfTables) enforce(ctx context.Context, rules string) error {
	p.enforcing.Lock()
	defer p.enforcing.Unlock()
	if p.enforcing.suspended {
		rules = ""
	}
	return p.withFile(ctx, rules, "-q", "-a", enforceAnchor)
}

// suspendEnforce has nothing rejected from now on, whatever a replace asks for: without Core no pinhole opens. The tagging stays. One
// that pf refuses is none, so that a later replace does not suspend unseen, unless it was announced already.
func (p *pfTables) suspendEnforce(ctx context.Context, announced bool) error {
	p.enforcing.Lock()
	defer p.enforcing.Unlock()
	p.enforcing.suspended = p.enforcing.suspended || announced
	if preflight(p.pfctl, p.device) == nil { // without pf nothing is rejected
		if err := p.withFile(ctx, "", "-q", "-a", enforceAnchor); err != nil {
			return err
		}
	}
	p.enforcing.suspended = true
	return nil
}

// replacePinholes makes c all there is. The tagging comes after the pinholes, so that none is missing once connections are tagged, and
// Enforce after that. Turned off, the tagging goes first, and Enforce goes before anything that can fail. A client's anchor that pf
// refuses, or what clients share, holds up no other and no exemption, as Enforce can be on already, and what does not open is rejected. Only Enforce does not start then.
func (p *pfTables) replacePinholes(ctx context.Context, c link.PinholeChange) error {
	var off error
	if len(c.Interfaces) == 0 {
		off = p.withFile(ctx, "", "-q", "-a", ztaAnchor)
	}
	if len(c.Enforce) == 0 {
		off = errors.Join(off, p.enforce(ctx, ""), p.killTable(ctx, enforceAnchor, enforceTable))
	}
	if off != nil {
		return off
	}
	held, others, err := p.clientTables(ctx)
	if err != nil {
		return err
	}
	if len(c.Interfaces) == 0 {
		if err := p.killOthers(ctx, others, nil); err != nil {
			return err
		}
	}
	want := byClient(c.Open)
	var refused error // the first: one cause can refuse all
	for n := range ztaBuckets {
		bucket := fmt.Sprintf("%s/b%d", ztaAnchor, n)
		if len(want[bucket])+len(held[bucket]) == 0 {
			continue
		}
		if err := p.loadBucket(ctx, bucket, want[bucket]); err != nil {
			refused = cmp.Or(refused, err)
			continue
		}
		for _, client := range held[bucket] {
			if _, wanted := want[bucket][client]; !wanted {
				refused = cmp.Or(refused, p.killTable(ctx, bucket, clientTable(client)))
			}
		}
	}
	if len(c.Interfaces) == 0 {
		return refused
	}
	// What goes to the firewall itself, and what no router forwards, is never denied.
	devices := "{ " + strings.Join(c.Interfaces, " ") + " }"
	on := "match in on " + devices
	broadcast := "(" + strings.Join(c.Interfaces, ":broadcast) (") + ":broadcast)"
	tables, exempt, monitor := "", "", ""
	var used []string // the tables of ztaAnchor
	table := func(name string, networks []netip.Prefix) string {
		tables, used = tables+fmt.Sprintf("table <%s> { %s }\n", name, spaced(networks)), append(used, name)
		return "<" + name + ">"
	}
	if len(c.Monitor) > 0 { // only what opens a TCP connection: a late packet of one that is over is denied too
		monitor = fmt.Sprintf("match in log on %s from %s flags S/SA tagged \"%s\" ridentifier %s\n", devices, table(zta+"_monitor", c.Monitor), ztaDenied, link.ZTAMonitorRule)
	}
	if len(c.ExemptTo) > 0 {
		exempt += fmt.Sprintf("%s to %s tag \"%s\"\n", on, table(zta+"_exempt_to", c.ExemptTo), ztaAllowed)
	}
	if len(c.ExemptFrom) > 0 {
		exempt += fmt.Sprintf("%s from %s tag \"%s\"\n", on, table(zta+"_exempt_from", c.ExemptFrom), ztaAllowed)
	}
	for i, e := range c.Exempt {
		exempt += fmt.Sprintf("%s from %s to %s tag \"%s\"\n", on, table(fmt.Sprintf("%s_exempt_from_%d", zta, i), e.From),
			table(fmt.Sprintf("%s_exempt_to_%d", zta, i), e.To), ztaAllowed)
	}
	shared := byShare(c.Open)
	for _, s := range c.Shared {
		to := sharedTo + s.ID // filled on its own, as pf may have no room for all; the rules keep what it holds
		refused = cmp.Or(refused, p.loadIn(ctx, ztaAnchor, to, "replace", shared[s.ID]))
		tables, used = tables+fmt.Sprintf("table <%s> persist\n", to), append(used, to)
		exempt += fmt.Sprintf("%s from %s to <%s> tag \"%s\"\n", on, table(sharedFrom+s.ID, s.From), to, ztaAllowed)
	}
	if len(c.Internal) > 0 { // pf follows the interfaces' networks itself
		exempt += fmt.Sprintf("%s to { (%s:network) } tag \"%s\"\n", on, strings.Join(c.Internal, ":network) ("), ztaAllowed)
	}
	if err := p.withFile(ctx, tables+fmt.Sprintf(`%[1]s tag "%[2]s"
%[1]s to (self) tag "%[3]s"
%[1]s inet to { 255.255.255.255 224.0.0.0/4 %[4]s } tag "%[3]s"
%[1]s inet6 to { fe80::/10 ff00::/8 } tag "%[3]s"
%[7]sanchor "*" in on %[5]s
%[6]s`, on, ztaDenied, ztaAllowed, broadcast, devices, monitor, exempt), "-q", "-a", ztaAnchor); err != nil {
		return cmp.Or(refused, err)
	}
	starts := refused == nil
	if len(c.Enforce) > 0 && !starts { // from Enforce that is on, clients are taken off, so that they are not rejected any longer; none is put on it
		out, err := p.run(ctx, "-a", enforceAnchor, "-sr")
		if err != nil {
			return refused
		}
		if starts = strings.Contains(string(out), enforceTable); starts {
			if out, err = p.run(ctx, "-a", enforceAnchor, "-t", enforceTable, "-T", "show"); err != nil {
				return refused
			}
			if c.Enforce = within(c.Enforce, strings.Fields(string(out))); len(c.Enforce) == 0 {
				refused = cmp.Or(refused, p.enforce(ctx, ""), p.killTable(ctx, enforceAnchor, enforceTable))
			}
		}
	}
	if len(c.Enforce) > 0 && starts { // a reject, not a drop: the client stops at once, and the firewall learns its MAC address. It is wherever the tagging is
		if err := p.enforce(ctx, fmt.Sprintf("table <%[3]s> { %[4]s }\nblock return in log quick from <%[3]s> flags S/SA tagged \"%[1]s\" ridentifier %[2]s\n"+
			"block return in quick from <%[3]s> tagged \"%[1]s\" ridentifier %[2]s\n", ztaDenied, link.ZTAEnforceRule, enforceTable, spaced(c.Enforce))); err != nil {
			return err
		}
	}
	return cmp.Or(refused, p.killOthers(ctx, others, used))
}

// within is what of networks is also in shown, what pfctl shows of a table: networks, and single addresses without their length.
func within(networks []netip.Prefix, shown []string) (both []netip.Prefix) {
	for _, s := range shown {
		in, err := netip.ParsePrefix(s)
		if a, bad := netip.ParseAddr(s); bad == nil {
			in, err = netip.PrefixFrom(a, a.BitLen()), nil
		}
		if err != nil {
			continue
		}
		for _, n := range networks {
			if n.Overlaps(in) { // one holds the other
				if in.Bits() > n.Bits() {
					n = in
				}
				both = append(both, n)
			}
		}
	}
	return both
}

// killOthers removes the tables others of ztaAnchor that are not among used, once no rule names them.
func (p *pfTables) killOthers(ctx context.Context, others, used []string) error {
	for _, table := range others {
		if !slices.Contains(used, table) {
			if err := p.killTable(ctx, ztaAnchor, table); err != nil {
				return err
			}
		}
	}
	return nil
}

// patchPinholes closes c.Close, then opens c.Open.
func (p *pfTables) patchPinholes(ctx context.Context, c link.PinholeChange) error {
	if on, err := p.tagging(ctx); err != nil || !on {
		return errors.Join(err, errors.New("the pinholes are not set up: a replace has to come first"))
	}
	for _, change := range []struct {
		op    string
		holes []link.Pinhole
	}{{"delete", c.Close}, {"add", c.Open}} {
		for id, addresses := range byShare(change.holes) {
			if err := p.loadIn(ctx, ztaAnchor, sharedTo+id, change.op, addresses); err != nil {
				return err
			}
		}
	}
	closing, opening := byClient(c.Close), byClient(c.Open)
	buckets := maps.Clone(closing)
	maps.Copy(buckets, opening)
	for bucket := range buckets {
		if err := p.patchBucket(ctx, bucket, closing[bucket], opening[bucket]); err != nil {
			return err
		}
	}
	return nil
}

func (p *pfTables) patchBucket(ctx context.Context, bucket string, closing, opening map[netip.Addr][]netip.Addr) error {
	ruled, err := p.ruledClients(ctx, bucket)
	if err != nil {
		return err
	}
	var gone []netip.Addr
	load := false
	for client, addresses := range closing {
		if _, ok := ruled[client]; !ok {
			continue
		}
		if err := p.loadIn(ctx, bucket, clientTable(client), "delete", addresses); err != nil {
			return err
		}
		if len(opening[client]) > 0 {
			continue
		}
		left, err := p.addressesOf(ctx, bucket, clientTable(client))
		if err != nil {
			return err
		}
		if len(left) == 0 {
			delete(ruled, client)
			gone, load = append(gone, client), true
		}
	}
	for client, addresses := range opening {
		if _, ok := ruled[client]; ok {
			if err := p.loadIn(ctx, bucket, clientTable(client), "add", addresses); err != nil {
				return err
			}
			continue
		}
		ruled[client], load = addresses, true
	}
	if load {
		if err := p.loadBucket(ctx, bucket, ruled); err != nil {
			return err
		}
	}
	for _, client := range gone {
		if err := p.killTable(ctx, bucket, clientTable(client)); err != nil {
			return err
		}
	}
	return nil
}

// loadIn adds addresses to a table of anchor, deletes them from it, or replaces what it holds: that one makes a table that is not there.
func (p *pfTables) loadIn(ctx context.Context, anchor, table, op string, addresses []netip.Addr) error {
	return p.withFile(ctx, strings.ReplaceAll(spaced(addresses), " ", "\n")+"\n", "-q", "-a", anchor, "-t", table, "-T", op)
}

// tagging is whether a replace set up the anchor ztaAnchor, and it is still there.
func (p *pfTables) tagging(ctx context.Context) (bool, error) {
	out, err := p.run(ctx, "-a", ztaAnchor, "-sr")
	return strings.Contains(string(out), ztaDenied), err
}

var ruledTable = regexp.MustCompile(`<(` + zta + `_[A-Za-z0-9_-]+)>`)

// ruledClients are the clients that have a rule in the anchor bucket, each without addresses. pf's list of tables does not tell: a
// table outlives its rule.
func (p *pfTables) ruledClients(ctx context.Context, bucket string) (map[netip.Addr][]netip.Addr, error) {
	out, err := p.run(ctx, "-a", bucket, "-sr")
	if err != nil {
		return nil, err
	}
	ruled := map[netip.Addr][]netip.Addr{}
	for _, m := range ruledTable.FindAllSubmatch(out, -1) {
		if client, ok := tableClient(string(m[1])); ok {
			ruled[client] = nil
		}
	}
	return ruled, nil
}

// clientTables are the clients that have a table, by anchor, and others the names of the other tables of ztaAnchor. pfctl lists a table of an anchor as `<flags>\t<name>@<anchor>`.
func (p *pfTables) clientTables(ctx context.Context) (held map[string][]netip.Addr, others []string, err error) {
	anchors, err := p.run(ctx, "-vsA")
	if err != nil || !slices.Contains(strings.Fields(string(anchors)), ztaAnchor) { // pfctl fails to list the tables of an anchor that pf does not have
		return nil, nil, err
	}
	out, err := p.run(ctx, "-a", ztaAnchor+"/*", "-vsT")
	if err != nil {
		return nil, nil, err
	}
	held = map[string][]netip.Addr{}
	for line := range strings.Lines(string(out)) {
		_, table, _ := strings.Cut(strings.TrimSpace(line), "\t")
		name, anchor, _ := strings.Cut(table, "@")
		if client, ok := tableClient(name); ok && anchor == bucketOf(client) {
			held[anchor] = append(held[anchor], client)
		} else if anchor == ztaAnchor {
			others = append(others, name)
		}
	}
	return held, others, nil
}

// addressesOf are the addresses in a table of anchor.
func (p *pfTables) addressesOf(ctx context.Context, anchor, table string) ([]netip.Addr, error) {
	out, err := p.run(ctx, "-a", anchor, "-t", table, "-T", "show")
	if err != nil {
		return nil, err
	}
	var all []netip.Addr
	for _, f := range strings.Fields(string(out)) {
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("the table %s holds %s, which is no address", table, quote([]byte(f)))
		}
		all = append(all, a)
	}
	return all, nil
}

// listPinholes is every open pinhole: none when the tagging is off. pf keeps no time for them.
func (p *pfTables) listPinholes(ctx context.Context) ([]link.Pinhole, error) {
	if on, err := p.tagging(ctx); err != nil || !on {
		return nil, err
	}
	held, others, err := p.clientTables(ctx)
	if err != nil {
		return nil, err
	}
	var all []link.Pinhole
	list := func(anchor, table string, h link.Pinhole) error {
		addresses, err := p.addressesOf(ctx, anchor, table)
		for _, h.Destination = range addresses {
			all = append(all, h)
		}
		return err
	}
	for _, table := range others {
		if id, ok := strings.CutPrefix(table, sharedTo); ok {
			if err := list(ztaAnchor, table, link.Pinhole{Shared: id}); err != nil {
				return nil, err
			}
		}
	}
	for _, bucket := range slices.Sorted(maps.Keys(held)) {
		for _, client := range held[bucket] {
			if err := list(bucket, clientTable(client), link.Pinhole{Client: client}); err != nil {
				return nil, err
			}
		}
	}
	return all, nil
}
