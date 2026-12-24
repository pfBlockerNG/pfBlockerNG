package update

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// killContext bounds the wait for the Outpost, as the CrowdSec bouncer's tablesWait does: the Update lock is held meanwhile.
var killContext = func() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 2*time.Minute)
}

// killExempt are the ranges whose addresses end no connection: unspecified, private, shared (CGNAT), loopback, link-local, multicast
// and reserved.
var killExempt = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
	"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"}

// killStates ends the open connections of the addresses in the Deny sets this Update loaded (issue #4931): the Outpost's kill-listed,
// asked once the result is settled, so no failure of it loses that. A failure is logged and fails no Update; the next one
// that loads the sets tests them again.
func (u *updater) killStates() error {
	if u.requested == nil || !flag(u.snap["policy/ip"], "killStates") {
		return nil
	}
	loaded := map[string]bool{}
	for _, r := range u.requested.Resources {
		loaded[r.ID] = r.Action == "deny"
	}
	var request strings.Builder
	for _, s := range Sets(u.snap) {
		if loaded[s.Resource] && s.Action == "deny" && !s.keepsStates {
			request.WriteString("set " + s.Resource + "\n")
		}
	}
	if request.Len() == 0 {
		return nil
	}
	ended := "ended 0 connections of listed addresses" // what the log says, here for a failure before the Outpost is asked
	exempt, err := u.killExemptions()
	if err == nil {
		for _, e := range exempt {
			request.WriteString("exempt " + e + "\n")
		}
		ctx, cancel := killContext()
		defer cancel()
		var a link.TablesAnswer
		a, err = process.Tables(ctx, []string{"kill-listed"}, []byte(request.String()))
		ended = fmt.Sprintf("ended %d connections of listed addresses", a.Ended)
		if err != nil && a.Err == "" { // no answer came: the Outpost may have ended some
			ended = "the number of connections ended is not known"
		}
	}
	if err != nil {
		u.sinks.Line(true, "Core Updater: Kill States failed, %s: %s\n", ended, oneLine(err))
		return nil
	}
	u.sinks.Line(false, "Core Updater: Kill States: %s\n", ended)
	return nil
}

// killExemptions are the addresses and prefixes that end no connection: killExempt, the suppression lists while Suppression is on, and
// what the custom list of each Permit group was parsed to. The Outpost adds the platform's own
// addresses and the networks of its interfaces, but not those of a WAN.
func (u *updater) killExemptions() ([]string, error) {
	out := append([]string{}, killExempt...)
	for _, family := range []string{"ipv4", "ipv6"} {
		if flag(u.snap["ingest"], "suppression") { // while it is off, the sets hold these addresses too
			for _, r := range rows(u.snap["policy/ip"]["suppression"+strings.ToUpper(short(family))]) {
				out = append(out, str(r, "cidr"))
			}
		}
		for _, g := range configuredGroups(u.snap, family) {
			if !strings.HasPrefix(g.action, "Permit_") {
				continue
			}
			for _, l := range g.lists {
				if !l.custom {
					continue
				}
				text, err := readList(filepath.Join(u.db("original"), l.name+".parsed.ip"))
				if err != nil {
					return nil, err
				}
				for row := range strings.Lines(text) {
					if m, err := apply.Member(strings.TrimSpace(row), family); err == nil { // the firewall holds no other
						out = append(out, m)
					}
				}
			}
		}
	}
	return out, nil
}
