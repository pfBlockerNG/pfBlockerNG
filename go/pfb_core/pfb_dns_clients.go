package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// clientState is pfB-DNS's part of who each client is and which Group Policies apply to it (issue #1621): the Users, User
// Groups and policies the last Update took from the settings, on the platform's aliases, Schedules, time zone and neighbour table.
type clientState struct {
	clients    atomic.Pointer[clientpolicy.Generation] // nil until the platform's aliases and Schedules were read
	neighbours *neighbours
	held       atomic.Pointer[clientSections] // each failed one keeping its last good data; nil before the first document. The worker's to set
	unheld     string                         // the failed ones, as logged last; the worker's alone
}

// clientSections are the parts of the platform document Group Policies point at.
type clientSections struct {
	aliases   platform.Aliases
	schedules platform.Schedules
}

// takeClients keeps the document's aliases and Schedules.
func (h *pfbDNS) takeClients(doc platform.Document) {
	next := &clientSections{doc.Aliases, doc.Schedules}
	var failed []string
	for _, s := range []platform.Named{{Name: "aliases", Section: &doc.Aliases.Section}, {Name: "schedules", Section: &doc.Schedules.Section}} {
		if !s.Good() {
			failed = append(failed, s.Name+": "+s.Reason)
		}
	}
	if text := strings.Join(failed, "; "); text != h.unheld {
		h.unheld = text
		if text != "" {
			h.log.Printf("pfB-DNS: the platform cannot give %s; each keeps its last good data", text)
		}
	}
	if last := h.held.Load(); last != nil {
		keep(&next.aliases, last.aliases)
		keep(&next.schedules, last.schedules)
	}
	h.held.Store(next)
}

// compileClients has client answer by the Group Policies of the snapshot served, as the last Update took them from the settings, and by
// the platform as it is now, and tells the administrator which policies do not apply, and why, without waiting for the platform's
// notifier. Until the aliases and the Schedules have been read once, it changes nothing: a reference that is not there yet is not one that
// is gone.
func (h *pfbDNS) compileClients() {
	held := h.held.Load()
	if held == nil || !held.aliases.Good() || !held.schedules.Good() || h.settings == nil {
		return
	}
	zone := time.Local
	if h.zone != nil {
		zone = h.zone()
	}
	st, err := h.gateway.Status()
	if err != nil || st.Status == nil && st.Outcome.State != "stopped" { // a start that is not done yet says nothing of the policies: its end has them compiled
		return
	}
	var config clientpolicy.Config
	if st.DNSBL != nil && st.DNSBL.Clients != nil {
		if err := json.Unmarshal(st.DNSBL.Clients, &config); err != nil {
			h.log.Printf("the snapshot's Group Policies cannot be read, none applies: %v", err)
			config = clientpolicy.Config{}
		}
	}
	g, problems := clientpolicy.Compile(config, clientpolicy.Platform{Aliases: held.aliases.Aliases, Schedules: held.schedules.Schedules}, zone)
	h.clients.Store(g)
	h.settings.Report(clientFaults(config, problems))
	h.notices.Go(func() { h.settings.Notify(h.ctx) })
}

// clientFaults is a line for each problem of a policy that is on; one that is off does not apply anyway.
func clientFaults(c clientpolicy.Config, problems []clientpolicy.Problem) []string {
	policies, groups := map[string]clientpolicy.Policy{}, map[string]clientpolicy.Group{}
	for _, p := range c.Policies {
		if p.Enabled {
			policies[p.ID] = p
		}
	}
	for _, g := range c.Groups {
		groups[g.ID] = g
	}
	var faults []string
	for _, p := range problems {
		policy, on := policies[p.Policy]
		switch {
		case !on:
		case p.Kind == clientpolicy.MissingAlias:
			group := groups[p.Group]
			faults = append(faults, fmt.Sprintf("the Group Policy %q does not apply: there is no Host or Network alias %q, which its User Group %q points at",
				policy.Name, cmp.Or(group.AliasLabels[p.Name], p.Name), group.Name))
		case p.Kind == clientpolicy.MissingGroup:
			faults = append(faults, fmt.Sprintf("the Group Policy %q does not apply: the DNSBL group %q, which it uses, does not exist or is disabled", policy.Name, p.Name))
		default:
			faults = append(faults, fmt.Sprintf("the Group Policy %q does not apply: there is no Schedule %q, which it points at", policy.Name, cmp.Or(policy.ScheduleLabel, p.Name)))
		}
	}
	return faults
}

// refuseClients refuses a save of Users, User Groups and Group Policies that points at what the platform has none of at all, or that adds
// a reference to an alias or a Schedule it does not have.
func (h *pfbDNS) refuseClients(projection string, before, values map[string]any) []settings.FieldError {
	held := h.held.Load()
	if projection != "policy/clients" || held == nil {
		return nil
	}
	has := func(s platform.Section) bool { return s.State == platform.Loaded || s.State == platform.Failed }
	var known clientpolicy.Platform
	if held.aliases.State == platform.Loaded {
		known.Aliases = held.aliases.Aliases
	}
	if held.schedules.State == platform.Loaded {
		known.Schedules = held.schedules.Schedules
	}
	var errs []settings.FieldError
	after := settings.ClientPolicies(values)
	for _, e := range append(clientpolicy.Unsupported(after, has(held.aliases.Section), has(held.schedules.Section)),
		clientpolicy.Dangling(settings.ClientPolicies(before), after, known)...) {
		errs = append(errs, settings.FieldError(e))
	}
	return errs
}

// client is who the client at addr is at now, and the policies that apply to it: only Baseline until the platform was read. No
// query asks yet (issue #1617).
func (h *pfbDNS) client(ctx context.Context, addr netip.Addr, now time.Time) clientpolicy.Client {
	g := h.clients.Load()
	if g == nil {
		return clientpolicy.Client{Policies: []string{clientpolicy.Baseline}}
	}
	mac := ""
	if g.NeedsMAC() {
		mac = h.neighbours.mac(ctx, addr)
	}
	return g.Resolve(addr, mac, now)
}
