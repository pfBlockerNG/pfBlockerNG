package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// clientState is pfB-DNS's part of who each client is and which Group Policies apply to it (issue #1621): the Users, User
// Groups and policies the last Update took from the settings, on the platform's aliases, Schedules, time zone and neighbour table.
type clientState struct {
	clients    atomic.Pointer[compiledClients] // the last compiled; nil before the first
	compiling  sync.Mutex
	migrating  sync.Mutex
	neighbours *neighbours
	held       atomic.Pointer[clientSections] // each failed one keeping its last good data; nil before the first document. The worker's to set
	unheld     string                         // the failed ones, as logged last; the worker's alone
}

// compiledClients are the Group Policies of one snapshot, compiled from the text it carries.
type compiledClients struct {
	text     []byte
	config   clientpolicy.Config
	policies *clientpolicy.Generation
	problems []clientpolicy.Problem
	fault    error           // the text does not read: no policy applies
	early    bool            // compiled before the aliases and the Schedules were read: a policy that points at one does not apply yet
	held     *clientSections // the platform sections it was compiled on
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
// notifier. Until the aliases and the Schedules have been read once, it tells nothing: a reference that is not there yet is not one that
// is gone.
func (h *pfbDNS) compileClients() {
	if h.settings == nil {
		return
	}
	st, err := h.gateway.Status()
	if err != nil || st.Status == nil && st.Outcome.State != "stopped" { // a start that is not done yet says nothing of the policies: its end has them compiled
		return
	}
	var text []byte
	if st.DNSBL != nil {
		text = st.DNSBL.Clients
	}
	c := h.compile(text, true)
	if c.early {
		return
	}
	if c.fault != nil {
		h.log.Printf("the snapshot's Group Policies cannot be read, none applies: %v", c.fault)
	}
	h.settings.Report(clientFaults(c.config, c.problems))
	h.notices.Go(func() {
		h.migrateBypass(c.config)
		h.settings.Notify(h.ctx)
	})
}

// migrateBypass stores the Group Policy that the bypass list of the settings becomes, and empties the list, once the policies served have it
// as the list has it now (issue #1617).
func (h *pfbDNS) migrateBypass(served clientpolicy.Config) {
	h.migrating.Lock() // a check still running may return without saving: this one checks after it
	defer h.migrating.Unlock()
	if h.ctx.Err() != nil {
		return
	}
	values, revision, err := h.settings.BypassMigrated()
	if values == nil || err != nil { // the Update reports why it cannot be stored
		return
	}
	bypass := func(c clientpolicy.Config) string {
		i := slices.IndexFunc(c.Policies, func(p clientpolicy.Policy) bool { return p.ID == settings.MigratedBypass })
		if i < 0 {
			return ""
		}
		c.Policies = c.Policies[i : i+1]
		c.Groups = slices.DeleteFunc(slices.Clone(c.Groups), func(g clientpolicy.Group) bool { return !slices.Contains(c.Policies[0].Groups, g.ID) })
		text, _ := json.Marshal([]any{c.Policies, c.Groups}) // names and flags alone: it cannot fail
		return string(text)
	}
	if bypass(served) != bypass(settings.ClientPolicies(values)) {
		return
	}
	if err := h.settings.MigrateBypass(h.ctx, revision); err != nil {
		h.log.Printf("pfB-DNS: the bypass list is a Group Policy now, but cannot be emptied, which is tried again later: %v", err)
	}
}

// compile is the Group Policies that text holds on the platform as it is now. Without again, what was compiled of the same text last will do.
func (h *pfbDNS) compile(text []byte, again bool) *compiledClients {
	h.compiling.Lock() // what is stored last is of the last platform document
	defer h.compiling.Unlock()
	sections := h.held.Load()
	held, early := sections, sections == nil || !sections.aliases.Good() || !sections.schedules.Good()
	if c := h.clients.Load(); !again && c != nil && bytes.Equal(c.text, text) && c.held == sections {
		return c
	}
	if held == nil {
		held = &clientSections{}
	}
	zone := time.Local
	if h.zone != nil {
		zone = h.zone()
	}
	c := &compiledClients{text: text, early: early, held: sections}
	if len(text) > 0 {
		if c.fault = json.Unmarshal(text, &c.config); c.fault != nil {
			c.config = clientpolicy.Config{}
		}
	}
	p := clientpolicy.Platform{Aliases: held.aliases.Aliases, Schedules: held.schedules.Schedules}
	c.policies, c.problems = clientpolicy.Compile(c.config, p, zone)
	if early { // whose a policy is that waits for the platform is not known: the ones after it may be laxer, so they wait too
		waits := slices.IndexFunc(c.config.Policies, func(policy clientpolicy.Policy) bool {
			return policy.Enabled && slices.ContainsFunc(c.problems, func(problem clientpolicy.Problem) bool {
				return problem.Policy == policy.ID && problem.Kind != clientpolicy.MissingGroup
			})
		})
		if waits >= 0 {
			c.config.Policies = c.config.Policies[:waits]
			c.policies, c.problems = clientpolicy.Compile(c.config, p, zone)
		}
	}
	h.clients.Store(c)
	return c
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
	after := settings.ClientPolicies(values)
	return settings.ClientErrors(append(clientpolicy.Unsupported(after, has(held.aliases.Section), has(held.schedules.Section)),
		clientpolicy.Dangling(settings.ClientPolicies(before), after, known)...))
}

// policiesOf is decider.Options.PoliciesOf: text is of the snapshot the query is decided by, which a reload may not have told Core of yet, or
// have replaced since.
func (h *pfbDNS) policiesOf(text []byte, addr netip.Addr) []string {
	c := h.clients.Load()
	if c == nil || !bytes.Equal(c.text, text) || c.early {
		c = h.compile(text, false)
	}
	return h.client(h.ctx, c.policies, addr, time.Now()).Policies
}

// client is who the client at addr is at now, and the policies of g that apply to it.
func (h *pfbDNS) client(ctx context.Context, g *clientpolicy.Generation, addr netip.Addr, now time.Time) clientpolicy.Client {
	mac := ""
	if g.NeedsMAC() {
		mac = h.neighbours.mac(ctx, addr)
	}
	return g.Resolve(addr, mac, now)
}
