// Package platform is the platform document (#4448): what a platform driver tells Core about the platform pfB-DNS serves on, in
// Core's schema. Core asks for it (the `platform` request); the driver tells Core when it changed (PlatformChanged). Each section
// carries its state, and no section names a path. Schema: https://github.com/pfBlockerNG/pfBlockerNG/issues/4448#issuecomment-7483585673
package platform

import (
	"encoding/json"
	"fmt"
	"net/netip"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
)

// Version is the document version this package reads and writes.
const Version = 1

// State is a section's state.
type State string

const (
	Loaded State = "loaded" // its data follows
	Absent State = "absent" // the platform has nothing of this kind; a section left out reads as absent
	Failed State = "failed" // the driver could not read it: Reason says why
)

// Section is the state every section carries.
type Section struct {
	State  State  `json:"state,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// Good is a section whose data can be used: loaded or absent.
func (s Section) Good() bool { return s.State != Failed }

// Fail is a failed section's state.
func Fail(err error) Section { return Section{State: Failed, Reason: err.Error()} }

// Document is one platform document.
type Document struct {
	Version   int       `json:"version"`
	DNS       DNS       `json:"dns"`
	Firewall  Firewall  `json:"firewall"`
	Aliases   Aliases   `json:"aliases"`
	Schedules Schedules `json:"schedules"`
}

// Aliases are the platform's address aliases that a User Group may point at (#1621), by name: each one's current members, whether
// or not a stored User Group names it: the policies served are those of the last Update. Absent: the platform has no aliases.
// Loaded with an empty map: none exists yet; with none (nil): which ones exist is not known.
type Aliases struct {
	Section
	Aliases map[string][]netip.Prefix `json:"aliases,omitzero"`
}

// Schedules are the Schedules a Group Policy may point at (#1621), by name. Absent: the platform has no Schedules. An empty
// map and none are as in Aliases.
type Schedules struct {
	Section
	Schedules map[string][]ScheduleRange `json:"schedules,omitzero"`
}

// ScheduleRange is one time range of a Schedule, as pfSense stores it: comma-separated months (1 to 12), days of the month
// and weekdays (1 Monday to 7 Sunday), and "H:MM-H:MM". A list or the hours left empty allow every value.
type ScheduleRange struct {
	Month    string `json:"month,omitempty"`
	Day      string `json:"day,omitempty"`
	Position string `json:"position,omitempty"`
	Hour     string `json:"hour,omitempty"`
}

// Firewall is what the platform calls the things a firewall event (go/internal/firewall) names (#4724).
type Firewall struct {
	Section
	// Interfaces is each device's description, as em0's WAN
	Interfaces map[string]string `json:"interfaces,omitempty"`
	// Clients is the name of each address the platform knows, and of each target of a port forward, "<address>:<port>"
	Clients map[string]string `json:"clients,omitempty"`
}

// DNS is pfB-DNS's part of the document.
type DNS struct {
	Interfaces Interfaces `json:"interfaces"`
	Resolver   Resolver   `json:"resolver"`
	System     System     `json:"system"`
	Overrides  Overrides  `json:"overrides"`
	ACLs       ACLs       `json:"acls"`
	DHCP       DHCP       `json:"dhcp"`
}

// Interfaces are the interface tokens, the configured interfaces in the platform's order, the VIPs and the Resolver VIPs.
type Interfaces struct {
	Section
	Interfaces   map[string]dnslisten.Interface `json:"interfaces,omitempty"`
	Carriers     []dnslisten.Carrier            `json:"carriers,omitempty"`
	VIPs         []dnslisten.VIP                `json:"vips,omitempty"`
	ResolverVIPs []dnslisten.ResolverVIP        `json:"resolverVips,omitempty"`
}

// Resolver is the platform's own resolver, which Unbound mode forwards to.
type Resolver struct {
	Section
	dnslisten.Resolver
}

// System is the system's name and DNS servers.
type System struct {
	Section
	dnslisten.System
}

// Overrides are the host and domain overrides.
type Overrides struct {
	Section
	Hosts   []dnslisten.HostOverride   `json:"hosts,omitempty"`
	Domains []dnslisten.DomainOverride `json:"domains,omitempty"`
}

// ACLs is who pfB-DNS answers: loaded, the rows (no row naming a client refuses it, but on an open listener); absent, every client (the
// platform has no client ACL). Netblocks are distinct.
type ACLs struct {
	Section
	Rows          []ACLRow     `json:"rows,omitempty"`
	OpenListeners []netip.Addr `json:"openListeners,omitempty"` // the addresses on which a client that no row names is allowed, none a wildcard (#6569)
}

// ACLRow is one netblock and its action.
type ACLRow struct {
	Netblock netip.Prefix `json:"netblock"`
	Action   ACLAction    `json:"action"`
}

// ACLAction is what pfB-DNS does with a client: forward (allow), answer REFUSED (refuse), or drop it (deny).
type ACLAction string

const (
	Allow  ACLAction = "allow"
	Refuse ACLAction = "refuse"
	Deny   ACLAction = "deny"
)

// DHCP is the static mappings and, each address family on its own, the active leases that name a host.
type DHCP struct {
	Static Static `json:"static"`
	Leases struct {
		V4 Leases `json:"v4"`
		V6 Leases `json:"v6"`
	} `json:"leases"`
}

// Static is the static DHCP mappings.
type Static struct {
	Section
	Maps []dnslisten.StaticMap `json:"maps,omitempty"`
}

// Leases is one address family's active leases that name a host.
type Leases struct {
	Section
	Leases []Lease `json:"leases,omitempty"`
}

// Lease is one active lease: the host name as the DHCP server holds it (bare, or with its domain), its address, and when it
// expires (Unix seconds): it names no host from then on (#4538); 0 states no expiry.
type Lease struct {
	Hostname string `json:"hostname"`
	Address  string `json:"address"`
	Expires  int64  `json:"expires"`
}

// SetFacts sets the sections the platform's facts make, all loaded; err fails every one of them instead.
func (d *DNS) SetFacts(f dnslisten.Facts, err error) {
	if err != nil {
		s := Fail(err)
		d.Interfaces, d.Resolver, d.System, d.Overrides, d.DHCP.Static = Interfaces{Section: s}, Resolver{Section: s}, System{Section: s},
			Overrides{Section: s}, Static{Section: s}
		return
	}
	loaded := Section{State: Loaded}
	d.Interfaces = Interfaces{loaded, f.Interfaces, f.Carriers, f.VIPs, f.ResolverVIPs}
	d.Resolver = Resolver{loaded, f.Resolver}
	d.System = System{loaded, f.System}
	d.Overrides = Overrides{loaded, f.HostOverrides, f.DomainOverrides}
	d.DHCP.Static = Static{loaded, f.StaticMaps}
}

// Facts are the facts the sections hold (a section that is not loaded gives none).
func (d *DNS) Facts() dnslisten.Facts {
	return dnslisten.Facts{Interfaces: d.Interfaces.Interfaces, Carriers: d.Interfaces.Carriers, VIPs: d.Interfaces.VIPs,
		ResolverVIPs: d.Interfaces.ResolverVIPs, Resolver: d.Resolver.Resolver, System: d.System.System, HostOverrides: d.Overrides.Hosts,
		StaticMaps: d.DHCP.Static.Maps, DomainOverrides: d.Overrides.Domains}
}

// Named is one section and its name in the document.
type Named struct {
	Name   string
	Leases bool // a lease family
	*Section
}

// Sections are the document's sections, the lease families last.
func (d *DNS) Sections() []Named {
	return []Named{{"interfaces", false, &d.Interfaces.Section}, {"resolver", false, &d.Resolver.Section},
		{"system", false, &d.System.Section}, {"overrides", false, &d.Overrides.Section}, {"acls", false, &d.ACLs.Section},
		{"dhcp.static", false, &d.DHCP.Static.Section},
		{"dhcp.leases.v4", true, &d.DHCP.Leases.V4.Section}, {"dhcp.leases.v6", true, &d.DHCP.Leases.V6.Section}}
}

func (s *Section) section() *Section { return s }

// loadedOnly drops the data of a section that is not loaded.
func loadedOnly[T any, P interface {
	*T
	section() *Section
}](p P) {
	if s := *p.section(); s.State != Loaded {
		*p = *new(T)
		*p.section() = s
	}
}

// Decode reads a document, refusing another version, a section state or an ACL action it does not know. A section that is not loaded keeps no
// data.
func Decode(raw []byte) (Document, error) {
	var d Document
	if err := json.Unmarshal(raw, &d); err != nil {
		return Document{}, fmt.Errorf("the platform document: %w", err)
	}
	if d.Version != Version {
		return Document{}, fmt.Errorf("the platform document's version is %d, not %d", d.Version, Version)
	}
	for _, s := range append(d.DNS.Sections(), Named{"firewall", false, &d.Firewall.Section}, Named{"aliases", false, &d.Aliases.Section},
		Named{"schedules", false, &d.Schedules.Section}) {
		switch s.State {
		case "", Loaded, Absent, Failed:
		default:
			return Document{}, fmt.Errorf("the platform document's %s section has the unknown state %q", s.Name, s.State)
		}
	}
	if acls := &d.DNS.ACLs; len(acls.Rows)+len(acls.OpenListeners) > 0 { // absent acls allow every client: rows meant to apply must say so
		switch acls.State {
		case "":
			return Document{}, fmt.Errorf("the platform document's acls section has rows but no state")
		case Absent:
			return Document{}, fmt.Errorf("the platform document's acls section has rows but is absent")
		}
	}
	loadedOnly(&d.DNS.Interfaces)
	loadedOnly(&d.DNS.Resolver)
	loadedOnly(&d.DNS.System)
	loadedOnly(&d.DNS.Overrides)
	loadedOnly(&d.DNS.ACLs)
	loadedOnly(&d.DNS.DHCP.Static)
	loadedOnly(&d.DNS.DHCP.Leases.V4)
	loadedOnly(&d.DNS.DHCP.Leases.V6)
	loadedOnly(&d.Firewall)
	loadedOnly(&d.Aliases)
	loadedOnly(&d.Schedules)
	for _, r := range d.DNS.ACLs.Rows {
		if !r.Netblock.IsValid() {
			return Document{}, fmt.Errorf("the platform document's acls section has a row without a netblock")
		}
		switch r.Action {
		case Allow, Refuse, Deny:
		default:
			return Document{}, fmt.Errorf("the platform document's acls row %s has the unknown action %q", r.Netblock, r.Action)
		}
	}
	for _, a := range d.DNS.ACLs.OpenListeners {
		if !a.IsValid() || a.Unmap().IsUnspecified() || a.Zone() != "" {
			return Document{}, fmt.Errorf("the platform document's acls section has the open listener %q, which is no address that a client asks", a)
		}
	}
	return d, nil
}
