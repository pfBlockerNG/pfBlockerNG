// Package clientpolicy says which User a client is, which User Groups it is in, and which DNS policies apply to it at a given
// time (issue #1621). It reads nothing itself: the host gives it the configuration, the platform's aliases and Schedules, and
// each client's address and MAC address. What a policy decides is not its concern (issue #1617).
package clientpolicy

import (
	"net/netip"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"
)

// Baseline is the ID of the reserved policy that applies to every client, last and always.
const Baseline = "group-policy.dnsbl.baseline"

// Config is what the administrator defines. Policies are in the order they apply.
type Config struct {
	Users    []User
	Groups   []Group
	Policies []Policy

	DNSBLGroups map[string]bool // the DNSBL groups that are on
}

// User is a person or a device. An identifier is an address, a network or a MAC address, and belongs to one User.
type User struct {
	Name        string
	Identifiers []string
}

// Group is a User Group: a client is in it when it is one of Users (by name), or its address is in Networks (addresses and networks)
// or in one of Aliases (the platform's, by name).
type Group struct {
	ID, Name                 string
	Users, Networks, Aliases []string
	AliasLabels              map[string]string // what the administrator calls an alias, by its name; those without a label left out
}

// Policy is who an upper policy applies to, and when. Groups are Group IDs; Schedule is the platform's, by name, "" for always, and
// ScheduleLabel what the administrator calls it, "" for its name.
type Policy struct {
	ID, Name string
	Enabled  bool
	Groups   []string
	Schedule string

	ScheduleLabel string
	DNSBLGroups   []string // those it decides by

	// what it says of Zero Trust (#5744): ZTAMode is off, tag, monitor or enforce, "" when it leaves the mode to the next policy, and ZTAExempt the
	// alias of the destinations that are never denied to its clients
	ZTAMode   string `json:",omitempty"`
	ZTAExempt string `json:",omitempty"`
}

// Platform is what the platform holds: each alias's current members and each Schedule. A nil map is a platform without them.
type Platform struct {
	Aliases   map[string][]netip.Prefix
	Schedules map[string][]PlatformRange
}

// PlatformRange is one time range of a Schedule, as the platform document gives it.
type PlatformRange = platform.ScheduleRange

// Client is what Resolve answers: the User's name ("" for none), the IDs of the groups in their configured order, and the IDs of
// the policies that apply, in order, Baseline last.
type Client struct {
	User     string   `json:"user,omitempty"`
	Groups   []string `json:"groups,omitempty"`
	Policies []string `json:"policies"`
}

// ProblemKind says what a policy refers to that is not there.
type ProblemKind string

const (
	MissingAlias    ProblemKind = "missing-alias"
	MissingSchedule ProblemKind = "missing-schedule"
	MissingGroup    ProblemKind = "missing-dnsbl-group" // gone or off in the settings
	MissingExempt   ProblemKind = "missing-exempt"      // the alias ZTAExempt
)

// Problem is why a policy does not apply at all, enabled or not; with MissingExempt it applies, and exempts nothing. Group is the group that names the alias.
type Problem struct {
	Policy string      `json:"policy"`
	Group  string      `json:"group,omitempty"`
	Kind   ProblemKind `json:"kind"`
	Name   string      `json:"name"`
}

// Why says why a policy does not apply to a client.
type Why string

const (
	Disabled        Why = "disabled"
	NotThere        Why = "missing" // what it refers to: its Problems
	NotInGroup      Why = "not-in-group"
	OutsideSchedule Why = "outside-schedule"
)

// Skipped is a policy that does not apply to a client.
type Skipped struct {
	Policy  string    `json:"policy"`
	Why     Why       `json:"why"`
	Missing []Problem `json:"missing,omitempty"`
}

// Explanation is what Explain answers: Resolve's Client, the policies that do not apply to it, in order, and whether a User has a MAC
// address and the client's is not known, so that it may be another User.
type Explanation struct {
	Client
	MatchedBy    string              `json:"matchedBy,omitempty"`    // how the client matched: "mac", "ip", or "cidr"
	PolicyGroups map[string][]string `json:"policyGroups,omitempty"` // active non-Baseline policy ID -> matched group IDs
	Skipped      []Skipped           `json:"skipped,omitempty"`
	MACUnknown   bool                `json:"macUnknown,omitempty"`
}

// FieldError is one refused field of a Config, named as the settings projection policy/clients names it, and why.
type FieldError struct {
	Field string
	*reason.Reason
}
