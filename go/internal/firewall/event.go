// Package firewall is the firewall event (#4723): one packet that a rule of pfBlockerNG's blocked, permitted or matched, in a
// schema of Core's that names no platform file and no log format. A platform driver reads its firewall's log and sends the events
// with FirewallEvents (docs/misc/core-api-protocol.md).
package firewall

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Event is one logged packet.
type Event struct {
	Time        time.Time  `json:"time"`
	Rule        Rule       `json:"rule"`
	Action      Action     `json:"action"`
	Interface   string     `json:"interface"` // the platform's device name, as em0
	Direction   Direction  `json:"direction"` // as the interface saw the packet
	Protocol    Protocol   `json:"protocol"`
	Source      netip.Addr `json:"source"`
	Destination netip.Addr `json:"destination"`
	Ports       *Ports     `json:"ports,omitempty"`    // nil: the protocol has none, or the packet did not show them
	TCPFlags    string     `json:"tcpFlags,omitempty"` // the flags' letters, as SA
	Detail      []string   `json:"detail,omitempty"`   // without ports: the firewall's first two words on the packet, as an ICMP type and its id or its code
}

// Rule is the rule that logged the packet.
type Rule struct {
	ID   string `json:"id"`   // the platform's lasting number or name of the rule
	List string `json:"list"` // the address list the rule matches, as pfB_Top_v4 or crowdsec_v4; link.ZTAList: none, pfB-ZTA's rule
	Side Side   `json:"side"` // the packet's address the list is matched against
}

// Protocol is the IP protocol: its number, and the firewall's name for it.
type Protocol struct {
	Number uint8  `json:"number"`
	Name   string `json:"name"`
}

// Ports are the packet's ports.
type Ports struct {
	Source      uint16 `json:"source"`
	Destination uint16 `json:"destination"`
}

type (
	Action    string
	Direction string
	Side      string
)

const (
	Block  Action = "block"
	Permit Action = "permit"
	Match  Action = "match"

	In  Direction = "in"
	Out Direction = "out"

	Source      Side = "source"
	Destination Side = "destination"
)

// TCP is the protocol that has flags.
const TCP = 6

// maxText bounds each text of an event.
const maxText = 64

// Check reports the first thing that makes e no event. Every text is printable ASCII without spaces, commas and double quotes, as the logs need it.
func (e *Event) Check() error {
	switch {
	case e.Time.IsZero():
		return errors.New("time: missing")
	case e.Rule.ID == "" || e.Rule.List == "" || e.Interface == "" || e.Protocol.Name == "":
		return errors.New("rule.id, rule.list, interface, protocol.name: one is missing")
	case e.Rule.Side != Source && e.Rule.Side != Destination:
		return errors.New("rule.side: neither source nor destination")
	case e.Action != Block && e.Action != Permit && e.Action != Match:
		return errors.New("action: none of block, permit and match")
	case e.Direction != In && e.Direction != Out:
		return errors.New("direction: neither in nor out")
	case !e.Source.IsValid() || !e.Destination.IsValid():
		return errors.New("source, destination: an address is missing")
	case e.Source.Is4() != e.Destination.Is4():
		return errors.New("source, destination: of two address families")
	case e.Source.Zone() != "" || e.Destination.Zone() != "":
		return errors.New("source, destination: an address names a zone")
	case e.TCPFlags != "" && e.Protocol.Number != TCP:
		return errors.New("tcpFlags: the protocol is not TCP")
	case len(e.Detail) > 2 || len(e.Detail) > 0 && e.Ports != nil:
		return errors.New("detail: more than two, or beside ports")
	}
	if _, err := e.Time.MarshalText(); err != nil { // JSON has no such time
		return fmt.Errorf("time: %w", err)
	}
	for _, t := range append([]string{e.Rule.ID, e.Rule.List, e.Interface, e.Protocol.Name, e.TCPFlags}, e.Detail...) {
		if len(t) > maxText || strings.ContainsFunc(t, func(r rune) bool { return r <= ' ' || r > '~' || r == ',' || r == '"' }) {
			return fmt.Errorf("%.*q: longer than %d characters, or not printable ASCII without commas and quotes", maxText, t, maxText)
		}
	}
	return nil
}
