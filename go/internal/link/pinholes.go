package link

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
)

// Pinholes is Core's request to change, or to read, what the clients that pfB-ZTA protects may connect to (#5744): Args name the
// operation and the size of a PinholeChange, whose JSON travels as fd 0, and the Outpost answers with PinholesAnswer instead of
// an Outcome. Every operation can run again to the same end.
const Pinholes = "pinholes"

const (
	// PinholesReplace makes the change all there is. No interface turns the tagging off and removes every pinhole.
	PinholesReplace = "replace"
	// PinholesPatch closes Close, then opens Open: one that is open already gets its new time. It fails when no replace came
	// before it, or when the firewall has lost what that replace set up.
	PinholesPatch = "patch"
	// PinholesList answers every open pinhole and changes nothing.
	PinholesList = "list"
)

// Pinhole lets Client connect to Destination, of the same family, for Seconds more; or, without a Client, all that the PinholeShare Shared names. A pf table keeps no time: the pfSense Outpost
// lists 0, and takes a pinhole away only when Core closes it.
type Pinhole struct {
	Client      netip.Addr `json:"client,omitzero"`
	Shared      string     `json:"shared,omitempty"`
	Destination netip.Addr `json:"destination"`
	Seconds     int        `json:"seconds,omitempty"`
}

// PinholeChange is what a replace or a patch changes.
type PinholeChange struct {
	Interfaces []string `json:"interfaces,omitempty"` // whose clients are protected, by the names the platform's firewall uses
	// The clients whose new connections are logged when they are tagged as denied, with ZTAMonitorRule, and those whose are rejected and logged,
	// with ZTAEnforceRule. No client is in both; one in neither has its connections tagged only.
	Monitor []netip.Prefix `json:"monitor,omitempty"`
	Enforce []netip.Prefix `json:"enforce,omitempty"`
	// what is never tagged as denied: a connection to the networks of the interfaces Internal, or to ExemptTo, one from ExemptFrom, and each of Exempt
	Internal   []string           `json:"internal,omitempty"`
	ExemptTo   []netip.Prefix     `json:"exemptTo,omitempty"`
	ExemptFrom []netip.Prefix     `json:"exemptFrom,omitempty"`
	Exempt     []PinholeExemption `json:"exempt,omitempty"`
	Shared     []PinholeShare     `json:"shared,omitempty"` // a replace names all; a patch changes what is open to them
	Open       []Pinhole          `json:"open,omitempty"`
	Close      []Pinhole          `json:"close,omitempty"`
}

// PinholeExemption is the connections of the clients From to the destinations To; neither is empty.
type PinholeExemption struct {
	From []netip.Prefix `json:"from"`
	To   []netip.Prefix `json:"to"`
}

// PinholeShare is clients that share pinholes: what is open to its ID is open to each of From, which is not empty.
type PinholeShare struct {
	ID   string         `json:"id"`
	From []netip.Prefix `json:"from"`
}

// Everyone is the networks that hold every client.
func Everyone() []netip.Prefix {
	return []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0)}
}

// The rules that log, as the firewall events name them
const (
	ZTAMonitorRule = "177400701" // beside the CrowdSec rules' trackers (PFB_CROWDSEC_TRACKERS)
	ZTAEnforceRule = "177400702"
	ZTAList        = "pfb_zta" // no list of addresses: what pfB-DNS gave each device
)

// PinholesAnswer is the Outpost's answer to a pinholes request: a list's pinholes, or why the request was refused or failed.
type PinholesAnswer struct {
	Err      string    `json:"err,omitempty"`
	Pinholes []Pinhole `json:"pinholes,omitempty"`
}

// interfaceName is an interface's name that stands in a rule as it is.
var interfaceName = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)

// shareID is a PinholeShare's ID, which stands in the name of a table.
var shareID = regexp.MustCompile(`^[0-9a-f]{8}$`)

// AskPinholes sends the pinholes operation op with c on Core's job link l and returns what a list answers, waiting until ctx ends
// at the latest. The Outpost carries out a request that Core gave up on all the same. A refused or failed request is an error.
func AskPinholes(ctx context.Context, l *net.UnixConn, op string, c PinholeChange) ([]Pinhole, error) {
	list, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	var a PinholesAnswer
	if err := askWithList(ctx, l, Job{Name: Pinholes, Args: []string{op}}, list, &a, MaxPlatform); err != nil {
		return nil, err
	}
	if a.Err != "" {
		return nil, errors.New(a.Err)
	}
	return a.Pinholes, nil
}

// AnswerPinholes answers the pinholes request j with what serve gives for its operation and change, and closes files. serve gets
// only what an Outpost can carry out.
func AnswerPinholes(j Job, ctrl *net.UnixConn, files []*os.File, serve func(op string, c PinholeChange) ([]Pinhole, error)) error {
	defer closeAll(files)
	var a PinholesAnswer
	c, err := readPinholes(j, files)
	if err != nil {
		err = fmt.Errorf("refused: %w", err)
	} else {
		a.Pinholes, err = serve(j.Args[0], c)
	}
	if err != nil {
		a = PinholesAnswer{Err: err.Error()}
	}
	return writeFrame(ctrl, a)
}

// readPinholes reads and checks the request j.
func readPinholes(j Job, files []*os.File) (PinholeChange, error) {
	var c PinholeChange
	if len(j.Args) != 2 || len(j.Env) > 0 || len(files) != 1 {
		return c, errors.New("a pinholes request names its operation and brings its change")
	}
	list, err := ReadList(files[0], j.Args[1])
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(list, &c); err != nil {
		return c, fmt.Errorf("the change does not read: %w", err)
	}
	var takes bool
	rules := len(c.Monitor)+len(c.Enforce)+len(c.Internal)+len(c.ExemptTo)+len(c.ExemptFrom)+len(c.Exempt)+len(c.Shared) > 0
	switch j.Args[0] {
	case PinholesReplace:
		takes = len(c.Close) == 0 && (len(c.Interfaces) > 0 || len(c.Open) == 0 && !rules)
	case PinholesPatch:
		takes = len(c.Interfaces) == 0 && !rules
	case PinholesList:
		takes = len(c.Interfaces)+len(c.Open)+len(c.Close) == 0 && !rules
	default:
		return c, fmt.Errorf("no pinholes operation is named %q", j.Args[0])
	}
	if !takes {
		return c, fmt.Errorf("the %s operation does not take this change", j.Args[0])
	}
	for _, name := range slices.Concat(c.Interfaces, c.Internal) {
		if !interfaceName.MatchString(name) {
			return c, fmt.Errorf("%q is no interface", name)
		}
	}
	networks := slices.Concat(c.Monitor, c.Enforce, c.ExemptTo, c.ExemptFrom)
	for _, e := range c.Exempt {
		if len(e.From) == 0 || len(e.To) == 0 {
			return c, errors.New("an exemption needs its clients and its destinations")
		}
		networks = slices.Concat(networks, e.From, e.To)
	}
	shares := map[string]bool{}
	for _, s := range c.Shared {
		if !shareID.MatchString(s.ID) || shares[s.ID] || len(s.From) == 0 {
			return c, fmt.Errorf("%q is no ID of its own with clients that share", s.ID)
		}
		shares[s.ID], networks = true, append(networks, s.From...)
	}
	for _, p := range networks {
		if !plain(p.Addr()) || p != p.Masked() {
			return c, fmt.Errorf("%v is no network", p)
		}
	}
	for i, p := range append(c.Open[:len(c.Open):len(c.Open)], c.Close...) {
		if p.Shared != "" {
			if !shareID.MatchString(p.Shared) || j.Args[0] == PinholesReplace && !shares[p.Shared] || p.Client.IsValid() || !plain(p.Destination) {
				return c, fmt.Errorf("%q to %v is no shared pinhole", p.Shared, p.Destination)
			}
		} else if !plain(p.Client) || !plain(p.Destination) || p.Client.Is4() != p.Destination.Is4() {
			return c, fmt.Errorf("%v to %v is no pinhole", p.Client, p.Destination)
		}
		if i < len(c.Open) && p.Seconds < 1 {
			return c, fmt.Errorf("the pinhole to %v has no time left", p.Destination)
		}
	}
	return c, nil
}

// plain is whether a is an address in its one form: a firewall's rules and sets take no other.
func plain(a netip.Addr) bool { return a.IsValid() && !a.Is4In6() && a.Zone() == "" }
