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

// Pinhole lets Client connect to Destination, of the same family, for Seconds more. A pf table keeps no time: the pfSense Outpost
// lists 0, and takes a pinhole away only when Core closes it.
type Pinhole struct {
	Client      netip.Addr `json:"client"`
	Destination netip.Addr `json:"destination"`
	Seconds     int        `json:"seconds,omitempty"`
}

// PinholeChange is what a replace or a patch changes.
type PinholeChange struct {
	Interfaces []string `json:"interfaces,omitempty"` // whose clients are protected, by the names the platform's firewall uses
	Monitor    bool     `json:"monitor,omitempty"`    // log each new connection that is tagged as denied, with ZTAMonitorRule
	Enforce    bool     `json:"enforce,omitempty"`    // reject, and log, each new connection that is tagged as denied, with ZTAEnforceRule
	// what is never tagged as denied: a connection to the networks of the interfaces Internal, or to ExemptTo, and one from ExemptFrom
	Internal   []string       `json:"internal,omitempty"`
	ExemptTo   []netip.Prefix `json:"exemptTo,omitempty"`
	ExemptFrom []netip.Prefix `json:"exemptFrom,omitempty"`
	Open       []Pinhole      `json:"open,omitempty"`
	Close      []Pinhole      `json:"close,omitempty"`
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
	exempts := len(c.Internal)+len(c.ExemptTo)+len(c.ExemptFrom) > 0
	switch j.Args[0] {
	case PinholesReplace:
		takes = len(c.Close) == 0 && (len(c.Interfaces) > 0 || len(c.Open) == 0 && !exempts)
	case PinholesPatch:
		takes = len(c.Interfaces) == 0 && !exempts
	case PinholesList:
		takes = len(c.Interfaces)+len(c.Open)+len(c.Close) == 0 && !exempts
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
	for _, p := range slices.Concat(c.ExemptTo, c.ExemptFrom) {
		if !plain(p.Addr()) || p != p.Masked() {
			return c, fmt.Errorf("%v is no network", p)
		}
	}
	for i, p := range append(c.Open[:len(c.Open):len(c.Open)], c.Close...) {
		if !plain(p.Client) || !plain(p.Destination) || p.Client.Is4() != p.Destination.Is4() {
			return c, fmt.Errorf("%v to %v is no pinhole", p.Client, p.Destination)
		}
		if i < len(c.Open) && p.Seconds < 1 {
			return c, fmt.Errorf("the pinhole from %v to %v has no time left", p.Client, p.Destination)
		}
	}
	return c, nil
}

// plain is whether a is an address in its one form: a firewall's rules and sets take no other.
func plain(a netip.Addr) bool { return a.IsValid() && !a.Is4In6() && a.Zone() == "" }
