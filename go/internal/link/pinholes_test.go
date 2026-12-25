package link

import (
	"context"
	"net"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func hole(client, destination string, seconds int) Pinhole {
	return Pinhole{Client: netip.MustParseAddr(client), Destination: netip.MustParseAddr(destination), Seconds: seconds}
}

func networks(all ...string) (out []netip.Prefix) {
	for _, n := range all {
		out = append(out, netip.MustParsePrefix(n))
	}
	return out
}

// shared is a pinhole of the clients that share by the ID 0a1b2c3d.
func shared(destination string, seconds int) Pinhole {
	return Pinhole{Shared: "0a1b2c3d", Destination: netip.MustParseAddr(destination), Seconds: seconds}
}

// asked is a pinholes request as the Outpost read it.
type asked struct {
	op     string
	change PinholeChange
}

// outpostPinholes answers the next pinholes request on outpost with what serve gives.
func outpostPinholes(t *testing.T, outpost *net.UnixConn, serve func(string, PinholeChange) ([]Pinhole, error)) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		j, ctrl, files, err := ReadJob(outpost)
		if err != nil {
			done <- err
			return
		}
		defer ctrl.Close()
		done <- AnswerPinholes(j, ctrl, files, serve)
	}()
	return done
}

// A change reaches the Outpost whole, however large, and a listing's pinholes come back.
func TestAPinholesRequestCarriesItsChangeAndGetsItsAnswer(t *testing.T) {
	var many []Pinhole
	for i := range 20000 { // past a job request's own cap
		many = append(many, Pinhole{Client: netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), Destination: netip.MustParseAddr("198.51.100.7"), Seconds: i + 1})
	}
	for op, change := range map[string]PinholeChange{
		PinholesReplace: {Interfaces: []string{"vtnet1", "igb0.20"}, Monitor: networks("10.0.0.0/8"), Enforce: networks("192.0.2.0/24", "::/0"), Open: many, Internal: []string{"vtnet1", "vtnet2"},
			Shared:   []PinholeShare{{ID: "0a1b2c3d", From: networks("10.2.0.0/16", "2001:db8:2::/64")}},
			Exempt:   []PinholeExemption{{From: networks("10.1.0.0/16"), To: networks("198.51.100.0/24")}},
			ExemptTo: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, ExemptFrom: []netip.Prefix{netip.MustParsePrefix("2001:db8::7/128")}},
		PinholesPatch: {Open: append(many[:2:2], shared("198.51.100.8", 60)), Close: []Pinhole{hole("2001:db8::1", "2001:db8:1::1", 0)}},
		PinholesList:  {},
	} {
		outpost, core := coreEnd(t)
		want := []Pinhole{hole("10.0.0.1", "198.51.100.7", 600), shared("2001:db8:1::1", 60)}
		var got asked
		done := outpostPinholes(t, outpost, func(op string, c PinholeChange) ([]Pinhole, error) {
			got = asked{op, c}
			return want, nil
		})
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		held, err := AskPinholes(ctx, core, op, change)
		cancel()
		if err != nil || !slices.Equal(held, want) {
			t.Fatalf("%s: AskPinholes = %v, %v; want %v", op, held, err, want)
		}
		if err := <-done; err != nil {
			t.Fatalf("%s: %v", op, err)
		}
		if got.op != op || !reflect.DeepEqual(got.change, change) {
			t.Errorf("the Outpost read %s with %d opens, interfaces %q, closes %v; want %s as sent", got.op, len(got.change.Open), got.change.Interfaces, got.change.Close, op)
		}
	}
}

// What Core never sends is refused before anything is changed, and the refusal is the request's error.
func TestAPinholesRequestThatIsNoneIsRefused(t *testing.T) {
	good := hole("10.0.0.1", "198.51.100.7", 60)
	for name, c := range map[string]struct {
		op     string
		change PinholeChange
	}{
		"an unknown operation":              {"flush", PinholeChange{}},
		"a listing that changes something":  {PinholesList, PinholeChange{Open: []Pinhole{good}}},
		"a patch that names an interface":   {PinholesPatch, PinholeChange{Interfaces: []string{"vtnet1"}}},
		"a replace that closes":             {PinholesReplace, PinholeChange{Interfaces: []string{"vtnet1"}, Close: []Pinhole{good}}},
		"pinholes without an interface":     {PinholesReplace, PinholeChange{Open: []Pinhole{good}}},
		"exemptions without an interface":   {PinholesReplace, PinholeChange{ExemptTo: networks("203.0.113.0/24")}},
		"a patch that exempts":              {PinholesPatch, PinholeChange{ExemptFrom: networks("203.0.113.0/24")}},
		"a listing that exempts":            {PinholesList, PinholeChange{Internal: []string{"vtnet1"}}},
		"an internal one that is rule text": {PinholesReplace, PinholeChange{Interfaces: []string{"vtnet1"}, Internal: []string{"x) #"}}},
		"a network with host bits":          {PinholesReplace, PinholeChange{Interfaces: []string{"vtnet1"}, ExemptTo: networks("203.0.113.1/24")}},
		"a mapped network":                  {PinholesReplace, PinholeChange{Interfaces: []string{"vtnet1"}, ExemptFrom: networks("::ffff:203.0.113.0/120")}},
		"monitoring without an interface":   {PinholesReplace, PinholeChange{Monitor: networks("0.0.0.0/0")}},
		"a patch that enforces":             {PinholesPatch, PinholeChange{Enforce: networks("0.0.0.0/0")}},
		"clients with host bits":            {PinholesReplace, PinholeChange{Interfaces: []string{"vtnet1"}, Enforce: networks("203.0.113.1/24")}},
		"mapped clients":                    {PinholesReplace, PinholeChange{Interfaces: []string{"vtnet1"}, Monitor: networks("::ffff:203.0.113.0/120")}},
		"an exemption for nobody":           {PinholesReplace, PinholeChange{Interfaces: []string{"vtnet1"}, Exempt: []PinholeExemption{{To: networks("203.0.113.0/24")}}}},
		"an exemption of nothing":           {PinholesReplace, PinholeChange{Interfaces: []string{"vtnet1"}, Exempt: []PinholeExemption{{From: networks("203.0.113.0/24")}}}},
		"an exemption with host bits":       {PinholesReplace, PinholeChange{Interfaces: []string{"vtnet1"}, Exempt: []PinholeExemption{{From: networks("203.0.113.0/24"), To: networks("203.0.113.1/24")}}}},
		"no network":                        {PinholesReplace, PinholeChange{Interfaces: []string{"vtnet1"}, ExemptTo: []netip.Prefix{{}}}},
		"an interface that is rule text":    {PinholesReplace, PinholeChange{Interfaces: []string{`x" } accept #`}}},
		"an interface without a name":       {PinholesReplace, PinholeChange{Interfaces: []string{""}}},
		"an interface with too long a name": {PinholesReplace, PinholeChange{Interfaces: []string{strings.Repeat("x", 16)}}},
		"two families":                      {PinholesPatch, PinholeChange{Open: []Pinhole{hole("10.0.0.1", "2001:db8::1", 60)}}},
		"a mapped address":                  {PinholesPatch, PinholeChange{Open: []Pinhole{hole("::ffff:10.0.0.1", "2001:db8::1", 60)}}},
		"an address with a zone":            {PinholesPatch, PinholeChange{Close: []Pinhole{hole("fe80::1%vtnet1", "2001:db8::1", 0)}}},
		"no address":                        {PinholesPatch, PinholeChange{Open: []Pinhole{{Client: good.Client, Seconds: 60}}}},
		"clients that share, in a patch":    {PinholesPatch, PinholeChange{Shared: []PinholeShare{{ID: "0a1b2c3d", From: networks("10.0.0.0/8")}}}},
		"nobody who shares":                 {PinholesReplace, PinholeChange{Interfaces: []string{"vtnet1"}, Shared: []PinholeShare{{ID: "0a1b2c3d"}}}},
		"sharing clients with host bits":    {PinholesReplace, PinholeChange{Interfaces: []string{"vtnet1"}, Shared: []PinholeShare{{ID: "0a1b2c3d", From: networks("10.0.0.1/8")}}}},
		"a share whose ID is rule text":     {PinholesReplace, PinholeChange{Interfaces: []string{"vtnet1"}, Shared: []PinholeShare{{ID: "x> {}", From: networks("10.0.0.0/8")}}}},
		"two shares with one ID":            {PinholesReplace, PinholeChange{Interfaces: []string{"vtnet1"}, Shared: []PinholeShare{{ID: "0a1b2c3d", From: networks("10.0.0.0/8")}, {ID: "0a1b2c3d", From: networks("10.0.0.0/8")}}}},
		"a pinhole of an unknown share":     {PinholesReplace, PinholeChange{Interfaces: []string{"vtnet1"}, Open: []Pinhole{shared("192.0.2.1", 60)}}},
		"a shared pinhole of rule text":     {PinholesPatch, PinholeChange{Close: []Pinhole{{Shared: "x> {}", Destination: good.Destination}}}},
		"a pinhole of a client and a share": {PinholesPatch, PinholeChange{Open: []Pinhole{{Client: good.Client, Shared: "0a1b2c3d", Destination: good.Destination, Seconds: 60}}}},
		"a mapped shared destination":       {PinholesPatch, PinholeChange{Open: []Pinhole{shared("::ffff:192.0.2.1", 60)}}},
		"no time left":                      {PinholesPatch, PinholeChange{Open: []Pinhole{hole("10.0.0.1", "198.51.100.7", 0)}}},
	} {
		outpost, core := coreEnd(t)
		done := outpostPinholes(t, outpost, func(string, PinholeChange) ([]Pinhole, error) {
			t.Errorf("%s: the Outpost carried it out", name)
			return nil, nil
		})
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		if _, err := AskPinholes(ctx, core, c.op, c.change); err == nil || !strings.HasPrefix(err.Error(), "refused: ") {
			t.Errorf("%s: AskPinholes = %v; want it refused", name, err)
		}
		cancel()
		if err := <-done; err != nil {
			t.Errorf("%s: the answer = %v", name, err)
		}
	}
}

// A failure in the firewall is the request's error, and so is a request that brings no list.
func TestAFailedPinholesRequestIsAnError(t *testing.T) {
	outpost, core := coreEnd(t)
	outpostPinholes(t, outpost, func(string, PinholeChange) ([]Pinhole, error) { return nil, os.ErrPermission })
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := AskPinholes(ctx, core, PinholesList, PinholeChange{}); err == nil || err.Error() != os.ErrPermission.Error() {
		t.Errorf("AskPinholes = %v; want the Outpost's %v", err, os.ErrPermission)
	}
	outpostPinholes(t, outpost, func(string, PinholeChange) ([]Pinhole, error) {
		t.Error("a request without its list was carried out")
		return nil, nil
	})
	ctrl, err := Start(core, Job{Name: Pinholes, Args: []string{PinholesPatch}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	var a PinholesAnswer
	if err := readFrame(ctrl, &a); err != nil || !strings.HasPrefix(a.Err, "refused: ") {
		t.Errorf("a request without its list = %+v, %v; want it refused", a, err)
	}
}
