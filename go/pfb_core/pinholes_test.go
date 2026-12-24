package main

import (
	"context"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

const ztaFacts = `{"interfaces":{"lan":{"state":"up","device":"em1"},"opt1":{"state":"down","device":"em2.20"},"opt2":{"state":"up","device":"em1"},"wan":{"state":"up"}}}`

// Scenario (#5744): the protected interfaces are the setting's tokens as the devices the firewall knows them by, in one order. One the
// platform does not know, or gives no device, is left out with a warning; and nothing is protected while pfB-DNS serves nothing.
func TestTheProtectedInterfacesAreDevices(t *testing.T) {
	f := factsOf(t, ztaFacts)
	for name, c := range map[string]struct {
		mode, stored string
		want         []string
		warned       string
	}{
		"none":                      {"monitor", "", nil, ""},
		"off":                       {"off", "opt1,opt9", nil, ""},
		"two":                       {"monitor", "opt1, lan", []string{"em1", "em2.20"}, ""},
		"two tokens of one device":  {"tag", "lan opt2", []string{"em1"}, ""},
		"unknown and without a one": {"tag", "opt9,lan,wan", []string{"em1"}, "opt9, wan"},
	} {
		got, warning := f.protected(pfbdnsValues(map[string]any{"ztaMode": c.mode, "ztaInterfaces": c.stored}))
		if !slices.Equal(got, c.want) || (warning != "") != (c.warned != "") || !strings.Contains(warning, c.warned) {
			t.Errorf("%s: %q protects %q with the warning %q; want %q, naming %q", name, c.stored, got, warning, c.want, c.warned)
		}
	}
}

// Scenario (#5744): Core sends its pinholes to the Outpost at its socket, on either driver.
func TestCoreSendsItsPinholesToTheOutpost(t *testing.T) {
	path := filepath.Join(scratchDir(t), "jobs.sock")
	process.SetSocket(path)
	defer process.SetSocket("")
	var got []string
	linktest.Listen(t, path, func(j link.Job, ctrl *net.UnixConn, files []*os.File) link.Outcome {
		_ = link.AnswerPinholes(j, ctrl, files, func(op string, c link.PinholeChange) ([]link.Pinhole, error) {
			got = append(got, op+" "+strings.Join(c.Interfaces, ","))
			return nil, nil
		})
		return link.Outcome{}
	}, nil)
	for _, driver := range []dnsPlatform{fileDNS{}, outpostDNS{}} {
		if _, err := driver.Pinholes(t.Context(), link.PinholesReplace, link.PinholeChange{Interfaces: []string{"em1"}}); err != nil {
			t.Errorf("%T: %v", driver, err)
		}
	}
	if want := []string{"replace em1", "replace em1"}; !slices.Equal(got, want) {
		t.Errorf("the Outpost got %q; want %q", got, want)
	}
}

// pinholePlatform is the file platform with a firewall that tells each request.
type pinholePlatform struct {
	fileDNS
	asked chan string
}

func (p pinholePlatform) Pinholes(_ context.Context, op string, c link.PinholeChange) ([]link.Pinhole, error) {
	if c.Monitor {
		op += " monitor"
	}
	p.asked <- op + " " + strings.Join(c.Interfaces, ",")
	return nil, nil
}

// Scenario (#5744): pfB-DNS serving with a protected interface has Core take over what the firewall holds and then set it up for the
// interface's device; pfB-DNS turned off protects nothing.
func TestTheProtectedInterfacesReachTheFirewallWhilePfbDNSServes(t *testing.T) {
	for mode, replace := range map[string]string{"tag": "replace em1", "monitor": "replace monitor em1"} {
		t.Run(mode, func(t *testing.T) {
			dir := scratchDir(t)
			state := filepath.Join(dir, "state")
			writeSnapshot(t, filepath.Join(state, "dnsbl.snapshot"), blockingSet("blocked.example"))
			storeOwnSettings(t, state, 1, map[string]any{"ztaMode": mode, "ztaInterfaces": "lan"})
			storeOwnPlatform(t, state, freeDNSPort(t), fakeResolver(t))
			doc := filepath.Join(state, "dns_platform.json")
			b, err := os.ReadFile(doc)
			if err != nil {
				t.Fatal(err)
			}
			replaceFile(t, doc, strings.Replace(string(b), `"lo0":{`, `"lan":{"state":"up","addresses":[],"device":"em1"},"lo0":{`, 1), 0o600)
			store, err := settings.Open(state, settings.Production())
			if err != nil {
				t.Fatal(err)
			}
			logger := log.New(io.Discard, "", 0)
			asked := make(chan string, 8)
			h := newPfbDNS(t.Context(), dns.Paths{StatsDir: dir, LogDir: dir}, state, pinholePlatform{fileDNS{dir: state, logger: logger}, asked},
				&ownListeners{logf: logger.Printf, held: map[string]*os.File{}}, store, nil, nil, nil, nil, logger)
			t.Cleanup(h.stop)
			next := func(want string) {
				t.Helper()
				select {
				case got := <-asked:
					if got != want {
						t.Fatalf("Core asked the firewall for %q; want %q", got, want)
					}
				case <-time.After(20 * time.Second):
					t.Fatalf("Core did not ask the firewall for %q", want)
				}
			}
			next("list ")
			next(replace)
			replaceFile(t, doc, strings.Replace(string(b), `"enabled":true`, `"enabled":false`, 1), 0o600) // no Resolver: pfB-DNS serves nothing
			h.platformChanged()
			next("replace ")
		})
	}
}

// Scenario (#5744): a Core that stops still opens the pinholes of the replies that its gateway sends until it stops too, and none after that.
func TestPinholesOpenUntilTheGatewayStops(t *testing.T) {
	asked := make(chan string, 8)
	ctx, cancel := context.WithCancel(t.Context())
	logger := log.New(io.Discard, "", 0)
	h := newPfbDNS(ctx, dns.Paths{}, t.TempDir(), pinholePlatform{fileDNS{dir: t.TempDir(), logger: logger}, asked},
		&ownListeners{logf: logger.Printf, held: map[string]*os.File{}}, nil, nil, nil, nil, nil, logger)
	t.Cleanup(h.stop)
	cancel()
	<-h.done
	h.pinholes.Protect(nil, false)
	select {
	case <-asked:
	case <-time.After(10 * time.Second):
		t.Fatal("Core asked the firewall for nothing while its gateway still ran")
	}
	h.stop()
	h.pinholes.Protect([]string{"em1"}, false)
	select {
	case got := <-asked:
		t.Errorf("Core asked the firewall for %q after it stopped", got)
	case <-time.After(200 * time.Millisecond):
	}
}

// devicePlatform is a pinholePlatform with two devices at two addresses each, whose requests tell what they open.
type devicePlatform struct{ pinholePlatform }

func (p devicePlatform) Neighbours(context.Context) (map[netip.Addr]string, error) {
	return map[netip.Addr]string{phoneAddr: phoneMAC, otherAddr: phoneMAC,
		netip.MustParseAddr("192.0.2.9"): otherMAC, netip.MustParseAddr("192.0.2.10"): otherMAC}, nil
}

func (p devicePlatform) Pinholes(_ context.Context, op string, c link.PinholeChange) ([]link.Pinhole, error) {
	var open []string
	for _, h := range c.Open {
		open = append(open, h.Client.String())
	}
	slices.Sort(open)
	p.asked <- strings.TrimSpace(op + " " + strings.Join(open, " "))
	if op == link.PinholesList {
		return []link.Pinhole{{Client: phoneAddr, Destination: netip.MustParseAddr("198.51.100.1")},
			{Client: netip.MustParseAddr("192.0.2.10"), Destination: netip.MustParseAddr("198.51.100.1")}}, nil
	}
	return nil, nil
}

// Scenario (#5744): when Monitor logs a denied connection of an address, that address gets what its device has open; what another rule
// logged says nothing of pfB-ZTA.
func TestADeniedConnectionHasItsAddressJoinItsDevice(t *testing.T) {
	asked := make(chan string, 8)
	logger := log.New(io.Discard, "", 0)
	h := newPfbDNS(t.Context(), dns.Paths{}, t.TempDir(), devicePlatform{pinholePlatform{fileDNS{dir: t.TempDir(), logger: logger}, asked}},
		&ownListeners{logf: logger.Printf, held: map[string]*os.File{}}, nil, nil, nil, nil, nil, logger)
	t.Cleanup(h.stop)
	h.pinholes.Protect([]string{"em1"}, true)
	next := func(want string) {
		t.Helper()
		for {
			select {
			case got := <-asked:
				if got == "replace" { // without a configuration, pfB-DNS protects nothing at its start
					h.pinholes.Protect([]string{"em1"}, true)
					continue
				}
				if got != want {
					t.Fatalf("Core asked the firewall for %q; want %q", got, want)
				}
				return
			case <-time.After(10 * time.Second):
				t.Fatalf("Core did not ask the firewall for %q", want)
			}
		}
	}
	next("list")
	next("replace 192.0.2.10 " + phoneAddr.String())
	event := blocked("198.51.100.1")
	event.Source = otherAddr
	h.denied([]firewall.Event{event})
	event.Source = netip.MustParseAddr("192.0.2.9") // a new address of another device; its patch comes after the other's, if there was one
	event.Rule.List = link.ZTAList
	h.denied([]firewall.Event{event})
	next("patch 192.0.2.9")
	event.Source = otherAddr
	h.denied([]firewall.Event{event})
	next("patch " + otherAddr.String())
}
