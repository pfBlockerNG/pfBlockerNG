package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/syslogport"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/eventlog"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// eventLogConfig has the event log work over Core's folders, by the settings Core holds at each event.
func eventLogConfig(logDir, dbDir, geoipDir, ccDir string, zone func() *time.Location, st *settings.Store, logf func(string, ...any)) eventlog.Config {
	values := func() map[string]any { // none while the settings are not initialized: every switch is off
		v, _ := st.GetClear("events")
		return v
	}
	on := func(v any) bool { b, _ := v.(bool); return b }
	return eventlog.Config{LogDir: logDir, DBDir: dbDir, CCDir: ccDir, ListsDigest: filepath.Join(dbDir, update.ListsDigestFile),
		CountryDB: filepath.Join(geoipDir, countryDatabase), ASNDB: filepath.Join(geoipDir, asnDatabase),
		Zone: func() *time.Location { return zoneOf(zone) },
		Settings: func() eventlog.Settings {
			v := values()
			header, _ := v["etHeader"].(string)
			return eventlog.Settings{RDNS: on(v["rdns"]), ASN: on(v["asn"]), ETHeader: header}
		},
		Security:   syslogport.SecurityEvents(func() bool { return on(values()["syslog"]) }),
		LookupAddr: net.DefaultResolver.LookupAddr, Logf: logf}
}

// firewallEvents is FirewallEvents (#4723): the platform's driver hands Core what pfBlockerNG's firewall rules logged. consume
// gets the events in order and takes them over: it returns without waiting for what it does with them. Without one the method is
// unavailable, and the driver keeps its events. Nothing else may make it unavailable: see the protocol's FirewallEvents.
func firewallEvents(consume func([]firewall.Event), logf func(string, ...any)) method {
	return method{mutating: true, call: func(_ context.Context, params []byte) (any, error) {
		var p struct {
			RequestID string           `json:"requestId"`
			Lost      uint64           `json:"lost"` // events the driver dropped since its last call that Core took
			Events    []firewall.Event `json:"events"`
		}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		if len(p.Events) == 0 {
			return nil, newError(codeInvalidArgument, "the call has no event", fieldError{Field: "events", Message: "required"})
		}
		for i := range p.Events {
			if err := p.Events[i].Check(); err != nil {
				return nil, newError(codeInvalidArgument, "a firewall event cannot be used",
					fieldError{Field: fmt.Sprintf("events[%d]", i), Message: err.Error()})
			}
		}
		if consume == nil {
			return nil, newError(codeUnavailable, "this Core takes no firewall events")
		}
		if p.Lost > 0 {
			logf("%d firewall events were lost before they reached Core", p.Lost)
		}
		consume(p.Events)
		return struct{}{}, nil
	}}
}

// checkListed is CheckListed (#4725): whether the feed and the entry that rows of the logs name still hold their addresses, and what
// does now. Without an event log (nil), which reads the lists, it is unavailable.
func checkListed(events *eventlog.Log) method {
	return method{call: func(ctx context.Context, params []byte) (any, error) {
		var p struct {
			Rows []struct {
				Action  firewall.Action `json:"action"`
				List    string          `json:"list"`
				Feed    string          `json:"feed"`
				Entry   string          `json:"entry"`
				Address string          `json:"address"`
			} `json:"rows"`
		}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		if events == nil {
			return nil, newError(codeUnavailable, "this Core has no event log")
		}
		type current struct {
			Listed bool   `json:"listed"`
			Feed   string `json:"feed"`
			Entry  string `json:"entry"`
		}
		rows := make([]current, len(p.Rows))
		for i, r := range p.Rows {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			address, err := netip.ParseAddr(r.Address)
			if err != nil || address.Zone() != "" {
				return nil, newError(codeInvalidArgument, "a row has no address", fieldError{Field: fmt.Sprintf("rows[%d].address", i), Message: "must be an IPv4 or IPv6 address"})
			}
			if r.Action != firewall.Block && r.Action != firewall.Permit && r.Action != firewall.Match {
				return nil, newError(codeInvalidArgument, "a row has no action", fieldError{Field: fmt.Sprintf("rows[%d].action", i), Message: "must be block, permit or match"})
			}
			rows[i] = current(events.Check(eventlog.Logged{Action: r.Action, List: r.List, Feed: r.Feed, Entry: r.Entry, Address: address}))
		}
		return map[string]any{"rows": rows}, nil
	}}
}
