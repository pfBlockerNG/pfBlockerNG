package main

import (
	"context"
	"fmt"
	"net"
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
