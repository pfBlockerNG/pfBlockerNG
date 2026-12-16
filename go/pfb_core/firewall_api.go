package main

import (
	"context"
	"fmt"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
)

// firewallEvents is FirewallEvents (#4723): the platform's driver hands Core what pfBlockerNG's firewall rules logged. consume
// gets the events in order and takes them over: it returns without waiting for what it does with them. Without one the method is
// unavailable, and the driver keeps its events. Nothing else may make it unavailable: the replay cache gives the driver's repeat of a
// call the same answer for as long as this Core runs.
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
