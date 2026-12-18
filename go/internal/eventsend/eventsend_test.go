package eventsend

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
)

// The batches, the bound and the repeats are tested through pfSense's filter log (go/pfb_outpost/filterlog_test.go).

func event(port int) firewall.Event {
	return firewall.Event{Time: time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC), Source: netip.MustParseAddr("198.51.100.7"),
		Destination: netip.MustParseAddr("192.0.2.1"), Ports: &firewall.Ports{Source: uint16(port)}}
}

// Scenario (#4854): a call is under way and Core does not answer it yet. Events go on into the queue, its bound holds and
// counts, and the calls after it carry the newest events and the loss.
func TestEventsAreQueuedWhileACallIsUnderWay(t *testing.T) {
	type sent struct {
		Lost   int
		Events []firewall.Event
	}
	var calls []sent
	asked, answer := make(chan struct{}), make(chan struct{})
	q := New(func(_ context.Context, body []byte) (int, error) {
		var c sent
		if err := json.Unmarshal(body, &c); err != nil {
			t.Errorf("Core cannot read the call: %v", err)
		}
		calls = append(calls, c)
		if len(calls) == 1 {
			close(asked)
			<-answer
		}
		return http.StatusOK, nil
	}, t.Logf)
	q.Add(event(1))
	flushed := make(chan error, 1)
	go func() { flushed <- q.Flush(context.Background()) }()
	<-asked
	q.Lose(3) // the platform's own loss
	for p := 2; p < 2+Queued+5; p++ {
		q.Add(event(p))
	}
	if got := q.Len(); got != Queued {
		t.Errorf("the queue holds %d events while a call is under way, want %d", got, Queued)
	}
	close(answer)
	if err := <-flushed; err != nil {
		t.Fatalf("Flush = %v", err)
	}
	if calls[0].Lost != 0 || len(calls[0].Events) != 1 || calls[1].Lost != 8 {
		t.Errorf("the call under way told of %d lost and %d events, the next of %d lost; want 0, 1 and 8", calls[0].Lost, len(calls[0].Events), calls[1].Lost)
	}
	next := 7 // 2 to 6 were the oldest
	for _, c := range calls[1:] {
		for _, e := range c.Events {
			if int(e.Ports.Source) != next {
				t.Fatalf("Core got event %d, want %d", e.Ports.Source, next)
			}
			next++
		}
	}
	if next != 2+Queued+5 || q.Len() != 0 {
		t.Errorf("the last event was %d and %d are left; want %d and none", next-1, q.Len(), 2+Queued+4)
	}
}
