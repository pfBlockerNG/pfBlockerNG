// Package eventsend sends a platform's firewall events to Core with FirewallEvents (docs/misc/core-api-protocol.md): both Outposts
// hold their events in its bounded queue and tell Core how many were lost (#4723, #4854).
package eventsend

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
)

const (
	Batch  = 500              // events of one call: well under Core's 1 MiB body limit
	Queued = 10000            // events kept while Core takes none, the call under way aside: the oldest are dropped first
	wait   = 30 * time.Second // one call, past Core's own 25 s for a method
)

// Queue holds the events until Core has them. A call that Core did not answer, or cannot take now, is repeated byte for byte, so
// Core knows it by its requestId and takes it once; only a Core that died between taking a call and answering it leaves that one
// call to be taken by the next Core too. Add and Lose may run beside one Flush, and never wait for its calls.
type Queue struct {
	send func(ctx context.Context, body []byte) (status int, err error) // calls FirewallEvents
	logf func(string, ...any)

	mu     sync.Mutex // guards events and lost
	events []firewall.Event
	lost   int   // events dropped that Core was not told of
	call   *call // under way: not answered yet; Flush's alone
}

// call is one FirewallEvents call.
type call struct {
	body []byte
	gone int // its events, and the lost ones it tells of: what is lost with it
}

func New(send func(context.Context, []byte) (int, error), logf func(string, ...any)) *Queue {
	return &Queue{send: send, logf: logf}
}

// Add queues e, the oldest event being lost when the queue is full, and returns how many it holds.
func (q *Queue) Add(e firewall.Event) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.events = append(q.events, e)
	if over := len(q.events) - Queued; over > 0 {
		q.events = q.events[over:]
		q.lost += over
	}
	return len(q.events)
}

// Lose counts n events that were lost before they could be queued.
func (q *Queue) Lose(n int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.lost += n
}

// Len is how many events the queue holds, the call under way aside.
func (q *Queue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.events)
}

// Flush sends the queue to Core, the call under way first, until it is empty or a call has to wait: that is the error.
func (q *Queue) Flush(ctx context.Context) error {
	for q.call != nil || q.next() {
		sendCtx, cancel := context.WithTimeout(ctx, wait)
		status, err := q.send(sendCtx, q.call.body)
		cancel()
		switch {
		case err != nil:
			return err
		case status == http.StatusServiceUnavailable:
			return errors.New("Core cannot take them now")
		case status != http.StatusOK: // a repeat gets the same answer
			q.logf("Core answered %d to a call with firewall events, which are lost", status)
			q.Lose(q.call.gone)
		}
		q.call = nil
	}
	return nil
}

// next makes the call of the oldest events in the queue; false: there are none.
func (q *Queue) next() bool {
	q.mu.Lock()
	n, lost := min(len(q.events), Batch), q.lost
	events := q.events[:n]
	if n > 0 {
		q.events, q.lost = q.events[n:], 0
	}
	q.mu.Unlock()
	if n == 0 {
		return false
	}
	body, _ := json.Marshal(struct { // plain data: it always marshals
		RequestID string           `json:"requestId"`
		Lost      int              `json:"lost"`
		Events    []firewall.Event `json:"events"`
	}{rand.Text(), lost, events})
	q.call = &call{body: body, gone: n + lost}
	return true
}

// Failure logs what keeps events from Core, once until it changes.
type Failure struct {
	What string // what fails, as the log names it
	Logf func(string, ...any)
	last string // as logged; "": the last outcome was no failure
}

// Outcome takes the outcome of a step, nil for a success.
func (f *Failure) Outcome(err error) {
	failed := ""
	if err != nil {
		failed = strings.ReplaceAll(err.Error(), "\n", "; ") // a step may have failed in two ways
	}
	if failed != f.last && failed != "" {
		f.Logf("%s: %s", f.What, failed)
	}
	f.last = failed
}
