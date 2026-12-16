package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
)

const (
	filterBatch  = 500              // events of one call: well under Core's 1 MiB body limit
	filterQueued = 10000            // events kept while Core takes none, the call under way aside: the oldest are dropped first
	filterWait   = 30 * time.Second // one call, past Core's own 25 s for a method
)

// filterEvery is how often the filter log is looked at. A test sets it.
var filterEvery = time.Second

// filterReader sends what pfBlockerNG's rules logged to Core as firewall events (#4723): it follows pf's filter log from the
// end it has when the reader is made, and hands Core each event in log order with FirewallEvents. A call that Core did not
// answer is repeated byte for byte, so Core knows it by its requestId and takes it once; only a Core that died between taking a
// call and answering it leaves that one call to be taken by the next Core too.
type filterReader struct {
	log    follower
	rules  *ruleTable
	send   func(ctx context.Context, body []byte) (status int, err error) // calls FirewallEvents
	logf   func(string, ...any)
	stream string // this Outpost's own part of the requestIds
	calls  int
	queue  []firewall.Event
	lost   int        // events dropped that Core was not told of
	call   *eventCall // under way: not answered yet
	failed string     // why the last step failed, as logged; "": it did not
}

// eventCall is one FirewallEvents call.
type eventCall struct {
	body []byte
	gone int // its events, and the lost ones it tells of: what is lost with it
}

func newFilterReader(path string, send func(context.Context, []byte) (int, error), logf func(string, ...any)) *filterReader {
	r := &filterReader{log: follower{path: path}, rules: &ruleTable{pfctl: pf.run, logf: logf}, send: send, logf: logf, stream: rand.Text()}
	r.outcome(r.log.poll(func(string) {}))
	return r
}

// run sends events until ctx ends.
func (r *filterReader) run(ctx context.Context) {
	defer r.log.close()
	tick := time.NewTicker(filterEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			r.step(ctx)
		}
	}
}

// step reads what the log got since the last step and sends it, stopping at the first call Core does not take.
func (r *filterReader) step(ctx context.Context) {
	var sendErr error
	now := time.Now()
	err := r.log.poll(func(line string) {
		e, ok := r.rules.event(ctx, line, now)
		if !ok {
			return
		}
		r.queue = append(r.queue, e)
		if len(r.queue) >= filterBatch && sendErr == nil {
			sendErr = r.flush(ctx)
		}
		if over := len(r.queue) - filterQueued; over > 0 {
			r.queue = r.queue[over:]
			r.lost += over
		}
	})
	if sendErr == nil {
		sendErr = r.flush(ctx)
	}
	if err == nil {
		err = sendErr
	}
	r.outcome(err)
}

// outcome logs a step's failure, once until it changes.
func (r *filterReader) outcome(err error) {
	failed := ""
	if err != nil {
		failed = err.Error()
	}
	if failed != r.failed && failed != "" {
		r.logf("the filter log's events do not reach Core: %s", failed)
	}
	r.failed = failed
}

// flush sends the queue to Core, the call under way first.
func (r *filterReader) flush(ctx context.Context) error {
	for r.call != nil || len(r.queue) > 0 {
		if r.call == nil {
			r.next()
		}
		sendCtx, cancel := context.WithTimeout(ctx, filterWait)
		status, err := r.send(sendCtx, r.call.body)
		cancel()
		switch {
		case err != nil:
			return err
		case status == http.StatusBadRequest: // it never takes this one
			r.logf("Core refused %d firewall events", r.call.gone)
			r.lost += r.call.gone
		case status != http.StatusOK:
			return fmt.Errorf("Core answered %d", status)
		}
		r.call = nil
	}
	return nil
}

// next makes the call of the oldest events in the queue.
func (r *filterReader) next() {
	n := min(len(r.queue), filterBatch)
	r.calls++
	body, _ := json.Marshal(struct { // plain data: it always marshals
		RequestID string           `json:"requestId"`
		Lost      int              `json:"lost"`
		Events    []firewall.Event `json:"events"`
	}{fmt.Sprintf("%s-%d", r.stream, r.calls), r.lost, r.queue[:n]})
	r.call = &eventCall{body: body, gone: n + r.lost}
	r.queue = r.queue[n:]
	r.lost = 0
}
