package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
)

const (
	filterBatch  = 500              // events of one call: well under Core's 1 MiB body limit
	filterQueued = 10000            // events kept while Core takes none, the call under way aside: the oldest are dropped first
	filterWait   = 30 * time.Second // one call, past Core's own 25 s for a method
)

// filterEvery is how often the filter log is looked at, and zoneFile the host's time zone. A test sets them.
var (
	filterEvery = time.Second
	zoneFile    = "/etc/localtime"
)

// filterReader sends what pfBlockerNG's rules logged to Core as firewall events (#4723): it follows pf's filter log from the
// end it has when the reader is made, and hands Core each event in log order with FirewallEvents. A call that Core did not
// answer, or cannot take now, is repeated byte for byte, so Core knows it by its requestId and takes it once; only a Core that died
// between taking a call and answering it leaves that one call to be taken by the next Core too.
type filterReader struct {
	log    follower
	rules  *ruleTable
	send   func(ctx context.Context, body []byte) (status int, err error) // calls FirewallEvents
	logf   func(string, ...any)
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
	r := &filterReader{log: follower{path: path}, rules: &ruleTable{pfctl: pf.run}, send: send, logf: logf}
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

// step reads what the log got since the last step and sends it as it reads, until the first call that has to wait. From then on
// what is over the bound is lost.
func (r *filterReader) step(ctx context.Context) {
	r.rules.failed = nil
	now := time.Now().In(hostZone())
	var sendErr error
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
	r.outcome(errors.Join(err, r.rules.failed, sendErr))
}

// hostZone is the zone of the log's times that name none. It is read at each step: the process keeps the zone it was started in.
func hostZone() *time.Location {
	data, err := os.ReadFile(zoneFile)
	if err != nil {
		return time.Local
	}
	zone, err := time.LoadLocationFromTZData("host", data)
	if err != nil {
		return time.Local
	}
	return zone
}

// outcome logs a step's failure, once until it changes.
func (r *filterReader) outcome(err error) {
	failed := ""
	if err != nil {
		failed = strings.ReplaceAll(err.Error(), "\n", "; ") // a step may have failed in two ways
	}
	if failed != r.failed && failed != "" {
		r.logf("the filter log's firewall events: %s", failed)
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
		case status == http.StatusServiceUnavailable:
			return errors.New("Core cannot take them now")
		case status != http.StatusOK: // a repeat gets the same answer
			r.logf("Core answered %d to a call with firewall events, which are lost", status)
			r.lost += r.call.gone
		}
		r.call = nil
	}
	return nil
}

// next makes the call of the oldest events in the queue.
func (r *filterReader) next() {
	n := min(len(r.queue), filterBatch)
	body, _ := json.Marshal(struct { // plain data: it always marshals
		RequestID string           `json:"requestId"`
		Lost      int              `json:"lost"`
		Events    []firewall.Event `json:"events"`
	}{rand.Text(), r.lost, r.queue[:n]})
	r.call = &eventCall{body: body, gone: n + r.lost}
	r.queue = r.queue[n:]
	r.lost = 0
}
