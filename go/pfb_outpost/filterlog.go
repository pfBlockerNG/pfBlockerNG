package main

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/eventsend"
)

// filterEvery is how often the filter log is looked at, and zoneFile the host's time zone. A test sets them.
var (
	filterEvery = time.Second
	zoneFile    = "/etc/localtime"
)

// filterReader sends what pfBlockerNG's rules logged to Core as firewall events (#4723): it follows pf's filter log from the
// end it has when the reader is made, and hands Core each event in log order (go/internal/eventsend).
type filterReader struct {
	log     follower
	rules   *ruleTable
	queue   *eventsend.Queue
	failure eventsend.Failure
}

func newFilterReader(path string, send func(context.Context, []byte) (int, error), logf func(string, ...any)) *filterReader {
	r := &filterReader{log: follower{path: path}, rules: &ruleTable{pfctl: pf.run}, queue: eventsend.New(send, logf),
		failure: eventsend.Failure{What: "the filter log's firewall events", Logf: logf}}
	r.failure.Outcome(r.log.poll(func(string) {}))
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
		if r.queue.Len() >= eventsend.Queued && sendErr == nil { // before e is queued: Core may take what a full queue would drop
			sendErr = r.queue.Flush(ctx)
		}
		if r.queue.Add(e) >= eventsend.Batch && sendErr == nil { // before the next line, which may have pfctl run
			sendErr = r.queue.Flush(ctx)
		}
	})
	if sendErr == nil {
		sendErr = r.queue.Flush(ctx)
	}
	r.failure.Outcome(errors.Join(err, r.rules.failed, sendErr))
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
