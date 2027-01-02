package forward

import (
	"context"
	"sync"
	"time"
)

const (
	secondServerConcurrency   = 16
	secondServerInterval      = time.Second / 32
	secondServerLogInterval   = 30 * time.Second
	secondServerEmaMinSamples = 4
	secondServerEmaMultiplier = 2
)

type secondServerBudget struct {
	mu       sync.Mutex
	inFlight int
	next     time.Time
	nextLog  time.Time
}

type routeEMA struct {
	mu      sync.Mutex
	ema     time.Duration
	samples int
}

func (e *routeEMA) observe(elapsed time.Duration) {
	elapsed = max(elapsed, 0)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.samples == 0 {
		e.ema = elapsed
	} else {
		// alpha = 0.2 (1/5): responsive without overreacting to a single outlier.
		e.ema = (e.ema*4 + elapsed) / 5
	}
	if e.samples < secondServerEmaMinSamples {
		e.samples++
	}
}

func (e *routeEMA) delay(floor, timeout time.Duration) time.Duration {
	e.mu.Lock()
	samples, ema := e.samples, e.ema
	e.mu.Unlock()
	d := floor
	if samples >= secondServerEmaMinSamples {
		if scaled := ema * secondServerEmaMultiplier; scaled > d {
			d = scaled
		}
	}
	if maxDelay := timeout * 3 / 4; maxDelay > 0 && d > maxDelay {
		d = maxDelay
	}
	return d
}

func (b *secondServerBudget) take() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if b.inFlight == secondServerConcurrency || now.Before(b.next) {
		return false
	}
	b.inFlight++
	b.next = now.Add(secondServerInterval)
	return true
}

func (b *secondServerBudget) release() {
	b.mu.Lock()
	b.inFlight--
	b.mu.Unlock()
}

func (b *secondServerBudget) report(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.Before(b.nextLog) {
		return false
	}
	b.nextLog = now.Add(secondServerLogInterval)
	return true
}

type serverReply struct {
	index int
	wire  []byte
	done  bool
}

type serverPair struct {
	replies  [2]serverReply
	started  int
	selected int
}

func (rt *route) askFirstTwo(ctx context.Context, wire []byte, servers []*upstream) serverPair {
	r := servers[0].r
	ctx0, cancel0 := context.WithCancelCause(r.ctx)
	kept := false // the first server's attempt goes on after this lookup
	defer func() {
		if !kept {
			cancel0(nil)
		}
	}()
	ctx1, cancel1 := context.WithCancel(ctx)
	defer cancel1()
	delay := rt.ema.delay(r.cfg.SecondServerDelay, r.cfg.Timeout)
	timer := time.NewTimer(delay)
	defer timer.Stop()
	arrived := make(chan serverReply, 2)
	var attemptStart [2]time.Time
	ask := func(i int, actx context.Context) {
		arrived <- serverReply{index: i, wire: servers[i].exchange(actx, wire), done: true}
	}
	group := serverPair{started: 1, selected: -1}
	attemptStart[0] = time.Now()
	go ask(0, ctx0)
wait:
	for pending := 1; pending > 0; {
		var result serverReply
		select {
		case result = <-arrived:
		case <-timer.C:
			// A reply already available takes precedence over starting a duplicate.
			select {
			case result = <-arrived:
			default:
				if ctx.Err() == nil && r.secondServers.take() {
					group.started++
					pending++
					attemptStart[1] = time.Now()
					go func() {
						defer r.secondServers.release()
						ask(1, ctx1)
					}()
				}
				continue wait
			}
		case <-ctx.Done():
			break wait
		}
		group.replies[result.index] = result
		if usableReply(result.wire) {
			rt.ema.observe(time.Since(attemptStart[result.index]))
			group.selected = result.index
			break
		}
		pending--
	}
	err := "canceled"
	if ctx.Err() != nil {
		err = ctx.Err().Error()
	}
	cancel1()
	// If the second server won while the first is still pending, let at most one trailing
	// attempt per upstream finish to its timeout so a silent server is still marked down.
	if group.selected == 1 && !group.replies[0].done && servers[0].trailing.CompareAndSwap(false, true) {
		r.fallMu.Lock()
		if !r.closed.Load() {
			r.probing.Add(1)
			kept = true
		}
		r.fallMu.Unlock()
		if kept {
			go func() {
				defer r.probing.Done()
				defer servers[0].trailing.Store(false)
				defer cancel0(nil)
				t := time.NewTimer(r.cfg.Timeout)
				defer t.Stop()
				select {
				case <-arrived:
				case <-t.C:
					cancel0(context.DeadlineExceeded)
					<-arrived
				}
			}()
		} else {
			servers[0].trailing.Store(false)
		}
	}
	for i, result := range group.replies[:group.started] {
		if r.hop == nil {
			break
		}
		u := servers[i]
		if result.done {
			r.saw(rt.id, u.asked(result.wire))
		} else {
			r.saw(rt.id, Asked{Server: u.s.String(), Error: err})
		}
	}
	return group
}

func (rt *route) recordSecondServerResult(u *upstream) {
	server := u.s.String()
	if u.r.hop != nil {
		u.r.hop.SelectedServer = server
	}
	if u.r.logf != nil && u.r.secondServers.report(u.r.now()) {
		u.r.logf("pfB-DNS: used reply from %s after overlapping upstream requests on route %s", server, rt.id)
	}
}
