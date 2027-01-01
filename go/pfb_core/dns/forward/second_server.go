package forward

import (
	"context"
	"sync"
	"time"
)

const (
	secondServerConcurrency = 16
	secondServerInterval    = time.Second / 32
	secondServerLogInterval = 30 * time.Second
)

type secondServerBudget struct {
	mu       sync.Mutex
	inFlight int
	next     time.Time
	nextLog  time.Time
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
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := time.NewTimer(r.cfg.SecondServerDelay)
	defer timer.Stop()
	arrived := make(chan serverReply, 2)
	ask := func(i int) {
		arrived <- serverReply{index: i, wire: servers[i].exchange(ctx, wire), done: true}
	}
	group := serverPair{started: 1, selected: -1}
	go ask(0)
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
					go func() {
						defer r.secondServers.release()
						ask(1)
					}()
				}
				continue wait
			}
		case <-ctx.Done():
			break wait
		}
		group.replies[result.index] = result
		if usableReply(result.wire) {
			group.selected = result.index
			break
		}
		pending--
	}
	err := "canceled"
	if ctx.Err() != nil {
		err = ctx.Err().Error()
	}
	cancel()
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
