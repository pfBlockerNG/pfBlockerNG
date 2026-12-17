// Package turn queues work to run one at a time, in arrival order (#4303): both Outposts serialize their jobs with it.
package turn

import "sync"

// Queue queues work to run one at a time, in arrival order: last is the last one's, closed once it ends.
type Queue struct {
	mu   sync.Mutex
	last chan struct{}
}

// Next queues one: it returns the turn to wait for (nil: none) and the one to close when it ends.
func (q *Queue) Next() (after, done chan struct{}) {
	q.mu.Lock()
	defer q.mu.Unlock()
	after, q.last = q.last, make(chan struct{})
	return after, q.last
}

// Last is the channel of the one queued last (nil: none yet), so a caller can tell that another was queued since.
func (q *Queue) Last() chan struct{} {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.last
}
