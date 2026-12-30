package probe

import (
	"context"
	"errors"
	"sync"
	"time"
)

var ErrClosed = errors.New("this grant has been closed")

// Ledger remembers what was sent under each grant until the grant expires. If a
// caller aborts, its response is lost but the packets were still sent, so it can
// ask here instead.
type Ledger struct {
	mu     sync.Mutex
	grants map[string]*account
}

type account struct {
	expires  time.Time
	receipts []Receipt
	running  map[int]context.CancelFunc
	next     int
	idle     chan struct{} // set by Close; closed when nothing is running
}

func NewLedger() *Ledger { return &Ledger{grants: map[string]*account{}} }

func (l *Ledger) account(id string, expires time.Time) *account {
	now := time.Now()
	for k, a := range l.grants {
		if now.After(a.expires) && len(a.running) == 0 {
			delete(l.grants, k)
		}
	}
	a := l.grants[id]
	if a == nil {
		a = &account{expires: expires, running: map[int]context.CancelFunc{}}
		l.grants[id] = a
	}
	return a
}

// Open registers a request. The returned function must be called when it ends.
func (l *Ledger) Open(id string, expires time.Time, cancel context.CancelFunc) (func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.account(id, expires)
	if a.idle != nil {
		return nil, ErrClosed
	}
	n := a.next
	a.next++
	a.running[n] = cancel
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if delete(a.running, n); len(a.running) == 0 && a.idle != nil {
			close(a.idle)
		}
	}, nil
}

func (l *Ledger) add(id string, r Receipt) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if a := l.grants[id]; a != nil {
		a.receipts = append(a.receipts, r)
	}
}

// Close ends a grant: it stops whatever is still running under it, refuses
// further use, and returns every receipt not returned by an earlier Close.
func (l *Ledger) Close(ctx context.Context, id string) []Receipt {
	l.mu.Lock()
	a := l.account(id, time.Now().Add(30*time.Minute)) // a request still in transit must find it closed
	if a.idle == nil {
		a.idle = make(chan struct{})
		if len(a.running) == 0 {
			close(a.idle)
		}
	}
	for _, cancel := range a.running {
		cancel()
	}
	idle := a.idle
	l.mu.Unlock()
	select {
	case <-idle:
	case <-ctx.Done():
		return []Receipt{} // nobody is listening; keep them for the next attempt
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := append([]Receipt{}, a.receipts...)
	a.receipts = nil
	return out
}
