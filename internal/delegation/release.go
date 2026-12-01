package delegation

import (
	"context"
	"sync"
)

// ReleaseDrain governs application write admission in ONE process. It does not
// inspect the fleet or recall bytes already handed to the HTTP transport.
// Its zero value is ready. Drain is irreversible for the process lifetime.
type ReleaseDrain struct {
	mu     sync.Mutex
	closed bool
	active int
	done   chan struct{}
}

type ReleaseSnapshot struct {
	Draining     bool `json:"draining"`
	ActiveWrites int  `json:"active_writes"`
}

// Begin admits one complete attempt, including its final SQL gate check. The
// returned completion must run even if the write fails. Never reopen on retry.
func (d *ReleaseDrain) Begin() (func(), error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, ErrDenied
	}
	d.active++
	var once sync.Once
	return func() {
		once.Do(func() {
			d.mu.Lock()
			defer d.mu.Unlock()
			d.active--
			if d.closed && d.active == 0 {
				close(d.done)
			}
		})
	}, nil
}

func (d *ReleaseDrain) Snapshot() ReleaseSnapshot {
	d.mu.Lock()
	defer d.mu.Unlock()
	return ReleaseSnapshot{Draining: d.closed, ActiveWrites: d.active}
}

// Drain rejects future admissions before waiting. An expired context does not
// undo closure and is not a successful drain or evidence of fleet isolation.
func (d *ReleaseDrain) Drain(ctx context.Context) error {
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		d.done = make(chan struct{})
		if d.active == 0 {
			close(d.done)
		}
	}
	done := d.done
	d.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-done:
		return nil
	}
}
