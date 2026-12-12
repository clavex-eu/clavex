package worker

import (
	"context"
	"sync"
)

// Lifecycle owns blocking, context-aware workers in one process. It leaves
// scheduling, claims and retry policy with each worker.
type Lifecycle struct {
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	active map[string]struct{}
	done   chan struct{}
	closed bool
}

func NewLifecycle(parent context.Context) *Lifecycle {
	ctx, cancel := context.WithCancel(parent)
	return &Lifecycle{ctx: ctx, cancel: cancel, active: make(map[string]struct{}), done: make(chan struct{})}
}

func (l *Lifecycle) Context() context.Context { return l.ctx }

// Run registers a named process-owned worker. It returns false for a duplicate
// active name or after shutdown admission closes.
func (l *Lifecycle) Run(name string, run func(context.Context)) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.ctx.Err() != nil {
		return false
	}
	if _, found := l.active[name]; found {
		return false
	}
	l.active[name] = struct{}{}
	go func() {
		defer l.finished(name)
		run(l.ctx)
	}()
	return true
}

func (l *Lifecycle) finished(name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.active, name)
	if l.closed && len(l.active) == 0 {
		close(l.done)
	}
}

// Cancel seals admission and signals existing workers without waiting.
func (l *Lifecycle) Cancel() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	l.closed = true
	l.cancel()
	if len(l.active) == 0 {
		close(l.done)
	}
}

// Drain waits for all admitted workers within the caller's shutdown budget.
func (l *Lifecycle) Drain(ctx context.Context) error {
	l.Cancel()
	select {
	case <-l.done:
		return nil
	default:
	}
	select {
	case <-l.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
