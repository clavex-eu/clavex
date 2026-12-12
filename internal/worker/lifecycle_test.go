package worker

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLifecycleClosesAdmissionAndBoundsDrain(t *testing.T) {
	l := NewLifecycle(t.Context())
	started, cancelled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(release) })
	require.True(t, l.Run("fixture", func(ctx context.Context) {
		close(started)
		<-ctx.Done()
		close(cancelled)
		<-release
	}))
	<-started
	require.False(t, l.Run("fixture", func(context.Context) {}))
	wait, stop := context.WithTimeout(t.Context(), 5*time.Millisecond)
	defer stop()
	require.ErrorIs(t, l.Drain(wait), context.DeadlineExceeded)
	<-cancelled
	require.False(t, l.Run("late", func(context.Context) {}))
}

type projectionWorkFunc func(context.Context) (bool, error)

func (work projectionWorkFunc) ProjectNextEntity(ctx context.Context) (bool, error) {
	return work(ctx)
}

func TestProjectionSchedulerDrainsAdmittedWork(t *testing.T) {
	l := NewLifecycle(t.Context())
	started := make(chan struct{})
	cancelled := make(chan error, 1)
	work := projectionWorkFunc(func(ctx context.Context) (bool, error) {
		close(started)
		<-ctx.Done()
		cancelled <- ctx.Err()
		return false, ctx.Err()
	})
	require.True(t, l.Run("projection", func(ctx context.Context) {
		RunEntityEventsProjectionWorker(ctx, work)
	}))
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("projection work did not start")
	}
	wait, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	require.NoError(t, l.Drain(wait))
	require.ErrorIs(t, <-cancelled, context.Canceled)
	require.False(t, l.Run("projection", func(context.Context) {}))
}

func TestProjectionCycleRechecksOnlyOnceAfterProgress(t *testing.T) {
	for _, test := range []struct {
		name   string
		claims []bool
		want   int
	}{
		{name: "idle", claims: []bool{false}, want: 1},
		{name: "late work", claims: []bool{true, false, true, false}, want: 4},
	} {
		t.Run(test.name, func(t *testing.T) {
			attempts := 0
			runProjectionCycle(t.Context(), projectionWorkFunc(func(context.Context) (bool, error) {
				require.Less(t, attempts, len(test.claims))
				processed := test.claims[attempts]
				attempts++
				return processed, nil
			}))
			require.Equal(t, test.want, attempts)
		})
	}
}
