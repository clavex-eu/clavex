package delegation

import (
	"context"
	"errors"
	"github.com/stretchr/testify/require"
	"sync"
	"testing"
	"time"
)

func TestReleaseDrainWaitsAndRemainsClosed(t *testing.T) {
	var d ReleaseDrain
	finish, err := d.Begin()
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	require.True(t, errors.Is(d.Drain(ctx), context.DeadlineExceeded))
	require.Equal(t, ReleaseSnapshot{true, 1}, d.Snapshot())
	_, err = d.Begin()
	require.Error(t, err)
	finish()
	finish()
	require.NoError(t, d.Drain(context.Background()))
	_, err = d.Begin()
	require.Error(t, err)
}
func TestReleaseDrainConcurrentAdmission(t *testing.T) {
	var d ReleaseDrain
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			finish, e := d.Begin()
			if e == nil {
				finish()
			}
		}()
	}
	require.NoError(t, d.Drain(context.Background()))
	wg.Wait()
	require.Equal(t, ReleaseSnapshot{true, 0}, d.Snapshot())
}
