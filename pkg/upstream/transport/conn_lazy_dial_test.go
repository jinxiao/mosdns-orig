package transport

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPipelineDialTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const timeout = 150 * time.Millisecond
		pt := NewPipelineTransport(PipelineOpts{
			DialTimeout: timeout,
			DialContext: func(ctx context.Context) (DnsConn, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			},
		})
		defer pt.Close()
		start := time.Now()
		_, err := pt.ExchangeContext(t.Context(), reuseTestQuery(t))
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, timeout, time.Since(start))
	})
}
