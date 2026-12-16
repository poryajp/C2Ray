package relay

import (
	"context"
	"io"
	"net"
	"sync"
)

type halfCloser interface {
	CloseWrite() error
}

// Stats reports the total bytes copied in each direction during Relay.
type Stats struct {
	ClientToUpstream int64
	UpstreamToClient int64
}

// Relay performs a bidirectional TCP copy between client and upstream with proper
// half-close (CloseWrite) semantics.
func Relay(ctx context.Context, client, upstream net.Conn) (Stats, error) {
	var stats Stats
	var errOnce sync.Once
	var firstErr error

	recordErr := func(err error) {
		if err == nil {
			return
		}
		errOnce.Do(func() {
			firstErr = err
		})
		_ = client.Close()
		_ = upstream.Close()
	}

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = client.Close()
			_ = upstream.Close()
		case <-done:
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		n, err := io.Copy(upstream, client)
		stats.ClientToUpstream = n
		if err != nil {
			recordErr(err)
			return
		}
		if hc, ok := upstream.(halfCloser); ok {
			_ = hc.CloseWrite()
		}
	}()

	go func() {
		defer wg.Done()
		n, err := io.Copy(client, upstream)
		stats.UpstreamToClient = n
		if err != nil {
			recordErr(err)
			return
		}
		if hc, ok := client.(halfCloser); ok {
			_ = hc.CloseWrite()
		}
	}()

	wg.Wait()
	close(done)

	return stats, firstErr
}
