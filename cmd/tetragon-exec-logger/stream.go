package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	tetragon "github.com/cilium/tetragon/api/v1/tetragon"
	"google.golang.org/grpc"
)

// Backoff between attempts to reopen the event stream.
type Backoff struct {
	Min time.Duration
	Max time.Duration
}

// streamEvents passes each event from Tetragon to handle. When the stream fails or is
// closed by the server it is reopened with exponential backoff, so a Tetragon restart
// does not produce a tight loop of errors. It returns when ctx is done.
func streamEvents(ctx context.Context, logger *slog.Logger, client tetragon.FineGuidanceSensorsClient, req *tetragon.GetEventsRequest, backoff Backoff, handle func(*tetragon.GetEventsResponse)) {
	delay := backoff.Min

	for {
		received, err := recvEvents(ctx, client, req, handle)

		if ctx.Err() != nil {
			logger.Info("stopping", "error", ctx.Err())
			return
		}

		// The stream was healthy before it failed, so start the backoff again.
		if received {
			delay = backoff.Min
		}

		logger.Error("event stream failed, reconnecting", "error", err, "backoff", delay)

		select {
		case <-ctx.Done():
			logger.Info("stopping", "error", ctx.Err())
			return
		case <-time.After(delay):
		}

		delay = min(delay*2, backoff.Max)
	}
}

// recvEvents opens a single event stream and reads from it until it fails.
// It reports whether any events were received.
func recvEvents(ctx context.Context, client tetragon.FineGuidanceSensorsClient, req *tetragon.GetEventsRequest, handle func(*tetragon.GetEventsResponse)) (bool, error) {
	// Wait for the connection to be ready instead of failing fast while Tetragon restarts.
	stream, err := client.GetEvents(ctx, req, grpc.WaitForReady(true))
	if err != nil {
		return false, fmt.Errorf("failed to get event stream: %w", err)
	}

	var received bool

	for {
		ev, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return received, errors.New("stream closed by server")
		}

		if err != nil {
			return received, fmt.Errorf("stream recv: %w", err)
		}

		received = true

		handle(ev)
	}
}
