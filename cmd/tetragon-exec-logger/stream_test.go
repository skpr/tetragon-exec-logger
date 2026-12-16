package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	tetragon "github.com/cilium/tetragon/api/v1/tetragon"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// attempt describes the outcome of a single call to GetEvents.
type attempt struct {
	openErr error
	events  int
	err     error
}

type fakeClient struct {
	tetragon.FineGuidanceSensorsClient
	attempts []attempt
	calls    int
	onDone   func()
}

func (c *fakeClient) GetEvents(_ context.Context, _ *tetragon.GetEventsRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[tetragon.GetEventsResponse], error) {
	if c.calls == len(c.attempts) {
		c.onDone()
		return nil, context.Canceled
	}

	a := c.attempts[c.calls]
	c.calls++

	if a.openErr != nil {
		return nil, a.openErr
	}

	return &fakeStream{events: a.events, err: a.err}, nil
}

type fakeStream struct {
	grpc.ClientStream
	events int
	err    error
}

func (s *fakeStream) Recv() (*tetragon.GetEventsResponse, error) {
	if s.events > 0 {
		s.events--
		return &tetragon.GetEventsResponse{}, nil
	}

	return nil, s.err
}

func TestStreamEventsReconnects(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	unavailable := status.Error(codes.Unavailable, "connection refused")

	client := &fakeClient{
		attempts: []attempt{
			{openErr: unavailable},
			{err: unavailable},
			{err: io.EOF},
			{err: unavailable},
			{events: 2, err: unavailable},
		},
		onDone: cancel,
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))

	var handled int

	done := make(chan struct{})

	go func() {
		defer close(done)
		streamEvents(ctx, logger, client, &tetragon.GetEventsRequest{}, Backoff{Min: time.Millisecond, Max: 4 * time.Millisecond}, func(*tetragon.GetEventsResponse) {
			handled++
		})
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("streamEvents did not return after the context was cancelled")
	}

	if client.calls != len(client.attempts) {
		t.Errorf("expected %d stream attempts, got %d", len(client.attempts), client.calls)
	}

	if handled != 2 {
		t.Errorf("expected 2 handled events, got %d", handled)
	}

	// Doubles up to the max, then resets after a stream that received events.
	want := []time.Duration{1, 2, 4, 4, 1}

	var got []time.Duration

	dec := json.NewDecoder(&buf)

	for {
		var entry struct {
			Msg     string        `json:"msg"`
			Backoff time.Duration `json:"backoff"`
		}

		if err := dec.Decode(&entry); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("decode log: %v", err)
		}

		if entry.Msg == "event stream failed, reconnecting" {
			got = append(got, entry.Backoff/time.Millisecond)
		}
	}

	if len(got) != len(want) {
		t.Fatalf("expected backoffs %v, got %v", want, got)
	}

	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("expected backoffs %v, got %v", want, got)
		}
	}
}
