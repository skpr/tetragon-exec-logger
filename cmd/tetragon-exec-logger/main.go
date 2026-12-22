package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/christgf/env"
	tetragon "github.com/cilium/tetragon/api/v1/tetragon"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/skpr/tetragon-exec-logger/internal/rules"
)

// Options for the command
type Options struct {
	Addr           string
	ConfigFile     string
	ConnectTimeout time.Duration

	ReconnectMinBackoff time.Duration
	ReconnectMaxBackoff time.Duration
}

// waitForAddr blocks until the TCP addr is reachable or ctx is done.
func waitForAddr(ctx context.Context, addr string, interval time.Duration) error {
	d := net.Dialer{}
	t := time.NewTicker(interval)
	defer t.Stop()

	for {
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = conn.Close()
			return nil
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			// retry
		}
	}
}

// waitForGRPCReady blocks until the gRPC connection reaches READY or ctx is done.
func waitForGRPCReady(ctx context.Context, conn *grpc.ClientConn) error {
	// Ensure dialing begins.
	conn.Connect()

	for {
		st := conn.GetState()
		if st == connectivity.Ready {
			return nil
		}

		// Wait for any state change; returns false if ctx is done.
		if !conn.WaitForStateChange(ctx, st) {
			return ctx.Err()
		}
	}
}

func main() {
	o := &Options{}

	cmd := &cobra.Command{
		Use:   "tetragon-exec-logger",
		Short: "Run the Tetragon Exec Logger",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
				Level: slog.LevelInfo,
			}))

			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer cancel()

			waitCtx, waitCancel := context.WithTimeout(ctx, o.ConnectTimeout)
			defer waitCancel()

			logger.Info("Waiting for addr to be reachable", "addr", o.Addr, "timeout", o.ConnectTimeout)

			if err := waitForAddr(waitCtx, o.Addr, 500*time.Millisecond); err != nil {
				return fmt.Errorf("addr %q not reachable within %s: %w", o.Addr, o.ConnectTimeout, err)
			}

			opts := []grpc.DialOption{
				grpc.WithTransportCredentials(insecure.NewCredentials()),
				grpc.WithIdleTimeout(10 * time.Second),
			}

			conn, err := grpc.NewClient(o.Addr, opts...)
			if err != nil {
				log.Fatalf("dial %q: %v", o.Addr, err)
			}
			defer func() {
				if err := conn.Close(); err != nil {
					logger.Error("failed to close gRPC connection", "error", err)
				}
			}()

			logger.Info("Waiting for gRPC connection to become ready", "addr", o.Addr, "timeout", o.ConnectTimeout)

			if err := waitForGRPCReady(waitCtx, conn); err != nil {
				return fmt.Errorf("gRPC connection to %q not ready within %s: %w", o.Addr, o.ConnectTimeout, err)
			}

			logger.Info("Connected to Tetragon", "addr", o.Addr)

			client := tetragon.NewFineGuidanceSensorsClient(conn)

			req := &tetragon.GetEventsRequest{
				AllowList: []*tetragon.Filter{
					{
						EventSet: []tetragon.EventType{
							tetragon.EventType_PROCESS_EXEC,
						},
					},
				},
			}

			config, err := rules.LoadConfigFromFile(o.ConfigFile)
			if err != nil {
				return fmt.Errorf("failed to load config: %w", err)
			}

			streamEvents(ctx, logger, client, req, Backoff{Min: o.ReconnectMinBackoff, Max: o.ReconnectMaxBackoff}, func(ev *tetragon.GetEventsResponse) {
				pe := ev.GetProcessExec()
				if pe == nil {
					return
				}

				if !config.Rules.MatchProcessExec(pe) {
					return
				}

				logEvent := newLogEvent(ev)

				b, err := json.Marshal(&logEvent)
				if err != nil {
					logger.Error("failed to marshal event", "error", err)
					return
				}

				fmt.Println(string(b))
			})

			return nil
		},
	}

	cmd.PersistentFlags().StringVar(&o.Addr, "addr", env.String("SKPR_TETRAGON_EXEC_LOGGER_ADDR", "127.0.0.1:54321"), "Tetragon gRPC address host:port")
	cmd.PersistentFlags().StringVar(&o.ConfigFile, "config-file", env.String("SKPR_TETRAGON_EXEC_LOGGER_CONFIG_FILE", "/etc/tetragon-exec-logger/config.yaml"), "Path to the config file")
	cmd.PersistentFlags().DurationVar(&o.ConnectTimeout, "connect-timeout", env.Duration("SKPR_TETRAGON_EXEC_LOGGER_CONNECT_TIMEOUT", 30*time.Second), "Max time to wait for addr to open and gRPC to become ready")
	cmd.PersistentFlags().DurationVar(&o.ReconnectMinBackoff, "reconnect-min-backoff", env.Duration("SKPR_TETRAGON_EXEC_LOGGER_RECONNECT_MIN_BACKOFF", time.Second), "Initial wait before reopening a failed event stream")
	cmd.PersistentFlags().DurationVar(&o.ReconnectMaxBackoff, "reconnect-max-backoff", env.Duration("SKPR_TETRAGON_EXEC_LOGGER_RECONNECT_MAX_BACKOFF", 30*time.Second), "Max wait between attempts to reopen a failed event stream")

	if err := cmd.Execute(); err != nil {
		panic(err)
	}
}

// LogEvent represents a process exec event to be logged for aggregation
type LogEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Node      string    `json:"node"`
	Namespace string    `json:"namespace"`
	Pod       string    `json:"pod"`
	Container string    `json:"container"`
	Binary    string    `json:"binary"`
	Arguments string    `json:"arguments"`
	// Set when the process was already running when Tetragon started, so it was not executed just now.
	Existing bool `json:"existing,omitempty"`
}

// flagProcFS is set by Tetragon on processes which it found in /proc when it started.
const flagProcFS = "procFS"

// newLogEvent converts a process exec event from Tetragon to our log format.
func newLogEvent(ev *tetragon.GetEventsResponse) LogEvent {
	process := ev.GetProcessExec().GetProcess()

	return LogEvent{
		Timestamp: ev.GetTime().AsTime(),
		Node:      ev.GetNodeName(),
		Namespace: process.GetPod().GetNamespace(),
		Pod:       process.GetPod().GetName(),
		Container: process.GetPod().GetContainer().GetName(),
		Binary:    process.GetBinary(),
		Arguments: process.GetArguments(),
		Existing:  slices.Contains(strings.Fields(process.GetFlags()), flagProcFS),
	}
}
