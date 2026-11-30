package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"charm.land/log/v2"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"
)

const (
	bridgeStartupTimeout = 15 * time.Second
	bridgeCallTimeout    = 30 * time.Second
	bridgeWriteTimeout   = 5 * time.Second
	bridgeDrainTimeout   = 5 * time.Second
	bridgeChildGrace     = time.Second
)

var errBridgeChildClosed = errors.New("MCP child connection closed unexpectedly")

func newServeCommand() *cobra.Command {
	var addr string
	var allow []string
	cmd := &cobra.Command{
		Use:   "serve [flags] -- COMMAND [ARG...]",
		Short: "Expose a stdio MCP child's tools over Streamable HTTP",
		Args: func(cmd *cobra.Command, args []string) error {
			if cmd.ArgsLenAtDash() != 0 || len(args) == 0 || args[0] == "" {
				return errors.New("expected -- followed by a child command")
			}
			for _, name := range allow {
				if name == "" {
					return errors.New("--allow-tool requires a nonempty tool name")
				}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			var lc net.ListenConfig
			listener, err := lc.Listen(ctx, "tcp", addr)
			if err != nil {
				return fmt.Errorf("listen: %w", err)
			}
			child := exec.Command(args[0], args[1:]...) //nolint:gosec // G204: explicit operator-supplied argv.
			child.Stderr = os.Stderr
			return serveBridge(ctx, listener, child, allow, bridgeStartupTimeout, bridgeCallTimeout, bridgeDrainTimeout)
		},
	}
	cmd.Flags().StringVar(&addr, "listen", "127.0.0.1:8080", "HTTP listen address")
	cmd.Flags().StringArrayVar(&allow, "allow-tool", nil, "Expose only this exact tool name (repeatable; default: all tools)")
	return cmd
}

func serveBridge(parent context.Context, listener net.Listener, child *exec.Cmd, allow []string, startupTimeout, callTimeout, drainTimeout time.Duration) (err error) {
	ctx, stop := context.WithCancelCause(parent)
	defer stop(nil)
	calls, cancelCalls := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelCalls()

	var endpoint atomic.Pointer[mcp.StreamableHTTPHandler]
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if endpoint.Load() == nil || ctx.Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.Handle("/mcp", http.NewCrossOriginProtection().Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler := endpoint.Load()
		if handler == nil || ctx.Err() != nil {
			http.Error(w, "MCP bridge unavailable", http.StatusServiceUnavailable)
			return
		}
		handler.ServeHTTP(w, r)
	})))
	server := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
	}
	go func() {
		if serveErr := server.Serve(listener); !errors.Is(serveErr, http.ErrServerClosed) {
			stop(fmt.Errorf("serve HTTP: %w", serveErr))
		}
	}()
	log.Info("MCP bridge listening", "address", listener.Addr().String())

	var session *mcp.ClientSession
	defer func() {
		endpoint.Store(nil)
		drain, cancel := context.WithTimeout(context.Background(), drainTimeout)
		defer cancel()
		if server.Shutdown(drain) != nil {
			cancelCalls()
			_ = server.Close()
		}
		cancelCalls()
		if session != nil {
			if closeErr := session.Close(); closeErr != nil && err == nil {
				log.Warn("MCP child cleanup reported an error")
			}
		}
	}()

	startup, finishStartup := context.WithTimeout(ctx, startupTimeout)
	defer finishStartup()
	session, err = newBridgeClient().Connect(startup, bridgeCommandTransport{mcp.CommandTransport{
		Command: child, TerminateDuration: bridgeChildGrace,
	}}, nil)
	if err != nil {
		return shutdownReason(ctx, bridgeError(startup, "connect to stdio child", err))
	}
	go func() {
		_ = session.Wait()
		stop(errBridgeChildClosed)
	}()
	log.Info("MCP child connected", "protocol", session.InitializeResult().ProtocolVersion)

	tools, err := collectTools(startup, session.ListTools)
	if err != nil {
		return shutdownReason(ctx, err)
	}
	bridge, err := newBridgeServer(calls, callTimeout, session, tools, allow)
	if err != nil {
		return shutdownReason(ctx, err)
	}
	if err := startup.Err(); err != nil {
		return shutdownReason(ctx, fmt.Errorf("start MCP bridge: %w", err))
	}
	endpoint.Store(newBridgeHTTPHandler(bridge))
	finishStartup()
	log.Info("MCP bridge ready")
	<-ctx.Done()
	return shutdownReason(ctx, nil)
}

func newBridgeHTTPHandler(server *mcp.Server) *mcp.StreamableHTTPHandler {
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{
		Stateless:                    true,
		JSONResponse:                 true,
		PropagateRequestCancellation: true,
	})
}

func shutdownReason(ctx context.Context, fallback error) error {
	cause := context.Cause(ctx)
	if errors.Is(cause, context.Canceled) {
		return nil
	}
	if cause != nil {
		return cause
	}
	return fallback
}

type bridgeCommandTransport struct{ mcp.CommandTransport }

func (t bridgeCommandTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, err := t.CommandTransport.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &bridgeCommandConn{
		Connection: conn,
		writeSlot:  make(chan struct{}, 1),
		abortWrite: func() { _ = t.Command.Process.Kill() },
	}, nil
}

type bridgeCommandConn struct {
	mcp.Connection
	writeSlot  chan struct{}
	abortWrite func()
}

func (c *bridgeCommandConn) Write(ctx context.Context, msg jsonrpc.Message) error {
	select {
	case c.writeSlot <- struct{}{}:
		defer func() { <-c.writeSlot }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	// Finish an active frame even if its caller disconnects. Only a stalled
	// pipe write, not a queued or canceled request, takes down the shared child.
	watchdog := time.AfterFunc(bridgeWriteTimeout, c.abortWrite)
	defer watchdog.Stop()
	return c.Connection.Write(context.WithoutCancel(ctx), msg)
}

func (c *bridgeCommandConn) Read(ctx context.Context) (jsonrpc.Message, error) {
	msg, err := c.Connection.Read(ctx)
	response, ok := msg.(*jsonrpc.Response)
	if err != nil || !ok || response.Error != nil {
		return msg, err
	}
	// The SDK decodes structuredContent into any using float64. Carry its JSON
	// as a string across that decode; the bridge tool handler restores it.
	var fields map[string]json.RawMessage
	if json.Unmarshal(response.Result, &fields) == nil && fields["structuredContent"] != nil {
		fields["structuredContent"], _ = json.Marshal(string(fields["structuredContent"]))
		response.Result, err = json.Marshal(fields)
	}
	return msg, err
}
