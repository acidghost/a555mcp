package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const fixtureCallTimeout = 500 * time.Millisecond

func TestBridge(t *testing.T) {
	fixture := filepath.Join(t.TempDir(), "bridge-child")
	build := exec.CommandContext(t.Context(), "go", "build", "-mod=vendor", "-o", fixture, "./testdata/bridge-child") //nolint:gosec // G204: output path is test-owned.
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build bridge fixture: %v\n%s", err, out)
	}

	t.Run("stdio child", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		child := exec.Command(fixture) //nolint:gosec // G204: fixture built by the test.
		s, err := newBridgeClient().Connect(ctx, bridgeCommandTransport{mcp.CommandTransport{
			Command: child, TerminateDuration: bridgeChildGrace,
		}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := s.Close(); err != nil {
				t.Error(err)
			}
		})
		tools, err := collectTools(ctx, s.ListTools)
		if err != nil || tools["echo"] == nil || tools["aaa_hidden"] == nil {
			t.Fatalf("stdio catalog = %v, %v", tools, err)
		}

		bridge, err := newBridgeServer(ctx, fixtureCallTimeout, s, tools, []string{"echo"})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", strings.NewReader(
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"value":9007199254740993}}}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", "2025-06-18")
		response := httptest.NewRecorder()
		newBridgeHTTPHandler(bridge).ServeHTTP(response, req)
		var body struct {
			Result struct {
				StructuredContent map[string]json.RawMessage `json:"structuredContent"`
			} `json:"result"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || response.Code != http.StatusOK {
			t.Fatalf("HTTP tool result = %d %s (decode error: %v)", response.Code, response.Body, err)
		}
		if got := string(body.Result.StructuredContent["value"]); got != "9007199254740993" {
			t.Fatalf("integer on the wire = %q, want 9007199254740993", got)
		}
	})

	t.Run("filtered catalog and calls", func(t *testing.T) {
		b := startTestBridge(t, fixture, []string{"echo"}, 5*time.Second)
		b.waitReady(t)
		inspect := newInspectCommand()
		inspect.SetArgs([]string{b.url + "/mcp"})
		var out bytes.Buffer
		inspect.SetOut(&out)
		if err := inspect.ExecuteContext(t.Context()); err != nil || out.String() != "echo\n" {
			t.Fatalf("inspect = %q, %v", out.String(), err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		s := b.connect(ctx, t, "")
		if s.ID() != "" {
			t.Fatal("bridge unexpectedly issued an HTTP session ID")
		}
		if _, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "aaa_hidden"}); err == nil {
			t.Fatal("hidden tool was callable")
		}
		page, err := s.ListTools(ctx, nil)
		if err != nil || len(page.Tools) != 1 || page.Tools[0].Description != "Echo a test value" {
			t.Fatalf("unexpected tool catalog: %v, %v", page, err)
		}
		result, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: json.RawMessage(`{"value":9007199254740993,"fail":true}`)})
		if err != nil {
			t.Fatal(err)
		}
		if result.StructuredContent == nil || !result.IsError || len(result.Content) != 1 {
			t.Fatalf("tool result lost content or error status: %+v", result)
		}
		if text, ok := result.Content[0].(*mcp.TextContent); !ok || text.Text != "9007199254740993" {
			t.Fatalf("tool did not receive the exact argument: %v", result.Content)
		}

		if _, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]string{"value": "block"}}); err == nil || !strings.Contains(err.Error(), "deadline exceeded") {
			t.Fatalf("expected a call deadline, got %v", err)
		}
		legacy := b.connect(ctx, t, "2025-06-18")
		if _, err := legacy.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]string{"value": "after timeout"}}); err != nil {
			t.Fatalf("session could not serve the next call: %v", err)
		}
		if _, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]string{"value": "exit"}}); err == nil {
			t.Fatal("call interrupted by child exit unexpectedly succeeded")
		}
		if err := b.wait(t); !errors.Is(err, errBridgeChildClosed) {
			t.Fatalf("child exit returned %v", err)
		}
	})

	t.Run("missing allowlist entry", func(t *testing.T) {
		b := startTestBridge(t, fixture, []string{"missing"}, 5*time.Second)
		if err := b.wait(t); err == nil || !strings.Contains(err.Error(), `allowed tool "missing" not found`) {
			t.Fatalf("missing allowlist entry returned %v", err)
		}
	})

	t.Run("stalled startup", func(t *testing.T) {
		b := startTestBridge(t, fixture, nil, 500*time.Millisecond, "--stall-startup")
		if err := b.wait(t); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("stalled startup returned %v", err)
		}
	})

	t.Run("orderly shutdown", func(t *testing.T) {
		b := startTestBridge(t, fixture, nil, 5*time.Second)
		b.waitReady(t)
		tools, err := inspectTools(t.Context(), b.url+"/mcp")
		if err != nil || strings.Join(tools, ",") != "aaa_hidden,echo" {
			t.Fatalf("unfiltered catalog = %v, %v", tools, err)
		}
		b.cancel()
		if err := b.wait(t); err != nil {
			t.Fatalf("orderly shutdown returned %v", err)
		}
	})
}

type testBridge struct {
	url    string
	cancel context.CancelFunc
	child  *exec.Cmd
	done   chan struct{}
	err    error
}

func startTestBridge(t *testing.T, fixture string, allow []string, startup time.Duration, args ...string) *testBridge {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	var lc net.ListenConfig
	listener, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(fixture, args...) //nolint:gosec // G204: fixture built by the test.
	b := &testBridge{url: "http://" + listener.Addr().String(), cancel: cancel, child: child, done: make(chan struct{})}
	go func() {
		b.err = serveBridge(ctx, listener, child, allow, startup, fixtureCallTimeout, time.Second)
		close(b.done)
	}()
	t.Cleanup(func() {
		b.cancel()
		_ = b.wait(t)
	})
	return b
}

func (b *testBridge) wait(t *testing.T) error {
	t.Helper()
	select {
	case <-b.done:
		if b.child.ProcessState == nil {
			t.Error("fixture was not reaped")
		}
		return b.err
	case <-time.After(6 * time.Second):
		t.Fatal("bridge did not stop")
		return nil
	}
}

func (b *testBridge) waitReady(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	client := &http.Client{Timeout: time.Second}
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.url+"/readyz", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		if resp, err := client.Do(req); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("bridge did not become ready")
		case <-b.done:
			t.Fatalf("bridge stopped before readiness: %v", b.err)
		case <-tick.C:
		}
	}
}

func (b *testBridge) connect(ctx context.Context, t *testing.T, version string) *mcp.ClientSession {
	t.Helper()
	s, err := newBridgeClient().Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: b.url + "/mcp", DisableStandaloneSSE: true,
	}, &mcp.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestCollectTools(t *testing.T) {
	list := func(_ context.Context, params *mcp.ListToolsParams) (*mcp.ListToolsResult, error) {
		if params.Cursor == "" {
			return &mcp.ListToolsResult{NextCursor: "next"}, nil
		}
		return &mcp.ListToolsResult{Tools: []*mcp.Tool{{Name: "echo"}}}, nil
	}
	tools, err := collectTools(t.Context(), list)
	if err != nil || tools["echo"] == nil {
		t.Fatalf("catalog after empty page = %v, %v", tools, err)
	}
	tools, err = collectTools(t.Context(), func(context.Context, *mcp.ListToolsParams) (*mcp.ListToolsResult, error) {
		return &mcp.ListToolsResult{NextCursor: "next"}, nil
	})
	if tools != nil || err == nil || !strings.Contains(err.Error(), "repeated a pagination cursor") {
		t.Fatalf("catalog on repeated cursor = %v, %v", tools, err)
	}
}
