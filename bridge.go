package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func newBridgeClient() *mcp.Client {
	return mcp.NewClient(&mcp.Implementation{Name: "a555mcp", Version: buildVersion}, &mcp.ClientOptions{
		Capabilities:   &mcp.ClientCapabilities{},
		MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
	})
}

func collectTools(ctx context.Context, list func(context.Context, *mcp.ListToolsParams) (*mcp.ListToolsResult, error)) (map[string]*mcp.Tool, error) {
	tools := make(map[string]*mcp.Tool)
	seen := make(map[string]bool)
	var cursor string
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		page, err := list(ctx, &mcp.ListToolsParams{Cursor: cursor})
		if err != nil {
			return nil, bridgeError(ctx, "list MCP tools", err)
		}
		if page == nil {
			return nil, errors.New("upstream returned no tool list")
		}
		for _, tool := range page.Tools {
			if tool == nil || tool.Name == "" || strings.IndexFunc(tool.Name, unicode.IsControl) != -1 {
				return nil, errors.New("upstream returned an invalid tool name")
			}
			if _, exists := tools[tool.Name]; exists {
				return nil, fmt.Errorf("duplicate tool %q", tool.Name)
			}
			tools[tool.Name] = tool
		}
		cursor = page.NextCursor
		if cursor == "" {
			return tools, nil
		}
		if seen[cursor] {
			return nil, errors.New("tool catalog repeated a pagination cursor")
		}
		seen[cursor] = true
	}
}

func newBridgeServer(calls context.Context, timeout time.Duration, upstream *mcp.ClientSession, tools map[string]*mcp.Tool, allow []string) (*mcp.Server, error) {
	if len(allow) > 0 {
		selected := make(map[string]*mcp.Tool, len(allow))
		for _, name := range allow {
			tool, ok := tools[name]
			if !ok {
				return nil, fmt.Errorf("allowed tool %q not found in child catalog", name)
			}
			selected[name] = tool
		}
		tools = selected
	}

	server := mcp.NewServer(&mcp.Implementation{Name: "a555mcp", Version: buildVersion}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})
	for name, tool := range tools {
		err := registerBridgeTool(server, tool, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			ctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			stop := context.AfterFunc(calls, cancel)
			defer stop()
			if err := calls.Err(); err != nil {
				return nil, err
			}
			if req.Params.RequestState != "" || len(req.Params.InputResponses) > 0 {
				return nil, errors.New("multi-round-trip tool calls are not supported")
			}
			params := &mcp.CallToolParams{Name: name}
			if len(req.Params.Arguments) > 0 {
				params.Arguments = req.Params.Arguments
			}
			result, err := upstream.CallTool(ctx, params)
			if err != nil {
				return nil, bridgeError(ctx, "call MCP tool", err)
			}
			if result == nil {
				return nil, errors.New("upstream returned no tool result")
			}
			if result.NeedsInput() {
				return nil, errors.New("multi-round-trip tool calls are not supported")
			}
			// bridgeCommandConn.Read wraps structured results before SDK decoding.
			if raw, ok := result.StructuredContent.(string); ok {
				result.StructuredContent = json.RawMessage(raw)
			}
			return result, nil
		})
		if err != nil {
			return nil, err
		}
	}
	return server, nil
}

func registerBridgeTool(server *mcp.Server, tool *mcp.Tool, handler mcp.ToolHandler) (err error) {
	// The low-level SDK API panics on invalid definitions. Don't log the schema.
	defer func() {
		if recover() != nil {
			err = fmt.Errorf("invalid definition for tool %q", tool.Name)
		}
	}()
	server.AddTool(tool, handler)
	return nil
}

// Peer errors may contain response bodies or URLs with credentials.
func bridgeError(ctx context.Context, action string, err error) error {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%s: %w", action, context.DeadlineExceeded)
	case errors.Is(ctx.Err(), context.Canceled), errors.Is(err, context.Canceled):
		return fmt.Errorf("%s: %w", action, context.Canceled)
	case errors.Is(err, mcp.ErrConnectionClosed), errors.Is(err, io.EOF):
		return fmt.Errorf("%s: connection closed", action)
	case errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Errorf("%s: connection refused", action)
	case errors.Is(err, exec.ErrNotFound), errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%s: executable not found", action)
	case errors.Is(err, fs.ErrPermission):
		return fmt.Errorf("%s: permission denied", action)
	default:
		var protocolErr *jsonrpc.Error
		if errors.As(err, &protocolErr) {
			return fmt.Errorf("%s: JSON-RPC error %d", action, protocolErr.Code)
		}
		return fmt.Errorf("%s: request failed", action)
	}
}
