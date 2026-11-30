package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--stall-startup" {
		// Wait for EOF without answering the handshake.
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	s := mcp.NewServer(&mcp.Implementation{Name: "bridge-fixture", Version: "1"}, &mcp.ServerOptions{PageSize: 1})
	s.AddTool(&mcp.Tool{
		Name:        "echo",
		Description: "Echo a test value",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"value":{},"fail":{"type":"boolean"}}}`),
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var args struct {
			Value json.RawMessage `json:"value"`
			Fail  bool            `json:"fail"`
		}
		if err := json.Unmarshal(req.Params.Arguments, &args); err != nil {
			return nil, err
		}
		switch string(args.Value) {
		case `"exit"`:
			os.Exit(0)
		case `"block"`:
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return &mcp.CallToolResult{
			Content:           []mcp.Content{&mcp.TextContent{Text: string(args.Value)}},
			StructuredContent: map[string]json.RawMessage{"value": args.Value},
			IsError:           args.Fail,
		}, nil
	})
	s.AddTool(&mcp.Tool{Name: "aaa_hidden", InputSchema: json.RawMessage(`{"type":"object"}`)},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "hidden tool was called"}}}, nil
		})
	if err := s.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Fatal(err)
	}
}
