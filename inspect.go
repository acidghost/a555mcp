package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"
)

const inspectTimeout = 10 * time.Second

func newInspectCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "inspect URL",
		Short: "List tools on a Streamable HTTP MCP endpoint without calling them",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			endpoint := args[0]
			u, err := url.Parse(endpoint)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || strings.Contains(endpoint, "#") {
				return errors.New("expected an absolute HTTP(S) URL without credentials or a fragment")
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), inspectTimeout)
			defer cancel()
			tools, err := inspectTools(ctx, endpoint)
			if err != nil || len(tools) == 0 {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), strings.Join(tools, "\n"))
			return err
		},
	}
}

func inspectTools(ctx context.Context, endpoint string) ([]string, error) {
	httpClient := &http.Client{
		Timeout: inspectTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	session, err := newBridgeClient().Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             endpoint,
		HTTPClient:           httpClient,
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
	if err != nil {
		return nil, bridgeError(ctx, "connect to MCP endpoint", err)
	}
	defer func() { _ = session.Close() }()
	tools, err := collectTools(ctx, session.ListTools)
	if err != nil {
		return nil, err
	}
	return slices.Sorted(maps.Keys(tools)), nil
}
