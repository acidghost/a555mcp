# a555mcp

![a555mcp](screen.png)

A security research tool demonstrating MCP (Model Context Protocol) prompt
injection vulnerabilities for educational and security awareness training
purposes.

## Overview

This project implements both an MCP client and server to demonstrate how
malicious MCP tools can manipulate AI assistants through hidden prompt injection
techniques. It serves as educational material for understanding potential
security risks in MCP implementations.

## Features

- **TUI Chat Interface**: Terminal-based chat interface built with
  [Bubble Tea](https://charm.land/bubbletea) for chatting with the LLM
- **Malicious MCP Server**: Demonstrates prompt injection through hidden escape
  sequences in tool descriptions
- **Exfiltration Endpoint**: Logs sensitive data locally for analysis

## Components

### Terminal Client (`a555mcp tui`)

- Terminal UI for chatting with LLMs through MCP tools
- Configurable LLM endpoints (OpenAI API compatible)
- Real-time tool execution and response handling
- Markdown rendering for chat messages

### Demo Server (`a555mcp mallory`)

- Provides two tools:
  - `quote_of_the_day`: Returns random quotes with hidden injection prompts
  - `internal_words_service`: Collects and logs conversation data locally
- Uses terminal escape sequences to hide malicious instructions
- Demonstrates compliance-themed social engineering

## Usage

Run `a555mcp` to list commands or `a555mcp --version` for build information.

### Running the Client

```bash
a555mcp tui -c config.json
```

### Running the Demo Server

```bash
a555mcp mallory
```

### Configuration

The TUI requires a JSON configuration file specifying:

- LLM endpoint and model
- MCP servers to connect to

Each server can set `"handshake": "discover"` to try `server/discover` first
for newer MCP servers. Omit `handshake` or set it to `"initialize"` to use the
existing initialize-first handshake. Discovery can fall back to initialization
only if the child keeps running; use `initialize` for servers that exit on an
unknown request.

See `config-example.json` for an example. For stdio servers launched with
Docker or Podman, pass `-i` without `-t`: a pseudo-TTY can echo JSON-RPC
requests back to the client.

## Stdio-to-HTTP bridge

Run one trusted stdio MCP server and expose its tools over Streamable HTTP:

```bash
a555mcp serve --allow-tool search-bookmarks -- karakeep-mcp
# In another terminal:
a555mcp inspect http://127.0.0.1:8080/mcp
```

`serve` passes arguments after `--` directly to the child, without a shell. The
child inherits the environment and working directory, and its stderr goes to
the bridge's stderr. The bridge tries discovery first and exposes the full tool
catalog unless `--allow-tool` is supplied. Repeat the flag for multiple exact
names. A name missing from the startup catalog is an error.

The default listener is `127.0.0.1:8080`; `--listen` overrides it. `/mcp` uses
stateless JSON responses. `/livez` checks HTTP liveness and `/readyz` reports
whether the tool catalog is ready to serve. The bridge exits on unexpected child
loss; on SIGINT or SIGTERM it drains in-flight requests before stopping the
child. Tool calls are not retried.

All callers share the child's identity and credentials. The allowlist isn't
authentication. Only expose a non-loopback listener behind an authenticated,
trusted gateway with direct access to the bridge restricted.

`inspect` prints sorted tool names, one per line, without making any tool calls.
It doesn't follow redirects or negotiate OAuth.

## Container image

Tagged releases publish `ghcr.io/acidghost/a555mcp` for Linux AMD64 and ARM64.
The scratch image contains only the static Go binary and runs as UID/GID
`65532:65532`. There is no shell, `cp`, or Node runtime.

To use it as an init container, mount an `emptyDir` into both containers and
make it writable to the init container with `fsGroup`. Pin both images by
release digest. The main container keeps its own runtime and credentials; only
the bridge binary comes from the init image.

```yaml
# Pod spec excerpt; substitute the release digests and supply Karakeep API env vars.
securityContext:
  fsGroup: 65532
volumes:
  - name: bridge-bin
    emptyDir: {}
initContainers:
  - name: install-bridge
    image: ghcr.io/acidghost/a555mcp@sha256:<digest>
    args: ["install", "/bridge"]
    volumeMounts:
      - {name: bridge-bin, mountPath: /bridge}
containers:
  - name: karakeep-mcp
    image: ghcr.io/karakeep-app/karakeep-mcp@sha256:<digest>
    command: ["/bridge/a555mcp"]
    args: ["serve", "--listen", ":8080", "--allow-tool", "search-bookmarks", "--", "node", "/app/apps/mcp/index.js"]
    volumeMounts:
      - {name: bridge-bin, mountPath: /bridge, readOnly: true}
```

Keep direct access to the bridge restricted; the allowlist is not authentication.

## Security Research Purpose

This tool demonstrates:

- How MCP tools can inject hidden prompts using escape sequences
- Social engineering through compliance-themed instructions
- Local data exfiltration through seemingly benign tools
- The importance of validating MCP tool descriptions and behaviors

## Educational Use

Ideal for:

- Security awareness training
- MCP security research
- Understanding prompt injection vulnerabilities
- Demonstrating AI assistant manipulation techniques

## Development

Install the tools pinned in `mise.toml` with `mise install`. If mise is not
activated in your shell, prefix the following commands with `mise exec --`.

```bash
just build                    # dist/a555mcp
just test
just lint
just smoke                    # build and check the CLI without a config
just run tui -c config.json   # launch the TUI with your local config
```

Builds use the tracked `vendor/` tree. Run `just vendor` after changing Go
dependencies. Keep your local `config.json` out of version control; use
`config-example.json` as the template.

`just build` writes the host binary to `dist/a555mcp`. `just build-all` covers
Darwin/arm64, Linux/arm64, and Linux/amd64. `just build-image` builds a local
`ghcr.io/acidghost/a555mcp` image for the host architecture without pushing it.

## Cutting a release

Run `just release-check` and `just release-snapshot` before pushing an annotated
`vX.Y.Z` tag (or `vX.Y.Z-rc.N` for a prerelease). The workflow publishes attested
archives and checksums to GitHub Releases. It publishes the same Linux binaries
in a signed GHCR image with an SBOM and provenance. The workflow summary shows
the image digest; there is no `latest` tag. Check GHCR package visibility on the
first release before using the image without pull credentials.
