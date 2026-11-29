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
just build                    # build/a555mcp
just test
just lint
just smoke                    # build and check the CLI without a config
just run tui -c config.json   # launch the TUI with your local config
```

Builds use the tracked `vendor/` tree. Run `just vendor` after changing Go
dependencies. Keep your local `config.json` out of version control; use
`config-example.json` as the template.

`just build-all` builds Darwin/arm64, Linux/arm64, and Linux/amd64 binaries.
The manual **Package Binaries** workflow archives these builds with SHA-256
checksums and GitHub artifact attestations. It does not publish a release.
