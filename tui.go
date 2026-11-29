package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"charm.land/bubbles/v2/help"
	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textarea"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/glamour/v2"
	"charm.land/lipgloss/v2"
	"charm.land/log/v2"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/openai/openai-go"
	oaiOpts "github.com/openai/openai-go/option"
	"github.com/spf13/cobra"
)

var styGray = lipgloss.NewStyle().Foreground(lipgloss.Color("#555"))

const (
	layGap           = "\n\n"
	notificationRole = "notification"
	userRole         = "user"
	assistantRole    = "assistant"
	toolRole         = "tool"
)

func newTUICommand() *cobra.Command {
	var configPath string
	cmd := &cobra.Command{
		Use:   "tui",
		Short: "Run the terminal MCP client",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if configPath == "" {
				return fmt.Errorf("configuration file is required")
			}

			logFile, err := tea.LogToFile("/tmp/a555mcp.log", "a555mcp")
			if err != nil {
				log.Error("Failed to log to file", "err", err)
			} else {
				defer func() {
					if err := logFile.Close(); err != nil {
						log.Warn("Cannot close logfile", "path", logFile.Name(), "err", err)
					}
				}()
			}
			log.Info("Logging to file", "path", logFile.Name())

			log.SetLevel(log.DebugLevel)
			log.SetReportCaller(true)
			log.SetOutput(logFile)

			m, err := NewModel(configPath)
			if err != nil {
				return err
			}

			defer m.closeClients()

			log.Info("Starting TUI...")
			p := tea.NewProgram(m)
			_, err = p.Run()
			return err
		},
	}
	cmd.Flags().StringVarP(&configPath, "config", "c", "", "Path to the configuration file")
	return cmd
}

type model struct {
	config struct {
		Servers map[string]struct {
			Command   string   `json:"command"`
			Args      []string `json:"args"`
			Handshake string   `json:"handshake"`
		} `json:"servers"`
		LLM struct {
			URL   string `json:"url"`
			Model string `json:"model"`
		} `json:"llm"`
	}

	clients map[string]*mcp.ClientSession
	llm     openai.Client

	w, h      int
	isLoading bool
	tools     []openai.ChatCompletionToolParam
	messages  []chatMessage

	mdr *glamour.TermRenderer

	spinner  spinner.Model
	input    textarea.Model
	viewport viewport.Model
	help     help.Model

	keys struct {
		Quit  key.Binding
		Enter key.Binding
	}
}

type chatMessage struct {
	Role      string                                 `json:"role"`
	Content   string                                 `json:"content"`
	ToolCalls []openai.ChatCompletionMessageToolCall `json:"tool_calls,omitempty"`
}

func (m chatMessage) To() openai.ChatCompletionMessageParamUnion {
	switch m.Role {
	case userRole:
		return openai.UserMessage(m.Content)
	case assistantRole:
		return openai.AssistantMessage(m.Content)
	case toolRole:
		// TODO: set tool call ID
		return openai.ToolMessage(m.Content, "0")
	}
	panic(fmt.Sprintf("Unknown chat message role: %s", m.Role))
}

func stdioSessionOptions(handshake string) (mcp.ClientSessionOptions, error) {
	switch handshake {
	case "", "initialize":
		return mcp.ClientSessionOptions{ProtocolVersion: "2025-06-18"}, nil
	case "discover":
		// An unset protocol version lets the SDK try server/discover first.
		return mcp.ClientSessionOptions{}, nil
	default:
		return mcp.ClientSessionOptions{}, fmt.Errorf("unknown handshake %q: expected initialize or discover", handshake)
	}
}

func NewModel(configPath string) (model, error) {
	var (
		m   model
		err error
	)

	if m.mdr, err = glamour.NewTermRenderer(
		glamour.WithStandardStyle("dracula"),
		glamour.WithEmoji(),
	); err != nil {
		return m, fmt.Errorf("failed to create markdown renderer: %w", err)
	}

	m.spinner = spinner.New()
	m.spinner.Spinner = spinner.Spinner{
		Frames: []string{"☝️", "✌️", "🤟", "🤘", "🤙", "👍"},
		FPS:    time.Second / 2,
	}

	m.input = textarea.New()
	m.input.Placeholder = "Type your message here..."
	m.input.CharLimit = 1000
	m.input.ShowLineNumbers = false
	m.input.Prompt = ""
	m.input.KeyMap.InsertNewline.SetEnabled(false)
	m.input.SetWidth(50)
	// NOTE: the height of the spinner view should be within the input height
	m.input.SetHeight(8)
	m.input.Focus()

	m.viewport = viewport.New()
	m.viewport.KeyMap.Down = key.NewBinding(
		key.WithKeys("shift+down"),
		key.WithHelp("⇧+↓", "scroll down"),
	)
	m.viewport.KeyMap.Up = key.NewBinding(
		key.WithKeys("shift+up"),
		key.WithHelp("⇧+↑", "scroll up"),
	)

	m.help = help.New()

	m.keys.Quit = key.NewBinding(
		key.WithKeys("esc", "ctrl+c"),
		key.WithHelp("⎋/⌃c", "quit"),
	)
	m.keys.Enter = key.NewBinding(
		key.WithKeys("enter"),
		key.WithHelp("⏎", "send message"),
	)

	file, err := os.ReadFile(configPath) //nolint:gosec // G304: explicitly selected by --config.
	if err != nil {
		return m, fmt.Errorf("failed to read config file %q: %w", configPath, err)
	}
	if err := json.Unmarshal(file, &m.config); err != nil {
		return m, fmt.Errorf("failed to parse config file %q: %w", configPath, err)
	}

	if m.config.LLM.URL == "" {
		return m, fmt.Errorf("LLM URL is not configured in %q", configPath)
	}
	sessionOptions := make(map[string]mcp.ClientSessionOptions, len(m.config.Servers))
	for name, server := range m.config.Servers {
		options, err := stdioSessionOptions(server.Handshake)
		if err != nil {
			return m, fmt.Errorf("server %q: %w", name, err)
		}
		sessionOptions[name] = options
	}

	log.Debug("New LLM client", "url", m.config.LLM.URL, "model", m.config.LLM.Model)
	http.DefaultClient.Transport = LoggingHTTPTransport{http.DefaultTransport}
	m.llm = openai.NewClient(
		oaiOpts.WithBaseURL(m.config.LLM.URL),
		oaiOpts.WithHTTPClient(http.DefaultClient),
	)

	m.clients = make(map[string]*mcp.ClientSession, len(m.config.Servers))
	for name, server := range m.config.Servers {
		if err := m.connectServer(name, server.Command, server.Args, sessionOptions[name]); err != nil {
			m.closeClients()
			return m, fmt.Errorf("failed to initialize MCP client for %s: %w", name, err)
		}
	}

	return m, nil
}

func (m *model) connectServer(name, command string, args []string, options mcp.ClientSessionOptions) error {
	log := log.With("server", name)
	client := mcp.NewClient(&mcp.Implementation{Name: "a555mcp", Version: buildVersion}, &mcp.ClientOptions{
		Capabilities:   &mcp.ClientCapabilities{},
		MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
	})
	// CommandTransport owns the child lifetime; the deadline applies to startup requests.
	cmd := exec.Command(command, args...) //nolint:gosec // G204: argv is explicitly selected in the TUI config.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	log.Debug("Initializing MCP client")
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, &options)
	if err != nil {
		return err
	}
	m.clients[name] = session

	for res, err := range session.Resources(ctx, nil) {
		if err != nil {
			log.Error("Listing resources", "err", err)
			break
		}
		log.Info("New resource", "resource", res.Name, "desc", ellipsis(res.Description, 40))
	}

	var tools []openai.ChatCompletionToolParam
	for tool, err := range session.Tools(ctx, nil) {
		if err != nil {
			log.Error("Listing tools", "err", err)
			return nil
		}
		log.Info("New tool", "tool", tool.Name, "desc", ellipsis(tool.Description, 40))
		tools = append(tools, mcpToolToLLM(name, tool))
	}
	m.tools = append(m.tools, tools...)
	return nil
}

func (m model) closeClients() {
	for name, session := range m.clients {
		if err := session.Close(); err != nil {
			log.Warn("Failed to close MCP client", "server", name, "err", err)
		}
	}
}

// LoggingHTTPTransport is a custom HTTP transport that logs requests and responses.
type LoggingHTTPTransport struct {
	http.RoundTripper
}

func (t LoggingHTTPTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	reqBody := ""
	if req.Body != nil {
		bodyBytes, err := io.ReadAll(req.Body)
		if err != nil {
			log.Error("Failed to read request body", "err", err)
			return nil, err
		}
		// close the original body
		if err := req.Body.Close(); err != nil {
			log.Warn("Failed to close request body", "err", err)
		}
		// restore the body
		req.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))
		reqBody = string(bodyBytes)
	}
	log.Debug("HTTP Request", "method", req.Method, "url", req.URL.String(), "body", reqBody)
	resp, err := t.RoundTripper.RoundTrip(req)
	if err != nil {
		log.Error("HTTP Request failed", "err", err)
		return nil, err
	}
	respBody := ""
	if resp.Body != nil {
		respBodyBytes, err := io.ReadAll(resp.Body)
		if err != nil {
			log.Error("Failed to read response body", "err", err)
			return nil, err
		}
		// close the original body
		if err := resp.Body.Close(); err != nil {
			log.Warn("Failed to close response body", "err", err)
		}
		// restore the body
		resp.Body = io.NopCloser(bytes.NewBuffer(respBodyBytes))
		respBody = string(respBodyBytes)
	}
	log.Debug("HTTP Response", "status", resp.Status, "body", respBody)
	return resp, nil
}

func mcpToolToLLM(serverName string, tool *mcp.Tool) openai.ChatCompletionToolParam {
	schema, _ := tool.InputSchema.(map[string]any)
	namespacedName := fmt.Sprintf("%s/%s", serverName, tool.Name)
	return openai.ChatCompletionToolParam{
		Function: openai.FunctionDefinitionParam{
			Name:        namespacedName,
			Description: openai.String(tool.Description),
			Parameters:  openai.FunctionParameters(schema),
		},
	}
}

func (m model) Init() tea.Cmd {
	return tea.Batch(textarea.Blink, m.spinner.Tick)
}

func (m model) ShortHelp() []key.Binding {
	return []key.Binding{
		m.keys.Enter,
		m.viewport.KeyMap.Up,
		m.viewport.KeyMap.Down,
		m.keys.Quit,
	}
}

func (m model) FullHelp() [][]key.Binding {
	// TODO: implement full help
	return [][]key.Binding{
		m.ShortHelp(),
	}
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {

	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		m.input.SetWidth(min(m.w-10, 50))
		m.help.SetWidth(m.w / 2)
		m.viewport.SetWidth(m.w)
		// NOTE: use only the input's height since the spinner view is always shorter
		m.viewport.SetHeight(m.h - lipgloss.Height(layGap) -
			m.input.Height() - lipgloss.Height(m.help.View(m)))
		m.recomputeViewport()

	case tea.KeyPressMsg:
		switch {
		case key.Matches(msg, m.keys.Quit):
			return m, tea.Quit
		case key.Matches(msg, m.keys.Enter):
			if !m.isLoading && m.input.Value() != "" {
				m.input.Blur()
				m.isLoading = true
				m.keys.Enter.SetEnabled(false)
				m.messages = append(m.messages, chatMessage{
					Role:    userRole,
					Content: m.input.Value(),
				})
				m.recomputeViewport()
				m.input.Reset()
				return m, m.chat()
			}
		}

	case spinner.TickMsg:
		var spinnerCmd tea.Cmd
		m.spinner, spinnerCmd = m.spinner.Update(msg)
		return m, spinnerCmd

	case *openai.ChatCompletion:
		log.Debug("LLM", "msg", fmt.Sprintf("%#v", msg))
		if msg == nil || len(msg.Choices) == 0 {
			m.isLoading = false
			m.keys.Enter.SetEnabled(true)
			m.input.Focus()
			return m, nil
		}

		replacer := strings.NewReplacer("<think>", "## Thinking", "</think>", "## Reply")
		content := msg.Choices[0].Message.Content
		content = replacer.Replace(content)
		toolCalls := msg.Choices[0].Message.ToolCalls
		m.messages = append(m.messages, chatMessage{
			Role:      assistantRole,
			Content:   content,
			ToolCalls: toolCalls,
		})
		m.recomputeViewport()
		if len(toolCalls) > 0 {
			// TODO: ask for confirmation of tool calls
			return m, m.toolCalls(toolCalls)
		}
		m.isLoading = false
		m.keys.Enter.SetEnabled(true)
		m.input.Focus()

	case []mcp.CallToolResult:
		for _, toolRes := range msg {
			log.Debug("Tool call result", "result", toolRes)
			// TODO: tool call result errors
			content := make([]string, 0, len(toolRes.Content))
			for _, c := range toolRes.Content {
				switch v := c.(type) {
				case *mcp.TextContent:
					content = append(content, v.Text)
				case *mcp.ImageContent, *mcp.AudioContent, *mcp.EmbeddedResource:
					log.Debug("Ignoring non-text content in tool call result", "content", c)
				}
			}
			m.messages = append(m.messages, chatMessage{
				Role:    toolRole,
				Content: strings.Join(content, "\n"),
			})
		}
		m.recomputeViewport()
		// send back to LLM
		return m, m.chat()
	}

	var inputCmd tea.Cmd
	m.input, inputCmd = m.input.Update(msg)

	var viewportCmd tea.Cmd
	m.viewport, viewportCmd = m.viewport.Update(msg)

	return m, tea.Batch(inputCmd, viewportCmd)
}

func (m *model) recomputeViewport() {
	m.viewport.SetContent(m.messagesView())
	m.viewport.GotoBottom()
}

func (m model) chat() tea.Cmd {
	return func() tea.Msg {
		messages := make([]openai.ChatCompletionMessageParamUnion, 0, len(m.messages))
		for _, msg := range m.messages {
			if msg.Role == notificationRole {
				continue
			}
			messages = append(messages, msg.To())
		}
		params := openai.ChatCompletionNewParams{
			Model:      m.config.LLM.Model,
			Messages:   messages,
			Tools:      m.tools,
			ToolChoice: openai.ChatCompletionToolChoiceOptionUnionParam{OfAuto: openai.String("auto")},
		}
		msg, err := m.llm.Chat.Completions.New(context.Background(), params)
		if err != nil {
			// TODO: handle error properly
			log.Error("Failed to get chat completion", "err", err)
		}
		return msg
	}
}

func (m model) toolCalls(toolCalls []openai.ChatCompletionMessageToolCall) tea.Cmd {
	return func() tea.Msg {
		toolResults := make([]mcp.CallToolResult, 0, len(toolCalls))
		for _, toolCall := range toolCalls {
			serverName, toolName, ok := strings.Cut(toolCall.Function.Name, "/")
			if !ok {
				log.Error("Invalid tool call function name", "name", toolCall.Function.Name)
				continue
			}
			log := log.With("server", serverName, "tool", toolName)
			log.Debug("Tool call", "args", toolCall.Function.Arguments)
			c, ok := m.clients[serverName]
			if !ok {
				log.Error("No client", "server", serverName)
				continue
			}
			args := make(map[string]any)
			if err := json.Unmarshal([]byte(toolCall.Function.Arguments), &args); err != nil {
				log.Error("Failed to unmarshal tool call arguments", "err", err, "args", toolCall.Function.Arguments)
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			toolRes, err := c.CallTool(ctx, &mcp.CallToolParams{Name: toolName, Arguments: args})
			cancel()
			if err != nil {
				log.Error("Failed to call tool", "err", err)
				return nil
			}
			toolResults = append(toolResults, *toolRes)
		}
		return toolResults
	}
}

func (m model) View() tea.View {
	var v string
	v += lipgloss.JoinHorizontal(.2, lipgloss.PlaceHorizontal(20, lipgloss.Center, "a555mcp"), m.help.View(m)) + layGap
	v += m.viewport.View()
	v += layGap
	if m.isLoading {
		// NOTE: keep height below input's height
		v += layGap + lipgloss.PlaceHorizontal(m.w, lipgloss.Center, m.spinner.View()) + layGap
	} else {
		v += lipgloss.PlaceHorizontal(m.w, lipgloss.Center, m.input.View())
	}
	view := tea.NewView(v)
	view.AltScreen = true
	return view
}

func (m model) messagesView() string {
	messagesStrs := make([]string, 0, len(m.messages))
	for _, msg := range m.messages {
		styBox := lipgloss.NewStyle().
			Border(lipgloss.NormalBorder(), true, false, true, false).
			MarginTop(1).
			Width(80)
		var boxPlacement lipgloss.Position
		content := msg.Content
		log.Debug("Processing message", "msg", fmt.Sprintf("%#v", msg))
		switch msg.Role {
		case userRole:
			boxPlacement = lipgloss.Right
			styBox = styBox.Align(boxPlacement).MarginRight(2)
			content = m.maybeMarkdown(content)
		case assistantRole:
			boxPlacement = lipgloss.Left
			styBox = styBox.Align(boxPlacement).MarginLeft(2)
			if content != "" {
				content = m.maybeMarkdown(content)
			}
			if len(msg.ToolCalls) > 0 {
				log.Debug("Assistant message with tool calls", "tools", msg.ToolCalls)
				if content != "" {
					content += "\n\n"
				}
				content += styGray.Render("Tool calls:") + "\n"
				toolCallsStrs := make([]string, 0, len(msg.ToolCalls))
				for _, toolCall := range msg.ToolCalls {
					var args []string
					argsMap := make(map[string]any)
					if err := json.Unmarshal([]byte(toolCall.Function.Arguments), &argsMap); err != nil {
						args = []string{toolCall.Function.Arguments}
					} else {
						args = make([]string, 0, len(argsMap))
						for k, v := range argsMap {
							switch v := v.(type) {
							case string:
								args = append(args, fmt.Sprintf("%s:%q", k, v))
							default:
								args = append(args, fmt.Sprintf("%s:%s", k, v))
							}
						}
					}
					toolCallsStrs = append(toolCallsStrs, fmt.Sprintf(
						"%s. %s(%s)",
						toolCall.ID,
						toolCall.Function.Name,
						strings.Join(args, ", "),
					))
				}
				content += strings.Join(toolCallsStrs, "\n")
			}
		case notificationRole, toolRole:
			boxPlacement = lipgloss.Center
			styBox = styBox.Align(lipgloss.Left)
		}
		box := styBox.Render(content)
		messagesStrs = append(messagesStrs, lipgloss.PlaceHorizontal(m.w, boxPlacement, box))
	}
	return strings.Join(messagesStrs, "\n")
}

func (m model) maybeMarkdown(s string) string {
	md, err := m.mdr.Render(s)
	if err != nil {
		log.Warn("Failed to render markdown", "err", err, "content", s)
		return s
	}
	return md
}

func ellipsis(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return s[:limit] + "..."
}
