package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/openai/openai-go"
)

func TestTUIInput(t *testing.T) {
	transport := http.DefaultClient.Transport
	t.Cleanup(func() { http.DefaultClient.Transport = transport })
	configPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(configPath, []byte(`{"llm":{"url":"http://localhost/v1","model":"test"}}`), 0600); err != nil {
		t.Fatal(err)
	}

	m, err := NewModel(configPath)
	if err != nil {
		t.Fatal(err)
	}
	send := func(msg tea.Msg) tea.Cmd {
		updated, cmd := m.Update(msg)
		m = updated.(model)
		return cmd
	}

	send(tea.WindowSizeMsg{Width: 100, Height: 32})
	if view := m.View(); !view.AltScreen || !m.input.Focused() || !strings.Contains(view.Content, "your message here...") {
		t.Fatal("expected the focused input on the alternate screen")
	}

	send(tea.KeyPressMsg(tea.Key{Code: '界', Text: "界"}))
	send(tea.PasteMsg{Content: " hello"})
	send(tea.KeyReleaseMsg(tea.Key{Code: tea.KeyEnter}))
	if m.input.Value() != "界 hello" || m.isLoading {
		t.Fatal("expected typed and pasted text to remain unsent on Enter release")
	}

	cmd := send(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if cmd == nil || !m.isLoading || m.input.Value() != "" || len(m.messages) != 1 || m.messages[0].Content != "界 hello" {
		t.Fatal("expected Enter to submit the input and clear the field")
	}

	// Deliver a response directly rather than calling the configured LLM.
	send(&openai.ChatCompletion{Choices: []openai.ChatCompletionChoice{{
		Message: openai.ChatCompletionMessage{Content: "**Hello**"},
	}}})
	if m.isLoading || !m.input.Focused() || !strings.Contains(m.View().Content, "Hello") {
		t.Fatal("expected the reply to render and focus to return to the input")
	}

	cmd = send(tea.KeyPressMsg(tea.Key{Code: tea.KeyEscape}))
	if cmd == nil {
		t.Fatal("expected Escape to quit")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatal("expected Escape to quit")
	}
}

func TestTUIToolResult(t *testing.T) {
	m := model{w: 100, viewport: viewport.New(viewport.WithWidth(100), viewport.WithHeight(20))}
	next, cmd := m.Update([]mcp.CallToolResult{{Content: []mcp.Content{
		&mcp.TextContent{Text: "Tool reply"},
	}}})
	messages := next.(model).messages
	if cmd == nil || len(messages) != 1 || messages[0].Role != toolRole || messages[0].Content != "Tool reply" {
		t.Fatal("expected the tool reply to be included in the next LLM request")
	}
}

func TestStdioSessionOptions(t *testing.T) {
	for _, tc := range []struct {
		name, handshake, wantVersion string
	}{
		{"default", "", "2025-06-18"},
		{"initialize", "initialize", "2025-06-18"},
		{"discover", "discover", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options, err := stdioSessionOptions(tc.handshake)
			if err != nil {
				t.Fatal(err)
			}
			if got := options.ProtocolVersion; got != tc.wantVersion {
				t.Errorf("requested protocol version = %q, want %q", got, tc.wantVersion)
			}
		})
	}
}

func TestRejectUnknownStdioHandshake(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.json")
	data := []byte(`{
		"llm": {"url": "http://localhost/v1", "model": "test"},
		"servers": {"fixture": {"command": "no-such-command", "handshake": "typo"}}
	}`)
	if err := os.WriteFile(configPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	_, err := NewModel(configPath)
	if err == nil || !strings.Contains(err.Error(), `server "fixture": unknown handshake "typo"`) {
		t.Fatalf("expected invalid handshake error before launching any server, got %v", err)
	}
}
