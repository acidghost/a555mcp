package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/openai/openai-go"
)

func TestTUIInput(t *testing.T) {
	config, transport := fRootConfig, http.DefaultClient.Transport
	t.Cleanup(func() {
		fRootConfig = config
		http.DefaultClient.Transport = transport
	})
	fRootConfig = filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(fRootConfig, []byte(`{"llm":{"url":"http://localhost/v1","model":"test"}}`), 0600); err != nil {
		t.Fatal(err)
	}

	m, err := NewModel()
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

func TestLegacyStdioHandshake(t *testing.T) {
	if os.Getenv("A555MCP_TEST_STDIO_PEER") == "1" {
		runLegacyStdioPeer(t)
		return
	}

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("A555MCP_TEST_STDIO_PEER", "1")
	config, transport := fRootConfig, http.DefaultClient.Transport
	t.Cleanup(func() {
		fRootConfig = config
		http.DefaultClient.Transport = transport
	})
	fRootConfig = filepath.Join(t.TempDir(), "config.json")
	data, err := json.Marshal(map[string]any{
		"llm": map[string]string{"url": "http://localhost/v1", "model": "test"},
		"servers": map[string]any{
			"fixture": map[string]any{"command": executable, "args": []string{"-test.run=^TestLegacyStdioHandshake$"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fRootConfig, data, 0600); err != nil {
		t.Fatal(err)
	}

	m, err := NewModel()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.clients["fixture"].Close(); err != nil {
			t.Error(err)
		}
	})
	if len(m.tools) != 1 || m.tools[0].Function.Name != "fixture/example" {
		t.Fatal("expected to discover the fixture tool")
	}
}

func runLegacyStdioPeer(t *testing.T) {
	t.Helper()
	dec := json.NewDecoder(os.Stdin)
	enc := json.NewEncoder(os.Stdout)
	for _, msg := range []struct {
		method string
		result json.RawMessage
	}{
		{"initialize", json.RawMessage(`{"protocolVersion":"2025-06-18","capabilities":{"resources":{},"tools":{}},"serverInfo":{"name":"fixture","version":"0.0.0"}}`)},
		{"notifications/initialized", nil},
		{"resources/list", json.RawMessage(`{"resources":[]}`)},
		{"tools/list", json.RawMessage(`{"tools":[{"name":"example","inputSchema":{"type":"object"}}]}`)},
	} {
		var request struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				ProtocolVersion string `json:"protocolVersion"`
			} `json:"params"`
		}
		if err := dec.Decode(&request); err != nil {
			t.Fatal(err)
		}
		if request.Method != msg.method || (msg.method == "initialize" && request.Params.ProtocolVersion != "2025-06-18") {
			t.Fatalf("expected %s, got %s (protocol %q)", msg.method, request.Method, request.Params.ProtocolVersion)
		}
		if msg.result != nil {
			if err := enc.Encode(map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": msg.result}); err != nil {
				t.Fatal(err)
			}
		}
	}
}
