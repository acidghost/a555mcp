package main

import (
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
